"""Comprehensive Phase 3A tests: Stripe $5/seat BYOK billing, SaaS entitlements, R2 storage, scheduled dispatch, and autofix guardrails."""
from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import subprocess
import time
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from alembic import command
from roe_bisect import billing_service, github_app, r2_storage, scheduler, worker
from roe_bisect.audits.autofix import AutofixWorktreeEditor
from roe_bisect.config import Settings, get_settings
from roe_bisect.db import get_db
from roe_bisect.models import (
    Base,
    BotFinding,
    BotReviewRun,
    GitHubUser,
    KbRefreshJob,
    LlmUsageEvent,
    Organization,
    PullRequest,
    Repo,
    RepoAuditRun,
    ReviewJob,
    StripeWebhookEvent,
)
from roe_bisect.org_service import upsert_org_from_installation, upsert_org_membership
from roe_bisect.reviewer.worktree import SENSITIVE_ENV_KEYS, _sanitized_env
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import SESSION_COOKIE, clear_org_role_cache, sign_payload
from roe_bisect.server.webhooks import handle_github_webhook

SESSION_SECRET = "phase3-billing-test-session-secret-32b!!"
WEBHOOK_SECRET = "whsec_phase3_test_secret_12345"
GH_WEBHOOK_SECRET = "gh_whsec_phase3_test_67890"
INTERNAL_SECRET = "internal_dispatch_secret_phase3_999"


def _make_app_and_factory(settings: Settings) -> tuple[TestClient, sessionmaker[Session]]:
    clear_org_role_cache()
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = create_app(settings_override=settings)

    def _override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), factory


def _sign_stripe(payload: bytes, secret: str, *, ts: int | None = None) -> str:
    stamp = int(time.time()) if ts is None else int(ts)
    sig = hmac.new(
        secret.encode("utf-8"),
        f"{stamp}.".encode() + payload,
        hashlib.sha256,
    ).hexdigest()
    return f"t={stamp},v1={sig}"


def _sign_github(payload: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _session_cookie(
    login: str,
    *,
    role: str = "admin",
    org: str = "acme",
    active_org_id: int | None = None,
) -> dict[str, str]:
    payload: dict[str, Any] = {
        "login": login,
        "role": role,
        "org": org,
        "account_type": "Organization",
        "multi_org": True,
        "exp": int(time.time()) + 3600,
    }
    if active_org_id is not None:
        payload["active_org_id"] = active_org_id
    return {"Cookie": f"{SESSION_COOKIE}={sign_payload(payload, SESSION_SECRET)}"}


def _saas_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "deployment_mode": "saas",
        "billing_enabled": True,
        "public_url": "https://bisect.example.com",
        "require_auth": True,
        "session_secret": SESSION_SECRET,
        "github_oauth_client_id": "gh_cid",
        "github_oauth_client_secret": "gh_csec",
        "github_webhook_secret": GH_WEBHOOK_SECRET,
        "internal_dispatch_secret": INTERNAL_SECRET,
        "stripe_secret_key": "sk_test_phase3",
        "stripe_webhook_secret": WEBHOOK_SECRET,
        "stripe_team_price_id": "price_team_5usd",
        "stripe_price_per_seat_usd": 5,
        "saas_trial_days": 14,
        "saas_daily_prs_per_seat": 20,
        "saas_max_concurrent_jobs_per_org": 8,
    }
    defaults.update(overrides)
    return Settings(_env_file=None, **defaults)


def _seed_org_and_user(
    db: Session,
    *,
    login: str = "acme",
    user_login: str = "alice",
    role: str = "admin",
    installation_id: int = 1001,
    plan_tier: str = "team",
    billing_status: str = "trialing",
    paid_seats: int = 5,
    trial_ends_at: datetime | None = None,
    stripe_customer_id: str | None = None,
    stripe_subscription_id: str | None = None,
) -> tuple[Organization, GitHubUser]:
    org = Organization(
        github_account_id=installation_id * 10,
        github_login=login,
        account_type="Organization",
        installation_id=installation_id,
        installation_status="active",
        plan_tier=plan_tier,
        paid_seats=paid_seats,
        billing_status=billing_status,
        trial_ends_at=trial_ends_at,
        stripe_customer_id=stripe_customer_id,
        stripe_subscription_id=stripe_subscription_id,
        setup_complete=True,
    )
    db.add(org)
    db.flush()

    user = db.scalar(select(GitHubUser).where(GitHubUser.login == user_login))
    if user is None:
        user = GitHubUser(login=user_login, is_bot=False, is_org_member=True, org_role=role)
        db.add(user)
        db.flush()
    upsert_org_membership(db, org_id=org.id, user_id=user.id, role=role)
    db.flush()
    return org, user


# ---------------------------------------------------------------------------
# 1. Config, Sensitive Env Stripping, & Migration 0025
# ---------------------------------------------------------------------------


def test_config_defaults_and_worktree_sensitive_env_stripping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(_env_file=None)
    assert settings.stripe_price_per_seat_usd == 5
    assert settings.saas_trial_days == 14
    assert settings.saas_daily_prs_per_seat == 20
    assert settings.saas_max_concurrent_jobs_per_org == 8
    assert settings.saas_disable_local_autofix_shell is True
    assert settings.r2_trace_offload_min_bytes == 16384
    assert settings.stripe_configured is False

    required_keys = {
        "BISECT_STRIPE_SECRET_KEY",
        "BISECT_STRIPE_WEBHOOK_SECRET",
        "BISECT_R2_ACCESS_KEY_ID",
        "BISECT_R2_SECRET_ACCESS_KEY",
        "BISECT_SANDBOX_RUNNER_URL",
        "BISECT_CLOUDFLARE_COORDINATOR_URL",
        "GITHUB_APP_PRIVATE_KEY_PEM",
    }
    assert required_keys.issubset(SENSITIVE_ENV_KEYS)

    for key in required_keys:
        monkeypatch.setenv(key, f"secret-value-for-{key}")
    cleaned = _sanitized_env()
    for key in required_keys:
        assert key not in cleaned


def _seed_pre_0025_schema(sqlite_url: str) -> None:
    """Create a SQLite schema matching 0024_multi_org_core (before 0025_billing_and_r2)."""
    from sqlalchemy import MetaData, Table

    md = MetaData()
    for name, tbl in Base.metadata.tables.items():
        if name == "stripe_webhook_events":
            continue
        cols = [
            col._copy()
            for col in tbl.columns
            if not (
                (name == "bot_review_runs" and col.name == "trace_r2_key")
                or (name == "organizations" and col.name == "daily_pr_limit_override")
            )
        ]
        Table(name, md, *cols)
    eng = create_engine(sqlite_url)
    md.create_all(eng)
    eng.dispose()


def test_migration_0025_single_head_online_upgrade_and_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "phase3_mig.sqlite"
    sqlite_url = f"sqlite+pysqlite:///{db_file}"
    monkeypatch.setenv("DATABASE_URL", sqlite_url)
    get_settings.cache_clear()

    cfg = Config(str(api_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(api_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", sqlite_url)

    try:
        scripts = ScriptDirectory.from_config(cfg)
        assert len(scripts.get_heads()) == 1
        rev = scripts.get_revision("0025_billing_and_r2")
        assert rev is not None and rev.down_revision == "0024_multi_org_core"

        _seed_pre_0025_schema(sqlite_url)
        command.stamp(cfg, "0024_multi_org_core")
        command.upgrade(cfg, "0025_billing_and_r2")
        eng = create_engine(sqlite_url)
        insp = inspect(eng)
        assert "stripe_webhook_events" in insp.get_table_names()
        run_cols = {c["name"] for c in insp.get_columns("bot_review_runs")}
        org_cols = {c["name"] for c in insp.get_columns("organizations")}
        assert "trace_r2_key" in run_cols
        assert "daily_pr_limit_override" in org_cols
        eng.dispose()

        command.downgrade(cfg, "0024_multi_org_core")
        eng2 = create_engine(sqlite_url)
        insp2 = inspect(eng2)
        assert "stripe_webhook_events" not in insp2.get_table_names()
        assert "trace_r2_key" not in {c["name"] for c in insp2.get_columns("bot_review_runs")}
        assert "daily_pr_limit_override" not in {
            c["name"] for c in insp2.get_columns("organizations")
        }
        eng2.dispose()
    finally:
        get_settings.cache_clear()


def test_upsert_org_from_installation_initializes_saas_trial_and_preserves_self_hosted() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        saas_cfg = _saas_settings(saas_trial_days=21)
        before = datetime.now(UTC)
        saas_org = upsert_org_from_installation(
            db,
            github_account_id=777,
            github_login="saas-co",
            installation_id=7770,
            deployment_mode=saas_cfg.deployment_mode,
            trial_days=saas_cfg.saas_trial_days,
        )
        assert saas_org.plan_tier == "team"
        assert saas_org.billing_status == "trialing"
        assert saas_org.paid_seats == 5
        assert saas_org.trial_ends_at is not None
        trial_dt = (
            saas_org.trial_ends_at.replace(tzinfo=UTC)
            if saas_org.trial_ends_at.tzinfo is None
            else saas_org.trial_ends_at
        )
        assert timedelta(days=20, hours=23) <= (trial_dt - before) <= timedelta(days=21, minutes=5)

        sh_org = upsert_org_from_installation(
            db,
            github_account_id=888,
            github_login="self-hosted-co",
            installation_id=8880,
            deployment_mode="self_hosted",
        )
        assert sh_org.plan_tier == "self_hosted"
        assert sh_org.billing_status == "active"
        assert sh_org.trial_ends_at is None


# ---------------------------------------------------------------------------
# 2. Stripe HMAC Signature Verification & Deduplication
# ---------------------------------------------------------------------------


def test_verify_stripe_signature_valid_invalid_tampered_expired_and_rotation() -> None:
    payload = b'{"id":"evt_1","type":"invoice.payment_failed"}'
    now_ts = 1_750_000_000

    valid_hdr = _sign_stripe(payload, WEBHOOK_SECRET, ts=now_ts)
    assert billing_service.verify_stripe_signature(payload, valid_hdr, WEBHOOK_SECRET, now=now_ts + 10)

    # Rotation header containing multiple v1 signatures (one old, one valid).
    rotated_hdr = f"t={now_ts},v1=deadbeef,v1={valid_hdr.split('v1=')[1]}"
    assert billing_service.verify_stripe_signature(
        payload, rotated_hdr, WEBHOOK_SECRET, now=now_ts + 5
    )

    # Tampered payload fails.
    assert not billing_service.verify_stripe_signature(
        payload + b" ", valid_hdr, WEBHOOK_SECRET, now=now_ts + 10
    )

    # Wrong secret / bad signature fails.
    assert not billing_service.verify_stripe_signature(
        payload, valid_hdr, "whsec_wrong", now=now_ts + 10
    )
    assert not billing_service.verify_stripe_signature(
        payload, f"t={now_ts},v1=0000", WEBHOOK_SECRET, now=now_ts + 10
    )
    assert not billing_service.verify_stripe_signature(payload, "", WEBHOOK_SECRET, now=now_ts)
    assert not billing_service.verify_stripe_signature(
        payload, "t=notanumber,v1=abc", WEBHOOK_SECRET, now=now_ts
    )

    # Expired timestamp (>300s replay window) fails, both past and future.
    assert not billing_service.verify_stripe_signature(
        payload, valid_hdr, WEBHOOK_SECRET, tolerance_seconds=300, now=now_ts + 301
    )
    assert not billing_service.verify_stripe_signature(
        payload, valid_hdr, WEBHOOK_SECRET, tolerance_seconds=300, now=now_ts - 301
    )


# ---------------------------------------------------------------------------
# 3. Stripe Webhook Lifecycle & Endpoint Auth Exemption
# ---------------------------------------------------------------------------


def test_stripe_webhook_lifecycle_events_and_deduplication() -> None:
    settings = _saas_settings()
    client, factory = _make_app_and_factory(settings)

    with factory() as db:
        org, _ = _seed_org_and_user(
            db,
            login="acme",
            billing_status="trialing",
            plan_tier="team",
            paid_seats=5,
            trial_ends_at=datetime.now(UTC) + timedelta(days=10),
        )
        org_id = org.id
        db.commit()

    def _post_event(event_obj: dict[str, Any], *, sig_override: str | None = None) -> httpx.Response:
        raw = json.dumps(event_obj).encode("utf-8")
        sig = sig_override if sig_override is not None else _sign_stripe(raw, WEBHOOK_SECRET)
        # Note: NO session cookie and NO Origin header — proves /webhooks/stripe bypasses session/CSRF middleware!
        return client.post("/webhooks/stripe", content=raw, headers={"Stripe-Signature": sig})

    # Invalid signature returns 400.
    bad = _post_event({"id": "evt_bad", "type": "invoice.payment_failed"}, sig_override="t=1,v1=bad")
    assert bad.status_code == 400

    # 1) checkout.session.completed links customer + sub, activates team plan & updates seats.
    r1 = _post_event(
        {
            "id": "evt_checkout_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_test_1",
                    "mode": "subscription",
                    "payment_status": "paid",
                    "customer": "cus_acme_1",
                    "subscription": "sub_acme_1",
                    "metadata": {"bisect_org_id": str(org_id), "paid_seats": "12"},
                }
            },
        }
    )
    assert r1.status_code == 200
    assert r1.json()["status"] == "processed"

    with factory() as db:
        org_row = db.get(Organization, org_id)
        assert org_row is not None
        assert org_row.stripe_customer_id == "cus_acme_1"
        assert org_row.stripe_subscription_id == "sub_acme_1"
        assert org_row.plan_tier == "team"
        assert org_row.billing_status == "active"
        assert org_row.paid_seats == 12

    # Replay of same event ID is deduplicated without re-mutating state.
    r1_dup = _post_event(
        {
            "id": "evt_checkout_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "customer": "cus_acme_1",
                    "subscription": "sub_acme_1",
                    "metadata": {"bisect_org_id": str(org_id), "paid_seats": "99"},
                }
            },
        }
    )
    assert r1_dup.status_code == 200
    assert r1_dup.json()["status"] == "duplicate"
    with factory() as db:
        assert db.get(Organization, org_id).paid_seats == 12  # type: ignore[union-attr]
        assert db.get(StripeWebhookEvent, "evt_checkout_1") is not None

    # 2) customer.subscription.updated changes seat quantity and trial_end.
    future_trial = int((datetime.now(UTC) + timedelta(days=7)).timestamp())
    r2 = _post_event(
        {
            "id": "evt_sub_upd_1",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_acme_1",
                    "customer": "cus_acme_1",
                    "status": "active",
                    "trial_end": future_trial,
                    "items": {"data": [{"quantity": 25}]},
                }
            },
        }
    )
    assert r2.status_code == 200
    with factory() as db:
        org_row = db.get(Organization, org_id)
        assert org_row is not None
        assert org_row.paid_seats == 25
        assert org_row.billing_status == "active"
        assert org_row.trial_ends_at is not None

    # 3) invoice.payment_failed sets billing_status="past_due".
    r3 = _post_event(
        {
            "id": "evt_inv_fail_1",
            "type": "invoice.payment_failed",
            "data": {
                "object": {
                    "id": "in_1",
                    "customer": "cus_acme_1",
                    "subscription": "sub_acme_1",
                }
            },
        }
    )
    assert r3.status_code == 200
    with factory() as db:
        assert db.get(Organization, org_id).billing_status == "past_due"  # type: ignore[union-attr]

    # Stale subscription.deleted for a different sub ID must be ignored.
    r_stale = _post_event(
        {
            "id": "evt_sub_del_stale",
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_old_superseded",
                    "customer": "cus_acme_1",
                }
            },
        }
    )
    assert r_stale.status_code == 200
    assert r_stale.json()["status"] == "ignored"
    assert r_stale.json()["reason"] == "stale_subscription_id"

    # 4) customer.subscription.deleted for active sub downgrades to free / 1 seat / canceled.
    r4 = _post_event(
        {
            "id": "evt_sub_del_1",
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_acme_1",
                    "customer": "cus_acme_1",
                }
            },
        }
    )
    assert r4.status_code == 200
    with factory() as db:
        org_row = db.get(Organization, org_id)
        assert org_row is not None
        assert org_row.billing_status == "canceled"
        assert org_row.plan_tier == "free"
        assert org_row.paid_seats == 1
        assert org_row.stripe_subscription_id is None


# ---------------------------------------------------------------------------
# 4. Open-Redirect Protection, Checkout, & Customer Portal
# ---------------------------------------------------------------------------


def test_validate_redirect_url_prevents_open_redirects() -> None:
    cfg = _saas_settings(public_url="https://bisect.example.com")

    assert (
        billing_service.validate_redirect_url(None, default_path="/settings?tab=billing", settings=cfg)
        == "https://bisect.example.com/settings?tab=billing"
    )
    assert (
        billing_service.validate_redirect_url(
            "/settings?tab=billing&checkout=success",
            default_path="/settings",
            settings=cfg,
        )
        == "https://bisect.example.com/settings?tab=billing&checkout=success"
    )
    assert (
        billing_service.validate_redirect_url(
            "https://bisect.example.com/settings?tab=billing",
            default_path="/settings",
            settings=cfg,
        )
        == "https://bisect.example.com/settings?tab=billing"
    )
    assert (
        billing_service.validate_redirect_url(
            "https://bisect.example.com:443/settings",
            default_path="/settings",
            settings=cfg,
        )
        == "https://bisect.example.com:443/settings"
    )

    for malicious in (
        "//evil.com/phish",
        "https://evil.com/settings",
        "http://bisect.example.com/settings",
        "https://bisect.example.com.evil.com/settings",
        "https://bisect.example.com@evil.com/settings",
        "javascript:alert(1)",
        "/\\evil.com",
        "/settings\r\nLocation: https://evil.com",
    ):
        with pytest.raises(ValueError):
            billing_service.validate_redirect_url(malicious, default_path="/settings", settings=cfg)


def test_checkout_and_portal_sessions_and_admin_rbac(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _saas_settings()
    client, factory = _make_app_and_factory(settings)

    with factory() as db:
        org, _ = _seed_org_and_user(db, login="acme", user_login="alice", role="admin")
        member = GitHubUser(login="bob", is_bot=False, is_org_member=True, org_role="member")
        db.add(member)
        db.flush()
        upsert_org_membership(db, org_id=org.id, user_id=member.id, role="member")
        org_id = org.id
        db.commit()

    stripe_calls: list[tuple[str, dict[str, list[str]]]] = []

    def _stripe_handler(request: httpx.Request) -> httpx.Response:
        parsed_form = parse_qs(request.content.decode("utf-8"))
        stripe_calls.append((request.url.path, parsed_form))
        assert request.headers.get("Authorization") == "Bearer sk_test_phase3"
        if request.url.path == "/v1/customers":
            return httpx.Response(200, json={"id": "cus_created_123"})
        if request.url.path == "/v1/checkout/sessions":
            return httpx.Response(
                200,
                json={"id": "cs_test_999", "url": "https://checkout.stripe.com/c/pay/cs_test_999"},
            )
        if request.url.path == "/v1/billing_portal/sessions":
            return httpx.Response(
                200,
                json={"id": "bps_1", "url": "https://billing.stripe.com/p/session/bps_1"},
            )
        return httpx.Response(404, json={"error": {"message": "not found"}})

    mock_http = httpx.Client(transport=httpx.MockTransport(_stripe_handler))
    orig_client = billing_service.httpx.Client
    monkeypatch.setattr(billing_service.httpx, "Client", lambda *a, **kw: mock_http)
    monkeypatch.setattr(mock_http, "close", lambda: None)

    try:
        # Member is rejected (403).
        mem_resp = client.post(
            "/api/billing/checkout",
            json={"seats": 5},
            headers=_session_cookie("bob", role="member", org="acme", active_org_id=org_id),
        )
        assert mem_resp.status_code == 403

        admin_hdrs = _session_cookie("alice", role="admin", org="acme", active_org_id=org_id)

        # Open redirect rejected with 400.
        bad_redir = client.post(
            "/api/billing/checkout",
            json={"seats": 5, "success_url": "https://evil.com/steal"},
            headers=admin_hdrs,
        )
        assert bad_redir.status_code == 400

        # Portal fails before Stripe customer exists.
        no_cust = client.post("/api/billing/portal", json={}, headers=admin_hdrs)
        assert no_cust.status_code == 400

        # Admin checkout creates Stripe customer + Checkout Session with adjustable_quantity.
        ok_resp = client.post(
            "/api/billing/checkout",
            json={"seats": 8, "success_url": "/settings?tab=billing&checkout=success"},
            headers=admin_hdrs,
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json() == {
            "url": "https://checkout.stripe.com/c/pay/cs_test_999",
            "session_id": "cs_test_999",
        }
        assert [c[0] for c in stripe_calls] == ["/v1/customers", "/v1/checkout/sessions"]
        checkout_form = stripe_calls[1][1]
        assert checkout_form["mode"] == ["subscription"]
        assert checkout_form["line_items[0][price]"] == ["price_team_5usd"]
        assert checkout_form["line_items[0][quantity]"] == ["8"]
        assert checkout_form["line_items[0][adjustable_quantity][enabled]"] == ["true"]
        assert checkout_form["metadata[bisect_org_id]"] == [str(org_id)]

        # Second checkout reuses saved customer_id (no duplicate /v1/customers call).
        ok_resp2 = client.post("/api/billing/checkout", json={"seats": 10}, headers=admin_hdrs)
        assert ok_resp2.status_code == 200
        assert len(stripe_calls) == 3
        assert stripe_calls[2][0] == "/v1/checkout/sessions"

        # Portal now succeeds and rejects malicious return_url.
        bad_portal = client.post(
            "/api/billing/portal",
            json={"return_url": "//evil.com/x"},
            headers=admin_hdrs,
        )
        assert bad_portal.status_code == 400
        portal_resp = client.post(
            "/api/billing/portal",
            json={"return_url": "/settings?tab=billing"},
            headers=admin_hdrs,
        )
        assert portal_resp.status_code == 200
        assert portal_resp.json() == {"url": "https://billing.stripe.com/p/session/bps_1"}
    finally:
        monkeypatch.setattr(billing_service.httpx, "Client", orig_client)


def test_checkout_rejected_cleanly_in_self_hosted_or_unconfigured_stripe() -> None:
    sh_settings = Settings(_env_file=None, deployment_mode="self_hosted", require_auth=False)
    sh_client, sh_factory = _make_app_and_factory(sh_settings)
    with sh_factory() as db:
        _seed_org_and_user(db, login="roe-ai", plan_tier="self_hosted", billing_status="active")
        db.commit()
    resp = sh_client.post("/api/billing/checkout", json={"seats": 5})
    assert resp.status_code == 400
    assert "SaaS" in resp.json()["detail"]

    unconf_settings = _saas_settings(stripe_secret_key="", stripe_team_price_id="")
    u_client, u_factory = _make_app_and_factory(unconf_settings)
    with u_factory() as db:
        org, _ = _seed_org_and_user(db, login="acme")
        org_id = org.id
        db.commit()
    hdrs = _session_cookie("alice", role="admin", org="acme", active_org_id=org_id)
    resp2 = u_client.post("/api/billing/checkout", json={"seats": 5}, headers=hdrs)
    assert resp2.status_code == 400
    assert "not configured" in resp2.json()["detail"].lower()


# ---------------------------------------------------------------------------
# 5. GET /api/billing/summary: $5/seat, Bot-Free Seat Count, Pooled Quota, BYOK Spend
# ---------------------------------------------------------------------------


def test_billing_summary_bot_free_seat_count_nudge_pooled_quota_and_byok_spend() -> None:
    settings = _saas_settings()
    client, factory = _make_app_and_factory(settings)
    now = datetime.now(UTC)

    with factory() as db:
        org, _ = _seed_org_and_user(
            db,
            login="acme",
            user_login="alice",
            role="member",
            paid_seats=2,
            billing_status="trialing",
            trial_ends_at=now + timedelta(days=9, hours=4),
            stripe_customer_id="cus_acme",
            stripe_subscription_id="sub_acme",
        )
        org.daily_spend_cap_usd = 25.0
        org.monthly_spend_cap_usd = 500.0
        other_org, _ = _seed_org_and_user(
            db, login="other-org", user_login="zoe", installation_id=2002
        )

        repo = Repo(org_id=org.id, full_name="acme/app", name="app", reviews_enabled=True)
        other_repo = Repo(
            org_id=other_org.id, full_name="other-org/app", name="app", reviews_enabled=True
        )
        db.add_all([repo, other_repo])
        db.flush()

        # Register a non-[bot]-suffixed bot account via GitHub user.type == "Bot" (author_is_bot=True).
        devin_pr = PullRequest(
            repo_id=repo.id,
            number=10,
            title="Devin fix",
            author_login="devin-agent",
            author_is_bot=True,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(devin_pr)
        db.flush()

        # 3 distinct human authors in last 30d (> paid_seats=2 => seat_nudge_active=True):
        # alice (2 runs today), bob (1 run 3d ago), carol (1 run 10d ago).
        # Plus 2 bot PR runs (dependabot[bot] + devin-agent with author_is_bot=True) => FREE!
        # Plus 1 old human run 45d ago (outside 30d window) and 1 other_org run (isolated!).
        runs = [
            BotReviewRun(
                source="bisect",
                repo_id=repo.id,
                pr_number=1,
                pr_author_login="alice",
                started_at=now - timedelta(minutes=10),
            ),
            BotReviewRun(
                source="bisect",
                repo_id=repo.id,
                pr_number=2,
                pr_author_login="Alice",  # case-insensitive same human
                started_at=now - timedelta(minutes=5),
            ),
            BotReviewRun(
                source="bisect",
                repo_id=repo.id,
                pr_number=3,
                pr_author_login="bob",
                started_at=now - timedelta(days=3),
            ),
            BotReviewRun(
                source="bisect",
                repo_id=repo.id,
                pr_number=4,
                pr_author_login="carol",
                started_at=now - timedelta(days=10),
            ),
            BotReviewRun(
                source="bisect",
                repo_id=repo.id,
                pr_number=5,
                pr_author_login="dependabot[bot]",
                started_at=now - timedelta(minutes=2),
            ),
            BotReviewRun(
                source="bisect",
                repo_id=repo.id,
                pull_request_id=devin_pr.id,
                pr_number=10,
                pr_author_login="devin-agent",
                started_at=now - timedelta(days=1),
            ),
            BotReviewRun(
                source="bisect",
                repo_id=repo.id,
                pr_number=99,
                pr_author_login="old-author",
                started_at=now - timedelta(days=45),
            ),
            BotReviewRun(
                source="bisect",
                repo_id=other_repo.id,
                pr_number=1,
                pr_author_login="other-human",
                started_at=now - timedelta(minutes=1),
            ),
        ]
        db.add_all(runs)

        # BYOK spend events: $1.25 + $0.50 in 30d for acme, $99 old, $50 other_org.
        db.add_all(
            [
                LlmUsageEvent(
                    org_id=org.id,
                    repo_id=repo.id,
                    feature_kind="pr_review",
                    provider="gemini",
                    model="gemini-4-neon",
                    raw_cost_micro_usd=1_250_000,
                    created_at=now - timedelta(days=2),
                ),
                LlmUsageEvent(
                    org_id=org.id,
                    repo_id=repo.id,
                    feature_kind="pr_review",
                    provider="anthropic",
                    model="claude-sonnet-4-6",
                    raw_cost_micro_usd=500_000,
                    created_at=now - timedelta(hours=1),
                ),
                LlmUsageEvent(
                    org_id=org.id,
                    repo_id=repo.id,
                    feature_kind="pr_review",
                    provider="gemini",
                    model="gemini-4-neon",
                    raw_cost_micro_usd=99_000_000,
                    created_at=now - timedelta(days=45),
                ),
                LlmUsageEvent(
                    org_id=other_org.id,
                    repo_id=other_repo.id,
                    feature_kind="pr_review",
                    provider="openai",
                    model="gpt-5",
                    raw_cost_micro_usd=50_000_000,
                    created_at=now - timedelta(days=1),
                ),
            ]
        )
        org_id = org.id
        db.commit()

    # Member (non-admin) can read GET /api/billing/summary.
    resp = client.get(
        "/api/billing/summary",
        headers=_session_cookie("alice", role="member", org="acme", active_org_id=org_id),
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["deployment_mode"] == "saas"
    assert data["stripe_configured"] is True
    assert data["org_id"] == org_id
    assert data["org_login"] == "acme"
    assert data["plan_tier"] == "team"
    assert data["billing_status"] == "trialing"
    assert data["paid_seats"] == 2
    assert data["price_per_seat_usd"] == 5
    assert data["trial_days_remaining"] == 10
    assert data["daily_pr_limit"] == 40  # 20 * 2 paid_seats
    assert data["daily_pr_used"] == 3  # 2 alice + 1 dependabot today UTC
    assert data["active_human_authors_30d"] == 3  # alice, bob, carol (bots excluded!)
    assert data["bot_prs_reviewed_30d"] == 2  # dependabot[bot] + devin-agent (author_is_bot)
    assert data["seat_nudge_active"] is True  # 3 humans > 2 seats
    assert data["has_stripe_customer"] is True
    assert data["has_active_subscription"] is True
    assert data["byok_spend_30d_usd"] == 1.75
    assert data["daily_spend_cap_usd"] == 25.0
    assert data["monthly_spend_cap_usd"] == 500.0
    assert "install_app_url" in data


# ---------------------------------------------------------------------------
# 6. SaaS Entitlement Enforcement (Service + Webhooks + Worker Defense-in-Depth)
# ---------------------------------------------------------------------------


def test_check_org_saas_entitlement_rules_and_self_hosted_bypass() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    now = datetime.now(UTC)

    with Session(engine) as db:
        org, _ = _seed_org_and_user(
            db,
            login="acme",
            plan_tier="team",
            billing_status="trialing",
            paid_seats=1,
            trial_ends_at=now + timedelta(days=5),
        )
        repo = Repo(org_id=org.id, full_name="acme/app", name="app", reviews_enabled=True)
        db.add(repo)
        db.flush()

        # 1) self_hosted always bypasses even with expired/canceled state.
        sh_settings = Settings(_env_file=None, deployment_mode="self_hosted")
        org.billing_status = "canceled"
        ok, err = billing_service.check_org_saas_entitlement(db, org, sh_settings, now=now)
        assert ok is True and err is None

        saas_cfg = _saas_settings(saas_daily_prs_per_seat=2, saas_max_concurrent_jobs_per_org=2)

        # 2) Active trial is allowed.
        org.billing_status = "trialing"
        org.trial_ends_at = now + timedelta(days=3)
        ok, err = billing_service.check_org_saas_entitlement(db, org, saas_cfg, now=now)
        assert ok is True and err is None

        # 3) Expired trial is denied.
        org.trial_ends_at = now - timedelta(minutes=1)
        ok, err = billing_service.check_org_saas_entitlement(db, org, saas_cfg, now=now)
        assert ok is False and err is not None and "trial" in err.lower()

        # 4) Canceled/past_due/unpaid on team plan is denied; free tier stays allowed within 1 seat limit.
        for bad_status in ("canceled", "past_due", "unpaid"):
            org.billing_status = bad_status
            org.plan_tier = "team"
            ok, err = billing_service.check_org_saas_entitlement(db, org, saas_cfg, now=now)
            assert ok is False and err is not None
        org.billing_status = "canceled"
        org.plan_tier = "free"
        ok, err = billing_service.check_org_saas_entitlement(db, org, saas_cfg, now=now)
        assert ok is True

        # 5) Pooled daily PR cap enforcement (paid_seats=1 * 2/seat = 2/day).
        org.plan_tier = "team"
        org.billing_status = "active"
        db.add_all(
            [
                BotReviewRun(
                    source="bisect",
                    repo_id=repo.id,
                    pr_number=1,
                    pr_author_login="alice",
                    started_at=now - timedelta(minutes=5),
                ),
                BotReviewRun(
                    source="bisect",
                    repo_id=repo.id,
                    pr_number=2,
                    pr_author_login="bob",
                    started_at=now - timedelta(minutes=2),
                ),
            ]
        )
        db.flush()
        ok, err = billing_service.check_org_saas_entitlement(db, org, saas_cfg, now=now)
        assert ok is False and err is not None and "daily" in err.lower()

        # Custom enterprise daily_pr_limit_override unlocks more reviews.
        org.daily_pr_limit_override = 10
        ok, err = billing_service.check_org_saas_entitlement(db, org, saas_cfg, now=now)
        assert ok is True

        # 6) Per-org concurrency cap (max 2 running jobs).
        j1 = ReviewJob(
            repo_id=repo.id, pr_number=10, head_sha="a" * 40, trigger_type="pr_opened", status="running"
        )
        j2 = ReviewJob(
            repo_id=repo.id, pr_number=11, head_sha="b" * 40, trigger_type="pr_opened", status="running"
        )
        db.add_all([j1, j2])
        db.flush()
        ok, err = billing_service.check_org_saas_entitlement(db, org, saas_cfg, now=now)
        assert ok is False and err is not None and "concurrency" in err.lower()

        # Excluding one of the running jobs (worker checking itself) yields 1 < 2 -> allowed.
        ok, err = billing_service.check_org_saas_entitlement(
            db, org, saas_cfg, exclude_job_id=j2.id, now=now
        )
        assert ok is True


def test_github_webhook_enqueued_job_ids_and_saas_entitlement_skip() -> None:
    settings = _saas_settings()
    client, factory = _make_app_and_factory(settings)

    with factory() as db:
        org, _ = _seed_org_and_user(
            db,
            login="acme",
            installation_id=4242,
            billing_status="trialing",
            trial_ends_at=datetime.now(UTC) + timedelta(days=5),
        )
        repo = Repo(
            org_id=org.id,
            full_name="acme/api",
            name="api",
            reviews_enabled=True,
            trigger_mode="push",
        )
        db.add(repo)
        org_id = org.id
        db.commit()

    def _pr_opened_payload(pr_num: int, sha: str) -> bytes:
        return json.dumps(
            {
                "action": "opened",
                "installation": {"id": 4242},
                "repository": {
                    "id": 9001,
                    "full_name": "acme/api",
                    "name": "api",
                    "default_branch": "main",
                    "private": True,
                },
                "pull_request": {
                    "id": 5000 + pr_num,
                    "number": pr_num,
                    "title": f"PR {pr_num}",
                    "state": "open",
                    "draft": False,
                    "user": {"login": "alice", "type": "User"},
                    "base": {"ref": "main", "sha": "1" * 40},
                    "head": {"ref": f"feat-{pr_num}", "sha": sha},
                    "created_at": "2026-12-15T10:00:00Z",
                    "updated_at": "2026-12-15T10:00:00Z",
                },
                "sender": {"login": "alice"},
            }
        ).encode("utf-8")

    # Active trial enqueues a ReviewJob and returns enqueued_job_ids + org_id.
    raw1 = _pr_opened_payload(1, "a" * 40)
    resp1 = client.post(
        "/webhooks/github",
        content=raw1,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": "deliv-1",
            "X-Hub-Signature-256": _sign_github(raw1, GH_WEBHOOK_SECRET),
        },
    )
    assert resp1.status_code == 200
    body1 = resp1.json()
    assert body1["org_id"] == org_id
    assert len(body1["enqueued_job_ids"]) == 1
    assert body1["enqueued_job_ids"] == [body1["queued_job_id"]]

    # Expire trial -> webhook MUST NOT crash (200 OK), skips enqueueing, returns clear skipped_reason.
    with factory() as db:
        org_row = db.get(Organization, org_id)
        assert org_row is not None
        org_row.trial_ends_at = datetime.now(UTC) - timedelta(hours=2)
        db.commit()

    raw2 = _pr_opened_payload(2, "b" * 40)
    resp2 = client.post(
        "/webhooks/github",
        content=raw2,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": "deliv-2",
            "X-Hub-Signature-256": _sign_github(raw2, GH_WEBHOOK_SECRET),
        },
    )
    assert resp2.status_code == 200
    body2 = resp2.json()
    assert body2["org_id"] == org_id
    assert body2["enqueued_job_ids"] == []
    assert body2["queued_job_id"] is None
    assert "trial" in body2["skipped_reason"].lower()

    # Also verify issue_comment @bisect mention skips cleanly without 500.
    with factory() as db:
        comment_res = handle_github_webhook(
            db,
            settings,
            "issue_comment",
            {
                "action": "created",
                "installation": {"id": 4242},
                "repository": {"id": 9001, "full_name": "acme/api", "name": "api"},
                "issue": {
                    "number": 2,
                    "pull_request": {"url": "https://api.github.com/repos/acme/api/pulls/2"},
                    "user": {"login": "alice", "type": "User"},
                },
                "comment": {
                    "id": 9901,
                    "body": "@bisect review",
                    "user": {"login": "alice", "type": "User"},
                },
            },
        )
        assert comment_res["status"] == "skipped"
        assert comment_res["enqueued_job_ids"] == []
        assert comment_res["org_id"] == org_id
        assert "trial" in comment_res["skipped_reason"].lower()


def test_worker_defense_in_depth_entitlement_and_coordinator_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[int | None, str, dict[str, Any]]] = []
    monkeypatch.setattr(
        worker,
        "publish_coordinator_event",
        lambda org_id, event_type, payload, cfg: events.append((org_id, event_type, payload)) or True,
    )
    settings = _saas_settings(cloudflare_coordinator_url="https://edge.bisect.example.com")
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    with sf() as db:
        org, _ = _seed_org_and_user(
            db,
            login="acme",
            plan_tier="team",
            billing_status="canceled",
        )
        repo = Repo(org_id=org.id, full_name="acme/api", name="api", reviews_enabled=True)
        db.add(repo)
        db.flush()
        job = ReviewJob(
            repo_id=repo.id,
            pr_number=7,
            head_sha="c" * 40,
            trigger_type="pr_opened",
            status="running",
            locked_at=datetime.now(UTC),
            attempts=1,
        )
        db.add(job)
        db.commit()
        org_id = org.id
        job_id = job.id

    final = worker.process_review_job(sf, settings, job_id)
    assert final == "failed"
    with sf() as db:
        jrow = db.get(ReviewJob, job_id)
        assert jrow is not None
        assert jrow.status == "failed"
        assert "canceled" in (jrow.error_message or "").lower()
    assert len(events) == 1
    assert events[0][0] == org_id
    assert events[0][1] == "review_job.failed"


# ---------------------------------------------------------------------------
# 7. POST /internal/jobs/enqueue-scheduled Auth & Org-Scoped Enqueueing
# ---------------------------------------------------------------------------


def test_internal_enqueue_scheduled_auth_and_org_scoping() -> None:
    settings = _saas_settings()
    client, factory = _make_app_and_factory(settings)
    now = datetime.now(UTC)

    with factory() as db:
        org_a, _ = _seed_org_and_user(db, login="org-a", installation_id=11)
        org_b, _ = _seed_org_and_user(db, login="org-b", installation_id=22)

        repo_a = Repo(
            org_id=org_a.id,
            full_name="org-a/service",
            name="service",
            default_branch="main",
            kb_enabled=True,
            security_audit_cadence="daily",
            test_audit_cadence="weekly",
        )
        repo_b = Repo(
            org_id=org_b.id,
            full_name="org-b/other",
            name="other",
            default_branch="main",
            kb_enabled=True,
            security_audit_cadence="daily",
            test_audit_cadence="weekly",
        )
        db.add_all([repo_a, repo_b])
        db.flush()

        # Seed a merged PR with an open Bisect finding on org-a for reconcile testing.
        pr_a = PullRequest(
            repo_id=repo_a.id,
            number=42,
            title="Merged PR",
            state="MERGED",
            author_login="alice",
            base_ref="main",
            head_sha="d" * 40,
            merge_commit_sha="e" * 40,
            merged_at=now - timedelta(hours=2),
            created_at_github=now - timedelta(days=1),
            updated_at_github=now - timedelta(hours=2),
        )
        db.add(pr_a)
        db.flush()
        run_a = BotReviewRun(
            source="bisect",
            repo_id=repo_a.id,
            pull_request_id=pr_a.id,
            pr_number=42,
            pr_author_login="alice",
            shadow_mode=False,
            status="completed",
            started_at=now - timedelta(hours=4),
        )
        db.add(run_a)
        db.flush()
        db.add(
            BotFinding(
                source="bisect",
                run_id=run_a.id,
                repo_id=repo_a.id,
                pull_request_id=pr_a.id,
                pr_number=42,
                pr_author_login="alice",
                fingerprint="fp-reconcile-42",
                path="app.py",
                start_line=10,
                end_line=12,
                severity="P1",
                title="Open bug",
                body="Fix me",
                status="open",
                created_at_github=now - timedelta(hours=4),
            )
        )
        org_a_id = org_a.id
        repo_a_id = repo_a.id
        db.commit()

    # Auth enforcement: missing/wrong secret -> 401.
    assert (
        client.post(
            "/internal/jobs/enqueue-scheduled",
            json={"org_id": org_a_id, "kind": "kb_refresh"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/internal/jobs/enqueue-scheduled",
            json={"org_id": org_a_id, "kind": "kb_refresh"},
            headers={"X-Bisect-Internal-Secret": "wrong"},
        ).status_code
        == 401
    )

    hdrs = {"X-Bisect-Internal-Secret": INTERNAL_SECRET}

    # Unknown org -> 404.
    assert (
        client.post(
            "/internal/jobs/enqueue-scheduled",
            json={"org_id": 999999, "kind": "kb_refresh"},
            headers=hdrs,
        ).status_code
        == 404
    )

    # kb_refresh enqueues ONLY org-a's repo (not org-b).
    r_kb = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_a_id, "kind": "kb_refresh"},
        headers=hdrs,
    )
    assert r_kb.status_code == 200
    kb_ids = r_kb.json()["enqueued_job_ids"]
    assert len(kb_ids) == 1
    with factory() as db:
        kb_jobs = db.scalars(select(KbRefreshJob)).all()
        assert len(kb_jobs) == 1
        assert kb_jobs[0].repo_id == repo_a_id

    # Idempotent re-trigger returns [].
    r_kb2 = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_a_id, "kind": "kb_refresh"},
        headers=hdrs,
    )
    assert r_kb2.status_code == 200
    assert r_kb2.json()["enqueued_job_ids"] == []

    # security_audit and test_audit enqueue ONLY org-a.
    r_sec = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_a_id, "kind": "security_audit"},
        headers=hdrs,
    )
    assert r_sec.status_code == 200
    assert len(r_sec.json()["enqueued_job_ids"]) == 1

    r_test = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_a_id, "kind": "test_audit"},
        headers=hdrs,
    )
    assert r_test.status_code == 200
    assert len(r_test.json()["enqueued_job_ids"]) == 1

    with factory() as db:
        audit_runs = db.scalars(select(RepoAuditRun)).all()
        assert len(audit_runs) == 2
        assert all(ar.repo_id == repo_a_id for ar in audit_runs)

    # reconcile enqueues post-merge reconciliation job for org-a's merged PR.
    r_rec = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_a_id, "kind": "reconcile"},
        headers=hdrs,
    )
    assert r_rec.status_code == 200
    rec_ids = r_rec.json()["enqueued_job_ids"]
    assert len(rec_ids) == 1
    with factory() as db:
        rjob = db.get(ReviewJob, rec_ids[0])
        assert rjob is not None
        assert rjob.repo_id == repo_a_id
        assert rjob.trigger_type == "reconcile_merged_pr"

    # When secret is unset, endpoint returns 404.
    no_secret_client, _ = _make_app_and_factory(_saas_settings(internal_dispatch_secret=""))
    assert (
        no_secret_client.post(
            "/internal/jobs/enqueue-scheduled",
            json={"org_id": 1, "kind": "kb_refresh"},
            headers=hdrs,
        ).status_code
        == 404
    )


# ---------------------------------------------------------------------------
# 8. SaaS Autofix Local Shell Blocking & Cloudflare Sandbox Delegation
# ---------------------------------------------------------------------------


def _init_temp_git_repo(root: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)
    (root / "app.py").write_text("x = 2\n", encoding="utf-8")


def test_autofix_saas_blocks_local_shell_and_delegates_to_cloudflare_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    _init_temp_git_repo(repo_dir)

    # 1) SaaS WITHOUT sandbox_runner_url: NEVER invokes local subprocess for customer test command.
    saas_no_sb = _saas_settings(saas_disable_local_autofix_shell=True, sandbox_runner_url="")
    editor_skip = AutofixWorktreeEditor(
        repo_dir,
        allow_workflows=False,
        settings=saas_no_sb,
        repo_full_name="acme/api",
        base_ref="main",
        job_id=55,
    )
    try:
        orig_run = subprocess.run

        def _forbid_pytest(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            if isinstance(cmd, list) and cmd and cmd[0] == "pytest":
                raise AssertionError("Local pytest MUST NOT run in SaaS mode!")
            return orig_run(cmd, *args, **kwargs)

        monkeypatch.setattr(subprocess, "run", _forbid_pytest)
        out = editor_skip.run_command("pytest -q")
        assert out.startswith("SKIPPED:")
        assert "GitHub Actions CI" in out
        # No failed check recorded so Draft PR opens cleanly for CI polling.
        assert editor_skip.local_checks == []
    finally:
        editor_skip.cleanup()

    # 2) SaaS WITH sandbox_runner_url: POSTs to /internal/sandbox/verify with secret + diff + command.
    sandbox_requests: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def _sb_handler(request: httpx.Request) -> httpx.Response:
        sandbox_requests.append(
            (str(request.url), dict(request.headers), json.loads(request.content.decode("utf-8")))
        )
        return httpx.Response(
            200,
            json={
                "ok": True,
                "exitCode": 0,
                "stdout": "2 passed in 0.4s",
                "stderr": "",
                "durationMs": 410,
            },
        )

    sb_client = httpx.Client(transport=httpx.MockTransport(_sb_handler))
    saas_with_sb = _saas_settings(
        saas_disable_local_autofix_shell=True,
        sandbox_runner_url="https://sandbox.bisect.example.com",
    )
    editor_sb = AutofixWorktreeEditor(
        repo_dir,
        allow_workflows=False,
        settings=saas_with_sb,
        repo_full_name="acme/api",
        base_ref="main",
        job_id=56,
        sandbox_client=sb_client,
    )
    try:
        out_sb = editor_sb.run_command("pytest -q")
        assert "EXIT_CODE: 0" in out_sb
        assert "2 passed" in out_sb
        assert len(sandbox_requests) == 1
        req_url, req_hdrs, req_body = sandbox_requests[0]
        assert req_url == "https://sandbox.bisect.example.com/internal/sandbox/verify"
        assert req_hdrs.get("x-bisect-internal-secret") == INTERNAL_SECRET
        assert req_body["jobId"] == "56"
        assert req_body["cloneUrl"] == "https://github.com/acme/api.git"
        assert req_body["baseRef"] == "main"
        assert req_body["commands"] == ["pytest -q"]
        assert "+x = 2" in req_body["patchDiff"]
        assert editor_sb.local_checks[-1]["passed"] is True
        assert editor_sb.local_checks[-1]["sandbox"] is True
    finally:
        editor_sb.cleanup()
        sb_client.close()

    # 3) self_hosted keeps local execution 100% unchanged!
    sh_editor = AutofixWorktreeEditor(
        repo_dir,
        allow_workflows=False,
        settings=Settings(_env_file=None, deployment_mode="self_hosted"),
    )
    try:
        out_sh = sh_editor.run_command("git status --short")
        assert "EXIT_CODE: 0" in out_sh
        assert "app.py" in out_sh
        assert len(sh_editor.local_checks) == 1
        assert sh_editor.local_checks[0]["passed"] is True
    finally:
        sh_editor.cleanup()


# ---------------------------------------------------------------------------
# 9. Cloudflare R2 SigV4 Offload/Fetch, Mirror Bundle, Trace Hydration & Coordinator Bridge
# ---------------------------------------------------------------------------


def test_r2_sigv4_trace_offload_fetch_mirror_bundle_and_api_hydration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    r2_store: dict[str, bytes] = {}
    auth_headers_seen: list[str] = []

    def _r2_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        auth_headers_seen.append(auth)
        assert auth.startswith("AWS4-HMAC-SHA256 Credential=r2_ak/")
        assert "/auto/s3/aws4_request" in auth
        assert request.headers.get("x-amz-content-sha256")
        assert request.headers.get("x-amz-date")
        path = request.url.path
        if request.method == "PUT":
            r2_store[path] = request.content
            return httpx.Response(200)
        if request.method == "GET":
            if path in r2_store:
                return httpx.Response(200, content=r2_store[path])
            return httpx.Response(404)
        return httpx.Response(405)

    r2_client = httpx.Client(transport=httpx.MockTransport(_r2_handler))
    r2_settings = _saas_settings(
        r2_endpoint_url="https://acct123.r2.cloudflarestorage.com",
        r2_bucket="bisect-artifacts",
        r2_access_key_id="r2_ak",
        r2_secret_access_key="r2_sk_secret",
        r2_trace_offload_min_bytes=128,
        cloudflare_coordinator_url="https://edge.bisect.example.com",
    )

    assert r2_storage.is_r2_configured(r2_settings) is True
    assert r2_storage.is_r2_configured(Settings(_env_file=None)) is False

    # Small trace below threshold is NOT offloaded.
    assert r2_storage.offload_trace_json(7, 10, {"small": True}, r2_settings, client=r2_client) is None

    # Large trace is gzipped & uploaded to traces/{org_id}/{run_id}.json.gz, then fetched cleanly.
    big_trace = {
        "billing_mode": "api_payg",
        "effort_reason": "large_diff",
        "turns": [{"turn": i, "text": "x" * 60} for i in range(10)],
        "code_tour": [{"file": "a.py", "summary": "Changed logic"}],
    }
    key = r2_storage.offload_trace_json(7, 42, big_trace, r2_settings, client=r2_client)
    assert key == "traces/7/42.json.gz"
    stored_bytes = r2_store["/bisect-artifacts/traces/7/42.json.gz"]
    assert stored_bytes[:2] == b"\x1f\x8b"
    assert json.loads(gzip.decompress(stored_bytes).decode("utf-8")) == big_trace

    fetched = r2_storage.fetch_trace_json(key, r2_settings, client=r2_client)
    assert fetched == big_trace

    # Mirror bundle upload + download round-trip.
    src_bundle = tmp_path / "repo.bundle"
    src_bundle.write_bytes(b"# v2 git bundle\n" + b"0123456789abcdef" * 32)
    mirror_key = r2_storage.upload_mirror_bundle(7, 99, src_bundle, r2_settings, client=r2_client)
    assert mirror_key == "mirrors/7/99.bundle.gz"
    dest_bundle = tmp_path / "restored.bundle"
    assert r2_storage.download_mirror_bundle(7, 99, dest_bundle, r2_settings, client=r2_client) is True
    assert dest_bundle.read_bytes() == src_bundle.read_bytes()

    # GET /api/pulls/{run_id} hydrates offloaded trace_json from R2 transparently.
    client, factory = _make_app_and_factory(r2_settings)
    with factory() as db:
        org, _ = _seed_org_and_user(db, login="acme", user_login="alice", role="member")
        repo = Repo(org_id=org.id, full_name="acme/app", name="app")
        db.add(repo)
        db.flush()
        org_key = f"traces/{org.id}/42.json.gz"
        run = BotReviewRun(
            source="bisect",
            repo_id=repo.id,
            pr_number=5,
            pr_author_login="alice",
            status="completed",
            trace_json=r2_storage.build_offloaded_trace_stub(big_trace),
            trace_r2_key=org_key,
            started_at=datetime.now(UTC),
        )
        db.add(run)
        db.commit()
        org_id = org.id
        run_id = run.id

    monkeypatch.setattr(
        r2_storage,
        "fetch_trace_json",
        lambda k, s, **kw: big_trace if k == org_key else None,
    )
    detail_resp = client.get(
        f"/api/pulls/{run_id}",
        headers=_session_cookie("alice", role="member", org="acme", active_org_id=org_id),
    )
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["traces"] == big_trace
    assert detail["code_tour"] == big_trace["code_tour"]

    # Coordinator event publishing sends X-Bisect-Internal-Secret and no-ops when unset.
    coord_calls: list[tuple[str, dict[str, str], dict[str, Any]]] = []

    def _coord_handler(request: httpx.Request) -> httpx.Response:
        coord_calls.append(
            (str(request.url), dict(request.headers), json.loads(request.content.decode("utf-8")))
        )
        return httpx.Response(200, json={"ok": True})

    coord_client = httpx.Client(transport=httpx.MockTransport(_coord_handler))
    assert (
        r2_storage.publish_coordinator_event(
            7, "review_job.completed", {"job_id": 123}, r2_settings, client=coord_client
        )
        is True
    )
    assert len(coord_calls) == 1
    assert coord_calls[0][0] == "https://edge.bisect.example.com/internal/events/publish"
    assert coord_calls[0][1].get("x-bisect-internal-secret") == INTERNAL_SECRET
    assert coord_calls[0][2]["org_id"] == 7
    assert coord_calls[0][2]["event_type"] == "review_job.completed"
    assert r2_storage.publish_coordinator_event(7, "test", {}, Settings(_env_file=None)) is False

    r2_client.close()
    coord_client.close()


# ---------------------------------------------------------------------------
# 10. Security & Cross-Stack Regression Tests (Stripe, Sandbox, Scheduled, R2, PEM, Webhooks)
# ---------------------------------------------------------------------------


def test_stripe_webhook_ownership_guards_unpaid_checkout_stale_invoice_and_duplicate_409() -> None:
    settings = _saas_settings()
    client, factory = _make_app_and_factory(settings)

    with factory() as db:
        org_a, _ = _seed_org_and_user(
            db,
            login="org-a",
            user_login="alice",
            role="admin",
            installation_id=101,
            plan_tier="team",
            billing_status="active",
            paid_seats=5,
            stripe_customer_id="cus_org_a",
            stripe_subscription_id="sub_org_a",
        )
        org_b, _ = _seed_org_and_user(
            db,
            login="org-b",
            user_login="bob",
            role="admin",
            installation_id=202,
            plan_tier="team",
            billing_status="trialing",
            paid_seats=5,
            trial_ends_at=datetime.now(UTC) + timedelta(days=10),
            stripe_customer_id="cus_org_b",
            stripe_subscription_id=None,
        )
        org_a_id = org_a.id
        org_b_id = org_b.id
        db.commit()

    def _post_stripe(event_obj: dict[str, Any]) -> httpx.Response:
        raw = json.dumps(event_obj).encode("utf-8")
        return client.post(
            "/webhooks/stripe",
            content=raw,
            headers={"Stripe-Signature": _sign_stripe(raw, WEBHOOK_SECRET)},
        )

    # 1) Unpaid checkout.session.completed MUST NOT activate plan_tier="team"/billing_status="active".
    r_unpaid = _post_stripe(
        {
            "id": "evt_unpaid_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_unpaid",
                    "mode": "subscription",
                    "payment_status": "unpaid",
                    "customer": "cus_org_b",
                    "subscription": "sub_unpaid_b",
                    "metadata": {"bisect_org_id": str(org_b_id), "paid_seats": "10"},
                }
            },
        }
    )
    assert r_unpaid.status_code == 200
    assert r_unpaid.json()["status"] == "ignored"
    assert r_unpaid.json()["reason"] == "payment_not_settled"
    with factory() as db:
        ob = db.get(Organization, org_b_id)
        assert ob is not None
        assert ob.billing_status == "trialing"
        assert ob.stripe_subscription_id is None

    # 2) Non-subscription checkout mode is ignored.
    r_payment_mode = _post_stripe(
        {
            "id": "evt_mode_payment",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_oneoff",
                    "mode": "payment",
                    "payment_status": "paid",
                    "customer": "cus_org_b",
                    "metadata": {"bisect_org_id": str(org_b_id)},
                }
            },
        }
    )
    assert r_payment_mode.status_code == 200
    assert r_payment_mode.json()["status"] == "ignored"
    assert r_payment_mode.json()["reason"] == "non_subscription_checkout"

    # 3) Customer ownership conflict: event targets org_b via metadata with a different customer ID -> ignored, no 500!
    r_cust_conflict = _post_stripe(
        {
            "id": "evt_cust_mismatch",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_foreign_99",
                    "customer": "cus_brand_new_foreign",
                    "status": "active",
                    "metadata": {"bisect_org_id": str(org_b_id)},
                }
            },
        }
    )
    assert r_cust_conflict.status_code == 200
    assert r_cust_conflict.json()["status"] == "ignored"
    assert r_cust_conflict.json()["reason"] == "customer_ownership_conflict"
    with factory() as db:
        ob = db.get(Organization, org_b_id)
        assert ob is not None
        assert ob.stripe_customer_id == "cus_org_b"
        assert ob.stripe_subscription_id is None

    # 4) Cross-org subscription collision: org_b's customer paired with org_a's subscription ID -> ignored without IntegrityError 500!
    r_cross_org = _post_stripe(
        {
            "id": "evt_cross_org_sub",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_collide",
                    "mode": "subscription",
                    "payment_status": "paid",
                    "customer": "cus_org_b",
                    "subscription": "sub_org_a",
                    "metadata": {"bisect_org_id": str(org_b_id)},
                }
            },
        }
    )
    assert r_cross_org.status_code == 200
    assert r_cross_org.json()["status"] == "ignored"
    assert r_cross_org.json()["reason"] == "customer_ownership_conflict"
    with factory() as db:
        oa = db.get(Organization, org_a_id)
        ob = db.get(Organization, org_b_id)
        assert oa is not None and oa.stripe_customer_id == "cus_org_a" and oa.stripe_subscription_id == "sub_org_a"
        assert ob is not None and ob.stripe_customer_id == "cus_org_b" and ob.stripe_subscription_id is None

    # 5) Stale invoice.payment_failed for superseded subscription ID must NOT flip org_a to past_due.
    r_stale_inv = _post_stripe(
        {
            "id": "evt_inv_stale",
            "type": "invoice.payment_failed",
            "data": {
                "object": {
                    "id": "in_stale",
                    "customer": "cus_org_a",
                    "subscription": "sub_old_superseded",
                }
            },
        }
    )
    assert r_stale_inv.status_code == 200
    assert r_stale_inv.json()["status"] == "ignored"
    assert r_stale_inv.json()["reason"] == "stale_subscription_id"
    with factory() as db:
        assert db.get(Organization, org_a_id).billing_status == "active"  # type: ignore[union-attr]

    # 6) Duplicate checkout on an org with an active subscription returns 409 Conflict directing to Portal.
    admin_hdrs_a = _session_cookie("alice", role="admin", org="org-a", active_org_id=org_a_id)
    dup_resp = client.post("/api/billing/checkout", json={"seats": 10}, headers=admin_hdrs_a)
    assert dup_resp.status_code == 409
    assert "portal" in dup_resp.json()["detail"].lower()


def test_scheduled_maintenance_entitlement_gate_and_kb_20h_cooldown() -> None:
    settings = _saas_settings(saas_daily_prs_per_seat=1, saas_max_concurrent_jobs_per_org=1)
    client, factory = _make_app_and_factory(settings)
    hdrs = {"X-Bisect-Internal-Secret": INTERNAL_SECRET}
    now = datetime.now(UTC)

    with factory() as db:
        org_expired, _ = _seed_org_and_user(
            db,
            login="expired-co",
            installation_id=301,
            plan_tier="team",
            billing_status="trialing",
            trial_ends_at=now - timedelta(hours=1),
        )
        repo_expired = Repo(
            org_id=org_expired.id,
            full_name="expired-co/app",
            name="app",
            kb_enabled=True,
            security_audit_cadence="daily",
        )
        org_active, _ = _seed_org_and_user(
            db,
            login="active-co",
            installation_id=302,
            plan_tier="team",
            billing_status="active",
            paid_seats=1,
        )
        repo_active = Repo(
            org_id=org_active.id,
            full_name="active-co/app",
            name="app",
            kb_enabled=True,
            security_audit_cadence="daily",
        )
        db.add_all([repo_expired, repo_active])
        db.flush()

        # Exhaust daily PR allowance AND concurrency cap on org_active to confirm scheduled maintenance still runs.
        db.add(
            BotReviewRun(
                source="bisect",
                repo_id=repo_active.id,
                pr_number=1,
                pr_author_login="alice",
                status="completed",
                started_at=now,
            )
        )
        db.add(
            ReviewJob(
                repo_id=repo_active.id,
                pr_number=2,
                head_sha="a" * 40,
                trigger_type="pr_opened",
                status="running",
                locked_at=now,
            )
        )
        # Seed pre-existing KB refresh and audit run on expired org to test defense-in-depth workers.
        kb_exp = KbRefreshJob(repo_id=repo_expired.id, mode="incremental", status="queued")
        audit_exp = RepoAuditRun(
            repo_id=repo_expired.id,
            audit_kind="security",
            status="queued",
            trigger_type="scheduled",
        )
        db.add_all([kb_exp, audit_exp])
        db.commit()
        org_expired_id = org_expired.id
        org_active_id = org_active.id
        repo_active_id = repo_active.id
        kb_exp_id = kb_exp.id
        audit_exp_id = audit_exp.id

    # 1) Expired-trial org is denied by POST /internal/jobs/enqueue-scheduled.
    r_denied = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_expired_id, "kind": "kb_refresh"},
        headers=hdrs,
    )
    assert r_denied.status_code == 200
    assert r_denied.json()["enqueued_job_ids"] == []
    assert "trial" in (r_denied.json().get("skipped_reason") or "").lower()

    # 2) Defense-in-depth in process_kb_refresh_job and process_audit_run_by_id denies expired SaaS orgs.
    kb_res = scheduler.process_kb_refresh_job(factory, settings, kb_exp_id)
    assert kb_res["status"] == "failed"
    assert "trial" in (kb_res.get("error") or "").lower()

    audit_res = scheduler.process_audit_run_by_id(factory, settings, audit_exp_id)
    assert audit_res["status"] == "failed"
    assert "trial" in (audit_res.get("error") or "").lower()

    # 3) Active org succeeds even with exhausted daily PR cap, and enforces 20h kb_refresh cooldown.
    r_ok = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_active_id, "kind": "kb_refresh"},
        headers=hdrs,
    )
    assert r_ok.status_code == 200
    first_ids = r_ok.json()["enqueued_job_ids"]
    assert len(first_ids) == 1

    # Mark that job completed 2 hours ago -> within 20h cooldown -> skipped!
    with factory() as db:
        j = db.get(KbRefreshJob, first_ids[0])
        assert j is not None
        j.status = "completed"
        j.started_at = now - timedelta(hours=2, minutes=5)
        j.completed_at = now - timedelta(hours=2)
        db.commit()

    r_cool = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_active_id, "kind": "kb_refresh"},
        headers=hdrs,
    )
    assert r_cool.status_code == 200
    assert r_cool.json()["enqueued_job_ids"] == []

    # Backdate completion to 21 hours ago -> cooldown expired -> enqueues a new job!
    with factory() as db:
        j = db.get(KbRefreshJob, first_ids[0])
        assert j is not None
        j.started_at = now - timedelta(hours=21, minutes=5)
        j.completed_at = now - timedelta(hours=21)
        db.commit()

    r_due = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_active_id, "kind": "kb_refresh"},
        headers=hdrs,
    )
    assert r_due.status_code == 200
    due_ids = r_due.json()["enqueued_job_ids"]
    assert len(due_ids) == 1
    assert due_ids[0] != first_ids[0]
    with factory() as db:
        assert db.get(KbRefreshJob, due_ids[0]).repo_id == repo_active_id  # type: ignore[union-attr]


def test_saas_github_install_callback_redirects_to_onboarding() -> None:
    saas_client, _ = _make_app_and_factory(_saas_settings())
    r_install = saas_client.get(
        "/api/setup/github-install/callback?installation_id=12345&setup_action=install",
        follow_redirects=False,
    )
    assert r_install.status_code == 302
    assert r_install.headers["location"] == "/onboarding?step=2"

    r_update = saas_client.get(
        "/api/setup/github-install/callback?installation_id=12345&setup_action=update",
        follow_redirects=False,
    )
    assert r_update.status_code == 302
    assert r_update.headers["location"] == "/onboarding?step=3"

    sh_client, _ = _make_app_and_factory(Settings(_env_file=None, deployment_mode="self_hosted"))
    r_sh = sh_client.get(
        "/api/setup/github-install/callback?setup_action=install",
        follow_redirects=False,
    )
    assert r_sh.status_code == 302
    assert r_sh.headers["location"] == "/setup?step=provider"


def test_r2_path_traversal_rejection_and_org_prefix_ownership(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    endpoint = "https://acct123.r2.cloudflarestorage.com"
    for bad_key in (
        "",
        "   ",
        "/",
        "/traces/1/2.json.gz",
        "traces/1/2.json.gz/",
        "traces//1/2.json.gz",
        "traces/1/../2/3.json.gz",
        "traces/./1/2.json.gz",
        "..",
        ".",
        "traces\\1\\2.json.gz",
    ):
        with pytest.raises(ValueError):
            r2_storage._build_r2_object_url(endpoint, "bisect-artifacts", bad_key)

    r2_settings = _saas_settings(
        r2_endpoint_url=endpoint,
        r2_bucket="bisect-artifacts",
        r2_access_key_id="r2_ak",
        r2_secret_access_key="r2_sk",
    )
    http_called = False

    def _forbid_http(request: httpx.Request) -> httpx.Response:
        nonlocal http_called
        http_called = True
        return httpx.Response(200, content=b'{"stolen": true}')

    bad_client = httpx.Client(transport=httpx.MockTransport(_forbid_http))
    try:
        # Cross-org prefix and traversal keys are blocked before any R2 HTTP request.
        assert (
            r2_storage.fetch_trace_json(
                "traces/99/1.json.gz", r2_settings, expected_org_id=1, client=bad_client
            )
            is None
        )
        assert (
            r2_storage.fetch_trace_json(
                "traces/1/../99/1.json.gz", r2_settings, expected_org_id=1, client=bad_client
            )
            is None
        )
        stub = {"_r2_offloaded": True}
        assert (
            r2_storage.hydrate_trace_json(
                stub, "traces/99/1.json.gz", r2_settings, expected_org_id=1, client=bad_client
            )
            == stub
        )
        assert http_called is False
    finally:
        bad_client.close()

    # API endpoint GET /api/pulls/{run_id} refuses hydrating another org's R2 key even if DB row is tampered.
    client, factory = _make_app_and_factory(r2_settings)
    with factory() as db:
        org, _ = _seed_org_and_user(db, login="acme", user_login="alice", role="member")
        repo = Repo(org_id=org.id, full_name="acme/app", name="app")
        db.add(repo)
        db.flush()
        run = BotReviewRun(
            source="bisect",
            repo_id=repo.id,
            pr_number=9,
            pr_author_login="alice",
            status="completed",
            trace_json={"_r2_offloaded": True},
            trace_r2_key="traces/9999/secret.json.gz",
            started_at=datetime.now(UTC),
        )
        db.add(run)
        db.commit()
        org_id = org.id
        run_id = run.id

    monkeypatch.setattr(
        r2_storage,
        "fetch_trace_json",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("cross-org R2 fetch must not run")),
    )
    resp = client.get(
        f"/api/pulls/{run_id}",
        headers=_session_cookie("alice", role="member", org="acme", active_org_id=org_id),
    )
    assert resp.status_code == 200
    assert resp.json()["traces"] == {"_r2_offloaded": True}


def test_sandbox_workdir_exact_base_ref_r2_mirror_and_token_redaction(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "mono"
    repo_dir.mkdir()
    _init_temp_git_repo(repo_dir)
    (repo_dir / "api").mkdir()
    head_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True
    ).strip()

    sandbox_bodies: list[dict[str, Any]] = []

    def _sb_ok(request: httpx.Request) -> httpx.Response:
        sandbox_bodies.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True, "exitCode": 0, "stdout": "ok", "stderr": ""})

    # 1) workDir + resolved exact HEAD SHA + private repo installation token clone URL.
    sb_client = httpx.Client(transport=httpx.MockTransport(_sb_ok))
    saas_sb = _saas_settings(sandbox_runner_url="https://sandbox.bisect.example.com")
    editor = AutofixWorktreeEditor(
        repo_dir,
        allow_workflows=False,
        settings=saas_sb,
        repo_full_name="acme/private-mono",
        base_ref="HEAD",
        job_id="pr-12",
        github_token="ghs_super_secret_install_token_123",
        sandbox_client=sb_client,
    )
    try:
        out = editor.run_command("pytest -q", subdir="api")
        assert "EXIT_CODE: 0" in out
        assert len(sandbox_bodies) == 1
        body = sandbox_bodies[0]
        assert body["workDir"] == "api"
        assert "subdir" not in body
        assert body["baseRef"] == head_sha
        assert body["cloneUrl"] == "https://github.com/acme/private-mono.git"
        assert body["cloneToken"] == "ghs_super_secret_install_token_123"
    finally:
        editor.cleanup()
        sb_client.close()

    # 2) Token redaction when sandbox returns an error containing credentials.
    def _sb_fail(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            500,
            text="fatal: clone failed for https://x-access-token:ghs_leak_test_999@github.com/acme/private.git",
        )

    fail_client = httpx.Client(transport=httpx.MockTransport(_sb_fail))
    editor_fail = AutofixWorktreeEditor(
        repo_dir,
        allow_workflows=False,
        settings=saas_sb,
        repo_full_name="acme/private",
        github_token="ghs_leak_test_999",
        sandbox_client=fail_client,
    )
    try:
        out_err = editor_fail.run_command("pytest -q")
        assert out_err.startswith("SKIPPED:")
        assert "ghs_leak_test_999" not in out_err
    finally:
        editor_fail.cleanup()
        fail_client.close()

    # 3) When R2 is configured + org_id/repo_id are known, uploads mirror bundle and sends r2MirrorKey.
    r2_uploads: list[str] = []

    def _r2_put(request: httpx.Request) -> httpx.Response:
        r2_uploads.append(request.url.path)
        return httpx.Response(200)

    sandbox_bodies.clear()
    r2_client = httpx.Client(transport=httpx.MockTransport(_r2_put))
    sb_client2 = httpx.Client(transport=httpx.MockTransport(_sb_ok))
    saas_r2_sb = _saas_settings(
        sandbox_runner_url="https://sandbox.bisect.example.com",
        r2_endpoint_url="https://acct.r2.cloudflarestorage.com",
        r2_bucket="bisect-mirrors",
        r2_access_key_id="ak",
        r2_secret_access_key="sk",
    )
    editor_r2 = AutofixWorktreeEditor(
        repo_dir,
        allow_workflows=False,
        settings=saas_r2_sb,
        repo_full_name="acme/private-mono",
        org_id=7,
        repo_id=42,
        sandbox_client=sb_client2,
        r2_client=r2_client,
    )
    try:
        out_r2 = editor_r2.run_command("pytest -q")
        assert "EXIT_CODE: 0" in out_r2
        assert r2_uploads == ["/bisect-mirrors/mirrors/7/42.bundle.gz"]
        assert sandbox_bodies[0]["r2MirrorKey"] == "mirrors/7/42.bundle.gz"
        assert "cloneUrl" not in sandbox_bodies[0]
        assert sandbox_bodies[0]["baseRef"] == head_sha
    finally:
        editor_r2.cleanup()
        r2_client.close()
        sb_client2.close()


def test_github_app_private_key_pem_env_fallback_and_member_removed_coordinator_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_str = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    escaped_pem = pem_str.replace("\n", "\\n")

    github_app.clear_github_app_auth_cache()
    try:
        cfg = _saas_settings(
            github_app_id="987654",
            github_app_private_key_path=None,
            github_app_private_key_pem=escaped_pem,
        )
        assert cfg.has_github_app is True
        assert github_app.has_configured_github_app(cfg) is True
        auth = github_app.get_github_app_auth(cfg)
        assert auth.app_id == "987654"
        assert "\n" in auth.private_key_pem
        assert "\\n" not in auth.private_key_pem
        token = auth.build_app_jwt()
        assert isinstance(token, str) and len(token.split(".")) == 3
    finally:
        github_app.clear_github_app_auth_cache()

    # member_removed webhook in saas mode emits best-effort coordinator event.
    coord_events: list[tuple[int | None, str, dict[str, Any]]] = []
    monkeypatch.setattr(
        "roe_bisect.server.webhooks.publish_coordinator_event",
        lambda org_id, event_type, payload, cfg: coord_events.append((org_id, event_type, payload))
        or True,
    )
    saas_cfg = _saas_settings(cloudflare_coordinator_url="https://edge.bisect.example.com")
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        org, _ = _seed_org_and_user(
            db, login="acme", user_login="revoked-dev", role="member", installation_id=5555
        )
        db.commit()
        res = handle_github_webhook(
            db,
            saas_cfg,
            "organization",
            {
                "action": "member_removed",
                "installation": {"id": 5555},
                "organization": {"login": "acme"},
                "membership": {"user": {"login": "revoked-dev", "id": 777}},
            },
        )
        assert res["status"] == "ok"
        assert coord_events == [(org.id, "member_removed", {"login": "revoked-dev"})]


# ---------------------------------------------------------------------------
# 11. PR #66 Review Finding Regression Tests (Findings 2-7)
# ---------------------------------------------------------------------------


def test_autofix_worktree_patch_diff_includes_untracked_files_and_applies_cleanly(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "src_repo"
    repo_dir.mkdir()
    _init_temp_git_repo(repo_dir)
    # Create a clean clone at HEAD before adding untracked files (simulates sandbox clone).
    clone_dir = tmp_path / "sandbox_clone"
    subprocess.run(["git", "clone", "-q", str(repo_dir), str(clone_dir)], check=True)

    # Create a nested untracked file + a forbidden .env file + a symlink (must be excluded).
    editor = AutofixWorktreeEditor(
        repo_dir,
        allow_workflows=False,
        settings=_saas_settings(),
        repo_full_name="acme/api",
        base_ref="HEAD",
        job_id=66,
    )
    try:
        res_write = editor.write_file("tests/test_new_fix.py", "def test_ok():\n    assert 1 + 1 == 2\n")
        assert res_write.startswith("OK:")
        # Untracked forbidden file and symlink must NOT leak into the sandbox patch.
        (repo_dir / ".env").write_text("SECRET=do_not_include\n", encoding="utf-8")
        outside = tmp_path / "outside.txt"
        outside.write_text("outside-secret\n", encoding="utf-8")
        (repo_dir / "link.txt").symlink_to(outside)

        patch = editor._worktree_patch_diff()
        assert "diff --git a/app.py b/app.py" in patch
        assert "+x = 2" in patch
        assert "diff --git a/tests/test_new_fix.py b/tests/test_new_fix.py" in patch
        assert "new file mode" in patch
        assert "+def test_ok():" in patch
        assert ".env" not in patch
        assert "SECRET=do_not_include" not in patch
        assert "link.txt" not in patch
        assert "outside-secret" not in patch

        # Temporary intent-to-add index entry must have been cleaned up (`??`, not ` A`).
        status_out = subprocess.check_output(
            ["git", "status", "--porcelain", "-uall"], cwd=repo_dir, text=True
        )
        assert "?? tests/test_new_fix.py" in status_out
        assert " A tests/test_new_fix.py" not in status_out

        # Patch must apply cleanly via `git apply --whitespace=nowarn` onto the fresh clone!
        patch_file = tmp_path / "autofix.patch"
        patch_file.write_text(patch, encoding="utf-8")
        apply_proc = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", str(patch_file)],
            cwd=clone_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        assert apply_proc.returncode == 0, apply_proc.stderr
        assert (clone_dir / "app.py").read_text(encoding="utf-8") == "x = 2\n"
        assert (clone_dir / "tests" / "test_new_fix.py").read_text(encoding="utf-8") == (
            "def test_ok():\n    assert 1 + 1 == 2\n"
        )
    finally:
        editor.cleanup()


def test_checkout_and_portal_release_db_tx_before_stripe_and_persist_customer_on_checkout_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _saas_settings()
    client, factory = _make_app_and_factory(settings)

    with factory() as db:
        org, _ = _seed_org_and_user(db, login="acme", user_login="alice", role="admin")
        org_id = org.id
        db.commit()

    active_sessions: list[Session] = []

    def _tracked_db() -> Generator[Session, None, None]:
        db = factory()
        active_sessions.append(db)
        try:
            yield db
        finally:
            db.close()

    client.app.dependency_overrides[get_db] = _tracked_db  # type: ignore[union-attr]

    fail_first_checkout = {"fail": True}
    stripe_events: list[tuple[str, bool]] = []

    def _stripe_handler(request: httpx.Request) -> httpx.Response:
        # Verify the active request DB session is NOT holding an open transaction during Stripe HTTP!
        current_db = active_sessions[-1]
        in_tx = current_db.in_transaction()
        stripe_events.append((request.url.path, in_tx))
        if request.url.path == "/v1/customers":
            return httpx.Response(200, json={"id": "cus_durable_777"})
        if request.url.path == "/v1/checkout/sessions":
            if fail_first_checkout["fail"]:
                fail_first_checkout["fail"] = False
                return httpx.Response(500, json={"error": {"message": "stripe transient outage"}})
            return httpx.Response(
                200,
                json={"id": "cs_retry_ok", "url": "https://checkout.stripe.com/c/pay/cs_retry_ok"},
            )
        if request.url.path == "/v1/billing_portal/sessions":
            return httpx.Response(
                200,
                json={"id": "bps_ok", "url": "https://billing.stripe.com/p/session/bps_ok"},
            )
        return httpx.Response(404)

    mock_http = httpx.Client(transport=httpx.MockTransport(_stripe_handler))
    orig_client = billing_service.httpx.Client
    monkeypatch.setattr(billing_service.httpx, "Client", lambda *a, **kw: mock_http)
    monkeypatch.setattr(mock_http, "close", lambda: None)

    admin_hdrs = _session_cookie("alice", role="admin", org="acme", active_org_id=org_id)
    try:
        # 1) First checkout creates Stripe customer, commits it, then fails at /checkout/sessions (502).
        r1 = client.post("/api/billing/checkout", json={"seats": 6}, headers=admin_hdrs)
        assert r1.status_code == 502

        # Customer ID MUST already be committed in DB despite /checkout/sessions failure!
        with factory() as db:
            org_row = db.get(Organization, org_id)
            assert org_row is not None
            assert org_row.stripe_customer_id == "cus_durable_777"

        # 2) Retry checkout reuses committed customer ID (does NOT call /v1/customers again!).
        r2 = client.post("/api/billing/checkout", json={"seats": 6}, headers=admin_hdrs)
        assert r2.status_code == 200
        assert r2.json()["session_id"] == "cs_retry_ok"

        # 3) Portal call also executes with zero open DB transaction.
        r3 = client.post("/api/billing/portal", json={}, headers=admin_hdrs)
        assert r3.status_code == 200
        assert r3.json()["url"] == "https://billing.stripe.com/p/session/bps_ok"

        assert stripe_events == [
            ("/v1/customers", False),
            ("/v1/checkout/sessions", False),
            ("/v1/checkout/sessions", False),
            ("/v1/billing_portal/sessions", False),
        ]
    finally:
        monkeypatch.setattr(billing_service.httpx, "Client", orig_client)


def test_strict_5_gated_repo_posts_action_required_check_run_on_saas_entitlement_denial() -> None:
    settings = _saas_settings(saas_daily_prs_per_seat=1)
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    now = datetime.now(UTC)

    check_runs_posted: list[dict[str, Any]] = []

    class _FakeGh:
        def __enter__(self) -> _FakeGh:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def set_request_policy(self, **_kwargs: Any) -> None:
            return None

        def create_check_run(self, owner: str, repo_name: str, **kwargs: Any) -> dict[str, Any]:
            check_runs_posted.append({"owner": owner, "repo": repo_name, **kwargs})
            return {"id": 900 + len(check_runs_posted)}

        def get_pull_request(self, owner: str, repo_name: str, pr_number: int) -> dict[str, Any]:
            return {
                "id": 9900 + pr_number,
                "number": pr_number,
                "title": f"PR {pr_number}",
                "state": "open",
                "draft": False,
                "user": {"login": "alice", "type": "User"},
                "base": {"ref": "main", "sha": "1" * 40},
                "head": {"ref": f"feat-{pr_number}", "sha": "b" * 40},
                "created_at": "2026-12-15T10:00:00Z",
                "updated_at": "2026-12-15T10:00:00Z",
            }

    with Session(engine) as db:
        org, _ = _seed_org_and_user(
            db,
            login="acme",
            installation_id=7771,
            plan_tier="team",
            billing_status="trialing",
            paid_seats=1,
            trial_ends_at=now - timedelta(hours=1),  # expired trial
        )
        strict_repo = Repo(
            org_id=org.id,
            full_name="acme/strict-api",
            name="strict-api",
            reviews_enabled=True,
            trigger_mode="push",
            auto_merge_enabled=True,
        )
        non_strict_repo = Repo(
            org_id=org.id,
            full_name="acme/relaxed-api",
            name="relaxed-api",
            reviews_enabled=True,
            trigger_mode="mention",
            auto_merge_enabled=False,
        )
        db.add_all([strict_repo, non_strict_repo])
        db.commit()

        def _pr_event(
            repo_full: str, repo_short: str, pr_num: int, sha: str, *, repo_id: int = 8010
        ) -> dict[str, Any]:
            return {
                "action": "opened",
                "installation": {"id": 7771},
                "repository": {
                    "id": repo_id,
                    "full_name": repo_full,
                    "name": repo_short,
                    "default_branch": "main",
                    "private": True,
                },
                "pull_request": {
                    "id": 9000 + pr_num,
                    "number": pr_num,
                    "title": f"PR {pr_num}",
                    "state": "open",
                    "draft": False,
                    "user": {"login": "alice", "type": "User"},
                    "base": {"ref": "main", "sha": "1" * 40},
                    "head": {"ref": f"feat-{pr_num}", "sha": sha},
                    "created_at": "2026-12-15T10:00:00Z",
                    "updated_at": "2026-12-15T10:00:00Z",
                },
                "sender": {"login": "alice"},
            }

        # 1) Expired trial on strict 5/5 gated repo posts action_required check run!
        res_strict = handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_event("acme/strict-api", "strict-api", 10, "a" * 40),
            gh_factory=lambda: _FakeGh(),  # type: ignore[arg-type,return-value]
        )
        assert res_strict["enqueued_job_ids"] == []
        assert "trial" in (res_strict.get("skipped_reason") or "").lower()
        assert len(check_runs_posted) == 1
        assert check_runs_posted[0]["status"] == "completed"
        assert check_runs_posted[0]["conclusion"] == "action_required"
        assert check_runs_posted[0]["head_sha"] == "a" * 40
        assert "trial" in check_runs_posted[0]["title"].lower()
        assert "trial" in check_runs_posted[0]["summary"].lower()

        # 2) Non-strict mention-only repo does NOT post a check run on entitlement denial.
        res_relaxed = handle_github_webhook(
            db,
            settings,
            "issue_comment",
            {
                "action": "created",
                "installation": {"id": 7771},
                "repository": {"id": 8011, "full_name": "acme/relaxed-api", "name": "relaxed-api"},
                "issue": {
                    "number": 11,
                    "pull_request": {"url": "https://api.github.com/repos/acme/relaxed-api/pulls/11"},
                    "user": {"login": "alice", "type": "User"},
                },
                "comment": {
                    "id": 9911,
                    "body": "@bisect review",
                    "user": {"login": "alice", "type": "User"},
                },
            },
            gh_factory=lambda: _FakeGh(),  # type: ignore[arg-type,return-value]
        )
        assert res_relaxed["status"] == "skipped"
        assert res_relaxed["enqueued_job_ids"] == []
        assert len(check_runs_posted) == 1

        # 3) Pooled daily PR limit reached on active strict 5/5 repo also posts action_required!
        org.billing_status = "active"
        org.trial_ends_at = None
        db.add(
            BotReviewRun(
                source="bisect",
                repo_id=strict_repo.id,
                pr_number=9,
                pr_author_login="alice",
                started_at=now - timedelta(minutes=5),
            )
        )
        db.flush()
        res_daily = handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_event("acme/strict-api", "strict-api", 12, "c" * 40),
            gh_factory=lambda: _FakeGh(),  # type: ignore[arg-type,return-value]
        )
        assert res_daily["enqueued_job_ids"] == []
        assert "daily" in (res_daily.get("skipped_reason") or "").lower()
        assert len(check_runs_posted) == 2
        assert check_runs_posted[1]["status"] == "completed"
        assert check_runs_posted[1]["conclusion"] == "action_required"
        assert "daily" in check_runs_posted[1]["title"].lower()
        assert "daily" in check_runs_posted[1]["summary"].lower()


def test_out_of_order_checkout_webhook_preserves_authoritative_seats_and_ignores_stale_sub_events() -> None:
    settings = _saas_settings()
    client, factory = _make_app_and_factory(settings)

    # Confirm OSS-clean docstring (no hardcoded bisect.example.com host in billing_service.py).
    billing_src = Path(billing_service.__file__).read_text(encoding="utf-8")
    assert "bisect.example.com" not in billing_src

    with factory() as db:
        org, _ = _seed_org_and_user(
            db,
            login="acme",
            billing_status="trialing",
            plan_tier="team",
            paid_seats=5,
            stripe_customer_id="cus_order_1",
            stripe_subscription_id=None,
        )
        org_id = org.id
        db.commit()

    def _post_stripe(event_obj: dict[str, Any]) -> httpx.Response:
        raw = json.dumps(event_obj).encode("utf-8")
        return client.post(
            "/webhooks/stripe",
            content=raw,
            headers={"Stripe-Signature": _sign_stripe(raw, WEBHOOK_SECRET)},
        )

    # 1) customer.subscription.created arrives FIRST with authoritative adjustable_quantity = 14 seats.
    r_sub_first = _post_stripe(
        {
            "id": "evt_sub_created_first",
            "type": "customer.subscription.created",
            "data": {
                "object": {
                    "id": "sub_live_1",
                    "customer": "cus_order_1",
                    "status": "active",
                    "items": {"data": [{"quantity": 14}]},
                    "metadata": {"bisect_org_id": str(org_id)},
                }
            },
        }
    )
    assert r_sub_first.status_code == 200
    assert r_sub_first.json()["status"] == "processed"
    with factory() as db:
        row = db.get(Organization, org_id)
        assert row is not None
        assert row.stripe_subscription_id == "sub_live_1"
        assert row.paid_seats == 14
        assert row.billing_status == "active"

    # 2) Out-of-order checkout.session.completed arrives AFTER with stale metadata paid_seats="5"
    #    (and no line_items) -> MUST NOT overwrite authoritative paid_seats=14!
    r_checkout_late = _post_stripe(
        {
            "id": "evt_checkout_late",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_late_1",
                    "mode": "subscription",
                    "payment_status": "paid",
                    "customer": "cus_order_1",
                    "subscription": "sub_live_1",
                    "metadata": {"bisect_org_id": str(org_id), "paid_seats": "5"},
                }
            },
        }
    )
    assert r_checkout_late.status_code == 200
    assert r_checkout_late.json()["status"] == "processed"
    with factory() as db:
        row = db.get(Organization, org_id)
        assert row is not None
        assert row.paid_seats == 14

    # 3) Delayed customer.subscription.updated for an OLD canceled subscription `sub_old_dead`
    #    MUST be ignored with `stale_subscription_id` and MUST NOT downgrade active `sub_live_1`!
    r_stale_upd = _post_stripe(
        {
            "id": "evt_sub_old_canceled",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_old_dead",
                    "customer": "cus_order_1",
                    "status": "canceled",
                    "items": {"data": [{"quantity": 1}]},
                }
            },
        }
    )
    assert r_stale_upd.status_code == 200
    assert r_stale_upd.json()["status"] == "ignored"
    assert r_stale_upd.json()["reason"] == "stale_subscription_id"
    with factory() as db:
        row = db.get(Organization, org_id)
        assert row is not None
        assert row.stripe_subscription_id == "sub_live_1"
        assert row.billing_status == "active"
        assert row.plan_tier == "team"
        assert row.paid_seats == 14

    # 4) Delayed customer.subscription.updated with status="active" for a different old sub
    #    while `sub_live_1` is active is ALSO ignored with `stale_subscription_id`.
    r_stale_active = _post_stripe(
        {
            "id": "evt_sub_old_active_race",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_old_dead",
                    "customer": "cus_order_1",
                    "status": "active",
                    "items": {"data": [{"quantity": 2}]},
                }
            },
        }
    )
    assert r_stale_active.status_code == 200
    assert r_stale_active.json()["status"] == "ignored"
    assert r_stale_active.json()["reason"] == "stale_subscription_id"
    with factory() as db:
        row = db.get(Organization, org_id)
        assert row is not None
        assert row.stripe_subscription_id == "sub_live_1"
        assert row.paid_seats == 14

    # 5) Legitimate re-subscription: once `sub_live_1` is canceled, a new active `sub_resub_2`
    #    IS accepted and replaces `stripe_subscription_id`.
    r_cancel_live = _post_stripe(
        {
            "id": "evt_sub_live_canceled",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_live_1",
                    "customer": "cus_order_1",
                    "status": "canceled",
                }
            },
        }
    )
    assert r_cancel_live.status_code == 200
    assert r_cancel_live.json()["status"] == "processed"

    r_resub = _post_stripe(
        {
            "id": "evt_sub_resub_2",
            "type": "customer.subscription.created",
            "data": {
                "object": {
                    "id": "sub_resub_2",
                    "customer": "cus_order_1",
                    "status": "active",
                    "items": {"data": [{"quantity": 9}]},
                }
            },
        }
    )
    assert r_resub.status_code == 200
    assert r_resub.json()["status"] == "processed"
    with factory() as db:
        row = db.get(Organization, org_id)
        assert row is not None
        assert row.stripe_subscription_id == "sub_resub_2"
        assert row.billing_status == "active"
        assert row.plan_tier == "team"
        assert row.paid_seats == 9


def test_stale_running_jobs_reclaimed_in_internal_run_scheduled_sweep_and_entitlement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _saas_settings(
        saas_max_concurrent_jobs_per_org=2,
        worker_stale_lock_minutes=15,
        worker_max_attempts=3,
    )
    client, factory = _make_app_and_factory(settings)
    hdrs = {"X-Bisect-Internal-Secret": INTERNAL_SECRET}
    now = datetime.now(UTC)

    processed_ids: list[int] = []

    def _fake_process_review_job(sf: sessionmaker[Session], _cfg: Settings, job_id: int) -> str:
        processed_ids.append(job_id)
        with sf() as db:
            j = db.get(ReviewJob, job_id)
            assert j is not None
            j.status = "completed"
            j.completed_at = datetime.now(UTC)
            db.commit()
        return "completed"

    monkeypatch.setattr("roe_bisect.server.app.process_review_job", _fake_process_review_job)

    with factory() as db:
        org_a, _ = _seed_org_and_user(
            db, login="org-a", installation_id=601, billing_status="active", plan_tier="team"
        )
        org_b, _ = _seed_org_and_user(
            db, login="org-b", installation_id=602, billing_status="active", plan_tier="team"
        )
        repo_a = Repo(org_id=org_a.id, full_name="org-a/app", name="app", reviews_enabled=True)
        repo_b = Repo(org_id=org_b.id, full_name="org-b/app", name="app", reviews_enabled=True)
        db.add_all([repo_a, repo_b])
        db.flush()

        # 2 stale-locked running jobs + 1 fresh running job on org_a.
        stale_reclaimable = ReviewJob(
            repo_id=repo_a.id,
            pr_number=1,
            head_sha="1" * 40,
            trigger_type="pr_opened",
            status="running",
            attempts=1,
            locked_at=now - timedelta(minutes=30),
            heartbeat_at=now - timedelta(minutes=25),
        )
        stale_maxed = ReviewJob(
            repo_id=repo_a.id,
            pr_number=2,
            head_sha="2" * 40,
            trigger_type="pr_opened",
            status="running",
            attempts=3,
            locked_at=now - timedelta(minutes=40),
            heartbeat_at=None,
        )
        fresh_running = ReviewJob(
            repo_id=repo_a.id,
            pr_number=3,
            head_sha="3" * 40,
            trigger_type="pr_opened",
            status="running",
            attempts=1,
            locked_at=now - timedelta(minutes=20),
            heartbeat_at=now - timedelta(minutes=2),  # fresh heartbeat!
        )
        stale_other_org = ReviewJob(
            repo_id=repo_b.id,
            pr_number=9,
            head_sha="9" * 40,
            trigger_type="pr_opened",
            status="running",
            attempts=1,
            locked_at=now - timedelta(minutes=35),
        )
        db.add_all([stale_reclaimable, stale_maxed, fresh_running, stale_other_org])
        db.commit()
        org_a_id = org_a.id
        stale_reclaimable_id = stale_reclaimable.id
        stale_maxed_id = stale_maxed.id
        fresh_running_id = fresh_running.id
        stale_other_org_id = stale_other_org.id

        # 1) check_org_saas_entitlement ignores the 2 stale-locked jobs -> only 1 fresh running job (< max 2) -> allowed!
        ok, err = billing_service.check_org_saas_entitlement(db, org_a, settings, now=now)
        assert ok is True and err is None

        # Adding a second fresh running job hits the cap (2/2) -> denied.
        fresh_2 = ReviewJob(
            repo_id=repo_a.id,
            pr_number=4,
            head_sha="4" * 40,
            trigger_type="pr_opened",
            status="running",
            attempts=1,
            locked_at=now - timedelta(minutes=1),
            heartbeat_at=now - timedelta(seconds=30),
        )
        db.add(fresh_2)
        db.commit()
        ok2, err2 = billing_service.check_org_saas_entitlement(db, org_a, settings, now=now)
        assert ok2 is False and err2 is not None and "concurrency" in err2.lower()

    # 2) POST /internal/jobs/run refuses a fresh running job (already_claimed).
    r_fresh = client.post(
        "/internal/jobs/run",
        json={"job_type": "review", "job_id": fresh_running_id},
        headers=hdrs,
    )
    assert r_fresh.status_code == 200
    assert r_fresh.json()["status"] == "already_claimed"
    assert processed_ids == []

    # 3) POST /internal/jobs/run atomically reclaims stale_reclaimable (attempts 1 -> 2) and runs it!
    r_reclaim = client.post(
        "/internal/jobs/run",
        json={"job_type": "review", "job_id": stale_reclaimable_id},
        headers=hdrs,
    )
    assert r_reclaim.status_code == 200
    assert r_reclaim.json()["status"] == "completed"
    assert processed_ids == [stale_reclaimable_id]
    with factory() as db:
        reclaimed_row = db.get(ReviewJob, stale_reclaimable_id)
        assert reclaimed_row is not None
        assert reclaimed_row.attempts == 2
        assert reclaimed_row.status == "completed"

    # 4) POST /internal/jobs/run marks a stale job at max_attempts as failed without re-running it.
    r_maxed = client.post(
        "/internal/jobs/run",
        json={"job_type": "review", "job_id": stale_maxed_id},
        headers=hdrs,
    )
    assert r_maxed.status_code == 200
    assert r_maxed.json()["status"] == "failed"
    assert processed_ids == [stale_reclaimable_id]
    with factory() as db:
        maxed_row = db.get(ReviewJob, stale_maxed_id)
        assert maxed_row is not None
        assert maxed_row.status == "failed"

    # 5) POST /internal/jobs/enqueue-scheduled sweeps org-scoped stale running jobs back to queued/failed
    #    WITHOUT touching another org's stale job!
    with factory() as db:
        stale_for_sweep = ReviewJob(
            repo_id=repo_a.id,
            pr_number=55,
            head_sha="5" * 40,
            trigger_type="pr_opened",
            status="running",
            attempts=1,
            locked_at=now - timedelta(minutes=30),
        )
        stale_for_fail = ReviewJob(
            repo_id=repo_a.id,
            pr_number=56,
            head_sha="6" * 40,
            trigger_type="pr_opened",
            status="running",
            attempts=3,
            locked_at=now - timedelta(minutes=30),
        )
        db.add_all([stale_for_sweep, stale_for_fail])
        db.commit()
        sweep_id = stale_for_sweep.id
        fail_id = stale_for_fail.id

    r_sched = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_a_id, "kind": "reconcile"},
        headers=hdrs,
    )
    assert r_sched.status_code == 200
    sched_body = r_sched.json()
    assert sched_body["reclaimed_stale_jobs"] == 2
    assert sched_body["reclaimed_review_job_ids"] == [sweep_id]
    assert sched_body["enqueued_job_ids"] == []
    assert sched_body["enqueued_jobs"] == [{"job_type": "review", "job_id": sweep_id}]
    with factory() as db:
        assert db.get(ReviewJob, sweep_id).status == "queued"  # type: ignore[union-attr]
        assert db.get(ReviewJob, fail_id).status == "failed"  # type: ignore[union-attr]
        assert db.get(ReviewJob, fresh_running_id).status == "running"  # type: ignore[union-attr]
        assert db.get(ReviewJob, stale_other_org_id).status == "running"  # type: ignore[union-attr]

    # Reclaimed ReviewJob can now be re-dispatched through /internal/jobs/run and completed!
    r_redispatch = client.post(
        "/internal/jobs/run",
        json={"job_type": "review", "job_id": sweep_id},
        headers=hdrs,
    )
    assert r_redispatch.status_code == 200
    assert r_redispatch.json()["status"] == "completed"
    assert sweep_id in processed_ids


def test_enqueue_scheduled_returns_typed_reclaimed_review_jobs_alongside_kb_refresh() -> None:
    """PR #66 regression: reclaimed SaaS ReviewJobs are returned in both
    `reclaimed_review_job_ids` and typed `enqueued_jobs` (with `job_type="review"`)
    alongside newly scheduled `kb_refresh` jobs, while exhausted `failed` jobs are excluded.
    """
    settings = _saas_settings(worker_stale_lock_minutes=15, worker_max_attempts=3)
    client, factory = _make_app_and_factory(settings)
    hdrs = {"X-Bisect-Internal-Secret": INTERNAL_SECRET}
    now = datetime.now(UTC)

    with factory() as db:
        org, _ = _seed_org_and_user(
            db, login="acme-reclaim", installation_id=701, billing_status="active", plan_tier="team"
        )
        repo = Repo(
            org_id=org.id,
            full_name="acme-reclaim/api",
            name="api",
            reviews_enabled=True,
            kb_enabled=True,
        )
        db.add(repo)
        db.flush()

        reclaimable_1 = ReviewJob(
            repo_id=repo.id,
            pr_number=101,
            head_sha="a" * 40,
            trigger_type="pr_opened",
            status="running",
            attempts=1,
            locked_at=now - timedelta(minutes=35),
        )
        reclaimable_2 = ReviewJob(
            repo_id=repo.id,
            pr_number=102,
            head_sha="b" * 40,
            trigger_type="pr_sync",
            status="running",
            attempts=2,
            locked_at=now - timedelta(minutes=25),
            heartbeat_at=now - timedelta(minutes=20),
        )
        exhausted = ReviewJob(
            repo_id=repo.id,
            pr_number=103,
            head_sha="c" * 40,
            trigger_type="pr_opened",
            status="running",
            attempts=3,
            locked_at=now - timedelta(minutes=45),
        )
        db.add_all([reclaimable_1, reclaimable_2, exhausted])
        db.commit()
        org_id = org.id
        reclaimable_ids = [reclaimable_1.id, reclaimable_2.id]
        exhausted_id = exhausted.id

    resp = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_id, "kind": "kb_refresh"},
        headers=hdrs,
    )
    assert resp.status_code == 200
    body = resp.json()

    # Scheduled KB refresh job stays in backward-compatible enqueued_job_ids (never mixed with ReviewJobs).
    assert len(body["enqueued_job_ids"]) == 1
    kb_job_id = body["enqueued_job_ids"][0]

    # Only non-exhausted reclaimed ReviewJobs are returned for re-dispatch; exhausted failed job is excluded.
    assert body["reclaimed_stale_jobs"] == 3
    assert body["reclaimed_review_job_ids"] == reclaimable_ids
    assert exhausted_id not in body["reclaimed_review_job_ids"]

    # Unified typed enqueued_jobs preserves exact job_type for both kb_refresh and reclaimed review jobs.
    assert body["enqueued_jobs"] == [
        {"job_type": "kb_refresh", "job_id": kb_job_id},
        {"job_type": "review", "job_id": reclaimable_ids[0]},
        {"job_type": "review", "job_id": reclaimable_ids[1]},
    ]

    with factory() as db:
        assert db.get(KbRefreshJob, kb_job_id).status == "queued"  # type: ignore[union-attr]
        assert db.get(ReviewJob, reclaimable_ids[0]).status == "queued"  # type: ignore[union-attr]
        assert db.get(ReviewJob, reclaimable_ids[1]).status == "queued"  # type: ignore[union-attr]
        assert db.get(ReviewJob, exhausted_id).status == "failed"  # type: ignore[union-attr]

    # Second tick sees no remaining stale running jobs and does not duplicate reclaimed IDs.
    resp2 = client.post(
        "/internal/jobs/enqueue-scheduled",
        json={"org_id": org_id, "kind": "kb_refresh"},
        headers=hdrs,
    )
    assert resp2.status_code == 200
    body2 = resp2.json()
    assert body2["enqueued_job_ids"] == []
    assert body2["reclaimed_review_job_ids"] == []
    assert body2["enqueued_jobs"] == []
    assert body2["reclaimed_stale_jobs"] == 0
