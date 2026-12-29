"""Tests for free-by-default cloud mode, fair-use limits, GitHub App permissions/capabilities, spend caps, and post-install auth."""
from __future__ import annotations

import time
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from alembic import command
from roe_bisect import billing_service
from roe_bisect.config import Settings, get_settings
from roe_bisect.db import get_db
from roe_bisect.models import (
    Base,
    BotReviewRun,
    GitHubUser,
    Organization,
    OrgMembership,
    PullRequest,
    Repo,
    RepoAuditFinding,
)
from roe_bisect.org_service import (
    build_github_app_manifest,
    derive_installation_capabilities,
    upsert_org_from_installation,
    upsert_org_membership,
)
from roe_bisect.secrets_crypto import generate_encryption_key
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import (
    SESSION_COOKIE,
    clear_org_role_cache,
    sign_payload,
    verify_signed_payload,
)
from roe_bisect.server.webhooks import handle_github_webhook

SESSION_SECRET = "free-mode-perms-test-session-secret-32b!"
GH_WEBHOOK_SECRET = "gh_whsec_free_mode_test_secret_123"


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


def _free_saas_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "deployment_mode": "saas",
        "billing_enabled": False,
        "public_url": "https://bisect.example.com",
        "require_auth": True,
        "session_secret": SESSION_SECRET,
        "encryption_keys": generate_encryption_key(),
        "github_oauth_client_id": "gh_cid",
        "github_oauth_client_secret": "gh_csec",
        "github_webhook_secret": GH_WEBHOOK_SECRET,
        "saas_free_daily_pr_limit": 1000,
        "saas_max_concurrent_jobs_per_org": 4,
    }
    defaults.update(overrides)
    return Settings(_env_file=None, **defaults)


def _session_cookie(
    login: str,
    *,
    role: str = "admin",
    org: str = "",
    active_org_id: int | None = None,
    github_user_id: int | None = None,
    account_type: str = "Organization",
) -> dict[str, str]:
    payload: dict[str, Any] = {
        "login": login,
        "role": role,
        "org": org,
        "account_type": account_type,
        "multi_org": True,
        "exp": int(time.time()) + 3600,
    }
    if active_org_id is not None:
        payload["active_org_id"] = active_org_id
    if github_user_id is not None:
        payload["github_user_id"] = github_user_id
    return {"Cookie": f"{SESSION_COOKIE}={sign_payload(payload, SESSION_SECRET)}"}


def test_free_mode_defaults_never_block_on_trial_or_canceled_and_enforce_fair_use() -> None:
    assert Settings(_env_file=None).saas_free_daily_pr_limit == 1000
    settings = _free_saas_settings(saas_free_daily_pr_limit=2, saas_max_concurrent_jobs_per_org=4)
    assert settings.billing_enabled is False

    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        # New free cloud workspace starts active on free tier with no trial expiry.
        org = upsert_org_from_installation(
            db,
            github_account_id=4200,
            github_login="solo-dev",
            account_type="User",
            installation_id=42001,
            permissions={"contents": "read", "pull_requests": "write", "checks": "write"},
            settings=settings,
        )
        assert org.plan_tier == "free"
        assert org.billing_status == "active"
        assert org.trial_ends_at is None
        assert org.installation_permissions == {
            "contents": "read",
            "pull_requests": "write",
            "checks": "write",
        }

        # Even if an older row had expired trial or canceled billing_status, free mode allows reviews!
        org.billing_status = "trialing"
        org.trial_ends_at = datetime.now(UTC) - timedelta(days=5)
        db.flush()
        ok, reason = billing_service.check_org_saas_entitlement(db, org, settings)
        assert ok is True and reason is None

        org.billing_status = "canceled"
        org.plan_tier = "team"
        db.flush()
        ok2, reason2 = billing_service.check_org_saas_entitlement(db, org, settings)
        assert ok2 is True and reason2 is None

        # Fair-use daily PR guardrail still enforces saas_free_daily_pr_limit.
        repo = Repo(org_id=org.id, full_name="solo-dev/app", name="app")
        db.add(repo)
        db.flush()
        now = datetime.now(UTC)
        for idx in range(2):
            db.add(
                BotReviewRun(
                    repo_id=repo.id,
                    pr_number=idx + 1,
                    source="bisect",
                    head_sha=f"{idx:040x}",
                    status="completed",
                    started_at=now,
                )
            )
        db.flush()

        ok3, reason3 = billing_service.check_org_saas_entitlement(db, org, settings, now=now)
        assert ok3 is False
        assert reason3 is not None
        assert "Fair-use daily PR review guardrail reached (2/2" in reason3

        summary = billing_service.get_billing_summary(db, org, settings, now=now)
        assert summary["billing_enabled"] is False
        assert summary["plan_tier"] == "free"
        assert summary["billing_status"] == "active"
        assert summary["price_per_seat_usd"] == 0
        assert summary["stripe_configured"] is False
        assert summary["daily_pr_limit"] == 2
        assert summary["daily_pr_used"] == 2
        assert summary["account_type"] == "User"
        assert summary["capabilities"]["permission_tier"] == "read_only"
        assert summary["capabilities"]["autofix_prs"] is False


def test_permission_profiles_and_capability_derivation() -> None:
    ro = build_github_app_manifest(
        "https://bisect.example.com",
        account_type="User",
        permission_profile="read_only",
    )
    assert ro["manifest"]["default_permissions"]["contents"] == "read"
    assert "administration" not in ro["manifest"]["default_permissions"]

    autofix = build_github_app_manifest(
        "https://bisect.example.com",
        org_slug="acme",
        permission_profile="autofix",
    )
    assert autofix["manifest"]["default_permissions"]["contents"] == "write"
    assert autofix["manifest"]["default_permissions"]["vulnerability_alerts"] == "read"
    assert "administration" not in autofix["manifest"]["default_permissions"]

    full = build_github_app_manifest(
        "https://bisect.example.com",
        org_slug="acme",
        permission_profile="full",
    )
    assert full["manifest"]["default_permissions"]["contents"] == "write"
    assert full["manifest"]["default_permissions"]["administration"] == "write"

    # Derive capabilities
    unknown = derive_installation_capabilities(None)
    assert unknown["permissions_known"] is False
    assert unknown["autofix_prs"] is True

    ro_caps = derive_installation_capabilities(ro["manifest"]["default_permissions"])
    assert ro_caps["permissions_known"] is True
    assert ro_caps["permission_tier"] == "read_only"
    assert ro_caps["pr_reviews"] is True
    assert ro_caps["check_runs"] is True
    assert ro_caps["kb_sync"] is True
    assert ro_caps["autofix_prs"] is False
    assert ro_caps["branch_gate_sync"] is False

    full_caps = derive_installation_capabilities(full["manifest"]["default_permissions"])
    assert full_caps["permission_tier"] == "full"
    assert full_caps["autofix_prs"] is True
    assert full_caps["branch_gate_sync"] is True
    assert full_caps["security_alerts"] is True


def test_readonly_permissions_gate_autofix_sync_gate_and_webhook_commands() -> None:
    settings = _free_saas_settings()
    client, factory = _make_app_and_factory(settings)

    with factory() as db:
        org = upsert_org_from_installation(
            db,
            github_account_id=8801,
            github_login="alice",
            account_type="User",
            installation_id=88010,
            permissions={
                "contents": "read",
                "pull_requests": "write",
                "checks": "write",
                "issues": "write",
                "metadata": "read",
            },
            settings=settings,
        )
        user = GitHubUser(github_id=8801, login="alice", is_bot=False, is_org_member=True, org_role="admin")
        db.add(user)
        db.flush()
        upsert_org_membership(db, org_id=org.id, user_id=user.id, role="admin")
        repo = Repo(
            org_id=org.id,
            full_name="alice/demo",
            name="demo",
            reviews_enabled=True,
            trigger_mode="push",
        )
        db.add(repo)
        db.flush()
        finding = RepoAuditFinding(
            repo_id=repo.id,
            audit_kind="security",
            fingerprint="fp-ro-1",
            title="Test finding",
            severity="P1",
            category="auth",
            path="app.py",
            summary="Issue",
            status="open",
        )
        db.add(finding)
        db.flush()
        org_id, repo_id, finding_id = org.id, repo.id, finding.id
        db.commit()

    hdrs = _session_cookie(
        "alice",
        role="admin",
        org="alice",
        active_org_id=org_id,
        github_user_id=8801,
        account_type="User",
    )

    # Free mode rejects Stripe checkout/portal cleanly.
    co = client.post("/api/billing/checkout", json={"seats": 5}, headers=hdrs)
    assert co.status_code == 400
    assert "free mode" in co.json()["detail"].lower()

    # /api/auth/me exposes billing_enabled=False and capabilities.
    me = client.get("/api/auth/me", headers=hdrs)
    assert me.status_code == 200
    me_body = me.json()
    assert me_body["billing_enabled"] is False
    assert me_body["active_org"]["capabilities"]["permission_tier"] == "read_only"
    assert me_body["active_org"]["capabilities"]["autofix_prs"] is False

    # Autofix API returns clear 403 in Read-Only mode.
    af = client.post(
        "/api/audits/security/autofix",
        json={"repo_id": repo_id, "finding_ids": [finding_id]},
        headers=hdrs,
    )
    assert af.status_code == 403
    assert "Read-Only mode" in af.json()["detail"]

    # Sync-gate warns cleanly when administration: write is absent.
    with factory() as db:
        # Provide fake token so credential check passes and permission check triggers.
        pass
    settings_with_tok = _free_saas_settings(github_token="ghp_dummy")
    client2, factory2 = _make_app_and_factory(settings_with_tok)
    with factory2() as db:
        org2 = upsert_org_from_installation(
            db,
            github_account_id=8801,
            github_login="alice",
            account_type="User",
            installation_id=88010,
            permissions={"contents": "read", "pull_requests": "write", "checks": "write"},
            settings=settings_with_tok,
        )
        u2 = GitHubUser(github_id=8801, login="alice", is_bot=False, is_org_member=True, org_role="admin")
        db.add(u2)
        db.flush()
        upsert_org_membership(db, org_id=org2.id, user_id=u2.id, role="admin")
        r2 = Repo(org_id=org2.id, full_name="alice/demo", name="demo", reviews_enabled=True, trigger_mode="push")
        db.add(r2)
        db.flush()
        org2_id, repo2_id = org2.id, r2.id
        db.commit()

    hdrs2 = _session_cookie(
        "alice", role="admin", org="alice", active_org_id=org2_id, github_user_id=8801, account_type="User"
    )
    sg = client2.post(f"/api/settings/repos/{repo2_id}/sync-gate", headers=hdrs2)
    assert sg.status_code == 200
    assert sg.json()["status"] == "warning"
    assert "Administration" in (sg.json()["github_gate_sync_error"] or "")

    # Spend caps update & clear cleanly.
    cap_set = client.put(
        "/api/settings/spend-caps",
        json={"daily_spend_cap_usd": 10.0, "monthly_spend_cap_usd": 50.0},
        headers=hdrs,
    )
    assert cap_set.status_code == 200
    assert cap_set.json()["daily_spend_cap_usd"] == 10.0
    assert cap_set.json()["monthly_spend_cap_usd"] == 50.0

    cap_clear = client.put(
        "/api/settings/spend-caps",
        json={"monthly_spend_cap_usd": None},
        headers=hdrs,
    )
    assert cap_clear.status_code == 200
    assert cap_clear.json()["daily_spend_cap_usd"] == 10.0
    assert cap_clear.json()["monthly_spend_cap_usd"] is None

    # Onboarding complete marks setup_complete=True.
    comp = client.post("/api/onboarding/complete", headers=hdrs)
    assert comp.status_code == 200
    assert comp.json()["setup_complete"] is True

    # `@bisect fix` issue_comment and inline review-comment webhooks are skipped cleanly with helpful GitHub replies.
    posted_comments: list[tuple[str, str, int, str]] = []
    posted_inline_replies: list[tuple[str, str, int, int, str]] = []

    class _FakeGh:
        def __enter__(self) -> _FakeGh:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def create_issue_comment(self, owner: str, repo_slug: str, number: int, body: str) -> dict[str, Any]:
            posted_comments.append((owner, repo_slug, number, body))
            return {"id": 1}

        def reply_to_pull_request_review_comment(
            self, owner: str, repo_slug: str, number: int, comment_id: int, body: str
        ) -> dict[str, Any]:
            posted_inline_replies.append((owner, repo_slug, number, comment_id, body))
            return {"id": 2}

    with factory() as db:
        from roe_bisect.audits.autofix import enqueue_autofix_job, maybe_enqueue_scheduled_autofix

        repo_row = db.get(Repo, repo_id)
        assert repo_row is not None
        repo_row.security_autofix_mode = "auto"
        db.commit()

        # Shared enqueue_autofix_job & scheduled autofix enforce Read-Only guard directly (blocking MCP & scheduler too).
        with pytest.raises(ValueError, match="Read-Only mode"):
            enqueue_autofix_job(
                db,
                settings,
                repo=repo_row,
                audit_kind="security",
                requested_by="alice",
                finding_ids=[finding_id],
            )
        assert maybe_enqueue_scheduled_autofix(db, settings, repo=repo_row, audit_kind="security") is None

        pr = PullRequest(
            repo_id=repo_id,
            number=7,
            title="Test PR",
            state="OPEN",
            author_login="alice",
            head_sha="a" * 40,
            created_at_github=datetime.now(UTC),
            updated_at_github=datetime.now(UTC),
        )
        db.add(pr)
        db.commit()

        res = handle_github_webhook(
            db,
            settings,
            "issue_comment",
            {
                "action": "created",
                "installation": {"id": 88010},
                "repository": {"id": 501, "name": "demo", "full_name": "alice/demo"},
                "issue": {
                    "number": 7,
                    "title": "Test PR",
                    "state": "open",
                    "pull_request": {"url": "https://api.github.com/repos/alice/demo/pulls/7"},
                    "user": {"login": "alice", "id": 8801},
                },
                "comment": {
                    "id": 999,
                    "body": "@bisect fix",
                    "user": {"login": "alice", "id": 8801},
                },
            },
            gh_factory=lambda: _FakeGh(),  # type: ignore[arg-type,return-value]
        )
        assert res["status"] == "skipped"
        assert res["reason"] == "missing_contents_write_permission"
        assert len(posted_comments) == 1
        assert "Read-Only mode" in posted_comments[0][3]

        # Inline `pull_request_review_comment` `@bisect fix` also posts a helpful reply instead of failing silently.
        inline_res = handle_github_webhook(
            db,
            settings,
            "pull_request_review_comment",
            {
                "action": "created",
                "installation": {"id": 88010},
                "repository": {"id": 501, "name": "demo", "full_name": "alice/demo"},
                "pull_request": {
                    "number": 7,
                    "title": "Test PR",
                    "state": "open",
                    "head": {"sha": "a" * 40},
                    "user": {"login": "alice", "id": 8801},
                },
                "comment": {
                    "id": 1001,
                    "in_reply_to_id": 1000,
                    "body": "@bisect fix",
                    "user": {"login": "alice", "id": 8801},
                },
            },
            gh_factory=lambda: _FakeGh(),  # type: ignore[arg-type,return-value]
        )
        assert inline_res["status"] == "ok"
        assert len(posted_inline_replies) == 1
        assert posted_inline_replies[0][3] == 1000
        assert "Read-Only mode" in posted_inline_replies[0][4]

        # `new_permissions_accepted` while suspended must preserve `suspended` status.
        susp_res = handle_github_webhook(
            db,
            settings,
            "installation",
            {
                "action": "new_permissions_accepted",
                "installation": {
                    "id": 88010,
                    "suspended_at": "2026-12-18T00:00:00Z",
                    "account": {"id": 8801, "login": "alice", "type": "User"},
                    "permissions": {
                        "contents": "write",
                        "pull_requests": "write",
                        "checks": "write",
                    },
                },
            },
        )
        assert susp_res["status"] == "ok"
        refreshed_susp = db.get(Organization, org_id)
        assert refreshed_susp is not None
        assert refreshed_susp.installation_status == "suspended"

        # `new_permissions_accepted` when active updates permissions to autofix and stays active!
        perm_res = handle_github_webhook(
            db,
            settings,
            "installation",
            {
                "action": "new_permissions_accepted",
                "installation": {
                    "id": 88010,
                    "account": {"id": 8801, "login": "alice", "type": "User"},
                    "permissions": {
                        "contents": "write",
                        "pull_requests": "write",
                        "checks": "write",
                    },
                },
            },
        )
        assert perm_res["status"] == "ok"
        refreshed = db.get(Organization, org_id)
        assert refreshed is not None
        assert refreshed.installation_status == "active"
        assert refreshed.installation_permissions is not None
        assert refreshed.installation_permissions["contents"] == "write"


def test_install_callback_binds_personal_owner_and_blocks_idor(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _free_saas_settings(
        github_app_id="12345",
        github_app_private_key_pem="-----BEGIN RSA PRIVATE KEY-----\nFAKE\n-----END RSA PRIVATE KEY-----",
    )
    client, factory = _make_app_and_factory(settings)

    class _FakeAppAuth:
        def _app_headers(self) -> dict[str, str]:
            return {"Authorization": "Bearer fake-jwt"}

    def _mock_http_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/app/installations/77777":
            return httpx.Response(
                200,
                json={
                    "id": 77777,
                    "account": {"id": 5005, "login": "solo-alice", "type": "User"},
                    "permissions": {"contents": "read", "pull_requests": "write", "checks": "write"},
                },
            )
        return httpx.Response(404)

    class _FakeGhRepos:
        def __enter__(self) -> _FakeGhRepos:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def rest_get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
            return {
                "repositories": [
                    {"id": 910, "name": "side-project", "full_name": "solo-alice/side-project", "private": True}
                ]
            }

    from roe_bisect.server import app as app_mod

    orig_client = httpx.Client
    monkeypatch.setattr(app_mod, "get_github_app_auth", lambda *_a, **_kw: _FakeAppAuth())
    monkeypatch.setattr(app_mod, "create_github_client", lambda *_a, **_kw: _FakeGhRepos())
    monkeypatch.setattr(
        app_mod.httpx,
        "Client",
        lambda *a, **kw: orig_client(transport=httpx.MockTransport(_mock_http_handler)),
    )

    # 1. setup_action=request redirects cleanly to step=1&install=requested
    req_resp = client.get(
        "/api/setup/github-install/callback?setup_action=request",
        follow_redirects=False,
    )
    assert req_resp.status_code == 302
    assert req_resp.headers["location"] == "/onboarding?step=1&install=requested"

    # 2. IDOR check: unrelated user `mallory` hitting solo-alice's installation_id does NOT gain membership!
    mallory_hdrs = _session_cookie("mallory", role="member", org="", github_user_id=9999)
    idor_resp = client.get(
        "/api/setup/github-install/callback?installation_id=77777&setup_action=install",
        headers=mallory_hdrs,
        follow_redirects=False,
    )
    assert idor_resp.status_code == 302
    assert SESSION_COOKIE not in idor_resp.cookies
    with factory() as db:
        mems = db.scalars(select(OrgMembership)).all()
        assert len(mems) == 0

    # 2b. Renamed-handle check: matching login string with a DIFFERENT numeric GitHub ID must NOT gain admin!
    spoof_id_hdrs = _session_cookie("solo-alice", role="member", org="", github_user_id=9999)
    spoof_resp = client.get(
        "/api/setup/github-install/callback?installation_id=77777&setup_action=install",
        headers=spoof_id_hdrs,
        follow_redirects=False,
    )
    assert spoof_resp.status_code == 302
    assert SESSION_COOKIE not in spoof_resp.cookies
    with factory() as db:
        mems = db.scalars(select(OrgMembership)).all()
        assert len(mems) == 0

    # 3. Legitimate personal owner `solo-alice` immediately gets membership, synced repo, and updated session cookie!
    alice_hdrs = _session_cookie("solo-alice", role="member", org="", github_user_id=5005)
    ok_resp = client.get(
        "/api/setup/github-install/callback?installation_id=77777&setup_action=install",
        headers=alice_hdrs,
        follow_redirects=False,
    )
    assert ok_resp.status_code == 302
    assert ok_resp.headers["location"] == "/onboarding?step=2"
    new_cookie = ok_resp.cookies.get(SESSION_COOKIE)
    assert new_cookie is not None
    decoded = verify_signed_payload(new_cookie, SESSION_SECRET)
    assert decoded is not None
    assert decoded["org"] == "solo-alice"
    assert decoded["account_type"] == "User"
    assert decoded["role"] == "admin"
    assert isinstance(decoded["active_org_id"], int)

    with factory() as db:
        org = db.get(Organization, decoded["active_org_id"])
        assert org is not None
        assert org.installation_permissions == {
            "contents": "read",
            "pull_requests": "write",
            "checks": "write",
        }
        repos = db.scalars(select(Repo).where(Repo.org_id == org.id)).all()
        assert [r.full_name for r in repos] == ["solo-alice/side-project"]


def test_migration_0027_single_head_upgrade_and_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "mig_0027.sqlite"
    sqlite_url = f"sqlite+pysqlite:///{db_file}"
    monkeypatch.setenv("DATABASE_URL", sqlite_url)
    get_settings.cache_clear()

    cfg = Config(str(api_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(api_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", sqlite_url)

    try:
        scripts = ScriptDirectory.from_config(cfg)
        heads = scripts.get_heads()
        assert len(heads) == 1
        rev = scripts.get_revision("0027_installation_permissions")
        assert rev is not None and rev.down_revision == "0026_custom_domains"

        # Seed schema pre-0027 by dropping the two new columns from metadata copy
        from sqlalchemy import MetaData, Table

        md = MetaData()
        for name, tbl in Base.metadata.tables.items():
            cols = [
                col._copy()
                for col in tbl.columns
                if not (
                    name == "organizations"
                    and col.name in ("installation_permissions", "installation_permissions_synced_at")
                )
            ]
            Table(name, md, *cols)
        eng = create_engine(sqlite_url)
        md.create_all(eng)
        eng.dispose()

        command.stamp(cfg, "0026_custom_domains")
        command.upgrade(cfg, "0027_installation_permissions")
        eng2 = create_engine(sqlite_url)
        cols_after = {c["name"] for c in inspect(eng2).get_columns("organizations")}
        assert "installation_permissions" in cols_after
        assert "installation_permissions_synced_at" in cols_after
        eng2.dispose()

        command.downgrade(cfg, "0026_custom_domains")
        eng3 = create_engine(sqlite_url)
        cols_down = {c["name"] for c in inspect(eng3).get_columns("organizations")}
        assert "installation_permissions" not in cols_down
        assert "installation_permissions_synced_at" not in cols_down
        eng3.dispose()
    finally:
        get_settings.cache_clear()


def test_database_url_normalizes_paas_postgres_schemes() -> None:
    s1 = Settings(_env_file=None, DATABASE_URL="postgres://u:p@db.example.com:5432/bisect?sslmode=require")
    assert s1.database_url == "postgresql+psycopg://u:p@db.example.com:5432/bisect?sslmode=require"

    s2 = Settings(_env_file=None, DATABASE_URL="postgresql://u:p@db.example.com:5432/bisect")
    assert s2.database_url == "postgresql+psycopg://u:p@db.example.com:5432/bisect"

    s3 = Settings(_env_file=None, DATABASE_URL="postgresql+psycopg://u:p@localhost/bisect")
    assert s3.database_url == "postgresql+psycopg://u:p@localhost/bisect"

    s4 = Settings(_env_file=None, DATABASE_URL="sqlite+pysqlite:///:memory:")
    assert s4.database_url == "sqlite+pysqlite:///:memory:"


def test_github_app_slug_env_resolves_install_url_and_rejects_unsafe_values() -> None:
    from roe_bisect.github_app import resolve_github_app_install_url

    s_ok = Settings(_env_file=None, GITHUB_APP_SLUG="bisect-cloud")
    assert (
        resolve_github_app_install_url(s_ok)
        == "https://github.com/apps/bisect-cloud/installations/new"
    )

    s_bad = Settings(_env_file=None, GITHUB_APP_SLUG="../evil/path")
    assert resolve_github_app_install_url(s_bad) is None
