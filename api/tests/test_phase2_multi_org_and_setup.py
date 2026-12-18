"""Comprehensive Phase 2A tests: HKDF encryption, migration 0024, webhooks, /setup, BYOK, multi-org isolation, and personal accounts."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from alembic import command
from roe_bisect import github_app as github_app_mod
from roe_bisect.config import Settings, get_settings
from roe_bisect.db import get_db
from roe_bisect.models import (
    Base,
    BotReviewRun,
    GitHubUser,
    KbDoc,
    KbSnapshot,
    Organization,
    OrgMembership,
    OrgSecret,
    PlatformGitHubApp,
    PullRequest,
    Repo,
    Rule,
    WebhookDelivery,
)
from roe_bisect.org_service import (
    get_or_create_default_org,
    get_org_secret,
    save_platform_github_app,
)
from roe_bisect.secrets_crypto import (
    EncryptionKeyRequiredError,
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
    generate_encryption_key,
    mask_secret_preview,
    rotate_secret,
)
from roe_bisect.server import app as app_mod
from roe_bisect.server import auth as auth_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import (
    SESSION_COOKIE,
    clear_org_role_cache,
    fetch_verified_multi_org_user,
    fetch_verified_org_user,
    resolve_effective_org_user,
    sign_payload,
)
from roe_bisect.server.webhooks import handle_github_webhook

SESSION_SECRET = "phase2-test-session-secret-32-bytes!!"


def _generate_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _make_app_and_factory(settings: Settings) -> tuple[TestClient, sessionmaker[Session]]:
    clear_org_role_cache()
    github_app_mod.clear_github_app_auth_cache()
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


def _sign_webhook(body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _session_cookie_hdr(
    login: str,
    *,
    role: str = "admin",
    org: str = "org-a",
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


# ---------------------------------------------------------------------------
# 1. HKDF + MultiFernet secrets encryption
# ---------------------------------------------------------------------------


def test_secrets_crypto_hkdf_domain_separation_rotation_and_no_plaintext_fallback() -> None:
    key_v1 = generate_encryption_key()
    key_v2 = generate_encryption_key()
    plaintext = "AIzaSyExampleKeyMaterial9999f3k"

    # Refuses to encrypt or store plaintext when BISECT_ENCRYPTION_KEYS is missing/empty.
    for empty in ("", "   ", None):
        with pytest.raises(EncryptionKeyRequiredError):
            encrypt_secret(empty, org_id=1, secret_kind="gemini_api_key", plaintext=plaintext)

    # Roundtrip + non-reversible masked preview.
    ct, ver, preview = encrypt_secret(
        f"v1:{key_v1}", org_id=1, secret_kind="gemini_api_key", plaintext=plaintext
    )
    assert ver == "v1"
    assert preview == "AIza...9f3k"
    assert mask_secret_preview("short") == "••••rt"
    assert plaintext not in ct
    assert decrypt_secret(f"v1:{key_v1}", org_id=1, secret_kind="gemini_api_key", ciphertext=ct) == plaintext

    # Domain separation: swapping ciphertext across org_id OR secret_kind MUST fail authentication!
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(f"v1:{key_v1}", org_id=2, secret_kind="gemini_api_key", ciphertext=ct)
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(f"v1:{key_v1}", org_id=1, secret_kind="anthropic_api_key", ciphertext=ct)
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(f"v1:{key_v1}", org_id=1, secret_kind="gemini_api_key", ciphertext=ct[:-4] + "AAAA")

    # MultiFernet key rotation: decrypt v1 ciphertext under `v2,v1`, then rotate to v2-only!
    rotated_keys = f"v2:{key_v2},v1:{key_v1}"
    assert decrypt_secret(rotated_keys, org_id=1, secret_kind="gemini_api_key", ciphertext=ct) == plaintext

    new_ct, new_ver = rotate_secret(
        rotated_keys, org_id=1, secret_kind="gemini_api_key", ciphertext=ct
    )
    assert new_ver == "v2"
    assert decrypt_secret(f"v2:{key_v2}", org_id=1, secret_kind="gemini_api_key", ciphertext=new_ct) == plaintext
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(f"v1:{key_v1}", org_id=1, secret_kind="gemini_api_key", ciphertext=new_ct)


# ---------------------------------------------------------------------------
# 2. Migration 0024_multi_org_core upgrade/downgrade + idempotent backfill
# ---------------------------------------------------------------------------


def _seed_pre_0024_schema(sqlite_url: str) -> None:
    """Create a realistic pre-0024 SQLite schema (as at 0023_llm_usage_events) without new tables/org_id."""
    new_tables = {
        "organizations",
        "org_memberships",
        "org_secrets",
        "org_settings",
        "platform_github_app",
        "webhook_deliveries",
        "stripe_webhook_events",
    }
    org_id_tables = {
        "repos",
        "github_teams",
        "rules",
        "mcp_tokens",
        "mcp_setup_codes",
        "admin_audit_logs",
        "repo_clusters",
        "incident_events",
        "llm_usage_events",
    }
    from sqlalchemy import MetaData, Table

    md = MetaData()
    for name, tbl in Base.metadata.tables.items():
        if name in new_tables:
            continue
        cols = [
            col._copy()
            for col in tbl.columns
            if not (name in org_id_tables and col.name == "org_id")
            and not (name == "bot_review_runs" and col.name == "trace_r2_key")
        ]
        # Copy primary/unique constraints excluding references to organizations
        Table(name, md, *cols)

    eng = create_engine(sqlite_url)
    md.create_all(eng)
    eng.dispose()


def test_alembic_0024_multi_org_core_upgrade_backfill_and_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "m0024_backfill.db"
    sqlite_url = f"sqlite:///{db_file}"
    monkeypatch.setenv("DATABASE_URL", sqlite_url)
    get_settings.cache_clear()
    try:
        cfg = Config(str(api_dir / "alembic.ini"))
        cfg.set_main_option("script_location", str(api_dir / "alembic"))
        cfg.set_main_option("sqlalchemy.url", sqlite_url)

        script = ScriptDirectory.from_config(cfg)
        assert len(script.get_heads()) == 1
        rev = script.get_revision("0024_multi_org_core")
        assert rev is not None and rev.down_revision == "0023_llm_usage_events"

        # Seed pre-0024 tables + existing rows simulating an existing production DB.
        _seed_pre_0024_schema(sqlite_url)
        seed_eng = create_engine(sqlite_url)
        with seed_eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO repos (id, full_name, name, default_branch, is_private, is_archived, "
                    "is_fork, kb_enabled, kb_tier, security_audit_cadence, test_audit_cadence, "
                    "security_autofix_mode, test_autofix_mode, reviews_enabled, trigger_mode, "
                    "review_drafts, thinking_level, auto_merge_enabled, auto_approve_on_5, merge_method, "
                    "excluded_authors, opt_out_labels, require_human_paths, strictness_level, swarm_mode, "
                    "summary_settings, routing_rules, auto_merge_max_impact, auto_merge_branches, "
                    "ci_forensics_enabled, runtime_verify_enabled, preview_smoke_hosts, auto_request_reviewers) "
                    "VALUES (1, 'acme-corp/backend', 'backend', 'main', 1, 0, 0, 1, 'standard', 'off', 'off', "
                    "'manual', 'manual', 1, 'push', 0, 'auto', 0, 0, 'AUTO', '[]', '[]', '[]', 'medium', 'off', "
                    "'{}', '[]', 'critical', '[]', 0, 0, '[]', 0)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO rules (id, repo_id, scope, kind, title, body, file_globs, enabled) "
                    "VALUES (1, 1, 'repository', 'custom', 'Check auth', 'Enforce tenant isolation.', '[]', 1)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO github_users (id, login, is_bot, is_org_member, org_role) "
                    "VALUES (1, 'founder', 0, 1, 'admin')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO llm_usage_events (id, repo_id, feature_kind, provider, model, key_source, "
                    "prompt_tokens, cached_tokens, output_tokens, thinking_tokens, raw_cost_micro_usd, "
                    "pricing_known, rate_table_version, status, latency_ms) "
                    "VALUES (1, 1, 'pr_review', 'gemini', 'gemini-4-neon', 'byok', 100, 0, 50, 0, 500, 1, '2026-12', 'ok', 10)"
                )
            )
        seed_eng.dispose()

        command.stamp(cfg, "0023_llm_usage_events")
        command.upgrade(cfg, "head")

        eng = create_engine(sqlite_url)
        insp = inspect(eng)
        tables = set(insp.get_table_names())
        assert {
            "organizations",
            "org_memberships",
            "org_secrets",
            "org_settings",
            "platform_github_app",
            "webhook_deliveries",
        }.issubset(tables)

        for tbl_name in (
            "repos",
            "github_teams",
            "rules",
            "mcp_tokens",
            "mcp_setup_codes",
            "admin_audit_logs",
            "repo_clusters",
            "incident_events",
            "llm_usage_events",
        ):
            col_names = {c["name"] for c in insp.get_columns(tbl_name)}
            assert "org_id" in col_names, f"missing org_id on {tbl_name}"

        # Verify backfill inferred `acme-corp` with setup_complete=True and populated org_id + org_memberships.
        with eng.connect() as conn:
            org_row = conn.execute(
                text("SELECT id, github_login, setup_complete FROM organizations")
            ).one()
            assert org_row[1] == "acme-corp"
            assert bool(org_row[2]) is True
            org_id = int(org_row[0])
            assert conn.execute(text("SELECT org_id FROM repos WHERE id = 1")).scalar_one() == org_id
            assert conn.execute(text("SELECT org_id FROM rules WHERE id = 1")).scalar_one() == org_id
            assert (
                conn.execute(text("SELECT org_id FROM llm_usage_events WHERE id = 1")).scalar_one()
                == org_id
            )
            mem_role = conn.execute(
                text("SELECT role FROM org_memberships WHERE org_id = :oid AND user_id = 1"),
                {"oid": org_id},
            ).scalar_one()
            assert mem_role == "admin"
        eng.dispose()

        # Downgrade back to 0023 cleanly removes new tables and org_id columns.
        command.downgrade(cfg, "0023_llm_usage_events")
        eng2 = create_engine(sqlite_url)
        insp2 = inspect(eng2)
        assert "organizations" not in insp2.get_table_names()
        assert "webhook_deliveries" not in insp2.get_table_names()
        assert "org_id" not in {c["name"] for c in insp2.get_columns("repos")}
        eng2.dispose()

        # Re-upgrade cleanly succeeds idempotently.
        command.upgrade(cfg, "head")
        eng3 = create_engine(sqlite_url)
        assert "organizations" in inspect(eng3).get_table_names()
        eng3.dispose()

        # Empty DB upgrade does NOT seed a fake org so fresh BYOVM starts with setup_complete=False.
        empty_file = tmp_path / "m0024_empty.db"
        empty_url = f"sqlite:///{empty_file}"
        monkeypatch.setenv("DATABASE_URL", empty_url)
        get_settings.cache_clear()
        cfg_empty = Config(str(api_dir / "alembic.ini"))
        cfg_empty.set_main_option("script_location", str(api_dir / "alembic"))
        cfg_empty.set_main_option("sqlalchemy.url", empty_url)
        _seed_pre_0024_schema(empty_url)
        command.stamp(cfg_empty, "0023_llm_usage_events")
        command.upgrade(cfg_empty, "head")
        eng_empty = create_engine(empty_url)
        with eng_empty.connect() as conn:
            assert conn.execute(text("SELECT COUNT(*) FROM organizations")).scalar_one() == 0
        eng_empty.dispose()
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 3. Config BISECT_DOMAIN derivation, org defaults, & DB-backed GitHub App
# ---------------------------------------------------------------------------


def test_config_public_domain_derivation_and_db_backed_github_app(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    s_derived = Settings(_env_file=None, BISECT_DOMAIN="bisect.example.com")
    assert s_derived.public_url == "https://bisect.example.com"
    assert s_derived.cors_origin_list == ["https://bisect.example.com"]

    s_explicit = Settings(
        _env_file=None,
        BISECT_DOMAIN="bisect.example.com",
        BISECT_PUBLIC_URL="https://custom.example.com",
        CORS_ORIGINS="https://custom.example.com,https://admin.example.com",
    )
    assert s_explicit.public_url == "https://custom.example.com"
    assert s_explicit.cors_origin_list == ["https://custom.example.com", "https://admin.example.com"]

    # Existing Roe AI single-org env auto-marks setup_complete=True.
    enc_key = generate_encryption_key()
    prod_settings = Settings(
        _env_file=None,
        GITHUB_ORG="roe-ai",
        GITHUB_TOKEN="ghp_test",
        BISECT_ENABLE_AGY=True,
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    _, factory = _make_app_and_factory(prod_settings)
    with factory() as db:
        default_org = get_or_create_default_org(db, prod_settings)
        assert default_org.github_login == "roe-ai"
        assert default_org.setup_complete is True

    # DB-backed platform_github_app works when env GITHUB_APP_ID is unset.
    pem = _generate_rsa_pem()
    byovm_settings = Settings(_env_file=None, BISECT_ENCRYPTION_KEYS=enc_key)
    _, byovm_factory = _make_app_and_factory(byovm_settings)
    with byovm_factory() as db:
        save_platform_github_app(
            db,
            byovm_settings,
            {
                "id": 424242,
                "slug": "bisect-self-hosted",
                "client_id": "Iv1.dbclient123",
                "client_secret": "db-client-secret-xyz",
                "pem": pem,
                "webhook_secret": "db-webhook-secret-xyz",
                "html_url": "https://github.com/apps/bisect-self-hosted",
            },
        )
        db.commit()
        row = db.get(PlatformGitHubApp, 1)
        assert row is not None
        assert "db-client-secret-xyz" not in row.client_secret_ciphertext
        assert "BEGIN RSA PRIVATE KEY" not in row.pem_ciphertext
        assert "db-webhook-secret-xyz" not in row.webhook_secret_ciphertext

        assert github_app_mod.has_configured_github_app(byovm_settings, db=db) is True
        assert github_app_mod.resolve_github_app_slug(byovm_settings, db=db) == "bisect-self-hosted"
        assert (
            github_app_mod.resolve_github_app_install_url(byovm_settings, db=db)
            == "https://github.com/apps/bisect-self-hosted/installations/new"
        )
        assert github_app_mod.resolve_effective_webhook_secret(byovm_settings, db=db) == "db-webhook-secret-xyz"
        assert github_app_mod.resolve_effective_oauth_credentials(byovm_settings, db=db) == (
            "Iv1.dbclient123",
            "db-client-secret-xyz",
        )

        # Mint installation token for specific org installation_id using DB-backed PEM.
        auth = github_app_mod.get_github_app_auth(byovm_settings, db=db)
        seen_urls: list[str] = []

        def _handler(req: httpx.Request) -> httpx.Response:
            seen_urls.append(str(req.url))
            if req.url.path == "/app/installations/9988/access_tokens":
                return httpx.Response(201, json={"token": "ghs_org9988_tok", "expires_at": "2099-01-01T00:00:00Z"})
            if req.url.path == "/app":
                return httpx.Response(200, json={"slug": "bisect-self-hosted"})
            raise AssertionError(f"Unexpected GitHub call: {req.url}")

        with httpx.Client(transport=httpx.MockTransport(_handler)) as mock_http:
            tok = auth.get_installation_token(installation_id=9988, client=mock_http)
            assert tok == "ghs_org9988_tok"
        assert any("/app/installations/9988/access_tokens" in u for u in seen_urls)

        # Env GITHUB_APP_ID + PEM ALWAYS overrides DB credentials (GitOps precedence).
        pem_file = tmp_path / "env.pem"
        pem_file.write_text(pem, encoding="utf-8")
        gitops_settings = Settings(
            _env_file=None,
            GITHUB_APP_ID="777777",
            GITHUB_APP_PRIVATE_KEY_PATH=pem_file,
            GITHUB_WEBHOOK_SECRET="env-webhook-secret",
            BISECT_ENCRYPTION_KEYS=enc_key,
        )
        assert github_app_mod.get_github_app_auth(gitops_settings, db=db).app_id == "777777"
        assert github_app_mod.resolve_effective_webhook_secret(gitops_settings, db=db) == "env-webhook-secret"


# ---------------------------------------------------------------------------
# 4. installation* webhooks & X-GitHub-Delivery deduplication
# ---------------------------------------------------------------------------


def test_installation_webhooks_and_delivery_deduplication() -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        GITHUB_WEBHOOK_SECRET="whsec-saas-test",
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    client, factory = _make_app_and_factory(settings)

    install_payload = {
        "action": "created",
        "installation": {
            "id": 5001,
            "account": {"id": 9001, "login": "acme-cloud", "type": "Organization"},
        },
        "repositories": [
            {"id": 101, "name": "web", "full_name": "acme-cloud/web", "private": True},
            {"id": 102, "name": "api", "full_name": "acme-cloud/api", "private": True},
        ],
        "sender": {"id": 7001, "login": "alice", "type": "User"},
    }
    raw = json.dumps(install_payload).encode("utf-8")
    headers = {
        "X-GitHub-Event": "installation",
        "X-GitHub-Delivery": "delivery-uuid-001",
        "X-Hub-Signature-256": _sign_webhook(raw, "whsec-saas-test"),
    }
    res1 = client.post("/webhooks/github", content=raw, headers=headers)
    assert res1.status_code == 200
    body1 = res1.json()
    assert body1["status"] == "ok"
    assert body1["org"] == "acme-cloud"
    assert body1["repos_synced"] == 2

    # Replay with exact same X-GitHub-Delivery UUID returns idempotent duplicate_delivery!
    res_dup = client.post("/webhooks/github", content=raw, headers=headers)
    assert res_dup.status_code == 200
    assert res_dup.json()["ignored"] == "duplicate_delivery"

    with factory() as db:
        org = db.scalar(select(Organization).where(Organization.github_login == "acme-cloud"))
        assert org is not None
        assert org.installation_id == 5001
        assert org.installation_status == "active"
        assert org.plan_tier == "free"
        assert org.billing_status == "active"
        assert org.trial_ends_at is None
        repos = db.scalars(select(Repo).where(Repo.org_id == org.id).order_by(Repo.full_name)).all()
        assert [r.full_name for r in repos] == ["acme-cloud/api", "acme-cloud/web"]
        assert db.get(WebhookDelivery, "delivery-uuid-001") is not None

        # installation_repositories added & removed.
        add_res = handle_github_webhook(
            db,
            settings,
            "installation_repositories",
            {
                "action": "added",
                "installation": {"id": 5001, "account": {"id": 9001, "login": "acme-cloud"}},
                "repositories_added": [
                    {"id": 103, "name": "worker", "full_name": "acme-cloud/worker", "private": True}
                ],
                "repositories_removed": [],
            },
            delivery_id="delivery-uuid-002",
        )
        assert add_res["added"] == 1
        rem_res = handle_github_webhook(
            db,
            settings,
            "installation_repositories",
            {
                "action": "removed",
                "installation": {"id": 5001, "account": {"id": 9001, "login": "acme-cloud"}},
                "repositories_added": [],
                "repositories_removed": [{"id": 101, "full_name": "acme-cloud/web"}],
            },
            delivery_id="delivery-uuid-003",
        )
        assert rem_res["removed"] == 1
        web_repo = db.scalar(select(Repo).where(Repo.full_name == "acme-cloud/web"))
        assert web_repo is not None and web_repo.reviews_enabled is False and web_repo.kb_enabled is False

        # Suspend -> subsequent PR webhook ignored as installation_suspended.
        susp = handle_github_webhook(
            db,
            settings,
            "installation",
            {
                "action": "suspend",
                "installation": {
                    "id": 5001,
                    "account": {"id": 9001, "login": "acme-cloud", "type": "Organization"},
                },
            },
            delivery_id="delivery-uuid-004",
        )
        assert susp["installation_status"] == "suspended"
        ignored_pr = handle_github_webhook(
            db,
            settings,
            "pull_request",
            {
                "action": "opened",
                "installation": {"id": 5001},
                "repository": {
                    "id": 102,
                    "name": "api",
                    "full_name": "acme-cloud/api",
                    "owner": {"id": 9001, "login": "acme-cloud"},
                },
                "pull_request": {"number": 1, "title": "Test", "state": "open"},
            },
            delivery_id="delivery-uuid-005",
        )
        assert ignored_pr["status"] == "ignored"
        assert ignored_pr["reason"] == "installation_suspended"

        # Unsuspend -> active; deleted -> uninstalled and installation_id cleared.
        unsusp = handle_github_webhook(
            db,
            settings,
            "installation",
            {
                "action": "unsuspend",
                "installation": {
                    "id": 5001,
                    "account": {"id": 9001, "login": "acme-cloud", "type": "Organization"},
                },
            },
            delivery_id="delivery-uuid-006",
        )
        assert unsusp["installation_status"] == "active"

        deleted = handle_github_webhook(
            db,
            settings,
            "installation",
            {
                "action": "deleted",
                "installation": {
                    "id": 5001,
                    "account": {"id": 9001, "login": "acme-cloud", "type": "Organization"},
                },
            },
            delivery_id="delivery-uuid-007",
        )
        assert deleted["installation_status"] == "uninstalled"
        db.refresh(org)
        assert org.installation_id is None


# ---------------------------------------------------------------------------
# 5. BYOVM /setup wizard endpoints + BISECT_SETUP_TOKEN gate
# ---------------------------------------------------------------------------


def test_setup_wizard_manifest_provider_complete_and_setup_token_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    setup_tok = "setup-token-one-time-secret-999"
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        BISECT_ENCRYPTION_KEYS=enc_key,
        BISECT_SETUP_TOKEN=setup_tok,
        BISECT_DOMAIN="bisect.myvm.dev",
    )
    client, factory = _make_app_and_factory(settings)
    tok_hdr = {"X-Bisect-Setup-Token": setup_tok}

    # Initial status reports setup_complete=False and requires_setup_token=True without token.
    st_unauth = client.get("/api/setup/status").json()
    assert st_unauth["setup_complete"] is False
    assert st_unauth["has_github_app"] is False
    assert st_unauth["requires_setup_token"] is True

    st_auth = client.get("/api/setup/status", headers=tok_hdr).json()
    assert st_auth["requires_setup_token"] is False

    # Missing or invalid setup token is rejected on setup mutations.
    assert client.post("/api/setup/github-manifest/payload", json={}).status_code == 401
    assert (
        client.post(
            "/api/setup/github-manifest/payload",
            json={},
            headers={"X-Bisect-Setup-Token": "wrong"},
        ).status_code
        == 401
    )

    # Rejects invalid public_url schemes.
    bad_url = client.post(
        "/api/setup/github-manifest/payload",
        json={"public_url": "javascript:alert(1)"},
        headers=tok_hdr,
    )
    assert bad_url.status_code == 422

    # Valid manifest payload enforces request_oauth_on_install=False and members=read.
    mp = client.post(
        "/api/setup/github-manifest/payload",
        json={"org_slug": "my-org", "account_type": "Organization"},
        headers=tok_hdr,
    )
    assert mp.status_code == 200
    mp_body = mp.json()
    assert mp_body["action_url"].startswith("https://github.com/organizations/my-org/settings/apps/new?state=")
    manifest = json.loads(mp_body["manifest_json"])
    assert manifest["request_oauth_on_install"] is False
    assert manifest["default_permissions"]["members"] == "read"
    assert manifest["default_permissions"]["pull_requests"] == "write"
    assert manifest["hook_attributes"]["url"] == "https://bisect.myvm.dev/webhooks/github"
    assert manifest["callback_urls"] == ["https://bisect.myvm.dev/api/auth/callback"]
    assert manifest["setup_url"] == "https://bisect.myvm.dev/api/setup/github-install/callback"
    state_nonce = mp_body["action_url"].split("state=", 1)[1]

    # Callback rejects tampered CSRF state with a redirect back to /setup?error=...
    bad_cb = client.get(
        "/api/setup/github-manifest/callback",
        params={"code": "tmp_code", "state": "wrong_state"},
        follow_redirects=False,
    )
    assert bad_cb.status_code == 302
    assert bad_cb.headers["location"] == "/setup?error=invalid_state"

    # Callback exchanges manifest code, stores encrypted platform_github_app, and redirects to /setup?step=install.
    pem = _generate_rsa_pem()
    monkeypatch.setattr(
        app_mod,
        "exchange_manifest_code",
        lambda code: {
            "id": 888111,
            "slug": "bisect-my-org",
            "client_id": "Iv1.myorg123",
            "client_secret": "manifest-client-secret",
            "pem": pem,
            "webhook_secret": "manifest-webhook-secret",
            "html_url": "https://github.com/apps/bisect-my-org",
        },
    )
    ok_cb = client.get(
        "/api/setup/github-manifest/callback",
        params={"code": "gh_manifest_code", "state": state_nonce},
        follow_redirects=False,
    )
    assert ok_cb.status_code == 302
    assert ok_cb.headers["location"] == "/setup?step=install"

    st_after_app = client.get("/api/setup/status", headers=tok_hdr).json()
    assert st_after_app["has_github_app"] is True
    assert st_after_app["github_app_slug"] == "bisect-my-org"
    assert st_after_app["github_app_install_url"] == "https://github.com/apps/bisect-my-org/installations/new"

    # Configure encrypted BYOK provider key via /api/setup/provider.
    prov_res = client.put(
        "/api/setup/provider",
        json={
            "provider": "anthropic",
            "api_key": "sk-ant-api03-very-secret-test-key-9876",
            "review_model": "claude-sonnet-4-6",
            "fast_model": "claude-haiku-4-5",
            "monthly_budget_usd": 250.0,
        },
        headers=tok_hdr,
    )
    assert prov_res.status_code == 200
    prov_body = prov_res.json()
    assert prov_body["ok"] is True
    assert prov_body["configured_providers"]["anthropic"] is True
    assert prov_body["masked_preview"] == "sk-a...9876"

    with factory() as db:
        secret_row = db.scalar(select(OrgSecret).where(OrgSecret.secret_kind == "anthropic_api_key"))
        assert secret_row is not None
        assert "very-secret-test-key" not in secret_row.ciphertext
        assert (
            get_org_secret(db, settings, org_id=secret_row.org_id, secret_kind="anthropic_api_key")
            == "sk-ant-api03-very-secret-test-key-9876"
        )

    # Complete setup wizard -> setup_complete=True, and setup token is permanently revoked!
    done = client.post("/api/setup/complete", json={}, headers=tok_hdr)
    assert done.status_code == 200
    assert done.json()["setup_complete"] is True

    me_after = client.get("/api/auth/me").json()
    assert me_after["setup_complete"] is True
    assert client.post("/api/setup/complete", json={}, headers=tok_hdr).status_code == 401


def test_setup_provider_refuses_plaintext_when_encryption_key_missing() -> None:
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_REQUIRE_AUTH=False,
        BISECT_ENCRYPTION_KEYS="",
    )
    client, _ = _make_app_and_factory(settings)
    resp = client.put(
        "/api/setup/provider",
        json={"provider": "gemini", "api_key": "AIzaSyRefusePlaintextKey123456"},
    )
    assert resp.status_code == 503
    assert "BISECT_ENCRYPTION_KEYS" in resp.json()["detail"]


# ---------------------------------------------------------------------------
# 6. Per-Org BYOK Provider Keys, Org Switcher, & Cross-Org Isolation (REST + MCP)
# ---------------------------------------------------------------------------


def test_byok_provider_keys_and_cross_org_isolation_rest_and_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.saasapp",
        GITHUB_OAUTH_CLIENT_SECRET="saas-secret",
        BISECT_ENCRYPTION_KEYS=enc_key,
        BISECT_KB_DIR=tmp_path / "kb",
    )
    client, factory = _make_app_and_factory(settings)

    with factory() as db:
        org_a = Organization(
            github_account_id=1001,
            github_login="org-a",
            account_type="Organization",
            installation_id=2001,
            installation_status="active",
            plan_tier="team",
            billing_status="active",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=1002,
            github_login="org-b",
            account_type="Organization",
            installation_id=2002,
            installation_status="active",
            plan_tier="team",
            billing_status="active",
            setup_complete=True,
        )
        alice = GitHubUser(github_id=10, login="alice", is_org_member=True, org_role="admin")
        bob = GitHubUser(github_id=20, login="bob", is_org_member=True, org_role="admin")
        db.add_all([org_a, org_b, alice, bob])
        db.flush()

        # Alice is admin of org-a only; Bob is admin of org-b and member of org-a.
        db.add_all(
            [
                OrgMembership(org_id=org_a.id, user_id=alice.id, role="admin"),
                OrgMembership(org_id=org_b.id, user_id=bob.id, role="admin"),
                OrgMembership(org_id=org_a.id, user_id=bob.id, role="member"),
            ]
        )

        # Both orgs have a repo with the same short name `shared-app`!
        repo_a = Repo(org_id=org_a.id, full_name="org-a/shared-app", name="shared-app", reviews_enabled=True)
        repo_b = Repo(org_id=org_b.id, full_name="org-b/shared-app", name="shared-app", reviews_enabled=True)
        db.add_all([repo_a, repo_b])
        db.flush()

        rule_a = Rule(org_id=org_a.id, repo_id=repo_a.id, scope="repository", title="Rule A", body="Org A secret rule.")
        rule_b = Rule(org_id=org_b.id, repo_id=repo_b.id, scope="repository", title="Rule B", body="Org B secret rule.")
        db.add_all([rule_a, rule_b])

        snap_a = KbSnapshot(repo_id=repo_a.id, version_id="va1", commit_sha="a" * 40, is_current=True)
        snap_b = KbSnapshot(repo_id=repo_b.id, version_id="vb1", commit_sha="b" * 40, is_current=True)
        db.add_all([snap_a, snap_b])
        db.flush()
        db.add_all(
            [
                KbDoc(snapshot_id=snap_a.id, repo_id=repo_a.id, section="overview", path="index.md", title="Org A KB", content="# Org A Secret Architecture", character_count=27),
                KbDoc(snapshot_id=snap_b.id, repo_id=repo_b.id, section="overview", path="index.md", title="Org B KB", content="# Org B Secret Architecture", character_count=27),
            ]
        )

        now = datetime.now(UTC)
        pr_a = PullRequest(repo_id=repo_a.id, number=1, title="PR A", state="OPEN", author_login="alice", created_at_github=now, updated_at_github=now)
        pr_b = PullRequest(repo_id=repo_b.id, number=1, title="PR B", state="OPEN", author_login="bob", created_at_github=now, updated_at_github=now)
        db.add_all([pr_a, pr_b])
        db.flush()
        run_a = BotReviewRun(repo_id=repo_a.id, pull_request_id=pr_a.id, pr_number=1, pr_author_login="alice", status="completed", confidence_score=5)
        run_b = BotReviewRun(repo_id=repo_b.id, pull_request_id=pr_b.id, pr_number=1, pr_author_login="bob", status="completed", confidence_score=4)
        db.add_all([run_a, run_b])
        db.commit()

        org_a_id, org_b_id = org_a.id, org_b.id
        repo_a_id, repo_b_id = repo_a.id, repo_b.id
        rule_b_id = rule_b.id
        run_b_id = run_b.id

    alice_hdr = _session_cookie_hdr("alice", role="admin", org="org-a", active_org_id=org_a_id, github_user_id=10)
    bob_hdr_b = _session_cookie_hdr("bob", role="admin", org="org-b", active_org_id=org_b_id, github_user_id=20)

    # 1. Per-org BYOK provider key PUT / GET reviewer / POST test / DELETE.
    put_a = client.put(
        "/api/settings/provider-key",
        json={"provider": "openai", "api_key": "sk-proj-orgA-key-material-1111"},
        headers=alice_hdr,
    )
    assert put_a.status_code == 200
    assert put_a.json() == {"provider": "openai", "configured": True, "masked_preview": "sk-p...1111"}

    # Bob (only a member in org-a) cannot edit org-a's provider keys even with X-Bisect-Org!
    bob_as_a = {**bob_hdr_b, "X-Bisect-Org": str(org_a_id)}
    assert (
        client.put(
            "/api/settings/provider-key",
            json={"provider": "openai", "api_key": "sk-proj-bad-attempt-0000"},
            headers=bob_as_a,
        ).status_code
        == 403
    )

    # Alice sees her OpenAI key preview; Bob in Org B sees configured=False and preview=None!
    rev_a = client.get("/api/settings/reviewer", headers=alice_hdr).json()
    assert rev_a["configured_providers"]["openai"] is True
    assert rev_a["provider_key_previews"]["openai"] == "sk-p...1111"

    rev_b = client.get("/api/settings/reviewer", headers=bob_hdr_b).json()
    assert rev_b["configured_providers"]["openai"] is False
    assert rev_b["provider_key_previews"]["openai"] is None

    # Test key endpoint (mocked probe + format rejection + no cross-org key leak).
    monkeypatch.setattr(
        app_mod,
        "test_provider_api_key",
        lambda prov, key, **_kw: (key.startswith("sk-"), f"verified:{prov}:{len(key)}"),
    )
    test_a = client.post("/api/settings/provider-key/test", json={"provider": "openai"}, headers=alice_hdr)
    assert test_a.status_code == 200 and test_a.json()["ok"] is True

    test_b_missing = client.post("/api/settings/provider-key/test", json={"provider": "openai"}, headers=bob_hdr_b)
    assert test_b_missing.status_code == 200 and test_b_missing.json()["ok"] is False

    del_a = client.delete("/api/settings/provider-key/openai", headers=alice_hdr)
    assert del_a.status_code == 200 and del_a.json() == {"provider": "openai", "configured": False}
    assert client.get("/api/settings/reviewer", headers=alice_hdr).json()["provider_key_previews"]["openai"] is None

    # 2. Cross-org header authorization & REST isolation!
    assert client.get("/api/settings/repos", headers={**alice_hdr, "X-Bisect-Org": str(org_b_id)}).status_code == 403

    repos_a = client.get("/api/settings/repos", headers=alice_hdr).json()["items"]
    assert [r["full_name"] for r in repos_a] == ["org-a/shared-app"]
    repos_b = client.get("/api/settings/repos", headers=bob_hdr_b).json()["items"]
    assert [r["full_name"] for r in repos_b] == ["org-b/shared-app"]

    # Org A admin cannot mutate Org B's repo or rule, nor read Org B's review run or KB!
    assert client.patch(f"/api/settings/repos/{repo_b_id}", json={"reviews_enabled": False}, headers=alice_hdr).status_code == 404
    assert [r["title"] for r in client.get("/api/rules", headers=alice_hdr).json()["items"]] == ["Rule A"]
    assert client.patch(f"/api/rules/{rule_b_id}", json={"enabled": False}, headers=alice_hdr).status_code == 404
    assert client.delete(f"/api/rules/{rule_b_id}", headers=alice_hdr).status_code == 404
    assert client.get(f"/api/pulls/{run_b_id}", headers=alice_hdr).status_code == 404
    assert [p["repository"] for p in client.get("/api/pulls", headers=alice_hdr).json()["items"]] == ["org-a/shared-app"]

    # KB isolation (same short repo name `shared-app` resolves strictly to caller's org!).
    kb_a = client.get("/api/kb/shared-app/doc", params={"path": "index.md"}, headers=alice_hdr)
    assert kb_a.status_code == 200 and "Org A Secret" in kb_a.json()["content"]
    kb_b = client.get("/api/kb/shared-app/doc", params={"path": "index.md"}, headers=bob_hdr_b)
    assert kb_b.status_code == 200 and "Org B Secret" in kb_b.json()["content"]
    assert client.get("/api/kb/org-b/shared-app/doc", headers=alice_hdr).status_code == 404

    # Analytics isolation (even across repeated calls using server-side analytics cache!).
    flt_a = client.get("/api/analytics/filters", headers=alice_hdr).json()
    flt_b = client.get("/api/analytics/filters", headers=bob_hdr_b).json()
    assert [r["full_name"] for r in flt_a["repositories"]] == ["org-a/shared-app"]
    assert [r["full_name"] for r in flt_b["repositories"]] == ["org-b/shared-app"]

    # 3. Active org switching via POST /api/auth/active-org.
    assert client.post("/api/auth/active-org", json={"org_id": org_b_id}, headers=alice_hdr).status_code == 403
    sw_bob = client.post("/api/auth/active-org", json={"org_id": org_a_id}, headers=bob_hdr_b)
    assert sw_bob.status_code == 200
    sw_body = sw_bob.json()
    assert sw_body["active_org"]["github_login"] == "org-a"
    assert sw_body["is_admin"] is False
    assert len(sw_body["orgs"]) == 2

    # 4. MCP HTTP transport with X-Bisect-Org + owner/name namespaceId + short-name lookup within org!
    def _mcp_call(hdrs: dict[str, str], tool: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        r = client.post(
            "/api/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args or {}}},
            headers=hdrs,
        )
        assert r.status_code == 200, r.text
        res = r.json()["result"]
        assert not res.get("isError"), res
        return json.loads(res["content"][0]["text"])

    kbs_a = _mcp_call(alice_hdr, "list_knowledge_bases")["repositories"]
    assert [k["namespaceId"] for k in kbs_a] == ["org-a/shared-app"]
    # Short-name lookup still works strictly within the active org!
    doc_a = _mcp_call(alice_hdr, "get_knowledge_base_document", {"namespaceId": "shared-app", "path": "index.md"})
    assert doc_a["document"]["namespaceId"] == "org-a/shared-app"
    assert "Org A Secret" in doc_a["document"]["content"]

    # Bob switching to org-a via X-Bisect-Org header on MCP gets org-a's rules/repos/KB!
    mcp_repos_bob_a = _mcp_call(bob_as_a, "list_repositories")["repositories"]
    assert [r["full_name"] for r in mcp_repos_bob_a] == ["org-a/shared-app"]
    mcp_rules_bob_b = _mcp_call(bob_hdr_b, "list_custom_rules")["rules"]
    assert [r["title"] for r in mcp_rules_bob_b] == ["Rule B"]

    # Sanity check: Alice cannot pass X-Bisect-Org for org-b on MCP either.
    assert (
        client.post(
            "/api/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_repositories", "arguments": {}}},
            headers={**alice_hdr, "X-Bisect-Org": str(org_b_id)},
        ).status_code
        == 403
    )
    assert repo_a_id != repo_b_id


# ---------------------------------------------------------------------------
# 7. Personal `User` account auth branch (NEVER calls `/orgs/{user}/...`)
# ---------------------------------------------------------------------------


def test_personal_user_account_auth_never_calls_orgs_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.personal",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    client, factory = _make_app_and_factory(settings)

    with factory() as db:
        personal_org = Organization(
            github_account_id=55501,
            github_login="solo-dev",
            account_type="User",
            installation_id=77701,
            installation_status="active",
            plan_tier="team",
            billing_status="trialing",
            setup_complete=True,
        )
        db.add(personal_org)
        db.commit()
        personal_org_id = personal_org.id

        # Mock HTTP transport that FAILS IMMEDIATELY if `/orgs/` or `/memberships/orgs/` is ever hit!
        called_paths: list[str] = []

        def _strict_no_orgs_handler(req: httpx.Request) -> httpx.Response:
            called_paths.append(req.url.path)
            if "/orgs/" in req.url.path:
                raise AssertionError(f"Personal User auth must NEVER call {req.url.path} (404s on GitHub)!")
            if req.url.path == "/user":
                return httpx.Response(200, json={"id": 55501, "login": "solo-dev", "name": "Solo Dev"})
            if req.url.path == "/user/installations":
                return httpx.Response(
                    200,
                    json={
                        "installations": [
                            {
                                "id": 77701,
                                "account": {"id": 55501, "login": "solo-dev", "type": "User"},
                            }
                        ]
                    },
                )
            raise AssertionError(f"Unexpected path: {req.url.path}")

        with httpx.Client(transport=httpx.MockTransport(_strict_no_orgs_handler)) as mock_http:
            user_dict, accessible = fetch_verified_multi_org_user(
                "ghu_personal_tok", db, settings, client=mock_http
            )
            db.commit()

        assert user_dict["login"] == "solo-dev"
        assert user_dict["role"] == "admin"
        assert user_dict["is_admin"] is True
        assert user_dict["account_type"] == "User"
        assert user_dict["active_org_id"] == personal_org_id
        assert len(accessible) == 1 and accessible[0][1] == "admin"
        assert all("/orgs/" not in p for p in called_paths)

        # resolve_effective_org_user ALSO grants admin to owner and rejects non-owner without calling /orgs/.
        monkeypatch.setattr(
            auth_mod,
            "check_org_membership_role",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("must not call /orgs/")),
        )
        eff_owner = resolve_effective_org_user(
            settings,
            {
                "login": "solo-dev",
                "github_user_id": 55501,
                "role": "member",
                "org": "solo-dev",
                "active_org_id": personal_org_id,
                "account_type": "User",
            },
            use_cache=False,
            db=db,
        )
        assert eff_owner is not None and eff_owner["role"] == "admin" and eff_owner["is_admin"] is True

        eff_intruder = resolve_effective_org_user(
            settings,
            {
                "login": "someone-else",
                "github_user_id": 99999,
                "role": "admin",
                "org": "solo-dev",
                "active_org_id": personal_org_id,
                "account_type": "User",
            },
            use_cache=False,
            db=db,
        )
        assert eff_intruder is None

    # End-to-end /api/auth/me with personal User session cookie succeeds as admin!
    solo_hdr = _session_cookie_hdr(
        "solo-dev",
        role="admin",
        org="solo-dev",
        active_org_id=personal_org_id,
        github_user_id=55501,
        account_type="User",
    )
    me = client.get("/api/auth/me", headers=solo_hdr).json()
    assert me["authenticated"] is True
    assert me["is_admin"] is True
    assert me["can_edit_settings"] is True
    assert me["active_org"]["account_type"] == "User"
    assert me["active_org"]["github_login"] == "solo-dev"

    # Also verify fetch_verified_org_user(..., account_type="User") skips /user/memberships/orgs/.
    orig_client = httpx.Client

    class _NoOrgsClient(orig_client):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            kwargs["transport"] = httpx.MockTransport(
                lambda req: (
                    httpx.Response(200, json={"id": 55501, "login": "solo-dev"})
                    if req.url.path == "/user"
                    else (_ for _ in ()).throw(AssertionError(f"must not call {req.url.path}"))
                )
            )
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(auth_mod.httpx, "Client", _NoOrgsClient)
    direct = fetch_verified_org_user(
        "ghu_tok", "solo-dev", account_type="User", github_account_id=55501
    )
    assert direct is not None and direct["role"] == "admin" and direct["account_type"] == "User"
    assert (
        fetch_verified_org_user(
            "ghu_tok", "other-user", account_type="User", github_account_id=99999
        )
        is None
    )


def test_single_github_app_oauth_and_db_webhook_secret_end_to_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        BISECT_ENCRYPTION_KEYS=enc_key,
        BISECT_DOMAIN="bisect.demo.dev",
    )
    client, factory = _make_app_and_factory(settings)
    pem = _generate_rsa_pem()

    with factory() as db:
        save_platform_github_app(
            db,
            settings,
            {
                "id": 31337,
                "slug": "bisect-demo-app",
                "client_id": "Iv1.demoappclient",
                "client_secret": "demo-app-client-secret",
                "pem": pem,
                "webhook_secret": "demo-db-webhook-secret",
                "html_url": "https://github.com/apps/bisect-demo-app",
            },
        )
        db.commit()

    # 1. Webhook signed with DB-backed platform_github_app webhook secret succeeds even with GITHUB_WEBHOOK_SECRET unset.
    install_body = json.dumps(
        {
            "action": "created",
            "installation": {
                "id": 6060,
                "account": {"id": 9090, "login": "demo-org", "type": "Organization"},
            },
            "repositories": [
                {"id": 501, "name": "core", "full_name": "demo-org/core", "private": True}
            ],
        }
    ).encode("utf-8")
    bad_wh = client.post(
        "/webhooks/github",
        content=install_body,
        headers={
            "X-GitHub-Event": "installation",
            "X-GitHub-Delivery": "deliv-db-bad",
            "X-Hub-Signature-256": _sign_webhook(install_body, "wrong-secret"),
        },
    )
    assert bad_wh.status_code == 401

    ok_wh = client.post(
        "/webhooks/github",
        content=install_body,
        headers={
            "X-GitHub-Event": "installation",
            "X-GitHub-Delivery": "deliv-db-001",
            "X-Hub-Signature-256": _sign_webhook(install_body, "demo-db-webhook-secret"),
        },
    )
    assert ok_wh.status_code == 200 and ok_wh.json()["org"] == "demo-org"

    # 2. Single GitHub App OAuth /api/auth/login uses DB client_id (`Iv1.*`) and omits legacy OAuth `scope=`.
    login_resp = client.get("/api/auth/login", params={"next": "/pulls"}, follow_redirects=False)
    assert login_resp.status_code == 302
    loc = login_resp.headers["location"]
    assert "client_id=Iv1.demoappclient" in loc
    assert "scope=" not in loc
    state_val = loc.split("state=", 1)[1].split("&", 1)[0]

    # 3. /api/auth/callback exchanges code using DB client_secret and issues session cookie!
    seen_exchange: dict[str, str] = {}

    def _fake_exchange(*, client_id: str, client_secret: str, code: str, redirect_uri: str) -> str:
        seen_exchange.update(
            {"client_id": client_id, "client_secret": client_secret, "code": code, "redirect_uri": redirect_uri}
        )
        return "ghu_demo_access_token"

    monkeypatch.setattr(auth_mod, "exchange_oauth_code", _fake_exchange)
    monkeypatch.setattr(
        auth_mod,
        "fetch_verified_org_user",
        lambda token, org, **_kw: {
            "login": "demo-admin",
            "github_user_id": 42,
            "name": "Demo Admin",
            "avatar_url": None,
            "role": "admin",
            "is_admin": True,
            "admin_reason": "org_owner",
            "org": org,
            "account_type": "Organization",
        },
    )
    cb = client.get(
        "/api/auth/callback",
        params={"code": "gh_code_1", "state": state_val},
        follow_redirects=False,
    )
    assert cb.status_code == 302
    assert cb.headers["location"] == "/pulls"
    assert seen_exchange["client_id"] == "Iv1.demoappclient"
    assert seen_exchange["client_secret"] == "demo-app-client-secret"
    assert SESSION_COOKIE in (cb.headers.get("set-cookie") or "")


def test_provider_api_key_format_and_live_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    ok_short, msg_short = app_mod.test_provider_api_key("gemini", "tiny")
    assert ok_short is False and "malformed" in msg_short.lower()

    ok_ant, msg_ant = app_mod.test_provider_api_key("anthropic", "wrong-prefix-1234567890")
    assert ok_ant is False and "sk-ant-" in msg_ant

    ok_oai, msg_oai = app_mod.test_provider_api_key("openai", "not-sk-prefix-1234567890")
    assert ok_oai is False and "sk-" in msg_oai

    orig_client = httpx.Client

    class _MockProbeClient(orig_client):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            def _handle(req: httpx.Request) -> httpx.Response:
                if req.headers.get("x-goog-api-key") == "AIzaSyValidKey1234567890":
                    return httpx.Response(200, json={"models": []})
                if req.headers.get("x-api-key") == "sk-ant-bad-key-1234567890":
                    return httpx.Response(401, json={"error": "invalid"})
                return httpx.Response(500, json={})

            kwargs["transport"] = httpx.MockTransport(_handle)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(app_mod.httpx, "Client", _MockProbeClient)
    ok_gem, detail_gem = app_mod.test_provider_api_key("gemini", "AIzaSyValidKey1234567890")
    assert ok_gem is True and "AIzaSyValidKey" not in detail_gem

    ok_bad, detail_bad = app_mod.test_provider_api_key("anthropic", "sk-ant-bad-key-1234567890")
    assert ok_bad is False and "401" in detail_bad and "sk-ant-bad-key" not in detail_bad

