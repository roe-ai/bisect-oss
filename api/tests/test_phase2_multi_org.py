"""Regression tests for PR #65 verified multi-org findings.

Covers:
1. [P0] Global settings route cross-tenant isolation & multi-org guards.
2. [P1] Org-scoped KB refresh disk paths preventing cross-org slug collisions.
3. [P1] OAuth multi-org login revoking and deleting stale OrgMembership rows.
4. [P0] MCP rule mutations cross-org privilege escalation guard.
5. [P0] `/api/evals/*` multi-org scoping and 403 guard when active org is missing.
6. [P1] SSE `/api/pulls/stream` live auth re-check DB revocation with empty `admin_team_set`.
7. [P2] Per-org `RepoCluster` name uniqueness (+ NULL-org partial unique index & Alembic 0024).
8. [P2] `/api/analytics/usage` (+ sibling endpoints) per-org budgets, spend isolation, and models.
"""
from __future__ import annotations

import json
import time
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from alembic import command as alembic_command
from roe_bisect import github_app as github_app_mod
from roe_bisect import scheduler as sched_mod
from roe_bisect.backend_settings import save_model_overrides
from roe_bisect.config import Settings, get_settings
from roe_bisect.db import get_db
from roe_bisect.incidents_service import INCIDENT_SETTINGS_KEY, save_incident_settings
from roe_bisect.kb.pipeline import KbBuildResult
from roe_bisect.linear_integration import LINEAR_SETTINGS_KEY, save_linear_settings
from roe_bisect.models import (
    AppSetting,
    Base,
    BotFinding,
    BotReviewRun,
    EvalCase,
    EvalRun,
    EvalVote,
    GitHubUser,
    KbDoc,
    KbRefreshJob,
    KbSnapshot,
    Organization,
    OrgMembership,
    PullRequest,
    Repo,
    RepoCluster,
    Rule,
)
from roe_bisect.notification_settings import NOTIFICATION_SETTINGS_KEY, save_notification_settings
from roe_bisect.org_service import list_user_orgs
from roe_bisect.repo_settings import (
    PAUSED_AUTHORS_KEY,
    REPO_DEFAULTS_KEY,
    save_paused_authors,
    save_repo_defaults,
)
from roe_bisect.rules_service import RULE_CREATION_POLICY_KEY, save_github_rule_creation_policy
from roe_bisect.secrets_crypto import generate_encryption_key
from roe_bisect.server import app as app_mod
from roe_bisect.server import auth as auth_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import (
    SESSION_COOKIE,
    clear_org_role_cache,
    create_persisted_mcp_token,
    fetch_verified_multi_org_user,
    sign_payload,
)
from roe_bisect.server.webhooks import KB_DIRTY_REPOS_KEY

SESSION_SECRET = "pr65-regression-test-session-secret-32b!!"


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


def _cookie_headers(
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


def _seed_two_orgs(factory: sessionmaker[Session]) -> dict[str, int]:
    with factory() as db:
        org_a = Organization(
            github_account_id=11001,
            github_login="org-a",
            account_type="Organization",
            installation_id=61001,
            installation_status="active",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=11002,
            github_login="org-b",
            account_type="Organization",
            installation_id=61002,
            installation_status="active",
            setup_complete=True,
        )
        db.add_all([org_a, org_b])
        db.flush()

        alice = GitHubUser(github_id=9001, login="alice-a", is_org_member=True, org_role="admin")
        bob = GitHubUser(github_id=9002, login="bob-b", is_org_member=True, org_role="admin")
        no_org = GitHubUser(github_id=9003, login="lonely-u", is_org_member=True, org_role="admin")
        db.add_all([alice, bob, no_org])
        db.flush()

        db.add_all(
            [
                OrgMembership(org_id=org_a.id, user_id=alice.id, role="admin"),
                OrgMembership(org_id=org_b.id, user_id=bob.id, role="admin"),
            ]
        )
        repo_a = Repo(org_id=org_a.id, name="api", full_name="org-a/api", kb_enabled=True)
        repo_b = Repo(org_id=org_b.id, name="api", full_name="org-b/api", kb_enabled=True)
        db.add_all([repo_a, repo_b])
        db.commit()
        return {
            "org_a": org_a.id,
            "org_b": org_b.id,
            "repo_a": repo_a.id,
            "repo_b": repo_b.id,
        }


# ---------------------------------------------------------------------------
# 1. [P0] Global settings routes cross-tenant isolation & guards
# ---------------------------------------------------------------------------


def test_multi_org_global_settings_routes_isolation_and_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.pr65",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ENCRYPTION_KEYS=enc_key,
        BISECT_LINEAR_API_KEY="lin_api_env_secret_should_not_leak",
        BISECT_SENTRY_WEBHOOK_SECRET="sentry-env-secret-should-not-leak-1234",
        BISECT_DATADOG_WEBHOOK_SECRET="datadog-env-secret-should-not-leak-1234",
        BISECT_ONCALL_SLACK_WEBHOOK_URL="https://hooks.slack.com/services/T000/B000/ENVSECRET",
    )
    client, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)

    # Seed pre-existing global AppSetting rows (simulating Org A / host-global secrets).
    now = datetime.now(UTC)
    with factory() as db:
        save_repo_defaults(db, {"thinking_level": "xhigh", "auto_merge_enabled": True})
        save_paused_authors(db, ["global-paused-dev"], actor="global-admin")
        save_github_rule_creation_policy(db, "admins", updated_by="global-admin")
        save_linear_settings(
            db,
            settings,
            enabled=True,
            api_key="lin_api_org_a_global_secret_123456",
            team_prefixes=["ORGA"],
            updated_by="alice-a",
        )
        save_incident_settings(
            db,
            settings,
            actor="alice-a",
            sentry_secret="sentry-global-secret-value-123456",
            datadog_secret="datadog-global-secret-value-123456",
        )
        save_notification_settings(
            db,
            settings,
            actor="alice-a",
            enabled=True,
            webhook_url="https://hooks.slack.com/services/T111/B222/ORGASECRET",
            weekly_digest_enabled=True,
        )
        # Seed PR / review / finding activity in both orgs to verify digest scoping.
        pr_a = PullRequest(
            repo_id=ids["repo_a"],
            number=101,
            title="Org A secret feature",
            state="MERGED",
            author_login="alice-a",
            created_at_github=now,
            updated_at_github=now,
            merged_at=now,
        )
        pr_b = PullRequest(
            repo_id=ids["repo_b"],
            number=202,
            title="Org B feature",
            state="MERGED",
            author_login="bob-b",
            created_at_github=now,
            updated_at_github=now,
            merged_at=now,
        )
        run_a = BotReviewRun(
            repo_id=ids["repo_a"],
            pr_number=101,
            source="bisect",
            status="completed",
            confidence_score=5,
            started_at=now,
        )
        run_b = BotReviewRun(
            repo_id=ids["repo_b"],
            pr_number=202,
            source="bisect",
            status="completed",
            confidence_score=3,
            started_at=now,
        )
        db.add_all([pr_a, pr_b, run_a, run_b])
        db.flush()
        db.add_all(
            [
                BotFinding(
                    run_id=run_a.id,
                    repo_id=ids["repo_a"],
                    pr_number=101,
                    source="bisect",
                    severity="P0",
                    status="open",
                    fingerprint="fp-org-a",
                    title="Org A P0",
                    body="Org A secret bug",
                    created_at_github=now,
                ),
                BotFinding(
                    run_id=run_b.id,
                    repo_id=ids["repo_b"],
                    pr_number=202,
                    source="bisect",
                    severity="P1",
                    status="addressed",
                    fingerprint="fp-org-b",
                    title="Org B P1",
                    body="Org B bug",
                    created_at_github=now,
                ),
            ]
        )
        db.commit()

    # Live membership check approves each admin ONLY for their own org.
    def _fake_live_check(
        _settings: Settings,
        login: str,
        *,
        org_login: str,
        **_kw: Any,
    ) -> tuple[bool, str | None]:
        if login == "alice-a" and org_login == "org-a":
            return (True, "admin")
        if login == "bob-b" and org_login == "org-b":
            return (True, "admin")
        return (False, None)

    monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _fake_live_check)

    # Ensure outbound HTTP is NEVER attempted by blocked test/digest routes.
    def _fail_outbound(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("Blocked multi-org global integration route must not make outbound calls")

    monkeypatch.setattr("roe_bisect.server.app.test_linear_connection", _fail_outbound)
    monkeypatch.setattr("roe_bisect.server.app.deliver_oncall_slack_message", _fail_outbound)

    hdr_a = _cookie_headers("alice-a", org="org-a", active_org_id=ids["org_a"])
    hdr_b = _cookie_headers("bob-b", org="org-b", active_org_id=ids["org_b"])
    hdr_no_org = _cookie_headers("lonely-u", org="", active_org_id=None)

    # --- A. Per-org OrgSetting routes: defaults, paused-users, rules/settings ---
    # Neither org leaks global AppSetting rows!
    assert client.get("/api/settings/defaults", headers=hdr_a).json()["thinking_level"] == "auto"
    assert client.get("/api/settings/defaults", headers=hdr_b).json()["thinking_level"] == "auto"
    assert client.get("/api/settings/paused-users", headers=hdr_a).json() == {"authors": []}
    assert client.get("/api/settings/paused-users", headers=hdr_b).json() == {"authors": []}
    assert client.get("/api/rules", headers=hdr_a).json()["github_rule_creation_policy"] == "org_members"
    assert client.get("/api/rules", headers=hdr_b).json()["github_rule_creation_policy"] == "org_members"

    # Org A saves its own defaults, paused users, and rule creation policy.
    r_def_a = client.put(
        "/api/settings/defaults",
        json={"thinking_level": "high", "auto_merge_enabled": True},
        headers=hdr_a,
    )
    assert r_def_a.status_code == 200
    assert r_def_a.json()["thinking_level"] == "high"
    assert r_def_a.json()["auto_merge_enabled"] is True

    r_pause_a = client.put(
        "/api/settings/paused-users",
        json={"authors": ["alice-paused"]},
        headers=hdr_a,
    )
    assert r_pause_a.status_code == 200
    assert r_pause_a.json() == {"authors": ["alice-paused"]}

    r_rule_a = client.put(
        "/api/rules/settings",
        json={"github_rule_creation_policy": "admins"},
        headers=hdr_a,
    )
    assert r_rule_a.status_code == 200
    assert r_rule_a.json() == {"github_rule_creation_policy": "admins"}

    # Org B does NOT see Org A's edits and can write its own without touching Org A or global rows.
    assert client.get("/api/settings/defaults", headers=hdr_b).json()["thinking_level"] == "auto"
    assert client.get("/api/settings/defaults", headers=hdr_b).json()["auto_merge_enabled"] is False
    assert client.get("/api/settings/paused-users", headers=hdr_b).json() == {"authors": []}
    assert client.get("/api/rules", headers=hdr_b).json()["github_rule_creation_policy"] == "org_members"

    r_def_b = client.put("/api/settings/defaults", json={"thinking_level": "low"}, headers=hdr_b)
    assert r_def_b.status_code == 200 and r_def_b.json()["thinking_level"] == "low"
    r_pause_b = client.put("/api/settings/paused-users", json={"authors": ["bob-paused"]}, headers=hdr_b)
    assert r_pause_b.status_code == 200 and r_pause_b.json() == {"authors": ["bob-paused"]}
    r_rule_b = client.put(
        "/api/rules/settings",
        json={"github_rule_creation_policy": "org_members"},
        headers=hdr_b,
    )
    assert r_rule_b.status_code == 200

    # Org A's saved values are completely unaffected by Org B's writes!
    assert client.get("/api/settings/defaults", headers=hdr_a).json()["thinking_level"] == "high"
    assert client.get("/api/settings/paused-users", headers=hdr_a).json() == {"authors": ["alice-paused"]}
    assert client.get("/api/rules", headers=hdr_a).json()["github_rule_creation_policy"] == "admins"

    # A SaaS user with no active org gets 403 on OrgSetting mutations.
    assert client.put("/api/settings/defaults", json={"thinking_level": "low"}, headers=hdr_no_org).status_code == 403
    assert client.put("/api/settings/paused-users", json={"authors": ["x"]}, headers=hdr_no_org).status_code == 403
    assert (
        client.put(
            "/api/rules/settings",
            json={"github_rule_creation_policy": "admins"},
            headers=hdr_no_org,
        ).status_code
        == 403
    )

    # --- B. Global-only integrations & notifications: safe unconfigured GET + 403 on writes/tests/digests ---
    lin_get = client.get("/api/settings/integrations/linear", headers=hdr_b)
    assert lin_get.status_code == 200
    lin_body = lin_get.json()
    assert lin_body["configured"] is False
    assert lin_body["enabled"] is False
    assert lin_body["api_key_masked"] is None
    assert lin_body["has_saved_key"] is False
    assert lin_body["env_key_configured"] is False
    assert lin_body["team_prefixes"] == []
    assert lin_body["updated_by"] is None

    inc_get = client.get("/api/settings/integrations/incidents", headers=hdr_b)
    assert inc_get.status_code == 200
    inc_body = inc_get.json()
    assert inc_body["sentry"]["configured"] is False
    assert inc_body["sentry"]["secret_masked"] is None
    assert inc_body["datadog"]["configured"] is False
    assert inc_body["datadog"]["secret_masked"] is None
    assert inc_body["updated_by"] is None

    notif_get = client.get("/api/settings/notifications", headers=hdr_b)
    assert notif_get.status_code == 200
    notif_body = notif_get.json()
    assert notif_body["enabled"] is False
    assert notif_body["weekly_digest_enabled"] is False
    assert notif_body["webhook_configured"] is False
    assert notif_body["webhook_masked"] is None
    assert notif_body["has_saved_webhook"] is False
    assert notif_body["env_webhook_configured"] is False
    assert notif_body["updated_by"] is None

    # Every mutating / secret-testing route for global-only integrations returns 403 in multi-org mode.
    assert (
        client.put(
            "/api/settings/integrations/linear",
            json={"enabled": True, "api_key": "lin_api_evil_overwrite_999999"},
            headers=hdr_b,
        ).status_code
        == 403
    )
    assert client.delete("/api/settings/integrations/linear/key", headers=hdr_b).status_code == 403
    assert client.post("/api/settings/integrations/linear/test", json={}, headers=hdr_b).status_code == 403
    assert (
        client.post(
            "/api/settings/integrations/linear/test",
            json={"api_key": "lin_api_probe_key_999999"},
            headers=hdr_b,
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/api/settings/integrations/incidents",
            json={"sentry_secret": "evil-overwrite-sentry-secret-123456"},
            headers=hdr_b,
        ).status_code
        == 403
    )
    assert client.delete("/api/settings/integrations/incidents/sentry", headers=hdr_b).status_code == 403

    # --- C. Org-scoped Slack notifications & weekly digests in multi-org / SaaS mode ---
    # A SaaS user with no active org gets safe unconfigured GET and 403 on all mutations/sends.
    assert client.get("/api/settings/notifications", headers=hdr_no_org).json()["effective_source"] == "none"
    assert (
        client.put(
            "/api/settings/notifications",
            json={"enabled": True, "webhook_url": "https://hooks.slack.com/services/T9/B9/NOORGTOKEN1234"},
            headers=hdr_no_org,
        ).status_code
        == 403
    )
    assert client.delete("/api/settings/notifications/webhook", headers=hdr_no_org).status_code == 403
    assert client.post("/api/settings/notifications/test", json={}, headers=hdr_no_org).status_code == 403
    assert client.post("/api/settings/notifications/send-digest", headers=hdr_no_org).status_code == 403

    # Org B saves its own isolated Slack webhook & enables weekly digests without affecting Org A or global AppSetting.
    org_b_webhook = "https://hooks.slack.com/services/" + "/".join(
        ["T99999999", "B99999999", "ORGBISOLATEDTOKEN123"]
    )
    put_b = client.put(
        "/api/settings/notifications",
        json={"enabled": True, "weekly_digest_enabled": True, "webhook_url": org_b_webhook},
        headers=hdr_b,
    )
    assert put_b.status_code == 200
    assert put_b.json()["webhook_configured"] is True
    assert put_b.json()["weekly_digest_enabled"] is True
    assert put_b.json()["webhook_masked"] == "https://hooks.slack.com/services/••••T123".replace("T123", "N123")

    # Org A still sees unconfigured (never sees Org B's webhook or global AppSetting/env).
    notif_a = client.get("/api/settings/notifications", headers=hdr_a).json()
    assert notif_a["webhook_configured"] is False
    assert notif_a["webhook_masked"] is None
    assert notif_a["has_saved_webhook"] is False

    # Org B can send its own org-scoped weekly PR digest, while Org A gets 422 (no webhook).
    delivered_urls: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "roe_bisect.server.app.deliver_oncall_slack_message",
        lambda cfg, text, **kw: (
            delivered_urls.append((str(cfg.oncall_slack_webhook_url), text))
            or (True, "webhook", "ok")
        ),
    )
    assert client.post("/api/settings/notifications/send-digest", headers=hdr_a).status_code == 422
    send_b = client.post("/api/settings/notifications/send-digest", headers=hdr_b)
    assert send_b.status_code == 200
    assert send_b.json()["sent"] is True
    assert send_b.json()["stats"]["review_runs"] == 1
    assert delivered_urls == [(org_b_webhook, send_b.json()["preview"])]
    assert "(org-b, last 7d)" in delivered_urls[0][1]

    # Org B deleting its webhook only clears Org B's OrgSetting row.
    del_b = client.delete("/api/settings/notifications/webhook", headers=hdr_b)
    assert del_b.status_code == 200
    assert del_b.json()["has_saved_webhook"] is False
    assert del_b.json()["webhook_configured"] is False

    # Verify global AppSetting rows were NEVER overwritten or deleted by Org B (or Org A)!
    with factory() as db:
        assert db.get(AppSetting, REPO_DEFAULTS_KEY).value_json["thinking_level"] == "xhigh"  # type: ignore[union-attr]
        assert db.get(AppSetting, PAUSED_AUTHORS_KEY).value_json["authors"] == ["global-paused-dev"]  # type: ignore[union-attr]
        assert db.get(AppSetting, RULE_CREATION_POLICY_KEY).value_json["policy"] == "admins"  # type: ignore[union-attr]
        assert db.get(AppSetting, LINEAR_SETTINGS_KEY).value_json["team_prefixes"] == ["ORGA"]  # type: ignore[union-attr]
        assert db.get(AppSetting, INCIDENT_SETTINGS_KEY).value_json["updated_by"] == "alice-a"  # type: ignore[union-attr]
        assert db.get(AppSetting, NOTIFICATION_SETTINGS_KEY).value_json["updated_by"] == "alice-a"  # type: ignore[union-attr]

        # Verify org-scoped format_weekly_pr_digest isolates stats and org header per org.
        digest_b, stats_b = sched_mod.format_weekly_pr_digest(db, settings, org_id=ids["org_b"])
        assert "(org-b, last 7d)" in digest_b
        assert stats_b["merged_prs"] == 1
        assert stats_b["review_runs"] == 1
        assert stats_b["clean_5_runs"] == 0
        assert stats_b["p0"] == 0
        assert stats_b["p1"] == 1
        assert stats_b["addressed_rate_pct"] == 100.0

        # Background global (org_id=None) weekly digest is suppressed in multi-org strict mode.
        assert sched_mod.run_weekly_pr_digest(db, settings, force=True) == {
            "sent": False,
            "reason": "disabled_in_multi_org",
        }


def test_single_org_self_hosted_settings_routes_unchanged() -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_REQUIRE_AUTH=False,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        BISECT_ENCRYPTION_KEYS=enc_key,
        GITHUB_ORG="roe-ai",
    )
    client, factory = _make_app_and_factory(settings)
    with factory() as db:
        db.add(
            Organization(
                github_account_id=100,
                github_login="roe-ai",
                account_type="Organization",
                installation_id=500,
                installation_status="active",
                setup_complete=True,
            )
        )
        db.commit()

    assert client.put("/api/settings/defaults", json={"thinking_level": "high"}).status_code == 200
    assert client.put("/api/settings/paused-users", json={"authors": ["dev1"]}).status_code == 200
    assert (
        client.put("/api/rules/settings", json={"github_rule_creation_policy": "admins"}).status_code
        == 200
    )
    assert (
        client.put(
            "/api/settings/integrations/linear",
            json={"enabled": True, "api_key": "lin_api_single_org_valid_key_1234", "team_prefixes": ["ROE"]},
        ).status_code
        == 200
    )
    assert (
        client.put(
            "/api/settings/integrations/incidents",
            json={"sentry_secret": "single-org-sentry-secret-123456"},
        ).status_code
        == 200
    )
    assert (
        client.put(
            "/api/settings/notifications",
            json={
                "enabled": True,
                "webhook_url": "https://hooks.slack.com/services/T11111111/B22222222/SINGLEORGTOKEN123456",
            },
        ).status_code
        == 200
    )


# ---------------------------------------------------------------------------
# 2. [P1] Org-scoped KB refresh disk paths prevent org-a/api vs org-b/api collision
# ---------------------------------------------------------------------------


def test_multi_org_kb_refresh_disk_paths_isolated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        GITHUB_ORG="roe-ai",
        BISECT_KB_DIR=str(tmp_path),
    )
    _, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)

    # Pre-seed an up-to-date manifest for org-a/api and a stale manifest for org-b/api.
    org_a_dir = tmp_path / "org-a" / "api"
    org_b_dir = tmp_path / "org-b" / "api"
    org_a_dir.mkdir(parents=True, exist_ok=True)
    org_b_dir.mkdir(parents=True, exist_ok=True)
    (org_a_dir / "manifest.json").write_text(
        json.dumps(
            {
                "repository": "org-a/api",
                "version_id": "2026-12-15-aaaaaaa",
                "last_indexed_sha": "a" * 40,
                "tier": "standard",
                "domains": [{"slug": "core", "path": "docs/core.md", "title": "Core", "globs": ["src/**"]}],
            }
        ),
        encoding="utf-8",
    )
    (org_a_dir / "docs").mkdir(exist_ok=True)
    (org_a_dir / "docs" / "core.md").write_text("# Org A Core\nOrg A private architecture.", encoding="utf-8")

    (org_b_dir / "manifest.json").write_text(
        json.dumps(
            {
                "repository": "org-b/api",
                "version_id": "2026-12-14-bbbbbbb",
                "last_indexed_sha": "b" * 40,
                "tier": "standard",
                "domains": [{"slug": "core", "path": "docs/core.md", "title": "Core", "globs": ["src/**"]}],
            }
        ),
        encoding="utf-8",
    )

    class _FakeSandbox:
        def __init__(self, root: Path) -> None:
            self.root = root

    class _FakeMirrorManager:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        @contextmanager
        def checkout_worktree(self, _repo: str, **_kw: Any) -> Generator[_FakeSandbox, None, None]:
            yield _FakeSandbox(tmp_path)

    class _FakeGh:
        token = "ghs_test"

        def get_branch_head_sha(self, owner: str, _name: str, _branch: str) -> str:
            # org-a/api matches manifest ("a"*40); org-b/api advanced to "c"*40.
            return ("a" * 40) if owner == "org-a" else ("c" * 40)

    refresh_calls: list[tuple[str, Path]] = []
    revert_calls: list[tuple[str, Path]] = []

    def _fake_refresh(
        _run_settings: Settings,
        *,
        repo_full_name: str,
        head_sha: str,
        worktree_root: Path,
        kb_root: Path,
        tier_override: str | None = None,
        session: Session | None = None,
    ) -> KbBuildResult:
        refresh_calls.append((repo_full_name, kb_root))
        repo_short = repo_full_name.split("/")[-1]
        out_dir = kb_root / repo_short
        (out_dir / "docs").mkdir(parents=True, exist_ok=True)
        (out_dir / "manifest.json").write_text(
            json.dumps(
                {
                    "repository": repo_full_name,
                    "version_id": f"v-{repo_full_name.replace('/', '-')}",
                    "last_indexed_sha": head_sha,
                    "tier": tier_override or "standard",
                    "domains": [{"slug": "core", "path": "docs/core.md", "title": "Core", "globs": ["src/**"]}],
                }
            ),
            encoding="utf-8",
        )
        (out_dir / "docs" / "core.md").write_text(
            f"# {repo_full_name} Core\nExclusive KB doc for {repo_full_name}.",
            encoding="utf-8",
        )
        return KbBuildResult(
            repo_full_name=repo_full_name,
            version_id=f"v-{repo_full_name.replace('/', '-')}",
            commit_sha=head_sha,
            tier=tier_override or "standard",
            docs_written=1,
            broken_citations_fixed=0,
            cost_usd=0.02,
            output_dir=str(out_dir),
        )

    def _fake_reverts(
        _session: Session,
        _run_settings: Settings,
        *,
        repo_full_name: str,
        worktree_root: Path,
        kb_root: Path,
        **_kw: Any,
    ) -> dict[str, Any]:
        revert_calls.append((repo_full_name, kb_root))
        return {"written": 0, "skipped": 0, "cost_usd": 0.0}

    monkeypatch.setattr(sched_mod, "MirrorManager", _FakeMirrorManager)
    monkeypatch.setattr(sched_mod, "refresh_dirty_kb_docs", _fake_refresh)
    monkeypatch.setattr(sched_mod, "generate_revert_dossiers", _fake_reverts)

    # 1. org-a/api is up to date on its own org-scoped manifest; only org-b/api refreshes!
    res = sched_mod._run_daily_kb_maintenance_detached(
        settings,
        gh=_FakeGh(),  # type: ignore[arg-type]
        session_factory=factory,
    )
    assert len(res) == 1
    assert res[0]["repo"] == "org-b/api"
    assert refresh_calls == [("org-b/api", tmp_path / "org-b")]
    assert revert_calls == [("org-b/api", tmp_path / "org-b")]

    # Disk isolation: org-a/api still holds Org A's doc untouched; org-b/api holds Org B's doc.
    assert "Org A private architecture." in (org_a_dir / "docs" / "core.md").read_text(encoding="utf-8")
    assert "Exclusive KB doc for org-b/api." in (org_b_dir / "docs" / "core.md").read_text(encoding="utf-8")
    assert not (tmp_path / "api").exists()

    # DB sync read from org-b/api's org-scoped directory ONLY.
    with factory() as db:
        snap_b = db.scalar(select(KbSnapshot).where(KbSnapshot.repo_id == ids["repo_b"], KbSnapshot.is_current.is_(True)))
        assert snap_b is not None
        doc_b = db.scalar(select(KbDoc).where(KbDoc.snapshot_id == snap_b.id, KbDoc.path == "docs/core.md"))
        assert doc_b is not None and "Exclusive KB doc for org-b/api." in doc_b.content
        assert "Org A" not in doc_b.content

        # 2. Mark BOTH repos dirty and run again: both write to separate org-scoped dirs & DB snapshots.
        db.add(AppSetting(key=KB_DIRTY_REPOS_KEY, value_json={"org-a/api": "a" * 40, "org-b/api": "c" * 40}))
        db.commit()

    refresh_calls.clear()
    res2 = sched_mod._run_daily_kb_maintenance_detached(
        settings,
        gh=_FakeGh(),  # type: ignore[arg-type]
        session_factory=factory,
    )
    assert {r["repo"] for r in res2} == {"org-a/api", "org-b/api"}
    assert dict(refresh_calls) == {
        "org-a/api": tmp_path / "org-a",
        "org-b/api": tmp_path / "org-b",
    }
    with factory() as db:
        snap_a = db.scalar(select(KbSnapshot).where(KbSnapshot.repo_id == ids["repo_a"], KbSnapshot.is_current.is_(True)))
        assert snap_a is not None
        doc_a = db.scalar(select(KbDoc).where(KbDoc.snapshot_id == snap_a.id, KbDoc.path == "docs/core.md"))
        assert doc_a is not None and "Exclusive KB doc for org-a/api." in doc_a.content
        assert "org-b/api" not in doc_a.content

        # 3. On-demand manual KB refresh job ALSO uses org-scoped kb_root/repo_kb_dir.
        job_b = KbRefreshJob(repo_id=ids["repo_b"], mode="incremental", status="queued", requested_by="bob-b")
        db.add(job_b)
        db.commit()
        job_b_id = job_b.id

    refresh_calls.clear()
    job_res = sched_mod.process_kb_refresh_job(
        factory,
        settings,
        job_b_id,
        gh=_FakeGh(),  # type: ignore[arg-type]
    )
    assert job_res is not None and job_res["status"] == "completed"
    assert refresh_calls == [("org-b/api", tmp_path / "org-b")]

    # 4. Single-org self_hosted for default org falls back cleanly to flat kb_root / repo_name.
    single_settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        GITHUB_ORG="roe-ai",
        BISECT_KB_DIR=str(tmp_path),
    )
    flat_root, flat_dir = sched_mod._resolve_repo_kb_paths(
        single_settings,
        repo_id=1,
        repo_org_id=1,
        repo_full_name="roe-ai/api",
        repo_name="api",
        strict_multi_org=False,
        org_slug="roe-ai",
    )
    assert flat_root == tmp_path
    assert flat_dir == tmp_path / "api"


# ---------------------------------------------------------------------------
# 3. [P1] OAuth login revokes and deletes stale OrgMembership rows
# ---------------------------------------------------------------------------


def test_oauth_multi_org_revokes_and_deletes_stale_memberships(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.revoke",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    _, factory = _make_app_and_factory(settings)

    with factory() as db:
        org_a = Organization(
            github_account_id=21001,
            github_login="org-a",
            account_type="Organization",
            installation_id=71001,
            installation_status="active",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=21002,
            github_login="org-b",
            account_type="Organization",
            installation_id=71002,
            installation_status="active",
            setup_complete=True,
        )
        org_c = Organization(
            github_account_id=21003,
            github_login="org-c",
            account_type="Organization",
            installation_id=71003,
            installation_status="active",
            setup_complete=True,
        )
        org_d = Organization(
            github_account_id=21004,
            github_login="org-d",
            account_type="Organization",
            installation_id=71004,
            installation_status="active",
            setup_complete=True,
        )
        other_personal = Organization(
            github_account_id=29999,
            github_login="other-dev",
            account_type="User",
            installation_id=79999,
            installation_status="active",
            setup_complete=True,
        )
        db.add_all([org_a, org_b, org_c, org_d, other_personal])
        db.flush()

        user = GitHubUser(github_id=42001, login="ex-member", is_org_member=True, org_role="admin")
        db.add(user)
        db.flush()

        # Pre-seed stale admin memberships in Org A, Org B, Org D, other-dev, plus active Org C.
        db.add_all(
            [
                OrgMembership(org_id=org_a.id, user_id=user.id, role="admin"),
                OrgMembership(org_id=org_b.id, user_id=user.id, role="admin"),
                OrgMembership(org_id=org_c.id, user_id=user.id, role="member"),
                OrgMembership(org_id=org_d.id, user_id=user.id, role="admin"),
                OrgMembership(org_id=other_personal.id, user_id=user.id, role="admin"),
            ]
        )
        db.commit()

        # Live installation check for DB rows not returned by /user/installations:
        # - org-b: confirmed removed -> (False, None) -> MUST delete stale row!
        # - org-d: transient failure -> None (and OAuth returns 500) -> MUST fail closed (not in accessible)!
        def _fake_live_role(
            _settings: Settings,
            _login: str,
            *,
            org_login: str,
            **_kw: Any,
        ) -> tuple[bool, str | None] | None:
            if org_login == "org-b":
                return (False, None)
            if org_login == "org-d":
                return None
            return None

        monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _fake_live_role)

        # /user/installations returns org-a (where membership check now 404s!) and org-c (active member).
        # org-b, org-d, and other-dev are NOT returned by /user/installations.
        def _oauth_handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/user":
                return httpx.Response(200, json={"id": 42001, "login": "ex-member", "name": "Former Admin"})
            if req.url.path == "/user/installations":
                return httpx.Response(
                    200,
                    json={
                        "installations": [
                            {
                                "id": 71001,
                                "account": {"id": 21001, "login": "org-a", "type": "Organization"},
                            },
                            {
                                "id": 71003,
                                "account": {"id": 21003, "login": "org-c", "type": "Organization"},
                            },
                        ]
                    },
                )
            if req.url.path == "/user/memberships/orgs/org-a":
                return httpx.Response(404, json={"message": "Not Found"})
            if req.url.path == "/user/memberships/orgs/org-c":
                return httpx.Response(200, json={"state": "active", "role": "member"})
            if req.url.path == "/user/memberships/orgs/org-d":
                return httpx.Response(500, json={"message": "Internal Server Error"})
            raise AssertionError(f"Unexpected GitHub API request: {req.url.path}")

        with httpx.Client(transport=httpx.MockTransport(_oauth_handler)) as mock_http:
            payload, accessible = fetch_verified_multi_org_user(
                "ghu_revoked_test", db, settings, client=mock_http
            )
            db.commit()

        # ONLY org-c (confirmed active) is accessible; org-a, org-b, org-d, and other-dev are excluded!
        assert [(o.github_login, r) for o, r in accessible] == [("org-c", "member")]
        assert payload["org"] == "org-c"
        assert payload["active_org_id"] == org_c.id
        assert payload["role"] == "member"
        assert payload["is_admin"] is False

        # Stale DB rows for confirmed-revoked orgs (org-a, org-b, other-dev) were DELETED!
        remaining_db_orgs = {o.github_login for o, _ in list_user_orgs(db, "ex-member")}
        assert "org-a" not in remaining_db_orgs
        assert "org-b" not in remaining_db_orgs
        assert "other-dev" not in remaining_db_orgs
        assert "org-c" in remaining_db_orgs
        # Transient 500 on org-d failed closed (not in accessible) without destroying the DB row.
        assert "org-d" in remaining_db_orgs

        # Second login where org-c is ALSO now pending/inactive and org-d returns 404 -> zero accessible orgs & DB pruned!
        def _oauth_all_revoked(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/user":
                return httpx.Response(200, json={"id": 42001, "login": "ex-member", "name": "Former Admin"})
            if req.url.path == "/user/installations":
                return httpx.Response(
                    200,
                    json={
                        "installations": [
                            {
                                "id": 71003,
                                "account": {"id": 21003, "login": "org-c", "type": "Organization"},
                            }
                        ]
                    },
                )
            if req.url.path == "/user/memberships/orgs/org-c":
                return httpx.Response(200, json={"state": "pending", "role": "member"})
            if req.url.path == "/user/memberships/orgs/org-d":
                return httpx.Response(404, json={"message": "Not Found"})
            raise AssertionError(f"Unexpected GitHub API request: {req.url.path}")

        with httpx.Client(transport=httpx.MockTransport(_oauth_all_revoked)) as mock_http:
            payload2, accessible2 = fetch_verified_multi_org_user(
                "ghu_revoked_test_2", db, settings, client=mock_http
            )
            db.commit()

        assert accessible2 == []
        assert payload2["org"] == ""
        assert payload2["active_org_id"] is None
        assert list_user_orgs(db, "ex-member") == []


# ---------------------------------------------------------------------------
# 4. [P0] MCP rule mutations block cross-org privilege escalation
# ---------------------------------------------------------------------------


def test_mcp_rule_mutations_block_cross_org_privilege_escalation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.mcp-priv",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    client, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)

    with factory() as db:
        alice = db.scalar(select(GitHubUser).where(GitHubUser.login == "alice-a"))
        bob = db.scalar(select(GitHubUser).where(GitHubUser.login == "bob-b"))
        assert alice is not None and bob is not None
        # Alice is ADMIN in Org A, non-admin MEMBER in Org B.
        # Bob is ADMIN in Org B, non-admin MEMBER in Org A.
        db.add_all(
            [
                OrgMembership(org_id=ids["org_b"], user_id=alice.id, role="member"),
                OrgMembership(org_id=ids["org_a"], user_id=bob.id, role="member"),
            ]
        )
        rule_b = Rule(
            org_id=ids["org_b"],
            scope="organization",
            kind="custom",
            title="Org B protected rule",
            body="Never allow non-admin edits.",
            file_globs=[],
            created_by="bob-b",
            enabled=True,
        )
        db.add(rule_b)
        db.flush()
        rule_b_id = rule_b.id
        # Also mint a persisted MCP Bearer token for Alice bound to Org A (role="admin").
        tok_a = create_persisted_mcp_token(
            db,
            user={
                "login": "alice-a",
                "role": "admin",
                "org": "org-a",
                "active_org_id": ids["org_a"],
            },
            label="Alice Org A CLI",
            ttl_days=30,
            org_id=ids["org_a"],
        )
        alice_bearer_a = tok_a["token"]

    live_mode = {"return_none": False}

    def _fake_live_check(
        _settings: Settings,
        login: str,
        *,
        org_login: str,
        **_kw: Any,
    ) -> tuple[bool, str | None] | None:
        if live_mode["return_none"]:
            return None
        roles = {
            ("alice-a", "org-a"): (True, "admin"),
            ("alice-a", "org-b"): (True, "member"),
            ("bob-b", "org-a"): (True, "member"),
            ("bob-b", "org-b"): (True, "admin"),
        }
        return roles.get((login, org_login), (False, None))

    monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _fake_live_check)

    def _mcp_rpc(
        headers: dict[str, str], tool_name: str, args: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        resp = client.post(
            "/api/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": args or {}},
            },
            headers=headers,
        )
        assert resp.status_code == 200, resp.text
        return resp.json()["result"]

    alice_cookie_as_b = {
        **_cookie_headers("alice-a", role="admin", org="org-a", active_org_id=ids["org_a"]),
        "X-Bisect-Org": "org-b",
    }
    alice_bearer_as_b = {
        "Authorization": f"Bearer {alice_bearer_a}",
        "X-Bisect-Org": str(ids["org_b"]),
    }

    # `whoami` must reflect Org B's non-admin role, never Org A's admin role.
    who = json.loads(_mcp_rpc(alice_cookie_as_b, "whoami")["content"][0]["text"])
    assert who["org"] == "org-b"
    assert who["active_org_id"] == ids["org_b"]
    assert who["is_admin"] is False

    # Cookie switched via X-Bisect-Org: org-b MUST be denied on create/update/delete (non-admin in Org B).
    res_create = _mcp_rpc(
        alice_cookie_as_b,
        "create_custom_rule",
        {"scope": "organization", "title": "Escalated rule", "body": "Should be rejected."},
    )
    assert res_create.get("isError") is True
    assert "admin" in res_create["content"][0]["text"].lower()

    res_update = _mcp_rpc(
        alice_cookie_as_b,
        "update_custom_rule",
        {"rule_id": rule_b_id, "title": "Hijacked title"},
    )
    assert res_update.get("isError") is True
    assert "admin" in res_update["content"][0]["text"].lower()

    res_delete = _mcp_rpc(alice_cookie_as_b, "delete_custom_rule", {"rule_id": rule_b_id})
    assert res_delete.get("isError") is True
    assert "admin" in res_delete["content"][0]["text"].lower()

    # Org A persisted MCP Bearer token + X-Bisect-Org: org-b MUST be rejected upfront with 403 (#897).
    for tool_name, tool_args in (
        ("create_custom_rule", {"scope": "organization", "title": "Escalated rule", "body": "Should be rejected."}),
        ("update_custom_rule", {"rule_id": rule_b_id, "title": "Hijacked title"}),
        ("delete_custom_rule", {"rule_id": rule_b_id}),
    ):
        resp_pivot = client.post(
            "/api/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": tool_args},
            },
            headers=alice_bearer_as_b,
        )
        assert resp_pivot.status_code == 403, resp_pivot.text
        assert "different organization" in resp_pivot.json()["detail"].lower()

    # Even if GitHub live verification returns None (transient outage), fallback MUST use Org B's
    # DB membership ("member"), NEVER Org A's stale cookie/token `role="admin"`!
    live_mode["return_none"] = True
    clear_org_role_cache()
    res_fallback = _mcp_rpc(
        alice_cookie_as_b,
        "create_custom_rule",
        {"scope": "organization", "title": "Fallback escalation", "body": "Still rejected."},
    )
    assert res_fallback.get("isError") is True
    assert "admin" in res_fallback["content"][0]["text"].lower()
    live_mode["return_none"] = False

    # Verify Org B's rule was untouched and no extra Org B rules were created.
    with factory() as db:
        org_b_rules = db.scalars(select(Rule).where(Rule.org_id == ids["org_b"])).all()
        assert len(org_b_rules) == 1
        assert org_b_rules[0].id == rule_b_id
        assert org_b_rules[0].title == "Org B protected rule"

    # Positive check: Bob (cookie in Org A as member, admin in Org B) switching to Org B succeeds.
    bob_a_as_b = {
        **_cookie_headers("bob-b", role="member", org="org-a", active_org_id=ids["org_a"]),
        "X-Bisect-Org": "org-b",
    }
    res_ok = _mcp_rpc(
        bob_a_as_b,
        "create_custom_rule",
        {"scope": "organization", "title": "Legit Org B rule", "body": "Created by Org B admin."},
    )
    assert not res_ok.get("isError"), res_ok
    created = json.loads(res_ok["content"][0]["text"])
    assert created["status"] == "created"


# ---------------------------------------------------------------------------
# 5. [P0] `/api/evals/*` multi-org scoping & 403 guard without active org
# ---------------------------------------------------------------------------


def test_eval_endpoints_enforce_multi_org_scoping_and_preserve_self_hosted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.evals",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    client, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)

    def _fake_live(
        _settings: Settings, login: str, *, org_login: str, **_kw: Any
    ) -> tuple[bool, str | None]:
        if (login, org_login) in {("alice-a", "org-a"), ("bob-b", "org-b")}:
            return (True, "admin")
        return (False, None)

    monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _fake_live)

    with factory() as db:
        case_a = EvalCase(
            dataset_name="v1",
            bucket="A",
            repo_full_name="org-a/api",
            pr_number=11,
            pr_title="Org A secret PR",
            base_sha="a" * 7,
            head_sha="b" * 7,
            greptile_baseline_json={"findings": [{"severity": "P1", "title": "Org A baseline"}]},
            ground_truth_json=[],
        )
        case_b = EvalCase(
            dataset_name="v1",
            bucket="A",
            repo_full_name="org-b/api",
            pr_number=22,
            pr_title="Org B secret PR",
            base_sha="c" * 7,
            head_sha="d" * 7,
            greptile_baseline_json={"findings": [{"severity": "P0", "title": "Org B baseline"}]},
            ground_truth_json=[],
        )
        case_orphan = EvalCase(
            dataset_name="v1",
            bucket="A",
            repo_full_name="orphan-org/unowned",
            pr_number=33,
            pr_title="Orphan PR",
            base_sha="e" * 7,
            head_sha="f" * 7,
            greptile_baseline_json={"findings": []},
            ground_truth_json=[],
        )
        db.add_all([case_a, case_b, case_orphan])
        db.flush()

        run_a_shared = EvalRun(
            experiment_name="exp-shared",
            case_id=case_a.id,
            findings_json=[{"severity": "P1", "path": "a.py", "start_line": 1, "title": "Org A bug", "body": "A"}],
            cost_usd=0.10,
            latency_ms=10_000,
            recall_score=1.0,
        )
        run_b_shared = EvalRun(
            experiment_name="exp-shared",
            case_id=case_b.id,
            findings_json=[{"severity": "P0", "path": "b.py", "start_line": 2, "title": "Org B bug", "body": "B"}],
            cost_usd=0.90,
            latency_ms=50_000,
            recall_score=0.0,
        )
        run_b_only = EvalRun(
            experiment_name="exp-b-only",
            case_id=case_b.id,
            findings_json=[{"severity": "P1", "path": "b2.py", "start_line": 3, "title": "Org B only", "body": "B2"}],
            cost_usd=0.50,
            latency_ms=20_000,
            recall_score=0.5,
        )
        run_orphan = EvalRun(
            experiment_name="exp-orphan",
            case_id=case_orphan.id,
            findings_json=[],
            cost_usd=0.25,
            latency_ms=15_000,
        )
        db.add_all([run_a_shared, run_b_shared, run_b_only, run_orphan])
        db.commit()
        run_a_id = run_a_shared.id
        run_b_id = run_b_shared.id

    hdr_a = _cookie_headers("alice-a", org="org-a", active_org_id=ids["org_a"])
    hdr_b = _cookie_headers("bob-b", org="org-b", active_org_id=ids["org_b"])
    hdr_no_org = _cookie_headers("lonely-u", org="", active_org_id=None)

    # SaaS user without active org gets HTTP 403 on all /api/evals/* routes.
    assert client.get("/api/evals/experiments", headers=hdr_no_org).status_code == 403
    assert client.get("/api/evals/experiments/exp-shared/cases", headers=hdr_no_org).status_code == 403
    assert (
        client.get("/api/evals/blind/exp-shared", params={"voter_login": "lonely-u"}, headers=hdr_no_org).status_code
        == 403
    )
    assert (
        client.post(
            "/api/evals/votes",
            json={"eval_run_id": run_a_id, "voter_login": "lonely-u", "picked_side": "A"},
            headers=hdr_no_org,
        ).status_code
        == 403
    )

    # Org A sees ONLY org-a/api cases and metrics — zero cross-tenant leakage from org-b or orphan!
    exps_a = client.get("/api/evals/experiments", headers=hdr_a).json()["items"]
    assert [e["experiment_name"] for e in exps_a] == ["exp-shared"]
    assert exps_a[0]["cases"] == 1
    assert exps_a[0]["avg_recall"] == 1.0
    assert exps_a[0]["avg_cost_usd"] == 0.1

    cases_a = client.get("/api/evals/experiments/exp-shared/cases", headers=hdr_a).json()
    assert cases_a["total"] == 1
    assert cases_a["items"][0]["repository"] == "org-a/api"
    assert client.get("/api/evals/experiments/exp-b-only/cases", headers=hdr_a).json()["total"] == 0

    blind_a = client.get(
        "/api/evals/blind/exp-shared", params={"voter_login": "alice-a"}, headers=hdr_a
    ).json()
    assert [p["repository"] for p in blind_a["items"]] == ["org-a/api"]

    # Org A cannot submit a vote on Org B's EvalRun (returns 404 and persists nothing).
    assert (
        client.post(
            "/api/evals/votes",
            json={"eval_run_id": run_b_id, "voter_login": "alice-a", "picked_side": "A"},
            headers=hdr_a,
        ).status_code
        == 404
    )
    # Org A CAN vote on its own EvalRun.
    assert (
        client.post(
            "/api/evals/votes",
            json={"eval_run_id": run_a_id, "voter_login": "alice-a", "picked_side": "A"},
            headers=hdr_a,
        ).status_code
        == 200
    )
    with factory() as db:
        votes = db.scalars(select(EvalVote)).all()
        assert len(votes) == 1 and votes[0].eval_run_id == run_a_id

    # Org B sees ONLY org-b/api experiments & cases.
    exps_b = client.get("/api/evals/experiments", headers=hdr_b).json()["items"]
    assert {e["experiment_name"] for e in exps_b} == {"exp-shared", "exp-b-only"}
    shared_b = next(e for e in exps_b if e["experiment_name"] == "exp-shared")
    assert shared_b["cases"] == 1 and shared_b["avg_cost_usd"] == 0.9

    # Single-org self_hosted mode preserves legacy/synthetic eval cases intact.
    sh_settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_REQUIRE_AUTH=False,
        GITHUB_ORG="roe-ai",
    )
    sh_client, sh_factory = _make_app_and_factory(sh_settings)
    with sh_factory() as db:
        db.add(Organization(github_login="roe-ai", account_type="Organization", setup_complete=True))
        c_leg = EvalCase(
            dataset_name="legacy",
            bucket="A",
            repo_full_name="legacy-oss/sample",
            pr_number=1,
            pr_title="Legacy case",
            base_sha="1" * 7,
            head_sha="2" * 7,
            greptile_baseline_json={"findings": []},
            ground_truth_json=[],
        )
        db.add(c_leg)
        db.flush()
        r_leg = EvalRun(experiment_name="legacy-exp", case_id=c_leg.id, findings_json=[])
        db.add(r_leg)
        db.commit()
        r_leg_id = r_leg.id

    assert len(sh_client.get("/api/evals/experiments").json()["items"]) == 1
    assert sh_client.get("/api/evals/experiments/legacy-exp/cases").json()["total"] == 1
    assert (
        sh_client.post(
            "/api/evals/votes",
            json={"eval_run_id": r_leg_id, "voter_login": "dev", "picked_side": "tie"},
        ).status_code
        == 200
    )


# ---------------------------------------------------------------------------
# 6. [P1] SSE live auth re-check enforces DB revocation with empty admin_team_set
# ---------------------------------------------------------------------------


def test_sse_live_auth_recheck_revokes_without_admin_teams_and_on_switched_org(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(app_mod, "_PULLS_SSE_POLL_SECONDS", 0.02)
    monkeypatch.setattr(app_mod, "_PULLS_SSE_AUTH_RECHECK_SECONDS", 0.01)
    monkeypatch.setattr(app_mod, "_PULLS_SSE_MAX_DURATION_SECONDS", 2.0)

    # Part A: BYOVM single-org with EMPTY admin_team_set — `_verify_live_auth` MUST still pass `db`
    # to `resolve_effective_org_user` and disconnect immediately when membership is revoked!
    byovm_settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.sse-byovm",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        GITHUB_ORG="acme",
        BISECT_ADMIN_TEAMS="",
    )
    assert not byovm_settings.admin_team_set
    byovm_client, byovm_factory = _make_app_and_factory(byovm_settings)
    with byovm_factory() as db:
        org = Organization(
            github_account_id=31001,
            github_login="acme",
            account_type="Organization",
            installation_id=81001,
            installation_status="active",
            setup_complete=True,
        )
        alice = GitHubUser(github_id=32001, login="alice-sse", is_org_member=True, org_role="member")
        db.add_all([org, alice])
        db.flush()
        db.add(OrgMembership(org_id=org.id, user_id=alice.id, role="member"))
        db.commit()
        org_id = org.id

    live_state = {"revoked": False, "saw_db_on_recheck": False, "calls": 0}

    def _byovm_live_check(
        _settings: Settings,
        login: str,
        *,
        org_login: str,
        db: Session | None = None,
        **_kw: Any,
    ) -> tuple[bool, str | None] | None:
        live_state["calls"] += 1
        # Simulate BYOVM DB-backed GitHub App: only has creds when `db` is provided!
        if db is None:
            return None
        if live_state["calls"] >= 2:
            live_state["saw_db_on_recheck"] = True
        if live_state["revoked"]:
            return (False, None)
        return (True, "member") if (login == "alice-sse" and org_login == "acme") else (False, None)

    monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _byovm_live_check)

    hdr_byovm = _cookie_headers("alice-sse", role="member", org="acme", active_org_id=org_id)
    events_byovm: list[str] = []
    with byovm_client.stream("GET", "/api/pulls/stream", headers=hdr_byovm) as resp:
        assert resp.status_code == 200
        for line in resp.iter_lines():
            if line.startswith("event:"):
                ev = line.split(":", 1)[1].strip()
                events_byovm.append(ev)
                if ev == "snapshot":
                    live_state["revoked"] = True
                    clear_org_role_cache()
                elif ev == "auth_expired":
                    break

    assert "snapshot" in events_byovm
    assert "auth_expired" in events_byovm
    assert live_state["saw_db_on_recheck"] is True

    # Part B: Multi-org / SaaS with switched X-Bisect-Org: user remains active admin in Org A,
    # streams Org B via X-Bisect-Org, then has Org B membership deleted in DB -> immediate disconnect!
    saas_settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.sse-saas",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ADMIN_TEAMS="",
    )
    saas_client, saas_factory = _make_app_and_factory(saas_settings)
    ids = _seed_two_orgs(saas_factory)
    with saas_factory() as db:
        alice = db.scalar(select(GitHubUser).where(GitHubUser.login == "alice-a"))
        assert alice is not None
        db.add(OrgMembership(org_id=ids["org_b"], user_id=alice.id, role="member"))
        db.commit()
        alice_id = alice.id

    def _saas_live_check(
        _settings: Settings,
        login: str,
        *,
        org_login: str,
        **_kw: Any,
    ) -> tuple[bool, str | None]:
        if login == "alice-a" and org_login == "org-a":
            return (True, "admin")
        if login == "alice-a" and org_login == "org-b":
            return (True, "member")
        return (False, None)

    monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _saas_live_check)

    hdr_switched = {
        **_cookie_headers("alice-a", role="admin", org="org-a", active_org_id=ids["org_a"]),
        "X-Bisect-Org": "org-b",
    }
    events_saas: list[str] = []
    with saas_client.stream("GET", "/api/pulls/stream", headers=hdr_switched) as resp:
        assert resp.status_code == 200
        for line in resp.iter_lines():
            if line.startswith("event:"):
                ev = line.split(":", 1)[1].strip()
                events_saas.append(ev)
                if ev == "snapshot":
                    # Revoke ONLY Alice's Org B DB membership while Org A stays active!
                    with saas_factory() as db:
                        db.execute(
                            delete(OrgMembership).where(
                                OrgMembership.org_id == ids["org_b"],
                                OrgMembership.user_id == alice_id,
                            )
                        )
                        db.commit()
                elif ev == "auth_expired":
                    break

    assert "snapshot" in events_saas
    assert "auth_expired" in events_saas


# ---------------------------------------------------------------------------
# 7. [P2] Per-org RepoCluster name uniqueness + NULL-org partial unique index
# ---------------------------------------------------------------------------


def test_repo_clusters_allow_same_name_across_orgs_and_enforce_per_org_uniqueness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.clusters",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    client, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)

    with factory() as db:
        repo_a2 = Repo(org_id=ids["org_a"], name="web", full_name="org-a/web")
        repo_b2 = Repo(org_id=ids["org_b"], name="web", full_name="org-b/web")
        db.add_all([repo_a2, repo_b2])
        db.commit()
        repo_a2_id = repo_a2.id
        repo_b2_id = repo_b2.id

    def _fake_live(
        _settings: Settings, login: str, *, org_login: str, **_kw: Any
    ) -> tuple[bool, str | None]:
        if (login, org_login) in {("alice-a", "org-a"), ("bob-b", "org-b")}:
            return (True, "admin")
        return (False, None)

    monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _fake_live)

    hdr_a = _cookie_headers("alice-a", org="org-a", active_org_id=ids["org_a"])
    hdr_b = _cookie_headers("bob-b", org="org-b", active_org_id=ids["org_b"])

    # Org A creates cluster named "core".
    r_a = client.post(
        "/api/clusters",
        json={"name": "core", "description": "Org A core", "repo_ids": [ids["repo_a"], repo_a2_id]},
        headers=hdr_a,
    )
    assert r_a.status_code == 200, r_a.text

    # Org B ALSO creates a cluster named "core" — must succeed without global collision!
    r_b = client.post(
        "/api/clusters",
        json={"name": "core", "description": "Org B core", "repo_ids": [ids["repo_b"], repo_b2_id]},
        headers=hdr_b,
    )
    assert r_b.status_code == 200, r_b.text
    assert r_a.json()["id"] != r_b.json()["id"]

    # Duplicate name within the SAME org is rejected with 409.
    r_dup = client.post(
        "/api/clusters",
        json={"name": "core", "repo_ids": [ids["repo_a"], repo_a2_id]},
        headers=hdr_a,
    )
    assert r_dup.status_code == 409

    # Each org sees only its own "core" cluster.
    list_a = client.get("/api/clusters", headers=hdr_a).json()["items"]
    list_b = client.get("/api/clusters", headers=hdr_b).json()["items"]
    assert [(c["name"], c["description"]) for c in list_a] == [("core", "Org A core")]
    assert [(c["name"], c["description"]) for c in list_b] == [("core", "Org B core")]

    # DB constraints enforce BOTH `(org_id, name)` uniqueness AND partial unique index on NULL org_id.
    with factory() as db:
        db.add(RepoCluster(org_id=None, name="core"))
        db.commit()

        db.add(RepoCluster(org_id=None, name="core"))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

        db.add(RepoCluster(org_id=ids["org_a"], name="core"))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

    # Verify Alembic 0024 migration cleanly replaces 0017's global unique index ix_repo_clusters_name
    # with per-org (org_id, name) + partial NULL-org uniqueness and reverses cleanly on downgrade.
    from sqlalchemy import MetaData, Table

    api_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "cluster_0024.db"
    sqlite_url = f"sqlite:///{db_file}"
    monkeypatch.setenv("DATABASE_URL", sqlite_url)
    get_settings.cache_clear()
    try:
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
        md = MetaData()
        for tname, tbl in Base.metadata.tables.items():
            if tname in new_tables:
                continue
            cols = [
                col._copy()
                for col in tbl.columns
                if not (tname in org_id_tables and col.name == "org_id")
                and not (tname == "bot_review_runs" and col.name == "trace_r2_key")
            ]
            Table(tname, md, *cols)
        mig_eng = create_engine(sqlite_url)
        md.create_all(mig_eng)
        with mig_eng.begin() as conn:
            conn.execute(text("DROP INDEX IF EXISTS ix_repo_clusters_name"))
            conn.execute(text("CREATE UNIQUE INDEX ix_repo_clusters_name ON repo_clusters (name)"))
        mig_eng.dispose()

        cfg = AlembicConfig(str(api_dir / "alembic.ini"))
        cfg.set_main_option("script_location", str(api_dir / "alembic"))
        cfg.set_main_option("sqlalchemy.url", sqlite_url)
        alembic_command.stamp(cfg, "0023_llm_usage_events")
        alembic_command.upgrade(cfg, "head")

        check_eng = create_engine(sqlite_url)
        with check_eng.begin() as conn:
            conn.execute(text("INSERT INTO organizations (id, github_login) VALUES (1, 'o1'), (2, 'o2')"))
            conn.execute(
                text(
                    "INSERT INTO repo_clusters (org_id, name, auto_suggested) "
                    "VALUES (1, 'core', 0), (2, 'core', 0)"
                )
            )
            conn.execute(
                text("INSERT INTO repo_clusters (org_id, name, auto_suggested) VALUES (NULL, 'legacy', 0)")
            )
        with pytest.raises(IntegrityError):
            with check_eng.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO repo_clusters (org_id, name, auto_suggested) VALUES (NULL, 'legacy', 0)"
                    )
                )
        with pytest.raises(IntegrityError):
            with check_eng.begin() as conn:
                conn.execute(
                    text("INSERT INTO repo_clusters (org_id, name, auto_suggested) VALUES (1, 'core', 0)")
                )
        with check_eng.begin() as conn:
            conn.execute(text("DELETE FROM repo_clusters"))
        check_eng.dispose()

        alembic_command.downgrade(cfg, "0023_llm_usage_events")
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# 8. [P2] `/api/analytics/usage` (+ sibling endpoints) honor per-org budgets & models
# ---------------------------------------------------------------------------


def test_usage_analytics_honors_per_org_budgets_spend_and_models(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.usage-orgs",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ENCRYPTION_KEYS=enc_key,
        BISECT_DAILY_BUDGET_USD=60.0,
        BISECT_MONTHLY_BUDGET_USD=1200.0,
        GEMINI_REVIEW_MODEL="gemini-4-neon",
    )
    client, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)

    def _fake_live(
        _settings: Settings, login: str, *, org_login: str, **_kw: Any
    ) -> tuple[bool, str | None]:
        if (login, org_login) in {("alice-a", "org-a"), ("bob-b", "org-b")}:
            return (True, "admin")
        return (False, None)

    monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _fake_live)

    now = datetime.now(UTC)
    with factory() as db:
        org_a = db.get(Organization, ids["org_a"])
        org_b = db.get(Organization, ids["org_b"])
        assert org_a is not None and org_b is not None
        org_a.daily_spend_cap_usd = 15.0
        org_a.monthly_spend_cap_usd = 300.0
        org_b.daily_spend_cap_usd = 85.0
        org_b.monthly_spend_cap_usd = 2500.0

        save_model_overrides(
            db,
            review_model="claude-opus-4-6",
            fast_model="claude-sonnet-4-6",
            provider="anthropic",
            actor="alice-a",
            org_id=ids["org_a"],
        )
        save_model_overrides(
            db,
            review_model="gpt-5.4",
            fast_model="gpt-5.4-mini",
            provider="openai",
            actor="bob-b",
            org_id=ids["org_b"],
        )

        # Seed distinct API-billed runs and KB snapshots in Org A and Org B today.
        db.add_all(
            [
                BotReviewRun(
                    repo_id=ids["repo_a"],
                    pr_number=1,
                    source="bisect",
                    backend="gemini-api",
                    model="claude-opus-4-6",
                    status="completed",
                    cost_usd=3.0,
                    started_at=now,
                    completed_at=now,
                ),
                BotReviewRun(
                    repo_id=ids["repo_b"],
                    pr_number=2,
                    source="bisect",
                    backend="gemini-api",
                    model="gpt-5.4",
                    status="completed",
                    cost_usd=12.0,
                    started_at=now,
                    completed_at=now,
                ),
                KbSnapshot(
                    repo_id=ids["repo_a"],
                    version_id="v-a1",
                    commit_sha="a" * 40,
                    is_current=True,
                    prompt_tokens=100_000,
                    cached_tokens=0,
                    output_tokens=10_000,
                    cost_usd=1.5,
                    created_at=now,
                ),
                KbSnapshot(
                    repo_id=ids["repo_b"],
                    version_id="v-b1",
                    commit_sha="b" * 40,
                    is_current=True,
                    prompt_tokens=100_000,
                    cached_tokens=0,
                    output_tokens=10_000,
                    cost_usd=4.0,
                    created_at=now,
                ),
            ]
        )
        db.commit()

    hdr_a = _cookie_headers("alice-a", org="org-a", active_org_id=ids["org_a"])
    hdr_b = _cookie_headers("bob-b", org="org-b", active_org_id=ids["org_b"])

    usage_a = client.get("/api/analytics/usage", headers=hdr_a)
    assert usage_a.status_code == 200, usage_a.text
    body_a = usage_a.json()
    assert body_a["budget"]["daily_budget_usd"] == 15.0
    assert body_a["budget"]["monthly_budget_usd"] == 300.0
    assert body_a["budget"]["today_utc_usd"] == 3.0
    assert body_a["budget"]["mtd_kb_usd"] == 1.5
    assert body_a["kb"]["schedule"]["model"] == "claude-opus-4-6"
    assert body_a["kb"]["schedule"]["indexed_repos"] == ["org-a/api"]

    usage_b = client.get("/api/analytics/usage", headers=hdr_b)
    assert usage_b.status_code == 200, usage_b.text
    body_b = usage_b.json()
    assert body_b["budget"]["daily_budget_usd"] == 85.0
    assert body_b["budget"]["monthly_budget_usd"] == 2500.0
    assert body_b["budget"]["today_utc_usd"] == 12.0
    assert body_b["budget"]["mtd_kb_usd"] == 4.0
    assert body_b["kb"]["schedule"]["model"] == "gpt-5.4"
    assert body_b["kb"]["schedule"]["indexed_repos"] == ["org-b/api"]

    # Sibling endpoints (`/api/analytics/export?dataset=kb` and `/api/settings/repos`)
    # also isolate repos, KB spend, and compute KB costs using each org's effective model.
    exp_a = client.get("/api/analytics/export", params={"dataset": "kb", "fmt": "json"}, headers=hdr_a).json()
    exp_b = client.get("/api/analytics/export", params={"dataset": "kb", "fmt": "json"}, headers=hdr_b).json()
    assert [r["repository"] for r in exp_a["items"]] == ["org-a/api"]
    assert [r["repository"] for r in exp_b["items"]] == ["org-b/api"]
    assert exp_a["items"][0]["uncached_input_cost_usd"] != exp_b["items"][0]["uncached_input_cost_usd"]

    repos_a = client.get("/api/settings/repos", headers=hdr_a).json()
    repos_b = client.get("/api/settings/repos", headers=hdr_b).json()
    assert [r["full_name"] for r in repos_a["items"]] == ["org-a/api"]
    assert [r["full_name"] for r in repos_b["items"]] == ["org-b/api"]
    assert repos_a["kb_spend_summary"]["review_model"] == "claude-opus-4-6"
    assert repos_a["kb_spend_summary"]["mtd_kb_usd"] == 1.5
    assert repos_a["items"][0]["kb_cost_estimate"]["review_model"] == "claude-opus-4-6"
    assert repos_b["kb_spend_summary"]["review_model"] == "gpt-5.4"
    assert repos_b["kb_spend_summary"]["mtd_kb_usd"] == 4.0
    assert repos_b["items"][0]["kb_cost_estimate"]["review_model"] == "gpt-5.4"
