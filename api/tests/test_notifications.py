from __future__ import annotations

from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.models import AdminAuditLog, AppSetting, Base
from roe_bisect.notification_settings import (
    NOTIFICATION_SETTINGS_KEY,
    clear_saved_webhook,
    effective_notification_settings,
    mask_slack_webhook_url,
    resolve_notification_config,
    save_notification_settings,
    validate_slack_webhook_url,
)
from roe_bisect.server.app import create_app

# Built from parts so secret scanners do not flag this obviously fake fixture.
VALID_WEBHOOK = "https://hooks.slack.com/services/" + "/".join(
    ["T01234567", "B01234567", "abcdefghijklmnopqrstuvwx"]
)
VALID_TRIGGER = "https://hooks.slack.com/triggers/T01234567/1234567890/abcdef1234567890"


def _make_session_factory():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def test_validate_slack_webhook_url_accepts_valid_and_blocks_ssrf() -> None:
    assert validate_slack_webhook_url(f"  {VALID_WEBHOOK}  ") == VALID_WEBHOOK
    assert validate_slack_webhook_url(VALID_TRIGGER) == VALID_TRIGGER
    assert mask_slack_webhook_url(VALID_WEBHOOK) == "https://hooks.slack.com/services/••••uvwx"
    assert mask_slack_webhook_url(VALID_TRIGGER) == "https://hooks.slack.com/triggers/••••7890"

    invalid_urls = [
        "",
        "http://hooks.slack.com/services/T1234/B1234/secret1234",  # non-https
        "https://evil.example.com/services/T1234/B1234/secret1234",  # wrong host
        "https://169.254.169.254/latest/meta-data/",  # cloud metadata SSRF
        "https://hooks.slack.com:8443/services/T1234/B1234/secret1234",  # custom port
        "https://user:pass@hooks.slack.com/services/T1234/B1234/secret1234",  # credentials
        "https://hooks.slack.com/services/T1234/B1234/secret1234?foo=bar",  # query string
        "https://hooks.slack.com/services/T1234/../secret1234/abcd",  # traversal
        "https://hooks.slack.com/services/T1234/%2e%2e/secret12345678",  # encoded traversal
        "https://hooks.slack.com/services/T1234/B1234/secret%2Fextra123",  # encoded slash
        "https://hooks.slack.com/api/chat.postMessage",  # wrong path
        "https://hooks.slack.com/services/T1234/short",  # incomplete
    ]
    for bad in invalid_urls:
        with pytest.raises(ValueError):
            validate_slack_webhook_url(bad)


def test_notification_settings_encrypts_at_rest_and_handles_secret_rotation() -> None:
    factory = _make_session_factory()
    settings = Settings(
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET="super-secret-key-v1-0123456789abcdef",
    )
    with factory() as db:
        before, after = save_notification_settings(
            db, settings, actor="jordan", enabled=True, webhook_url=VALID_WEBHOOK
        )
        db.commit()

        assert before["has_saved_webhook"] is False
        assert after["has_saved_webhook"] is True
        assert after["webhook_masked"] == "https://hooks.slack.com/services/••••uvwx"
        # Raw webhook secret must NEVER appear in audit diff or stored DB JSON
        assert VALID_WEBHOOK not in str(after)
        raw_row = db.get(AppSetting, NOTIFICATION_SETTINGS_KEY)
        assert raw_row is not None
        assert "webhook_url_enc" in raw_row.value_json
        assert "webhook_url_plain" not in raw_row.value_json
        assert VALID_WEBHOOK not in str(raw_row.value_json)

        resolved = resolve_notification_config(db, settings)
        assert resolved.enabled is True
        assert resolved.webhook_url == VALID_WEBHOOK
        assert resolved.effective_source == "settings_webhook"
        assert resolved.decrypt_error is False

        eff = effective_notification_settings(db, settings)
        assert eff.oncall_slack_webhook_url == VALID_WEBHOOK
        assert eff.audit_slack_enabled is True

        # Simulate rotating BISECT_SESSION_SECRET -> graceful decrypt_error without crashing
        rotated = Settings(
            BISECT_REQUIRE_AUTH=True,
            BISECT_SESSION_SECRET="different-rotated-secret-v2-fedcba9876",
        )
        broken = resolve_notification_config(db, rotated)
        assert broken.decrypt_error is True
        assert broken.webhook_url is None
        assert broken.has_saved_webhook is True

        # Clearing saved webhook removes encrypted payload while keeping enabled toggle
        clear_saved_webhook(db, settings, actor="jordan")
        db.commit()
        cleared = resolve_notification_config(db, settings)
        assert cleared.has_saved_webhook is False
        assert cleared.webhook_url is None
        assert cleared.enabled is True


def test_notification_settings_api_endpoints_and_test_delivery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory = _make_session_factory()
    settings = Settings(
        BISECT_REQUIRE_AUTH=False,
        BISECT_SESSION_SECRET="test-session-secret-0123456789abcdef",
        BISECT_PUBLIC_URL="https://bisect.example.com",
    )
    app = create_app(settings)

    def _override_db():
        with factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    # Initial unconfigured state
    r0 = client.get("/api/settings/notifications")
    assert r0.status_code == 200
    body0 = r0.json()
    assert body0["effective_source"] == "none"
    assert body0["has_saved_webhook"] is False

    # Reject SSRF URL and whitespace-only webhook with 422
    bad = client.put(
        "/api/settings/notifications",
        json={"webhook_url": "http://127.0.0.1:8000/internal"},
    )
    assert bad.status_code == 422

    blank = client.put(
        "/api/settings/notifications",
        json={"webhook_url": "   "},
    )
    assert blank.status_code == 422

    # Save valid webhook; response never exposes plaintext URL
    saved = client.put(
        "/api/settings/notifications",
        json={"enabled": True, "webhook_url": VALID_WEBHOOK},
    )
    assert saved.status_code == 200
    sbody = saved.json()
    assert sbody["effective_source"] == "settings_webhook"
    assert sbody["webhook_configured"] is True
    assert sbody["webhook_masked"] == "https://hooks.slack.com/services/••••uvwx"
    assert VALID_WEBHOOK not in saved.text

    # Toggle enabled off without wiping saved webhook
    paused = client.put("/api/settings/notifications", json={"enabled": False})
    assert paused.status_code == 200
    assert paused.json()["enabled"] is False
    assert paused.json()["has_saved_webhook"] is True

    # Mock httpx.post for "Send test alert" (works even while scheduled alerts are paused)
    posted: list[dict[str, Any]] = []

    def _fake_post(url: str, **kwargs: Any) -> httpx.Response:
        posted.append({"url": url, "kwargs": kwargs})
        return httpx.Response(200, text="ok", request=httpx.Request("POST", url))

    monkeypatch.setattr("roe_bisect.audits.runner.httpx.post", _fake_post)

    test_resp = client.post("/api/settings/notifications/test", json={})
    assert test_resp.status_code == 200
    assert test_resp.json()["ok"] is True
    assert test_resp.json()["delivery_method"] == "webhook"
    assert len(posted) == 1
    assert posted[0]["url"] == VALID_WEBHOOK
    assert posted[0]["kwargs"]["follow_redirects"] is False

    # Audit logs must NEVER contain raw webhook secret
    with factory() as db:
        logs = db.scalars(select(AdminAuditLog)).all()
        assert len(logs) >= 2
        for entry in logs:
            assert VALID_WEBHOOK not in str(entry.before_json or "")
            assert VALID_WEBHOOK not in str(entry.after_json or "")

    # Delete saved webhook
    deleted = client.delete("/api/settings/notifications/webhook")
    assert deleted.status_code == 200
    assert deleted.json()["has_saved_webhook"] is False
    assert deleted.json()["effective_source"] == "none"

    # Test alert when unconfigured returns 422
    unconf = client.post("/api/settings/notifications/test", json={})
    assert unconf.status_code == 422


def test_invalid_env_webhook_falls_back_cleanly_to_slack_bot() -> None:
    factory = _make_session_factory()
    settings = Settings(
        BISECT_REQUIRE_AUTH=False,
        BISECT_ONCALL_SLACK_WEBHOOK_URL="http://not-valid.example.com/bad",
        BISECT_SLACK_WEBHOOK_URL="https://evil.example.com/services/T1234/B1234/secret1234",
        BISECT_SLACK_BOT_TOKEN="xoxb-test-token-123",
        BISECT_ONCALL_SLACK_CHANNEL="C01234567",
    )
    with factory() as db:
        resolved = resolve_notification_config(db, settings)
        assert resolved.effective_source == "env_bot"
        assert resolved.webhook_url is None

        eff = effective_notification_settings(db, settings)
        assert eff.oncall_slack_webhook_url is None
        assert eff.slack_webhook_url is None
        assert eff.slack_bot_token == "xoxb-test-token-123"
        assert eff.oncall_slack_channel == "C01234567"




def test_cloudflare_saas_cron_tick_sends_org_scoped_weekly_digests_and_retries_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import UTC, datetime, timedelta

    import roe_bisect.scheduler as sched_mod
    from roe_bisect.audits.runner import format_weekly_oncall_digest
    from roe_bisect.models import (
        BotFinding,
        BotReviewRun,
        Organization,
        OrgSetting,
        PullRequest,
        Repo,
        RepoAuditFinding,
    )

    factory = _make_session_factory()
    now_monday = datetime(2026, 12, 28, 7, 15, tzinfo=UTC)  # Monday >= 07:00 UTC
    recent = now_monday - timedelta(hours=12)

    class _FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):  # type: ignore[override]
            return now_monday if tz is not None else now_monday.replace(tzinfo=None)

    monkeypatch.setattr(sched_mod, "datetime", _FrozenDateTime)

    org_a_webhook = "https://hooks.slack.com/services/" + "/".join(
        ["TAAAAAAAA", "BAAAAAAAA", "ORGAWEEKLYDIGEST1234"]
    )
    org_b_webhook = "https://hooks.slack.com/services/" + "/".join(
        ["TBBBBBBBB", "BBBBBBBBB", "ORGBSUSPENDED1234567"]
    )
    env_webhook = "https://hooks.slack.com/services/" + "/".join(
        ["TCCCCCCCC", "BCCCCCCCC", "HOSTENVSHOULDNOTLEAK"]
    )

    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET="saas-digest-session-secret-0123456789abcdef",
        BISECT_PUBLIC_URL="https://bisect.example.com",
        BISECT_SLACK_WEBHOOK_URL=env_webhook,
        BISECT_AUDIT_WEEKDAY_UTC=0,
        BISECT_AUDIT_HOUR_UTC=7,
    )

    with factory() as db:
        org_a = Organization(
            github_account_id=1001,
            github_login="roe-ai",
            account_type="Organization",
            installation_id=191376862,
            installation_status="active",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=1002,
            github_login="suspended-org",
            account_type="Organization",
            installation_id=191376863,
            installation_status="suspended",
            setup_complete=True,
        )
        org_c = Organization(
            github_account_id=1003,
            github_login="unconfigured-org",
            account_type="Organization",
            installation_id=191376864,
            installation_status="active",
            setup_complete=True,
        )
        db.add_all([org_a, org_b, org_c])
        db.flush()

        repo_a = Repo(full_name="roe-ai/bisect", name="bisect", org_id=org_a.id)
        repo_c = Repo(full_name="unconfigured-org/app", name="app", org_id=org_c.id)
        db.add_all([repo_a, repo_c])
        db.flush()

        # Global legacy AppSetting must NEVER leak into SaaS orgs.
        save_notification_settings(
            db, settings, actor="legacy", enabled=True, weekly_digest_enabled=True, webhook_url=env_webhook
        )
        # Org A & Org B configure org-scoped webhooks in org_settings.
        save_notification_settings(
            db,
            settings,
            actor="jordan",
            enabled=True,
            weekly_digest_enabled=True,
            webhook_url=org_a_webhook,
            org_id=org_a.id,
            allow_app_fallback=False,
            allow_env_fallback=False,
        )
        save_notification_settings(
            db,
            settings,
            actor="other",
            enabled=True,
            weekly_digest_enabled=True,
            webhook_url=org_b_webhook,
            org_id=org_b.id,
            allow_app_fallback=False,
            allow_env_fallback=False,
        )

        # Add PR, 1 completed real run, 1 shadow run (excluded), and 1 finding for Org A + Org C.
        real_run = BotReviewRun(
            repo_id=repo_a.id,
            pr_number=101,
            source="bisect",
            status="completed",
            shadow_mode=False,
            confidence_score=5,
            started_at=recent,
            completed_at=recent,
        )
        shadow_run = BotReviewRun(
            repo_id=repo_a.id,
            pr_number=101,
            source="bisect",
            status="completed",
            shadow_mode=True,  # Must be excluded to match Analytics
            confidence_score=4,
            started_at=recent,
            completed_at=recent,
        )
        db.add_all(
            [
                PullRequest(
                    repo_id=repo_a.id,
                    number=101,
                    title="Real PR",
                    state="MERGED",
                    author_login="example-dev",
                    created_at_github=recent,
                    updated_at_github=recent,
                    merged_at=recent,
                ),
                PullRequest(
                    repo_id=repo_c.id,
                    number=202,
                    title="Org C PR",
                    state="MERGED",
                    author_login="otherdev",
                    created_at_github=recent,
                    updated_at_github=recent,
                    merged_at=recent,
                ),
                real_run,
                shadow_run,
            ]
        )
        db.flush()
        db.add_all(
            [
                BotFinding(
                    run_id=real_run.id,
                    repo_id=repo_a.id,
                    pr_number=101,
                    source="bisect",
                    fingerprint="fp-bug-a",
                    path="api/app.py",
                    severity="P1",
                    status="addressed",
                    title="Bug A",
                    body="Details",
                    created_at_github=recent,
                ),
                RepoAuditFinding(
                    repo_id=repo_a.id,
                    audit_kind="security",
                    fingerprint="fp-org-a-1",
                    category="auth",
                    severity="P1",
                    title="Org A Security Finding",
                    status="open",
                ),
                RepoAuditFinding(
                    repo_id=repo_c.id,
                    audit_kind="security",
                    fingerprint="fp-org-c-1",
                    category="auth",
                    severity="P0",
                    title="Org C Secret Finding",
                    status="open",
                ),
            ]
        )
        db.commit()

        # Verify format_weekly_oncall_digest isolates Org A from Org C's P0 finding.
        health_a = format_weekly_oncall_digest(db, settings, org_id=org_a.id, org_login="roe-ai")
        assert health_a is not None
        assert "(roe-ai)" in health_a
        assert "`0` P0 · `1` P1" in health_a
        assert "Org C Secret Finding" not in health_a

        org_a_id = org_a.id

    # 1. Simulate transient Slack failure -> week_tag must NOT be stamped so next tick retries.
    attempts: list[tuple[str | None, str]] = []
    fail_mode = {"fail": True}

    def _fake_send(cfg: Settings, text: str) -> bool:
        attempts.append((cfg.oncall_slack_webhook_url, text))
        return not fail_mode["fail"]

    monkeypatch.setattr(sched_mod, "send_oncall_slack_message", _fake_send)
    res_fail = sched_mod.run_cloudflare_cron_tick(factory, settings)
    assert res_fail["oncall_digest_sent"] is False
    assert res_fail["pr_digest_sent"] is False
    assert len(attempts) == 2
    assert all(url == org_a_webhook for url, _ in attempts)

    # 2. Next 15-minute cron tick succeeds -> delivers both Repo Health & PR digests strictly for Org A.
    attempts.clear()
    fail_mode["fail"] = False
    res_ok = sched_mod.run_cloudflare_cron_tick(factory, settings)
    assert res_ok["oncall_digest_sent"] is True
    assert res_ok["pr_digest_sent"] is True
    assert res_ok["oncall_digests_sent"] == 1
    assert res_ok["pr_digests_sent"] == 1
    assert len(attempts) == 2
    assert all(url == org_a_webhook for url, _ in attempts)
    health_msg, pr_msg = attempts[0][1], attempts[1][1]
    assert "Bisect Weekly Repo Health Digest (roe-ai)" in health_msg
    assert "`0` P0 · `1` P1" in health_msg
    assert "Bisect Weekly PR Digest (roe-ai, last 7d)" in pr_msg
    assert "*Merged PRs:* 1 · *Bisect reviews:* 1 (1 clean 5/5)" in pr_msg
    assert env_webhook not in str(attempts)
    assert org_b_webhook not in str(attempts)

    # 3. Third cron tick in same ISO week deduplicates cleanly (0 messages sent).
    attempts.clear()
    res_dup = sched_mod.run_cloudflare_cron_tick(factory, settings)
    assert res_dup["oncall_digest_sent"] is False
    assert res_dup["pr_digest_sent"] is False
    assert attempts == []

    with factory() as db:
        assert db.get(OrgSetting, (org_a_id, sched_mod.LAST_WEEKLY_ONCALL_DIGEST_KEY)) is not None
        assert db.get(OrgSetting, (org_a_id, sched_mod.LAST_WEEKLY_PR_DIGEST_KEY)) is not None


def test_d1_migration_0008_backfills_only_single_org_databases() -> None:
    import sqlite3
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[2]
    sql_path = repo_root / "cloud" / "migrations" / "0008_org_notification_settings.sql"
    sql = sql_path.read_text(encoding="utf-8")

    # Single-org DB: backfills notification_settings_v1 into org_settings idempotently.
    conn1 = sqlite3.connect(":memory:")
    conn1.executescript(
        """
        CREATE TABLE organizations (id INTEGER PRIMARY KEY, github_login TEXT);
        CREATE TABLE app_settings (key TEXT PRIMARY KEY, value_json TEXT, updated_at TEXT);
        CREATE TABLE org_settings (org_id INTEGER, key TEXT, value_json TEXT, updated_at TEXT, PRIMARY KEY (org_id, key));
        INSERT INTO organizations (id, github_login) VALUES (1, 'roe-ai');
        INSERT INTO app_settings (key, value_json, updated_at) VALUES ('notification_settings_v1', '{"enabled":true}', '2026-12-16');
        """
    )
    conn1.executescript(sql)
    conn1.executescript(sql)  # Idempotent re-run
    rows1 = conn1.execute("SELECT org_id, key, value_json FROM org_settings").fetchall()
    assert rows1 == [(1, "notification_settings_v1", '{"enabled":true}')]
    conn1.close()

    # Multi-org DB: must NOT copy global notification_settings_v1 to any org.
    conn2 = sqlite3.connect(":memory:")
    conn2.executescript(
        """
        CREATE TABLE organizations (id INTEGER PRIMARY KEY, github_login TEXT);
        CREATE TABLE app_settings (key TEXT PRIMARY KEY, value_json TEXT, updated_at TEXT);
        CREATE TABLE org_settings (org_id INTEGER, key TEXT, value_json TEXT, updated_at TEXT, PRIMARY KEY (org_id, key));
        INSERT INTO organizations (id, github_login) VALUES (1, 'org-a'), (2, 'org-b');
        INSERT INTO app_settings (key, value_json, updated_at) VALUES ('notification_settings_v1', '{"enabled":true}', '2026-12-16');
        """
    )
    conn2.executescript(sql)
    rows2 = conn2.execute("SELECT org_id, key FROM org_settings").fetchall()
    assert rows2 == []
    conn2.close()


def test_alembic_0032_backfill_single_org_and_offline_sql_safe(tmp_path: Any) -> None:
    import importlib.util
    from pathlib import Path

    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import text

    repo_root = Path(__file__).resolve().parents[2]
    mig_path = repo_root / "api" / "alembic" / "versions" / "0032_org_notification_settings.py"
    spec = importlib.util.spec_from_file_location("mig_0032", mig_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # 1. Offline --sql generation must not crash.
    offline_ctx = MigrationContext.configure(dialect_name="postgresql", opts={"as_sql": True})
    with Operations.context(offline_ctx):
        mod.upgrade()

    # 2. Single-org DB backfills cleanly & idempotently.
    eng1 = create_engine(f"sqlite:///{tmp_path / 'mig_0032_single.db'}")
    with eng1.begin() as conn:
        conn.execute(text("CREATE TABLE organizations (id INTEGER PRIMARY KEY, github_login TEXT)"))
        conn.execute(text("CREATE TABLE app_settings (key TEXT PRIMARY KEY, value_json TEXT, updated_at TEXT)"))
        conn.execute(
            text(
                "CREATE TABLE org_settings "
                "(org_id INTEGER, key TEXT, value_json TEXT, updated_at TEXT, PRIMARY KEY (org_id, key))"
            )
        )
        conn.execute(text("INSERT INTO organizations (id, github_login) VALUES (1, 'roe-ai')"))
        conn.execute(
            text(
                "INSERT INTO app_settings (key, value_json, updated_at) "
                "VALUES ('notification_settings_v1', :val, '2026-12-16')"
            ),
            {"val": '{"enabled":true}'},
        )
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mod.upgrade()
            mod.upgrade()  # idempotent
        rows = conn.execute(text("SELECT org_id, key, value_json FROM org_settings")).fetchall()
        assert rows == [(1, "notification_settings_v1", '{"enabled":true}')]

    # 3. Multi-org DB must not copy global notification_settings_v1.
    eng2 = create_engine(f"sqlite:///{tmp_path / 'mig_0032_multi.db'}")
    with eng2.begin() as conn:
        conn.execute(text("CREATE TABLE organizations (id INTEGER PRIMARY KEY, github_login TEXT)"))
        conn.execute(text("CREATE TABLE app_settings (key TEXT PRIMARY KEY, value_json TEXT, updated_at TEXT)"))
        conn.execute(
            text(
                "CREATE TABLE org_settings "
                "(org_id INTEGER, key TEXT, value_json TEXT, updated_at TEXT, PRIMARY KEY (org_id, key))"
            )
        )
        conn.execute(text("INSERT INTO organizations (id, github_login) VALUES (1, 'a'), (2, 'b')"))
        conn.execute(
            text(
                "INSERT INTO app_settings (key, value_json, updated_at) "
                "VALUES ('notification_settings_v1', :val, '2026-12-16')"
            ),
            {"val": '{"enabled":true}'},
        )
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mod.upgrade()
        rows = conn.execute(text("SELECT org_id, key FROM org_settings")).fetchall()
        assert rows == []
