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


