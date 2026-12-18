from __future__ import annotations

import time
from collections.abc import Generator
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.backend_settings import (
    clear_backend_override,
    effective_settings,
    load_backend_override,
    resolve_backend,
    save_backend_override,
)
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.models import Base
from roe_bisect.server import app as app_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import SESSION_COOKIE, clear_org_role_cache, sign_payload

SECRET = "backend-toggle-test-secret-2026"


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "github_org": "roe-ai",
        "backend": "gemini-api",
        "enable_agy": True,
        "require_auth": True,
        "session_secret": SECRET,
        "github_oauth_client_id": "cid_123",
        "github_oauth_client_secret": "csec_456",
        "public_url": "https://bisect.example.com",
        "cors_origins": "https://bisect.example.com",
        "cookie_secure": False,
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)


def _make_client(settings: Settings) -> tuple[TestClient, sessionmaker[Session]]:
    clear_org_role_cache()
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=True)
    app = create_app(settings_override=settings)

    def override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    return TestClient(app), factory


def _cookie(login: str, role: str = "member") -> dict[str, str]:
    payload = {
        "login": login,
        "role": role,
        "org": "roe-ai",
        "exp": int(time.time()) + 3600,
    }
    return {"Cookie": f"{SESSION_COOKIE}={sign_payload(payload, SECRET)}"}


def test_override_helpers_select_effective_backend() -> None:
    settings = _settings(backend="gemini-api")
    engine = create_engine("sqlite+pysqlite:///:memory:", poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        assert load_backend_override(session) is None
        assert resolve_backend(session, settings) == "gemini-api"
        assert effective_settings(session, settings).backend == "gemini-api"

        saved = save_backend_override(session, "agy", "alice")
        session.commit()
        assert saved["backend"] == "agy"
        assert load_backend_override(session)["updated_by"] == "alice"
        assert resolve_backend(session, settings) == "agy"
        assert effective_settings(session, settings).backend == "agy"

        clear_backend_override(session)
        session.commit()
        assert load_backend_override(session) is None
        assert resolve_backend(session, settings) == "gemini-api"


def test_reviewer_backend_api_admin_gate_and_healthz(monkeypatch: Any) -> None:
    app_mod._AGY_STATUS_CACHE.clear()
    monkeypatch.setattr(
        app_mod,
        "get_agy_auth_status",
        lambda _bin: {
            "available": True,
            "signed_in": True,
            "auth_method": "google_oauth",
            "version": "1.5.29",
            "error": None,
        },
    )
    monkeypatch.setattr(
        app_mod, "get_agy_usage", lambda _bin: {"available": True, "data": {"weekly": "61%"}}
    )
    settings = _settings()
    client, _factory = _make_client(settings)
    member_hdr = _cookie("bob", "member")
    admin_hdr = _cookie("alice", "admin")

    # Readable by members; writable only by admins.
    read = client.get("/api/settings/reviewer", headers=member_hdr)
    assert read.status_code == 200
    assert read.json()["effective_backend"] == "gemini-api"
    assert read.json()["default_backend"] == "gemini-api"
    assert client.put("/api/settings/reviewer", json={"backend": "agy"}, headers=member_hdr).status_code == 403
    assert client.delete("/api/settings/reviewer", headers=member_hdr).status_code == 403

    # Admin switch applies immediately to healthz and the settings payload.
    switched = client.put("/api/settings/reviewer", json={"backend": "agy"}, headers=admin_hdr)
    assert switched.status_code == 200
    body = switched.json()
    assert body["effective_backend"] == "agy"
    assert body["override"]["updated_by"] == "alice"
    assert body["agy"]["signed_in"] is True
    assert client.get("/healthz").json()["backend"] == "agy"
    assert client.get("/healthz").json()["default_backend"] == "gemini-api"

    # Reset falls back to BISECT_BACKEND.
    reset = client.delete("/api/settings/reviewer", headers=admin_hdr)
    assert reset.status_code == 200
    assert reset.json()["effective_backend"] == "gemini-api"
    assert reset.json()["override"] is None
    assert client.get("/healthz").json()["backend"] == "gemini-api"


def test_agy_credential_endpoints_are_admin_only(monkeypatch: Any) -> None:
    app_mod._AGY_STATUS_CACHE.clear()
    signed_in = {
        "available": True,
        "signed_in": True,
        "auth_method": "google_oauth",
        "version": "1.5.29",
        "error": None,
    }
    file_status = {
        "installed": True,
        "path": "/root/.gemini/antigravity-cli/antigravity-oauth-token",
        "updated_at": "2026-12-11T00:00:00+00:00",
        "size": 100,
    }
    login_off = {"active": False, "url": None, "started_at": None, "expires_at": None}
    login_on = {
        "active": True,
        "url": "https://accounts.google.com/o/oauth2/auth?x=1",
        "started_at": "2026-12-11T00:00:00+00:00",
        "expires_at": "2026-12-11T00:10:00+00:00",
    }
    monkeypatch.setattr(app_mod, "get_agy_auth_status", lambda *_a, **_k: signed_in)
    monkeypatch.setattr(app_mod, "get_agy_usage", lambda _bin: {"available": True, "data": {}})
    monkeypatch.setattr(app_mod, "credential_file_status", lambda: file_status)
    monkeypatch.setattr(
        app_mod,
        "install_credential_text",
        lambda text, *, agy_bin: {"credential": file_status, "agy": signed_in},
    )
    monkeypatch.setattr(app_mod, "start_login", lambda agy_bin: login_on)
    monkeypatch.setattr(app_mod, "login_state", lambda: login_on)
    monkeypatch.setattr(
        app_mod, "complete_login", lambda code, *, agy_bin: {"completed": True, "agy": signed_in}
    )
    monkeypatch.setattr(app_mod, "cancel_login", lambda: login_off)

    settings = _settings()
    client, _factory = _make_client(settings)
    admin_hdr = _cookie("alice", "admin")
    member_hdr = _cookie("bob", "member")

    # Read access includes credential metadata; no contents.
    read = client.get("/api/settings/reviewer", headers=member_hdr)
    assert read.status_code == 200
    assert read.json()["credential"]["installed"] is True
    assert set(read.json()["credential"]) == {"installed", "path", "updated_at", "size"}

    # Members cannot install credentials or drive the login.
    assert (
        client.put(
            "/api/settings/reviewer/agy/credential",
            json={"credential": '{"token":"x"}'},
            headers=member_hdr,
        ).status_code
        == 403
    )
    assert client.post("/api/settings/reviewer/agy/login/start", headers=member_hdr).status_code == 403
    assert client.get("/api/settings/reviewer/agy/login", headers=member_hdr).status_code == 403
    assert (
        client.post(
            "/api/settings/reviewer/agy/login/complete", json={"code": "x"}, headers=member_hdr
        ).status_code
        == 403
    )
    assert client.post("/api/settings/reviewer/agy/login/cancel", headers=member_hdr).status_code == 403

    # Admins can install a pasted credential and run the login round-trip.
    installed = client.put(
        "/api/settings/reviewer/agy/credential",
        json={"credential": '{"token":"x"}'},
        headers=admin_hdr,
    )
    assert installed.status_code == 200
    started = client.post("/api/settings/reviewer/agy/login/start", headers=admin_hdr)
    assert started.status_code == 200
    assert started.json()["url"].startswith("https://accounts.google.com/")
    assert client.get("/api/settings/reviewer/agy/login", headers=admin_hdr).status_code == 200
    completed = client.post(
        "/api/settings/reviewer/agy/login/complete", json={"code": "good"}, headers=admin_hdr
    )
    assert completed.status_code == 200
    assert completed.json()["completed"] is True
    cancelled = client.post("/api/settings/reviewer/agy/login/cancel", headers=admin_hdr)
    assert cancelled.status_code == 200
    assert cancelled.json()["active"] is False


def test_reviewer_status_refresh_bypasses_cache(monkeypatch: Any) -> None:
    app_mod._AGY_STATUS_CACHE.clear()
    calls = {"count": 0}

    def fake_status(_bin: str) -> dict[str, Any]:
        calls["count"] += 1
        return {
            "available": True,
            "signed_in": False,
            "auth_method": None,
            "version": "1.5.29",
            "error": None,
        }

    monkeypatch.setattr(app_mod, "get_agy_auth_status", fake_status)
    monkeypatch.setattr(
        app_mod,
        "credential_file_status",
        lambda: {"installed": False, "path": "/x", "updated_at": None, "size": None},
    )
    settings = _settings()
    client, _factory = _make_client(settings)
    hdr = _cookie("bob", "member")

    assert client.get("/api/settings/reviewer", headers=hdr).status_code == 200
    assert client.get("/api/settings/reviewer", headers=hdr).status_code == 200
    assert calls["count"] == 1
    assert client.get("/api/settings/reviewer?refresh=true", headers=hdr).status_code == 200
    assert calls["count"] == 2


def test_reviewer_backend_switch_blocks_ineligible_agy_and_surfaces_verification_url(
    monkeypatch: Any,
) -> None:
    app_mod._AGY_STATUS_CACHE.clear()
    verify_url = "https://accounts.google.com/v3/signin/continue?plt=xyz999"
    monkeypatch.setattr(
        app_mod,
        "get_agy_auth_status",
        lambda _bin: {
            "available": True,
            "signed_in": True,
            "auth_method": "google_oauth",
            "email": "operator@example.com",
            "version": "1.5.29",
            "error": None,
        },
    )
    monkeypatch.setattr(
        app_mod,
        "get_agy_usage",
        lambda _bin: {
            "available": False,
            "error": f"Eligibility check failed: Verify your account.\n{verify_url}",
            "verification_url": verify_url,
        },
    )
    settings = _settings(gemini_api_key="test-gemini-key")
    client, _factory = _make_client(settings)
    admin_hdr = _cookie("alice", "admin")

    read = client.get("/api/settings/reviewer", headers=admin_hdr)
    assert read.status_code == 200
    payload = read.json()
    assert payload["fallback_to_api_available"] is True
    assert payload["agy"]["signed_in"] is True
    assert payload["agy"]["email"] == "operator@example.com"
    assert payload["agy"]["eligible"] is False
    assert payload["agy"]["verification_url"] == verify_url
    assert "Eligibility check failed" in payload["agy"]["eligibility_error"]

    # Switching to agy must fail closed with 422 while the signed-in account is ineligible.
    rejected = client.put("/api/settings/reviewer", json={"backend": "agy"}, headers=admin_hdr)
    assert rejected.status_code == 422
    assert "Eligibility check failed" in rejected.json()["detail"]
    assert client.get("/healthz").json()["backend"] == "gemini-api"
