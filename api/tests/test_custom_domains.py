"""Tests for Cloudflare for SaaS custom domains, OAuth handoff, and Stripe custom-origin returns."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from alembic import command
from roe_bisect.billing_service import validate_redirect_url
from roe_bisect.config import Settings, get_settings
from roe_bisect.custom_domain_service import (
    CustomDomainValidationError,
    delete_org_custom_domain,
    refresh_org_custom_domain,
    set_org_custom_domain,
    validate_custom_domain,
)
from roe_bisect.db import get_db
from roe_bisect.models import AdminAuditLog, Base, GitHubUser, Organization, OrgMembership
from roe_bisect.server import auth as auth_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import (
    SESSION_COOKIE,
    STATE_COOKIE,
    clear_org_role_cache,
    sign_payload,
)


def _make_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "deployment_mode": "saas",
        "public_url": "https://saas.bisect-test.dev",
        "require_auth": True,
        "cookie_secure": False,
        "session_secret": "test-session-secret-0123456789abcdef",
        "github_oauth_client_id": "Iv1.testclientid",
        "github_oauth_client_secret": "test-oauth-secret",
        "cf_saas_zone_id": "zone_bisect_cloud_123",
        "cf_saas_api_token": "cf-test-token-abc",
        "cf_saas_fallback_origin": "fallback.saas.bisect-test.dev",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _setup_test_app(tmp_path: Path, **setting_overrides: Any):
    clear_org_role_cache()
    db_file = tmp_path / "custom_domains.sqlite"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(engine)
    sf = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    settings = _make_settings(**setting_overrides)
    app = create_app(settings_override=settings)

    def _override_db():
        db = sf()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    return app, sf, settings, engine


def _seed_org_and_user(
    sf: sessionmaker[Session],
    *,
    org_login: str = "acme",
    user_login: str = "alice",
    role: str = "admin",
    custom_domain: str | None = None,
    custom_domain_status: str | None = None,
) -> tuple[int, int]:
    with sf() as db:
        org = Organization(
            github_login=org_login,
            account_type="Organization",
            installation_status="active",
            plan_tier="team",
            billing_status="active",
            custom_domain=custom_domain,
            custom_domain_status=custom_domain_status,
        )
        user = GitHubUser(github_id=abs(hash(user_login)) % 1_000_000 + 1, login=user_login)
        db.add_all([org, user])
        db.flush()
        db.add(OrgMembership(org_id=org.id, user_id=user.id, role=role))
        db.commit()
        return int(org.id), int(user.id)


def _session_cookie_for(
    settings: Settings, *, login: str, org_login: str, org_id: int, role: str
) -> str:
    assert settings.session_secret
    return sign_payload(
        {
            "login": login,
            "role": role,
            "org": org_login,
            "active_org_id": org_id,
            "exp": int(time.time()) + 3600,
        },
        settings.session_secret,
    )


def _cf_response(status_code: int, payload: dict[str, Any]) -> httpx.Response:
    return httpx.Response(
        status_code=status_code,
        json=payload,
        request=httpx.Request("POST", "https://api.cloudflare.com/client/v4/test"),
    )


def test_validate_custom_domain_accepts_and_normalizes():
    settings = _make_settings()
    assert validate_custom_domain("  BISECT.Acme.com.  ", settings=settings) == "bisect.acme.com"
    assert validate_custom_domain("review-1.eng.acme.co.uk", settings=settings) == "review-1.eng.acme.co.uk"
    # Multi-part public suffix fallback origin must not block unrelated customer domains.
    uk_settings = _make_settings(
        public_url="https://bisect.co.uk",
        cf_saas_fallback_origin="fallback.bisect.co.uk",
    )
    assert validate_custom_domain("bisect.acme.co.uk", settings=uk_settings) == "bisect.acme.co.uk"


@pytest.mark.parametrize(
    "bad_domain",
    [
        "",
        "https://bisect.acme.com",
        "bisect.acme.com/path",
        "bisect.acme.com:8443",
        "*.acme.com",
        "127.0.0.1",
        "localhost",
        "app.localhost",
        "internal.local",
        "my.workers.dev",
        "bisect.cloudflare.com",
        "saas.bisect-test.dev",
        "app.saas.bisect-test.dev",
        "fallback.saas.bisect-test.dev",
        "-bad.acme.com",
        "bad-.acme.com",
        "singlelabel",
    ],
)
def test_validate_custom_domain_rejects_unsafe_or_reserved(bad_domain: str):
    settings = _make_settings()
    with pytest.raises(CustomDomainValidationError):
        validate_custom_domain(bad_domain, settings=settings)


def test_custom_domain_crud_lifecycle_and_rbac(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    app, sf, settings, engine = _setup_test_app(tmp_path)
    try:
        org_id, _ = _seed_org_and_user(sf, org_login="acme", user_login="alice", role="admin")
        with sf() as db:
            member = GitHubUser(github_id=99002, login="bob")
            db.add(member)
            db.flush()
            db.add(OrgMembership(org_id=org_id, user_id=member.id, role="member"))
            db.commit()

        org2_id, _ = _seed_org_and_user(
            sf,
            org_login="globex",
            user_login="carol",
            role="admin",
            custom_domain="bisect.globex.com",
            custom_domain_status="active",
        )
        assert org2_id != org_id

        cf_calls: list[tuple[str, str]] = []

        def fake_post(url: str, **kwargs: Any) -> httpx.Response:
            cf_calls.append(("POST", url))
            hostname = kwargs["json"]["hostname"]
            return _cf_response(
                201,
                {
                    "success": True,
                    "result": {
                        "id": f"cf_id_{hostname}",
                        "hostname": hostname,
                        "status": "pending",
                        "verification_errors": ["custom hostname does not CNAME to this zone."],
                        "ownership_verification": {
                            "type": "txt",
                            "name": f"_cf-custom-hostname.{hostname}",
                            "value": "ownership-tok-123",
                        },
                        "ssl": {
                            "status": "pending_validation",
                            "dcv_delegation_records": [
                                {
                                    "cname": f"_acme-challenge.{hostname}",
                                    "cname_target": f"{hostname}.abc123.dcv.cloudflare.com",
                                }
                            ],
                        },
                    },
                },
            )

        def fake_get(url: str, **kwargs: Any) -> httpx.Response:
            cf_calls.append(("GET", url))
            return _cf_response(
                200,
                {
                    "success": True,
                    "result": {
                        "id": "cf_id_bisect.acme.com",
                        "hostname": "bisect.acme.com",
                        "status": "active",
                        "ownership_verification": {
                            "type": "txt",
                            "name": "_cf-custom-hostname.bisect.acme.com",
                            "value": "ownership-tok-123",
                        },
                        "ssl": {
                            "status": "active",
                            "dcv_delegation_records": [
                                {
                                    "cname": "_acme-challenge.bisect.acme.com",
                                    "cname_target": "bisect.acme.com.abc123.dcv.cloudflare.com",
                                }
                            ],
                        },
                    },
                },
            )

        def fake_delete(url: str, **kwargs: Any) -> httpx.Response:
            cf_calls.append(("DELETE", url))
            return _cf_response(200, {"success": True, "result": {"id": "deleted"}})

        monkeypatch.setattr(httpx, "post", fake_post)
        monkeypatch.setattr(httpx, "get", fake_get)
        monkeypatch.setattr(httpx, "delete", fake_delete)

        admin_cookie = _session_cookie_for(
            settings, login="alice", org_login="acme", org_id=org_id, role="admin"
        )
        member_cookie = _session_cookie_for(
            settings, login="bob", org_login="acme", org_id=org_id, role="member"
        )

        client = TestClient(app)
        # Non-admin can read GET /api/settings/domain but cannot mutate.
        r_get = client.get("/api/settings/domain", cookies={SESSION_COOKIE: member_cookie})
        assert r_get.status_code == 200
        assert r_get.json()["custom_domain"] is None
        assert r_get.json()["cf_saas_configured"] is True

        r_forbid = client.put(
            "/api/settings/domain",
            json={"domain": "bisect.acme.com"},
            cookies={SESSION_COOKIE: member_cookie},
        )
        assert r_forbid.status_code == 403

        # Cross-org duplicate domain rejected with 409 before hitting Cloudflare.
        r_conflict = client.put(
            "/api/settings/domain",
            json={"domain": "bisect.globex.com"},
            cookies={SESSION_COOKIE: admin_cookie},
        )
        assert r_conflict.status_code == 409
        assert cf_calls == []

        # Admin connects bisect.acme.com -> pending_dns with 3 DNS records.
        r_put = client.put(
            "/api/settings/domain",
            json={"domain": "bisect.acme.com"},
            cookies={SESSION_COOKIE: admin_cookie},
        )
        assert r_put.status_code == 200
        body = r_put.json()
        assert body["custom_domain"] == "bisect.acme.com"
        assert body["status"] == "pending_dns"
        assert len(body["dns_records"]) == 3
        assert body["dns_records"][0]["type"] == "CNAME"
        assert body["dns_records"][0]["value"] == "fallback.saas.bisect-test.dev"
        assert body["dns_records"][1]["type"] == "TXT"
        assert body["dns_records"][2]["name"] == "_acme-challenge.bisect.acme.com"
        # Not active yet -> endpoints still canonical
        assert body["dashboard_url"] == "https://saas.bisect-test.dev"

        # Verify DNS polls Cloudflare and flips to active.
        r_ver = client.post(
            "/api/settings/domain/verify",
            cookies={SESSION_COOKIE: admin_cookie},
        )
        assert r_ver.status_code == 200
        ver_body = r_ver.json()
        assert ver_body["status"] == "active"
        assert ver_body["verified_at"] is not None
        assert ver_body["dashboard_url"] == "https://bisect.acme.com"
        assert ver_body["mcp_url"] == "https://bisect.acme.com/api/mcp"
        assert all(rec["verified"] is True for rec in ver_body["dns_records"])

        # Replacing domain creates new hostname BEFORE deleting old hostname.
        cf_calls.clear()
        r_replace = client.put(
            "/api/settings/domain",
            json={"domain": "reviews.acme.com"},
            cookies={SESSION_COOKIE: admin_cookie},
        )
        assert r_replace.status_code == 200
        assert [m for m, _ in cf_calls] == ["POST", "DELETE"]
        assert cf_calls[1][1].endswith("/cf_id_bisect.acme.com")

        # Deleting removes from Cloudflare and clears DB fields.
        cf_calls.clear()
        r_del = client.delete(
            "/api/settings/domain",
            cookies={SESSION_COOKIE: admin_cookie},
        )
        assert r_del.status_code == 200
        assert r_del.json()["custom_domain"] is None
        assert [m for m, _ in cf_calls] == ["DELETE"]

        with sf() as db:
            logs = db.scalars(select(AdminAuditLog).order_by(AdminAuditLog.id.asc())).all()
            actions = [log.action for log in logs]
            assert actions == [
                "custom_domain_updated",
                "custom_domain_updated",
                "custom_domain_removed",
            ]
    finally:
        engine.dispose()


def test_self_hosted_mode_blocks_custom_domain_mutations(tmp_path: Path):
    app, sf, settings, engine = _setup_test_app(tmp_path, deployment_mode="self_hosted")
    try:
        org_id, _ = _seed_org_and_user(sf, org_login="roe-ai", user_login="jordan", role="admin")
        cookie = _session_cookie_for(
            settings, login="jordan", org_login="roe-ai", org_id=org_id, role="admin"
        )
        client = TestClient(app)
        assert client.get("/api/settings/domain", cookies={SESSION_COOKIE: cookie}).status_code == 200
        r_put = client.put(
            "/api/settings/domain",
            json={"domain": "bisect.example.org"},
            cookies={SESSION_COOKIE: cookie},
        )
        assert r_put.status_code == 400
    finally:
        engine.dispose()


def test_cross_domain_oauth_handoff_and_replay_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    app, sf, settings, engine = _setup_test_app(tmp_path)
    try:
        org_id, _ = _seed_org_and_user(
            sf,
            org_login="acme",
            user_login="alice",
            role="admin",
            custom_domain="bisect.acme.com",
            custom_domain_status="active",
        )
        client = TestClient(app)

        # 1. Initiating login from verified custom domain bounces cleanly to canonical SaaS host.
        r_start = client.get(
            "/api/auth/login?next=/pulls",
            headers={"X-Forwarded-Host": "bisect.acme.com", "X-Forwarded-Proto": "https"},
            follow_redirects=False,
        )
        assert r_start.status_code == 302
        assert r_start.headers["location"] == (
            "https://saas.bisect-test.dev/api/auth/login?next=%2Fpulls&custom_host=bisect.acme.com"
        )

        # 2. Unverified / attacker custom_host on canonical login is silently ignored (no open redirect).
        r_evil = client.get(
            "/api/auth/login?next=/pulls&custom_host=evil.attacker.com",
            headers={"X-Forwarded-Host": "saas.bisect-test.dev"},
            follow_redirects=False,
        )
        assert r_evil.status_code == 302
        assert r_evil.headers["location"].startswith("https://github.com/login/oauth/authorize?")
        evil_state_cookie = r_evil.cookies.get(STATE_COOKIE)
        assert evil_state_cookie
        evil_state_data = auth_mod.verify_signed_payload(evil_state_cookie, settings.session_secret)
        assert evil_state_data is not None
        assert "custom_host" not in evil_state_data

        # 3. Canonical login with verified custom_host embeds custom_host in STATE_COOKIE.
        r_canon = client.get(
            "/api/auth/login?next=/pulls&custom_host=bisect.acme.com",
            headers={"X-Forwarded-Host": "saas.bisect-test.dev"},
            follow_redirects=False,
        )
        assert r_canon.status_code == 302
        state_cookie = r_canon.cookies.get(STATE_COOKIE)
        assert state_cookie
        auth_qs = parse_qs(urlparse(r_canon.headers["location"]).query)
        nonce = auth_qs["state"][0]

        # 4. OAuth callback verifies org membership and issues single-use handoff redirect.
        with sf() as db:
            org_obj = db.get(Organization, org_id)
            assert org_obj is not None

        monkeypatch.setattr(auth_mod, "exchange_oauth_code", lambda **_: "gho_fake_token")
        monkeypatch.setattr(
            auth_mod,
            "fetch_verified_multi_org_user",
            lambda _tok, db, _s: (
                {"login": "alice", "role": "admin", "org": "acme", "active_org_id": org_id},
                [(db.get(Organization, org_id), "admin")],
            ),
        )

        r_cb = client.get(
            f"/api/auth/callback?code=gh_code_1&state={nonce}",
            cookies={STATE_COOKIE: state_cookie},
            headers={"X-Forwarded-Host": "saas.bisect-test.dev"},
            follow_redirects=False,
        )
        assert r_cb.status_code == 302
        assert r_cb.headers.get("cache-control") == "no-store"
        assert r_cb.headers.get("referrer-policy") == "no-referrer"
        handoff_loc = urlparse(r_cb.headers["location"])
        assert handoff_loc.scheme == "https"
        assert handoff_loc.netloc == "bisect.acme.com"
        assert handoff_loc.path == "/api/auth/handoff"
        handoff_token = parse_qs(handoff_loc.query)["token"][0]

        # 5. Presenting the handoff token on a mismatched host fails closed.
        r_wrong_host = client.get(
            f"/api/auth/handoff?token={handoff_token}",
            headers={"X-Forwarded-Host": "bisect.other.com"},
            follow_redirects=False,
        )
        assert r_wrong_host.status_code == 302
        assert "error=invalid_state" in r_wrong_host.headers["location"]
        assert SESSION_COOKIE not in r_wrong_host.cookies

        # 6. Presenting the handoff token on bisect.acme.com sets bisect_session and redirects to /pulls.
        r_ok = client.get(
            f"/api/auth/handoff?token={handoff_token}",
            headers={"X-Forwarded-Host": "bisect.acme.com"},
            follow_redirects=False,
        )
        assert r_ok.status_code == 302
        assert r_ok.headers["location"] == "/pulls"
        assert SESSION_COOKIE in r_ok.cookies

        # 7. Replaying the exact same handoff token a second time is rejected atomically.
        r_replay = client.get(
            f"/api/auth/handoff?token={handoff_token}",
            headers={"X-Forwarded-Host": "bisect.acme.com"},
            follow_redirects=False,
        )
        assert r_replay.status_code == 302
        assert "error=invalid_state" in r_replay.headers["location"]
        assert SESSION_COOKIE not in r_replay.cookies

        # 8. Cross-token confusion: a normal session token cannot be accepted as a handoff token.
        regular_session = _session_cookie_for(
            settings, login="alice", org_login="acme", org_id=org_id, role="admin"
        )
        r_confused = client.get(
            f"/api/auth/handoff?token={regular_session}",
            headers={"X-Forwarded-Host": "bisect.acme.com"},
            follow_redirects=False,
        )
        assert r_confused.status_code == 302
        assert "error=invalid_state" in r_confused.headers["location"]
        assert SESSION_COOKIE not in r_confused.cookies
    finally:
        engine.dispose()


def test_stripe_validate_redirect_url_supports_active_custom_domain_only():
    settings = _make_settings(public_url="https://saas.bisect-test.dev")
    assert (
        validate_redirect_url(
            "https://bisect.acme.com/settings?tab=billing",
            default_path="/settings?tab=billing",
            settings=settings,
            extra_allowed_origins=["https://bisect.acme.com"],
        )
        == "https://bisect.acme.com/settings?tab=billing"
    )
    with pytest.raises(ValueError):
        validate_redirect_url(
            "https://evil.com/settings?tab=billing",
            default_path="/settings?tab=billing",
            settings=settings,
            extra_allowed_origins=["https://bisect.acme.com"],
        )


def test_migration_0026_custom_domains_upgrade_and_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "mig_0026.sqlite"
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
        rev = scripts.get_revision("0026_custom_domains")
        assert rev is not None and rev.down_revision == "0025_billing_and_r2"

        eng0 = create_engine(sqlite_url)
        with eng0.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE organizations ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "github_login VARCHAR(128) NOT NULL UNIQUE)"
                )
            )
        eng0.dispose()

        command.stamp(cfg, "0025_billing_and_r2")
        command.upgrade(cfg, "head")

        eng1 = create_engine(sqlite_url)
        insp1 = inspect(eng1)
        assert "auth_handoff_nonces" in insp1.get_table_names()
        org_cols = {c["name"] for c in insp1.get_columns("organizations")}
        assert {
            "custom_domain",
            "cf_custom_hostname_id",
            "custom_domain_status",
            "custom_domain_verification_json",
            "custom_domain_verified_at",
        }.issubset(org_cols)
        eng1.dispose()

        command.downgrade(cfg, "0025_billing_and_r2")
        eng2 = create_engine(sqlite_url)
        insp2 = inspect(eng2)
        assert "auth_handoff_nonces" not in insp2.get_table_names()
        assert "custom_domain" not in {c["name"] for c in insp2.get_columns("organizations")}
        eng2.dispose()

        # Offline SQL generation (`--sql`) must also succeed without live DB inspection.
        command.upgrade(cfg, "0025_billing_and_r2:0026_custom_domains", sql=True)
        command.downgrade(cfg, "0026_custom_domains:0025_billing_and_r2", sql=True)
    finally:
        get_settings.cache_clear()


def test_custom_domain_verify_and_delete_toctou_race_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify CAS guards prevent stale verify/delete calls from corrupting concurrent domain updates."""
    _, sf, settings, engine = _setup_test_app(tmp_path)
    try:
        org_id, _ = _seed_org_and_user(
            sf,
            org_login="race-co",
            user_login="alice",
            role="admin",
            custom_domain="old.race-co.com",
            custom_domain_status="pending_dns",
        )
        with sf() as db:
            org = db.get(Organization, org_id)
            assert org is not None
            org.cf_custom_hostname_id = "cf_old"
            db.commit()

        # 1. Verify race: while polling cf_old, another request replaces the org with unverified new.race-co.com.
        def fake_get_raced(url: str, **kwargs: Any) -> httpx.Response:
            with sf() as other_db:
                other_org = other_db.get(Organization, org_id)
                assert other_org is not None
                other_org.custom_domain = "new.race-co.com"
                other_org.cf_custom_hostname_id = "cf_new"
                other_org.custom_domain_status = "pending_dns"
                other_org.custom_domain_verified_at = None
                other_db.commit()
            return _cf_response(
                200,
                {
                    "success": True,
                    "result": {
                        "id": "cf_old",
                        "hostname": "old.race-co.com",
                        "status": "active",
                        "ssl": {"status": "active"},
                    },
                },
            )

        monkeypatch.setattr(httpx, "get", fake_get_raced)
        with sf() as db:
            stale_org = db.get(Organization, org_id)
            assert stale_org is not None
            summary = refresh_org_custom_domain(db, stale_org, settings)
            assert summary["custom_domain"] == "new.race-co.com"
            assert summary["status"] == "pending_dns"
            assert summary["verified_at"] is None

        # 2. Delete race: while deleting cf_new, another request saves newer.race-co.com (cf_newer).
        deleted_urls: list[str] = []

        def fake_delete_raced(url: str, **kwargs: Any) -> httpx.Response:
            deleted_urls.append(url)
            if url.endswith("/cf_new"):
                with sf() as other_db:
                    other_org = other_db.get(Organization, org_id)
                    assert other_org is not None
                    other_org.custom_domain = "newer.race-co.com"
                    other_org.cf_custom_hostname_id = "cf_newer"
                    other_org.custom_domain_status = "pending_dns"
                    other_db.commit()
            return _cf_response(200, {"success": True, "result": {"id": "deleted"}})

        monkeypatch.setattr(httpx, "delete", fake_delete_raced)
        with sf() as db:
            org_before_delete = db.get(Organization, org_id)
            assert org_before_delete is not None
            summary = delete_org_custom_domain(
                db, org_before_delete, settings, actor_login="alice"
            )
            assert summary["custom_domain"] == "newer.race-co.com"

        # 3. Replace race: while creating cf_final, another request replaced cf_newer -> cf_mid;
        # set_org_custom_domain must delete the actually superseded cf_mid after commit!
        deleted_urls.clear()

        def fake_post_raced(url: str, **kwargs: Any) -> httpx.Response:
            with sf() as other_db:
                other_org = other_db.get(Organization, org_id)
                assert other_org is not None
                other_org.custom_domain = "mid.race-co.com"
                other_org.cf_custom_hostname_id = "cf_mid"
                other_db.commit()
            return _cf_response(
                201,
                {
                    "success": True,
                    "result": {
                        "id": "cf_final",
                        "hostname": "final.race-co.com",
                        "status": "pending",
                        "ssl": {"status": "pending_validation"},
                    },
                },
            )

        monkeypatch.setattr(httpx, "post", fake_post_raced)
        with sf() as db:
            org_before_set = db.get(Organization, org_id)
            assert org_before_set is not None
            summary = set_org_custom_domain(
                db, org_before_set, "final.race-co.com", settings, actor_login="alice"
            )
            assert summary["custom_domain"] == "final.race-co.com"
            assert any(u.endswith("/cf_mid") for u in deleted_urls)
    finally:
        engine.dispose()
