"""Regression tests for P1 security findings #900, #897, and #896.

Covers:
  - #900: Uninstalled organizations revoke MCP tokens/setup codes/memberships, clear auth caches,
          and fail closed across middleware, auth helpers, token auth, setup code exchange,
          resolve_request_org, and require_org_admin.
  - #897: Persisted org-scoped MCP Bearer tokens cannot pivot to other orgs via `X-Bisect-Org`.
  - #896: MCP analytics tools propagate `org_id` and `strict_multi_org` to every `AnalyticsFilters`
          construction so team lookups and MCP token metadata remain strictly tenant-isolated.
"""
from __future__ import annotations

import json
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.requests import Request

from roe_bisect import mcp_server as mcp_mod
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.models import (
    Base,
    BotFinding,
    BotReviewRun,
    GitHubTeam,
    GitHubUser,
    McpSetupCode,
    McpToken,
    Organization,
    OrgMembership,
    PullRequest,
    Repo,
    TeamMembership,
)
from roe_bisect.secrets_crypto import generate_encryption_key
from roe_bisect.server import app as app_mod
from roe_bisect.server import auth as auth_mod
from roe_bisect.server.auth import (
    SESSION_COOKIE,
    authenticate_persisted_mcp_token,
    clear_org_role_cache,
    create_mcp_setup_code,
    create_persisted_mcp_token,
    is_mcp_user_org_admin,
    is_request_org_admin,
    redeem_mcp_setup_code,
    require_org_admin,
    resolve_effective_org_user_with_meta,
    resolve_request_org,
    sign_payload,
)
from roe_bisect.server.webhooks import handle_github_webhook

SESSION_SECRET = "test-mcp-uninstall-secret-0123456789"


def _make_app_and_factory(settings: Settings) -> tuple[TestClient, sessionmaker[Session]]:
    clear_org_role_cache()
    engine = create_engine(
        "sqlite:///:memory:",
        future=True,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = app_mod.create_app(settings)

    def _override_db() -> Iterator[Session]:
        with factory() as session:
            yield session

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
    extra: dict[str, Any] | None = None,
) -> dict[str, str]:
    payload: dict[str, Any] = {
        "login": login,
        "role": role,
        "org": org,
        "account_type": account_type,
        "exp": int(time.time()) + 3600,
    }
    if active_org_id is not None:
        payload["active_org_id"] = active_org_id
        payload["multi_org"] = True
    if github_user_id is not None:
        payload["github_user_id"] = github_user_id
    if extra:
        payload.update(extra)
    token = sign_payload(payload, SESSION_SECRET)
    return {"Cookie": f"{SESSION_COOKIE}={token}"}


def _make_request(
    *,
    headers: dict[str, str] | None = None,
    user: dict[str, Any] | None = None,
    mcp_token_id: int | None = None,
) -> Request:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    req = Request({"type": "http", "method": "GET", "path": "/api/test", "headers": raw_headers})
    req.state.user = user
    req.state.mcp_token_id = mcp_token_id
    return req


def _mcp_post(
    client: TestClient,
    headers: dict[str, str],
    tool_name: str,
    args: dict[str, Any] | None = None,
) -> Any:
    return client.post(
        "/api/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": args or {}},
        },
        headers=headers,
    )


def _mcp_call_json(
    client: TestClient,
    headers: dict[str, str],
    tool_name: str,
    args: dict[str, Any] | None = None,
) -> dict[str, Any]:
    resp = _mcp_post(client, headers, tool_name, args)
    assert resp.status_code == 200, resp.text
    res = resp.json()["result"]
    assert not res.get("isError"), res
    return json.loads(res["content"][0]["text"])


# ---------------------------------------------------------------------------
# #900: Uninstalled organizations revoke credentials, memberships, caches, and
#       fail closed across all auth / session / MCP / admin paths.
# ---------------------------------------------------------------------------


def test_installation_deleted_revokes_mcp_credentials_memberships_and_caches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.uninstall-test",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    client, factory = _make_app_and_factory(settings)

    with factory() as db:
        org_a = Organization(
            github_account_id=1001,
            github_login="org-a",
            account_type="Organization",
            installation_id=5001,
            installation_status="active",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=2002,
            github_login="org-b",
            account_type="Organization",
            installation_id=5002,
            installation_status="active",
            setup_complete=True,
        )
        db.add_all([org_a, org_b])
        db.flush()

        alice = GitHubUser(github_id=10, login="alice", is_org_member=True, org_role="admin")
        bob = GitHubUser(github_id=20, login="bob", is_org_member=True, org_role="admin")
        db.add_all([alice, bob])
        db.flush()

        db.add_all(
            [
                OrgMembership(org_id=org_a.id, user_id=alice.id, role="admin"),
                OrgMembership(org_id=org_b.id, user_id=alice.id, role="admin"),
                OrgMembership(org_id=org_b.id, user_id=bob.id, role="admin"),
                Repo(org_id=org_a.id, github_id=11, name="app-a", full_name="org-a/app-a", default_branch="main"),
                Repo(org_id=org_b.id, github_id=22, name="app-b", full_name="org-b/app-b", default_branch="main"),
            ]
        )
        db.flush()

        tok_a = create_persisted_mcp_token(
            db,
            user={"login": "alice", "role": "admin", "org": "org-a", "active_org_id": org_a.id},
            label="Org A Token",
            ttl_days=30,
            org_id=org_a.id,
        )
        tok_b = create_persisted_mcp_token(
            db,
            user={"login": "bob", "role": "admin", "org": "org-b", "active_org_id": org_b.id},
            label="Org B Token",
            ttl_days=30,
            org_id=org_b.id,
        )
        code_a = create_mcp_setup_code(
            db,
            user={"login": "alice", "role": "admin", "org": "org-a", "active_org_id": org_a.id},
            label="Org A Setup",
            ttl_days=30,
            org_id=org_a.id,
        )
        code_b = create_mcp_setup_code(
            db,
            user={"login": "bob", "role": "admin", "org": "org-b", "active_org_id": org_b.id},
            label="Org B Setup",
            ttl_days=30,
            org_id=org_b.id,
        )
        org_a_id, org_b_id = org_a.id, org_b.id
        tok_a_id, tok_b_id = tok_a["id"], tok_b["id"]
        raw_tok_a, raw_tok_b = tok_a["token"], tok_b["token"]
        raw_code_a, raw_code_b = code_a["code"], code_b["code"]

    # GitHub still reports Alice & Bob as active org owners on GitHub.com (uninstalling the App
    # does NOT remove users from the GitHub organization itself).
    monkeypatch.setattr(
        auth_mod,
        "check_org_membership_role_for_org",
        lambda _s, _login, **_kw: (True, "admin"),
    )
    monkeypatch.setattr(
        auth_mod,
        "check_org_membership_status",
        lambda _s, _login, **_kw: True,
    )

    alice_cookie_a = _cookie_headers("alice", role="admin", org="org-a", active_org_id=org_a_id, github_user_id=10)
    alice_cookie_b = _cookie_headers("alice", role="admin", org="org-b", active_org_id=org_b_id, github_user_id=10)
    tok_a_hdr = {"Authorization": f"Bearer {raw_tok_a}"}
    tok_b_hdr = {"Authorization": f"Bearer {raw_tok_b}"}

    # Warm both `_org_role_cache` and `_org_ctx_cache` before uninstall.
    assert client.get("/api/settings/repos", headers=alice_cookie_a).status_code == 200
    assert client.get("/api/pulls", headers=tok_a_hdr).status_code == 200
    assert len(auth_mod._org_role_cache) > 0
    assert len(auth_mod._org_ctx_cache) > 0

    # Deliver `installation.deleted` webhook for org-a.
    with factory() as db:
        result = handle_github_webhook(
            db,
            settings,
            "installation",
            {
                "action": "deleted",
                "installation": {
                    "id": 5001,
                    "account": {"id": 1001, "login": "org-a", "type": "Organization"},
                },
            },
            delivery_id="del-uninstall-900-a",
        )
        db.commit()
    assert result["installation_status"] == "uninstalled"
    assert result["mcp_tokens_revoked"] == 1
    assert len(auth_mod._org_role_cache) == 0
    assert len(auth_mod._org_ctx_cache) == 0

    # Verify DB cleanup: org-a revoked/deleted; org-b untouched.
    with factory() as db:
        refreshed_a = db.get(Organization, org_a_id)
        assert refreshed_a is not None
        assert refreshed_a.installation_status == "uninstalled"
        assert refreshed_a.installation_id is None

        row_tok_a = db.get(McpToken, tok_a_id)
        row_tok_b = db.get(McpToken, tok_b_id)
        assert row_tok_a is not None and row_tok_a.revoked_at is not None
        assert row_tok_b is not None and row_tok_b.revoked_at is None

        unconsumed_a = db.scalar(
            select(func.count(McpSetupCode.id)).where(
                McpSetupCode.org_id == org_a_id, McpSetupCode.consumed_at.is_(None)
            )
        )
        unconsumed_b = db.scalar(
            select(func.count(McpSetupCode.id)).where(
                McpSetupCode.org_id == org_b_id, McpSetupCode.consumed_at.is_(None)
            )
        )
        assert unconsumed_a == 0
        assert unconsumed_b == 1

        mem_a_count = db.scalar(
            select(func.count(OrgMembership.id)).where(OrgMembership.org_id == org_a_id)
        )
        mem_b_count = db.scalar(
            select(func.count(OrgMembership.id)).where(OrgMembership.org_id == org_b_id)
        )
        assert mem_a_count == 0
        assert mem_b_count == 2

    # 1. Existing session cookie pinned to uninstalled org-a is immediately rejected (401) and cleared.
    resp_cookie = client.get("/api/settings/repos", headers=alice_cookie_a)
    assert resp_cookie.status_code == 401
    assert f"{SESSION_COOKIE}=" in resp_cookie.headers.get("set-cookie", "")

    resp_me = client.get("/api/auth/me", headers=alice_cookie_a)
    assert resp_me.status_code == 200
    assert resp_me.json()["authenticated"] is False

    # 2. Existing MCP Bearer token for org-a is rejected (401) on REST and MCP.
    assert client.get("/api/pulls", headers=tok_a_hdr).status_code == 401
    assert _mcp_post(client, tok_a_hdr, "list_repositories").status_code == 401

    # 3. Existing setup code for org-a cannot be exchanged (401).
    assert (
        client.post("/api/auth/mcp-codes/exchange", json={"code": raw_code_a}).status_code == 401
    )

    # 4. Alice's valid Org B session cannot target uninstalled Org A via X-Bisect-Org or active-org switch.
    pivot_read = client.get(
        "/api/settings/repos", headers={**alice_cookie_b, "X-Bisect-Org": "org-a"}
    )
    assert pivot_read.status_code == 403
    assert "uninstalled" in pivot_read.json()["detail"].lower()

    pivot_admin = client.put(
        "/api/settings/provider-key",
        json={"provider": "openai", "api_key": "sk-proj-uninstalled-attempt-123456"},
        headers={**alice_cookie_b, "X-Bisect-Org": str(org_a_id)},
    )
    assert pivot_admin.status_code == 403
    assert "uninstalled" in pivot_admin.json()["detail"].lower()

    switch_uninst = client.post(
        "/api/auth/active-org", json={"org_id": org_a_id}, headers=alice_cookie_b
    )
    assert switch_uninst.status_code == 403
    assert "uninstalled" in switch_uninst.json()["detail"].lower()

    # 5. Active Org B remains completely unaffected.
    assert client.get("/api/settings/repos", headers=alice_cookie_b).status_code == 200
    assert client.get("/api/pulls", headers=tok_b_hdr).status_code == 200
    ex_b = client.post("/api/auth/mcp-codes/exchange", json={"code": raw_code_b})
    assert ex_b.status_code == 200 and ex_b.json()["token"].startswith("bmcp_")


def test_uninstalled_org_fails_closed_even_with_stale_rows_or_personal_account(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Defense-in-depth: even if DB rows were not cleaned up, every auth entry point rejects uninstalled orgs."""
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.stale-uninst",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
    )
    client, factory = _make_app_and_factory(settings)

    monkeypatch.setattr(
        auth_mod,
        "check_org_membership_role_for_org",
        lambda _s, _login, **_kw: (True, "admin"),
    )
    monkeypatch.setattr(
        auth_mod,
        "check_org_membership_status",
        lambda _s, _login, **_kw: True,
    )

    with factory() as db:
        org_team = Organization(
            github_account_id=3001,
            github_login="stale-org",
            account_type="Organization",
            installation_id=None,
            installation_status="Uninstalled ",
            setup_complete=True,
        )
        org_personal = Organization(
            github_account_id=3002,
            github_login="solo-dev",
            account_type="User",
            installation_id=None,
            installation_status="uninstalled",
            setup_complete=True,
        )
        db.add_all([org_team, org_personal])
        db.flush()

        u1 = GitHubUser(github_id=301, login="owner1", is_org_member=True, org_role="admin")
        u2 = GitHubUser(github_id=3002, login="solo-dev", is_org_member=True, org_role="admin")
        db.add_all([u1, u2])
        db.flush()
        # Intentionally leave OrgMembership rows intact to test defense-in-depth!
        db.add_all(
            [
                OrgMembership(org_id=org_team.id, user_id=u1.id, role="admin"),
                OrgMembership(org_id=org_personal.id, user_id=u2.id, role="admin"),
            ]
        )
        db.flush()

        tok = create_persisted_mcp_token(
            db,
            user={"login": "owner1", "role": "admin", "org": "stale-org", "active_org_id": org_team.id},
            label="Stale Token",
            ttl_days=30,
            org_id=org_team.id,
        )
        code = create_mcp_setup_code(
            db,
            user={"login": "owner1", "role": "admin", "org": "stale-org", "active_org_id": org_team.id},
            label="Stale Code",
            ttl_days=30,
            org_id=org_team.id,
        )
        team_org_id = org_team.id
        personal_org_id = org_personal.id
        tok_id = tok["id"]
        raw_tok = tok["token"]
        raw_code = code["code"]

    # Seed `_org_role_cache` artificially to verify uninstall check happens BEFORE cache hit.
    auth_mod._cache_org_membership("stale-org", "owner1", True, "admin")

    with factory() as db:
        # 1. resolve_effective_org_user_with_meta rejects both org and personal User uninstalled accounts.
        eff_team, meta_team = resolve_effective_org_user_with_meta(
            settings,
            {"login": "owner1", "role": "admin", "org": "stale-org", "active_org_id": team_org_id},
            use_cache=True,
            db=db,
        )
        assert eff_team is None and meta_team is None

        eff_pers, meta_pers = resolve_effective_org_user_with_meta(
            settings,
            {
                "login": "solo-dev",
                "github_user_id": 3002,
                "role": "admin",
                "org": "solo-dev",
                "active_org_id": personal_org_id,
                "account_type": "User",
            },
            use_cache=True,
            db=db,
        )
        assert eff_pers is None and meta_pers is None

        # 2. authenticate_persisted_mcp_token revokes token in DB and returns None.
        assert authenticate_persisted_mcp_token(db, settings, raw_tok) is None
        tok_row = db.get(McpToken, tok_id)
        assert tok_row is not None and tok_row.revoked_at is not None

        # 3. redeem_mcp_setup_code consumes code and returns None.
        assert redeem_mcp_setup_code(db, settings, raw_code) is None
        code_row = db.scalar(select(McpSetupCode).where(McpSetupCode.org_id == team_org_id))
        assert code_row is not None and code_row.consumed_at is not None

        # 4. resolve_request_org rejects both X-Bisect-Org and active_org_id with 403.
        user_dict = {"login": "owner1", "role": "admin", "org": "stale-org", "active_org_id": team_org_id}
        req_hdr = _make_request(headers={"X-Bisect-Org": "stale-org"}, user=user_dict)
        with pytest.raises(HTTPException) as exc_hdr:
            resolve_request_org(req_hdr, db, settings)
        assert exc_hdr.value.status_code == 403
        assert "uninstalled" in str(exc_hdr.value.detail).lower()

        req_active = _make_request(user=user_dict)
        with pytest.raises(HTTPException) as exc_active:
            resolve_request_org(req_active, db, settings)
        assert exc_active.value.status_code == 403
        assert "uninstalled" in str(exc_active.value.detail).lower()

        # 5. require_org_admin rejects both X-Bisect-Org and direct cookie with 403.
        cookie_hdr = _cookie_headers("owner1", role="admin", org="stale-org", active_org_id=team_org_id)
        req_admin_direct = _make_request(headers=cookie_hdr)
        with pytest.raises(HTTPException) as exc_admin:
            require_org_admin(req_admin_direct, settings, db=db)
        assert exc_admin.value.status_code == 403
        assert "uninstalled" in str(exc_admin.value.detail).lower()

        req_admin_hdr = _make_request(headers={**cookie_hdr, "X-Bisect-Org": str(team_org_id)})
        with pytest.raises(HTTPException) as exc_admin_hdr:
            require_org_admin(req_admin_hdr, settings, db=db)
        assert exc_admin_hdr.value.status_code == 403
        assert "uninstalled" in str(exc_admin_hdr.value.detail).lower()

        # 6. Non-raising admin checks also return False for uninstalled orgs.
        assert is_request_org_admin(req_active, settings, db=db, org_id=team_org_id) is False
        assert is_mcp_user_org_admin(user_dict, settings, db=db, org_id=team_org_id) is False

    # 7. POST /api/auth/github-token fails closed when all DB orgs are uninstalled.
    monkeypatch.setattr(
        auth_mod,
        "fetch_verified_org_user",
        lambda *_a, **_kw: {"login": "owner1", "role": "admin", "org": "stale-org"},
    )
    gh_resp = client.post(
        "/api/auth/github-token", headers={"Authorization": "Bearer gho_valid_token"}
    )
    assert gh_resp.status_code == 403
    assert "uninstalled" in gh_resp.json()["detail"].lower()


def test_self_hosted_uninstall_revokes_legacy_null_org_tokens_and_blocks_legacy_cookie(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In single-org self-hosted mode, uninstalling the org revokes legacy org_id=None tokens and blocks cookies."""
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_ORG="acme-selfhost",
        GITHUB_OAUTH_CLIENT_ID="Iv1.selfhost",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ADMIN_TEAMS="",
    )
    client, factory = _make_app_and_factory(settings)

    monkeypatch.setattr(
        auth_mod,
        "check_org_membership_role_for_org",
        lambda _s, _login, **_kw: (True, "admin"),
    )
    monkeypatch.setattr(
        auth_mod,
        "check_org_membership_role",
        lambda _s, _login: (True, "admin"),
    )

    with factory() as db:
        org = Organization(
            github_account_id=8801,
            github_login="acme-selfhost",
            account_type="Organization",
            installation_id=7701,
            installation_status="active",
            setup_complete=True,
        )
        db.add(org)
        db.flush()
        # Legacy self-hosted token and setup code with org_id=None.
        legacy_tok = create_persisted_mcp_token(
            db,
            user={"login": "alice", "role": "admin", "org": "acme-selfhost"},
            label="Legacy CLI",
            ttl_days=30,
            org_id=None,
        )
        legacy_code = create_mcp_setup_code(
            db,
            user={"login": "alice", "role": "admin", "org": "acme-selfhost"},
            label="Legacy Code",
            ttl_days=30,
            org_id=None,
        )
        raw_legacy_tok = legacy_tok["token"]
        raw_legacy_code = legacy_code["code"]

        handle_github_webhook(
            db,
            settings,
            "installation",
            {
                "action": "deleted",
                "installation": {
                    "id": 7701,
                    "account": {"id": 8801, "login": "acme-selfhost", "type": "Organization"},
                },
            },
            delivery_id="del-selfhost-uninstall",
        )
        db.commit()

    # Legacy cookie without active_org_id (where middleware needs_db=False) is still blocked with 403!
    legacy_cookie = _cookie_headers("alice", role="admin", org="acme-selfhost", active_org_id=None)
    resp_repos = client.get("/api/settings/repos", headers=legacy_cookie)
    assert resp_repos.status_code == 403
    assert "uninstalled" in resp_repos.json()["detail"].lower()

    resp_admin = client.put(
        "/api/settings/provider-key",
        json={"provider": "openai", "api_key": "sk-proj-selfhost-uninstalled-1234"},
        headers=legacy_cookie,
    )
    assert resp_admin.status_code == 403
    assert "uninstalled" in resp_admin.json()["detail"].lower()

    # Legacy org_id=None token and setup code were revoked/consumed.
    assert client.get("/api/pulls", headers={"Authorization": f"Bearer {raw_legacy_tok}"}).status_code == 401
    assert (
        client.post("/api/auth/mcp-codes/exchange", json={"code": raw_legacy_code}).status_code
        == 401
    )


def test_delayed_installation_deleted_does_not_revoke_reinstalled_org(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Out-of-order `installation.deleted` (or `suspend`) from an older installation_id must not revoke a newer active install."""
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.reinstall-guard",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
    )
    client, factory = _make_app_and_factory(settings)

    monkeypatch.setattr(
        auth_mod,
        "check_org_membership_role_for_org",
        lambda _s, _login, **_kw: (True, "admin"),
    )

    with factory() as db:
        # Org was reinstalled with a NEW installation_id=5002 (replacing old installation_id=5001).
        org = Organization(
            github_account_id=9101,
            github_login="reinstalled-org",
            account_type="Organization",
            installation_id=5002,
            installation_status="active",
            setup_complete=True,
        )
        alice = GitHubUser(github_id=91, login="alice", is_org_member=True, org_role="admin")
        db.add_all([org, alice])
        db.flush()
        db.add(OrgMembership(org_id=org.id, user_id=alice.id, role="admin"))
        db.flush()

        tok = create_persisted_mcp_token(
            db,
            user={"login": "alice", "role": "admin", "org": "reinstalled-org", "active_org_id": org.id},
            label="Fresh Reinstall Token",
            ttl_days=30,
            org_id=org.id,
        )
        code = create_mcp_setup_code(
            db,
            user={"login": "alice", "role": "admin", "org": "reinstalled-org", "active_org_id": org.id},
            label="Fresh Reinstall Code",
            ttl_days=30,
            org_id=org.id,
        )
        org_id = org.id
        tok_id = tok["id"]
        raw_tok = tok["token"]
        raw_code = code["code"]

        # Delayed `installation.deleted` and `installation.suspend` from old installation_id=5001.
        res_del = handle_github_webhook(
            db,
            settings,
            "installation",
            {
                "action": "deleted",
                "installation": {
                    "id": 5001,
                    "account": {"id": 9101, "login": "reinstalled-org", "type": "Organization"},
                },
            },
            delivery_id="del-stale-5001",
        )
        res_susp = handle_github_webhook(
            db,
            settings,
            "installation",
            {
                "action": "suspend",
                "installation": {
                    "id": 5001,
                    "account": {"id": 9101, "login": "reinstalled-org", "type": "Organization"},
                },
            },
            delivery_id="susp-stale-5001",
        )
        db.commit()

    assert res_del["status"] == "ignored"
    assert res_del["reason"] == "stale_installation_id"
    assert res_susp["status"] == "ignored"
    assert res_susp["reason"] == "stale_installation_id"

    with factory() as db:
        refreshed = db.get(Organization, org_id)
        assert refreshed is not None
        assert refreshed.installation_status == "active"
        assert refreshed.installation_id == 5002

        tok_row = db.get(McpToken, tok_id)
        assert tok_row is not None and tok_row.revoked_at is None

        unconsumed = db.scalar(
            select(func.count(McpSetupCode.id)).where(
                McpSetupCode.org_id == org_id, McpSetupCode.consumed_at.is_(None)
            )
        )
        assert unconsumed == 1

        mem_cnt = db.scalar(
            select(func.count(OrgMembership.id)).where(OrgMembership.org_id == org_id)
        )
        assert mem_cnt == 1

    # Token and setup code for the reinstalled org continue to work!
    assert client.get("/api/pulls", headers={"Authorization": f"Bearer {raw_tok}"}).status_code == 200
    ex = client.post("/api/auth/mcp-codes/exchange", json={"code": raw_code})
    assert ex.status_code == 200 and ex.json()["token"].startswith("bmcp_")

    # Now legitimately uninstall installation 5002; delayed suspend / unsuspend / new_permissions_accepted
    # arriving AFTER `installation.deleted` MUST NOT resurrect the uninstalled org!
    with factory() as db:
        del_curr = handle_github_webhook(
            db,
            settings,
            "installation",
            {
                "action": "deleted",
                "installation": {
                    "id": 5002,
                    "account": {"id": 9101, "login": "reinstalled-org", "type": "Organization"},
                },
            },
            delivery_id="del-current-5002",
        )
        assert del_curr["installation_status"] == "uninstalled"

        for late_action in ("suspend", "unsuspend", "new_permissions_accepted"):
            late_res = handle_github_webhook(
                db,
                settings,
                "installation",
                {
                    "action": late_action,
                    "installation": {
                        "id": 5002,
                        "account": {"id": 9101, "login": "reinstalled-org", "type": "Organization"},
                    },
                },
                delivery_id=f"late-{late_action}-5002",
            )
            assert late_res["status"] == "ignored"
            assert late_res["reason"] == "installation_uninstalled"
        db.commit()

        after_late = db.get(Organization, org_id)
        assert after_late is not None
        assert after_late.installation_status == "uninstalled"
        assert after_late.installation_id is None


# ---------------------------------------------------------------------------
# #897: Persisted MCP Bearer tokens are strictly pinned to their bound org
#       and cannot pivot to other organizations via `X-Bisect-Org`.
# ---------------------------------------------------------------------------


def test_mcp_bearer_token_cannot_pivot_to_other_org_via_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.mcp-pin",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    client, factory = _make_app_and_factory(settings)

    with factory() as db:
        org_a = Organization(
            github_account_id=4001,
            github_login="org-a",
            account_type="Organization",
            installation_id=6001,
            installation_status="active",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=4002,
            github_login="org-b",
            account_type="Organization",
            installation_id=6002,
            installation_status="active",
            setup_complete=True,
        )
        db.add_all([org_a, org_b])
        db.flush()

        # Alice is an active ADMIN in BOTH org-a and org-b.
        alice = GitHubUser(github_id=41, login="alice", is_org_member=True, org_role="admin")
        db.add(alice)
        db.flush()
        db.add_all(
            [
                OrgMembership(org_id=org_a.id, user_id=alice.id, role="admin"),
                OrgMembership(org_id=org_b.id, user_id=alice.id, role="admin"),
                Repo(org_id=org_a.id, github_id=411, name="repo-a", full_name="org-a/repo-a", default_branch="main"),
                Repo(org_id=org_b.id, github_id=422, name="repo-b", full_name="org-b/repo-b", default_branch="main"),
            ]
        )
        db.flush()

        tok_a = create_persisted_mcp_token(
            db,
            user={"login": "alice", "role": "admin", "org": "org-a", "active_org_id": org_a.id},
            label="Alice Org A Token",
            ttl_days=30,
            org_id=org_a.id,
        )
        org_a_id, org_b_id = org_a.id, org_b.id
        bearer_a = {"Authorization": f"Bearer {tok_a['token']}"}

    monkeypatch.setattr(
        auth_mod,
        "check_org_membership_role_for_org",
        lambda _s, _login, **_kw: (True, "admin"),
    )

    # 1. Without header, or with matching X-Bisect-Org (login or ID), Org A token works on Org A.
    for hdrs in (
        bearer_a,
        {**bearer_a, "X-Bisect-Org": "org-a"},
        {**bearer_a, "X-Bisect-Org": str(org_a_id)},
    ):
        repos_payload = _mcp_call_json(client, hdrs, "list_repositories")
        assert [r["full_name"] for r in repos_payload["repositories"]] == ["org-a/repo-a"]
        rest_repos = client.get("/api/settings/repos", headers=hdrs)
        assert rest_repos.status_code == 200
        assert [r["full_name"] for r in rest_repos.json()["items"]] == ["org-a/repo-a"]

    # 2. Pivoting the Org A MCP token to Org B (login, numeric ID, or nonexistent) MUST fail with 403
    #    even though Alice is an active admin in Org B!
    for bad_org in ("org-b", str(org_b_id), "nonexistent-org"):
        pivot_hdr = {**bearer_a, "X-Bisect-Org": bad_org}
        mcp_resp = _mcp_post(client, pivot_hdr, "list_repositories")
        assert mcp_resp.status_code == 403, f"Expected 403 for {bad_org}, got {mcp_resp.status_code}"
        assert "different organization" in mcp_resp.json()["detail"].lower()

        for path in ("/api/settings/repos", "/api/pulls", "/api/rules", "/api/analytics/overview"):
            rest_resp = client.get(path, headers=pivot_hdr)
            assert rest_resp.status_code == 403, f"Expected 403 on {path} for {bad_org}"
            assert "different organization" in rest_resp.json()["detail"].lower()

    # 3. Browser session cookie for Alice in Org A CAN still switch to Org B via X-Bisect-Org.
    cookie_a_as_b = {
        **_cookie_headers("alice", role="admin", org="org-a", active_org_id=org_a_id, github_user_id=41),
        "X-Bisect-Org": "org-b",
    }
    cookie_repos = _mcp_call_json(client, cookie_a_as_b, "list_repositories")
    assert [r["full_name"] for r in cookie_repos["repositories"]] == ["org-b/repo-b"]


def test_unscoped_legacy_mcp_token_rejects_mismatched_org_header() -> None:
    """Persisted MCP tokens with org_id=None reject any X-Bisect-Org in strict mode and mismatches in single-org mode."""
    # Part A: SaaS (strict multi-org) rejects ANY X-Bisect-Org on an org_id=None token.
    saas_settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_ORG="org-a",
        GITHUB_OAUTH_CLIENT_ID="Iv1.unscoped-saas",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
    )
    saas_client, saas_factory = _make_app_and_factory(saas_settings)
    with saas_factory() as db:
        org_a = Organization(github_login="org-a", installation_status="active", setup_complete=True)
        alice = GitHubUser(github_id=51, login="alice", is_org_member=True, org_role="member")
        db.add_all([org_a, alice])
        db.flush()
        db.add(OrgMembership(org_id=org_a.id, user_id=alice.id, role="member"))
        tok = create_persisted_mcp_token(
            db,
            user={"login": "alice", "role": "member", "org": "org-a"},
            label="Unscoped Legacy",
            ttl_days=30,
            org_id=None,
        )
        raw_saas_tok = tok["token"]

    resp_strict = saas_client.get(
        "/api/pulls",
        headers={"Authorization": f"Bearer {raw_saas_tok}", "X-Bisect-Org": "org-a"},
    )
    assert resp_strict.status_code == 403
    assert "different organization" in resp_strict.json()["detail"].lower()

    # Part B: Single-org self-hosted allows matching org login and rejects mismatched org header.
    sh_settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_ORG="single-org",
        GITHUB_OAUTH_CLIENT_ID="Iv1.unscoped-sh",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
    )
    sh_client, sh_factory = _make_app_and_factory(sh_settings)
    with sh_factory() as db:
        org_s = Organization(github_login="single-org", installation_status="active", setup_complete=True)
        alice_s = GitHubUser(github_id=52, login="alice", is_org_member=True, org_role="member")
        db.add_all([org_s, alice_s])
        db.flush()
        db.add(OrgMembership(org_id=org_s.id, user_id=alice_s.id, role="member"))
        tok_s = create_persisted_mcp_token(
            db,
            user={"login": "alice", "role": "member", "org": "single-org"},
            label="SelfHost Legacy",
            ttl_days=30,
            org_id=None,
        )
        raw_sh_tok = tok_s["token"]

    ok_resp = sh_client.get(
        "/api/pulls",
        headers={"Authorization": f"Bearer {raw_sh_tok}", "X-Bisect-Org": "single-org"},
    )
    assert ok_resp.status_code == 200

    bad_resp = sh_client.get(
        "/api/pulls",
        headers={"Authorization": f"Bearer {raw_sh_tok}", "X-Bisect-Org": "other-org"},
    )
    assert bad_resp.status_code == 403
    assert "different organization" in bad_resp.json()["detail"].lower()


# ---------------------------------------------------------------------------
# #896: MCP analytics tools propagate `org_id` and `strict_multi_org` to every
#       `AnalyticsFilters` construction so teams & MCP tokens stay isolated.
# ---------------------------------------------------------------------------


def test_mcp_analytics_tools_isolate_teams_and_mcp_tokens_across_orgs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.mcp-analytics",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
    )
    client, factory = _make_app_and_factory(settings)
    now = datetime.now(UTC)

    with factory() as db:
        org_a = Organization(
            github_account_id=7001,
            github_login="org-a",
            account_type="Organization",
            installation_id=8001,
            installation_status="active",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=7002,
            github_login="org-b",
            account_type="Organization",
            installation_id=8002,
            installation_status="active",
            setup_complete=True,
        )
        db.add_all([org_a, org_b])
        db.flush()

        alice = GitHubUser(github_id=71, login="alice-a", is_org_member=True, org_role="admin")
        bob = GitHubUser(github_id=72, login="bob-b", is_org_member=True, org_role="admin")
        shared = GitHubUser(github_id=73, login="shared-dev", is_org_member=True, org_role="member")
        db.add_all([alice, bob, shared])
        db.flush()

        db.add_all(
            [
                OrgMembership(org_id=org_a.id, user_id=alice.id, role="admin"),
                OrgMembership(org_id=org_a.id, user_id=shared.id, role="member"),
                OrgMembership(org_id=org_b.id, user_id=bob.id, role="admin"),
                OrgMembership(org_id=org_b.id, user_id=shared.id, role="member"),
            ]
        )

        # Identical team slug/name in BOTH orgs, with DIFFERENT members:
        #   - org-a/platform: ONLY alice-a
        #   - org-b/platform: bob-b AND shared-dev
        team_a = GitHubTeam(org_id=org_a.id, github_id=901, slug="platform", name="Platform")
        team_b = GitHubTeam(org_id=org_b.id, github_id=902, slug="platform", name="Platform")
        db.add_all([team_a, team_b])
        db.flush()
        db.add_all(
            [
                TeamMembership(team_id=team_a.id, user_id=alice.id),
                TeamMembership(team_id=team_b.id, user_id=bob.id),
                TeamMembership(team_id=team_b.id, user_id=shared.id),
            ]
        )

        repo_a = Repo(org_id=org_a.id, github_id=711, name="service", full_name="org-a/service", default_branch="main")
        repo_b = Repo(org_id=org_b.id, github_id=722, name="service", full_name="org-b/service", default_branch="main")
        db.add_all([repo_a, repo_b])
        db.flush()

        # PRs & review runs in org-a for alice-a AND shared-dev; in org-b for bob-b AND shared-dev.
        pr_a_alice = PullRequest(
            repo_id=repo_a.id,
            number=1,
            title="Org A Alice PR",
            state="OPEN",
            author_login="alice-a",
            created_at_github=now - timedelta(hours=3),
            updated_at_github=now - timedelta(hours=2),
        )
        pr_a_shared = PullRequest(
            repo_id=repo_a.id,
            number=2,
            title="Org A Shared PR",
            state="OPEN",
            author_login="shared-dev",
            created_at_github=now - timedelta(hours=3),
            updated_at_github=now - timedelta(hours=2),
        )
        pr_b_bob = PullRequest(
            repo_id=repo_b.id,
            number=1,
            title="Org B Bob PR",
            state="OPEN",
            author_login="bob-b",
            created_at_github=now - timedelta(hours=3),
            updated_at_github=now - timedelta(hours=2),
        )
        pr_b_shared = PullRequest(
            repo_id=repo_b.id,
            number=2,
            title="Org B Shared PR",
            state="OPEN",
            author_login="shared-dev",
            created_at_github=now - timedelta(hours=3),
            updated_at_github=now - timedelta(hours=2),
        )
        db.add_all([pr_a_alice, pr_a_shared, pr_b_bob, pr_b_shared])
        db.flush()

        run_a_alice = BotReviewRun(
            repo_id=repo_a.id,
            pull_request_id=pr_a_alice.id,
            pr_number=1,
            pr_author_login="alice-a",
            head_sha="a" * 40,
            source="bisect",
            status="completed",
            confidence_score=4,
            started_at=now - timedelta(hours=2),
            completed_at=now - timedelta(hours=1),
        )
        run_a_shared = BotReviewRun(
            repo_id=repo_a.id,
            pull_request_id=pr_a_shared.id,
            pr_number=2,
            pr_author_login="shared-dev",
            head_sha="b" * 40,
            source="bisect",
            status="completed",
            confidence_score=4,
            started_at=now - timedelta(hours=2),
            completed_at=now - timedelta(hours=1),
        )
        run_b_bob = BotReviewRun(
            repo_id=repo_b.id,
            pull_request_id=pr_b_bob.id,
            pr_number=1,
            pr_author_login="bob-b",
            head_sha="c" * 40,
            source="bisect",
            status="completed",
            confidence_score=4,
            started_at=now - timedelta(hours=2),
            completed_at=now - timedelta(hours=1),
        )
        run_b_shared = BotReviewRun(
            repo_id=repo_b.id,
            pull_request_id=pr_b_shared.id,
            pr_number=2,
            pr_author_login="shared-dev",
            head_sha="d" * 40,
            source="bisect",
            status="completed",
            confidence_score=4,
            started_at=now - timedelta(hours=2),
            completed_at=now - timedelta(hours=1),
        )
        db.add_all([run_a_alice, run_a_shared, run_b_bob, run_b_shared])
        db.flush()

        db.add_all(
            [
                BotFinding(
                    run_id=run_a_alice.id,
                    repo_id=repo_a.id,
                    pull_request_id=pr_a_alice.id,
                    pr_number=1,
                    pr_author_login="alice-a",
                    source="bisect",
                    fingerprint="fp-org-a-alice",
                    path="src/a.py",
                    severity="P1",
                    title="Org A Alice Finding",
                    body="Finding body A",
                    status="open",
                    created_at_github=now - timedelta(hours=1),
                ),
                BotFinding(
                    run_id=run_a_shared.id,
                    repo_id=repo_a.id,
                    pull_request_id=pr_a_shared.id,
                    pr_number=2,
                    pr_author_login="shared-dev",
                    source="bisect",
                    fingerprint="fp-org-a-shared",
                    path="src/shared_a.py",
                    severity="P1",
                    title="Org A Shared Finding",
                    body="Finding body Shared A",
                    status="open",
                    created_at_github=now - timedelta(hours=1),
                ),
                BotFinding(
                    run_id=run_b_bob.id,
                    repo_id=repo_b.id,
                    pull_request_id=pr_b_bob.id,
                    pr_number=1,
                    pr_author_login="bob-b",
                    source="bisect",
                    fingerprint="fp-org-b-bob",
                    path="src/b.py",
                    severity="P0",
                    title="Org B Secret Finding",
                    body="Finding body B",
                    status="open",
                    created_at_github=now - timedelta(hours=1),
                ),
            ]
        )

        # `shared-dev` has an active MCP token ONLY in Org B — NOT in Org A!
        db.add(
            McpToken(
                org_id=org_b.id,
                user_login="shared-dev",
                user_role="member",
                label="Org B Secret Token",
                token_prefix="bmcp_orgb1234",
                token_hash="f" * 64,
                last_transport="streamable-http",
                last_tool="list_findings",
                last_seen_at=now - timedelta(minutes=5),
                org_verified_at=now,
                expires_at=now + timedelta(days=30),
            )
        )
        db.commit()
        org_a_id, org_b_id = org_a.id, org_b.id

    monkeypatch.setattr(
        auth_mod,
        "check_org_membership_role_for_org",
        lambda _s, _login, **_kw: (True, "admin"),
    )

    # Spy on AnalyticsFilters construction inside mcp_server to verify every single call passes
    # org_id and strict_multi_org.
    captured_filters: list[Any] = []
    orig_filters_cls = mcp_mod.AnalyticsFilters

    def _spy_filters(*a: Any, **kw: Any) -> Any:
        flt = orig_filters_cls(*a, **kw)
        captured_filters.append(flt)
        return flt

    monkeypatch.setattr(mcp_mod, "AnalyticsFilters", _spy_filters)

    alice_hdr_a = _cookie_headers("alice-a", role="admin", org="org-a", active_org_id=org_a_id, github_user_id=71)
    shared_hdr_a = _cookie_headers("shared-dev", role="member", org="org-a", active_org_id=org_a_id, github_user_id=73)
    shared_hdr_b = _cookie_headers("shared-dev", role="member", org="org-b", active_org_id=org_b_id, github_user_id=73)

    # 1. get_analytics_overview(team="platform") in Org A must match ONLY Org A's `platform` team (alice-a),
    #    NOT shared-dev (who is only in Org B's `platform` team)!
    overview_a = _mcp_call_json(client, alice_hdr_a, "get_analytics_overview", {"days": 7, "team": ["platform"]})
    assert overview_a["summary"]["prs_reviewed"] == 1
    assert overview_a["summary"]["bugs_caught"] == 1

    # 2. get_user_stats(team="platform") in Org A must return ONLY alice-a (never shared-dev or bob-b).
    team_users_a = _mcp_call_json(client, alice_hdr_a, "get_user_stats", {"days": 7, "team": ["platform"]})
    assert [u["login"] for u in team_users_a["items"]] == ["alice-a"]

    # 3. get_user_stats(login="shared-dev") and get_my_stats() in Org A must NOT leak Org B's McpToken metadata!
    shared_stats_a = _mcp_call_json(client, alice_hdr_a, "get_user_stats", {"days": 7, "login": "shared-dev"})
    assert shared_stats_a["user"]["mcp_has_active_token"] is False
    assert shared_stats_a["user"]["mcp_connected"] is False
    assert shared_stats_a["user"]["mcp_last_transport"] is None
    assert [f["title"] for f in shared_stats_a["recent_findings"]] == ["Org A Shared Finding"]

    my_stats_a = _mcp_call_json(client, shared_hdr_a, "get_my_stats", {"days": 7})
    assert my_stats_a["user"]["mcp_has_active_token"] is False
    assert my_stats_a["user"]["mcp_connected"] is False
    assert my_stats_a["user"]["mcp_last_transport"] is None

    # Sanity check: in Org B, shared-dev DOES see their Org B MCP token connected.
    my_stats_b = _mcp_call_json(client, shared_hdr_b, "get_my_stats", {"days": 7})
    assert my_stats_b["user"]["mcp_has_active_token"] is True
    assert my_stats_b["user"]["mcp_connected"] is True
    assert my_stats_b["user"]["mcp_last_transport"] == "streamable-http"

    # 4. list_findings in Org A returns ONLY Org A findings (never Org B).
    findings_a = _mcp_call_json(client, alice_hdr_a, "list_findings", {"days": 7})
    titles_a = {f["title"] for f in findings_a["items"]}
    assert titles_a == {"Org A Alice Finding", "Org A Shared Finding"}
    assert "Org B Secret Finding" not in titles_a

    # 5. Every single AnalyticsFilters built by MCP analytics tools carried org_id & strict_multi_org=True!
    assert len(captured_filters) == 6
    for flt in captured_filters[:4]:
        assert flt.org_id == org_a_id
        assert flt.strict_multi_org is True
    assert captured_filters[4].org_id == org_b_id
    assert captured_filters[4].strict_multi_org is True
    assert captured_filters[5].org_id == org_a_id
    assert captured_filters[5].strict_multi_org is True
