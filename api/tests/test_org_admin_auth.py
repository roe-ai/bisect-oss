from __future__ import annotations

import time
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.backfill.github_org import sync_org_members_and_teams
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.models import Base, GitHubUser, McpToken, PullRequest, Repo, Rule
from roe_bisect.server import auth as auth_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import (
    SESSION_COOKIE,
    clear_org_role_cache,
    create_persisted_mcp_token,
    mint_mcp_token,
    sign_payload,
)
from roe_bisect.server.webhooks import handle_github_webhook

SECRET = "super-secret-session-signing-key-2026"


def _auth_settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "backend": "gemini-api",
        "github_org": "roe-ai",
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


def _cookie_header(login: str, role: str | None = "member", org: str = "roe-ai") -> dict[str, str]:
    payload: dict[str, Any] = {
        "login": login,
        "name": login.title(),
        "avatar_url": None,
        "org": org,
        "exp": int(time.time()) + 3600,
    }
    if role is not None:
        payload["role"] = role
    return {"Cookie": f"{SESSION_COOKIE}={sign_payload(payload, SECRET)}"}


def _seed_repo_and_rule(factory: sessionmaker[Session]) -> tuple[int, int]:
    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main", reviews_enabled=True)
        db.add(repo)
        db.flush()
        rule = Rule(
            repo_id=repo.id,
            scope="repository",
            kind="custom",
            title="Existing rule",
            body="Check edge cases.",
            enabled=True,
        )
        db.add(rule)
        db.commit()
        return repo.id, rule.id


def test_settings_and_rules_require_org_admin_browser_session() -> None:
    settings = _auth_settings()
    client, factory = _make_client(settings)
    repo_id, rule_id = _seed_repo_and_rule(factory)

    member_hdr = _cookie_header("bob", "member")
    admin_hdr = _cookie_header("alice", "admin")
    missing_role_hdr = _cookie_header("carol", None)
    unknown_role_hdr = _cookie_header("dave", "billing_manager")

    # Non-admins can view settings and rules, and /api/auth/me reflects read-only status.
    me_member = client.get("/api/auth/me", headers=member_hdr).json()
    assert me_member["authenticated"] is True
    assert me_member["is_admin"] is False
    assert me_member["can_edit_settings"] is False
    assert me_member["user"]["role"] == "member"
    assert me_member["user"]["is_admin"] is False

    assert client.get("/api/settings/repos", headers=member_hdr).status_code == 200
    assert client.get("/api/rules", headers=member_hdr).status_code == 200

    # Member, missing-role, and unknown-role sessions are denied with 403 (even on nonexistent IDs).
    for hdr in (member_hdr, missing_role_hdr, unknown_role_hdr):
        assert client.patch(f"/api/settings/repos/{repo_id}", json={"reviews_enabled": False}, headers=hdr).status_code == 403
        assert client.patch("/api/settings/repos/999999", json={"reviews_enabled": False}, headers=hdr).status_code == 403
        assert (
            client.post(
                "/api/rules",
                json={"scope": "organization", "title": "No", "body": "Denied"},
                headers=hdr,
            ).status_code
            == 403
        )
        assert client.patch(f"/api/rules/{rule_id}", json={"enabled": False}, headers=hdr).status_code == 403
        assert client.patch("/api/rules/999999", json={"enabled": False}, headers=hdr).status_code == 403

    # Admin interactive browser session succeeds.
    me_admin = client.get("/api/auth/me", headers=admin_hdr).json()
    assert me_admin["is_admin"] is True
    assert me_admin["can_edit_settings"] is True
    assert client.patch(f"/api/settings/repos/{repo_id}", json={"auto_merge_enabled": True}, headers=admin_hdr).status_code == 200
    created = client.post(
        "/api/rules",
        json={"scope": "organization", "title": "Admin rule", "body": "Allowed"},
        headers=admin_hdr,
    )
    assert created.status_code == 200
    assert client.patch(f"/api/rules/{rule_id}", json={"enabled": False}, headers=admin_hdr).status_code == 200

    # Admin MCP Bearer tokens (persisted or legacy signed) cannot mutate settings or rules.
    with factory() as db:
        minted = create_persisted_mcp_token(
            db,
            user={"login": "alice", "role": "admin", "org": "roe-ai"},
            label="Admin stdio",
            ttl_days=30,
        )
    bearer_hdr = {"Authorization": f"Bearer {minted['token']}"}
    me_bearer = client.get("/api/auth/me", headers=bearer_hdr).json()
    assert me_bearer["authenticated"] is True
    assert me_bearer["is_admin"] is True
    assert me_bearer["can_edit_settings"] is False
    assert client.patch(f"/api/settings/repos/{repo_id}", json={"reviews_enabled": False}, headers=bearer_hdr).status_code == 403
    assert client.patch(f"/api/rules/{rule_id}", json={"enabled": True}, headers=bearer_hdr).status_code == 403
    assert (
        client.patch(
            f"/api/settings/repos/{repo_id}",
            json={"reviews_enabled": False},
            headers={**admin_hdr, **bearer_hdr},
        ).status_code
        == 403
    )

    legacy_mcp = mint_mcp_token({"login": "alice", "role": "admin", "org": "roe-ai"}, SECRET)["token"]
    assert (
        client.patch(
            f"/api/settings/repos/{repo_id}",
            json={"reviews_enabled": False},
            headers={"Cookie": f"{SESSION_COOKIE}={legacy_mcp}"},
        ).status_code
        == 403
    )


def test_live_org_role_refresh_handles_demotion_promotion_removal_and_outage(monkeypatch: Any) -> None:
    settings = _auth_settings()
    client, factory = _make_client(settings)
    repo_id, _ = _seed_repo_and_rule(factory)

    admin_hdr = _cookie_header("alice", "admin")
    member_hdr = _cookie_header("bob", "member")

    # Prime /api/auth/me cache as admin, then demote on GitHub: mutation must reject immediately.
    monkeypatch.setattr(auth_mod, "check_org_membership_role", lambda _s, _u: (True, "admin"))
    assert client.get("/api/auth/me", headers=admin_hdr).json()["can_edit_settings"] is True

    monkeypatch.setattr(auth_mod, "check_org_membership_role", lambda _s, _u: (True, "member"))
    demoted = client.patch(f"/api/settings/repos/{repo_id}", json={"reviews_enabled": False}, headers=admin_hdr)
    assert demoted.status_code == 403
    me_after = client.get("/api/auth/me", headers=admin_hdr).json()
    assert me_after["authenticated"] is True
    assert me_after["user"]["role"] == "member"
    assert me_after["is_admin"] is False
    assert me_after["can_edit_settings"] is False

    # Member promoted to admin on GitHub can edit without logging back in.
    monkeypatch.setattr(auth_mod, "check_org_membership_role", lambda _s, _u: (True, "admin"))
    promoted = client.patch(f"/api/settings/repos/{repo_id}", json={"reviews_enabled": False}, headers=member_hdr)
    assert promoted.status_code == 200
    assert client.get("/api/auth/me", headers=member_hdr).json()["can_edit_settings"] is True

    # Member removed from org gets 401 on edit and unauthenticated + cookie deletion on /api/auth/me.
    monkeypatch.setattr(auth_mod, "check_org_membership_role", lambda _s, _u: (False, None))
    removed = client.patch(f"/api/settings/repos/{repo_id}", json={"reviews_enabled": True}, headers=admin_hdr)
    assert removed.status_code == 401
    me_removed = client.get("/api/auth/me", headers=admin_hdr)
    assert me_removed.status_code == 200
    assert me_removed.json()["authenticated"] is False
    assert SESSION_COOKIE in (me_removed.headers.get("set-cookie") or "")

    # Persisted MCP token is revoked when /api/auth/me observes confirmed org removal.
    with factory() as db:
        minted = create_persisted_mcp_token(
            db,
            user={"login": "alice", "role": "admin", "org": "roe-ai"},
            label="Revoked on removal",
            ttl_days=30,
        )
        tok_id = minted["id"]
    me_tok = client.get("/api/auth/me", headers={"Authorization": f"Bearer {minted['token']}"})
    assert me_tok.json()["authenticated"] is False
    with factory() as db:
        row = db.get(McpToken, tok_id)
        assert row is not None and row.revoked_at is not None

    # Transient GitHub API failure falls back to the signed OAuth cookie role.
    clear_org_role_cache()
    monkeypatch.setattr(auth_mod, "check_org_membership_role", lambda _s, _u: None)
    assert client.patch(f"/api/settings/repos/{repo_id}", json={"reviews_enabled": True}, headers=admin_hdr).status_code == 200
    assert client.patch(f"/api/settings/repos/{repo_id}", json={"reviews_enabled": False}, headers=member_hdr).status_code == 403


def test_local_unauthenticated_mode_reports_can_edit_settings() -> None:
    settings = Settings(_env_file=None, github_org="roe-ai", require_auth=False)
    client, factory = _make_client(settings)
    _, rule_id = _seed_repo_and_rule(factory)

    me = client.get("/api/auth/me").json()
    assert me["auth_required"] is False
    assert me["can_edit_settings"] is True
    assert client.patch(f"/api/rules/{rule_id}", json={"enabled": False}).status_code == 200


def test_sync_org_members_and_organization_webhook_roles() -> None:
    settings = _auth_settings()
    _, factory = _make_client(settings)

    class FakeGitHub:
        def __init__(
            self,
            members: list[dict[str, Any]],
            admins: list[dict[str, Any]] | Exception,
        ) -> None:
            self._members = members
            self._admins = admins

        def rest_paginate(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
            if path == "orgs/roe-ai/members" and (params or {}).get("role") == "admin":
                if isinstance(self._admins, Exception):
                    raise self._admins
                return self._admins
            if path == "orgs/roe-ai/members":
                return self._members
            if path == "orgs/roe-ai/teams":
                return []
            return []

    with factory() as db:
        db.add(GitHubUser(login="former", is_org_member=True, org_role="admin"))
        db.commit()

        gh = FakeGitHub(
            members=[{"id": 1, "login": "alice", "type": "User"}, {"id": 2, "login": "bob", "type": "User"}],
            admins=[{"id": 1, "login": "alice", "type": "User"}],
        )
        synced, _ = sync_org_members_and_teams(db, gh, "roe-ai", {})  # type: ignore[arg-type]
        assert synced == 2

        users = {u.login: u for u in db.scalars(select(GitHubUser)).all()}
        assert users["alice"].is_org_member is True and users["alice"].org_role == "admin"
        assert users["bob"].is_org_member is True and users["bob"].org_role == "member"
        assert users["former"].is_org_member is False and users["former"].org_role is None

        # Failing or suspiciously empty role=admin query preserves existing org_role assignments.
        sync_org_members_and_teams(
            db,
            FakeGitHub(
                members=[{"id": 1, "login": "alice", "type": "User"}, {"id": 2, "login": "bob", "type": "User"}],
                admins=RuntimeError("boom"),
            ),  # type: ignore[arg-type]
            "roe-ai",
            {},
        )
        sync_org_members_and_teams(
            db,
            FakeGitHub(
                members=[{"id": 1, "login": "alice", "type": "User"}, {"id": 2, "login": "bob", "type": "User"}],
                admins=[],
            ),  # type: ignore[arg-type]
            "roe-ai",
            {},
        )
        assert db.scalar(select(GitHubUser.org_role).where(GitHubUser.login == "alice")) == "admin"

        # Empty members response preserves existing membership flags.
        sync_org_members_and_teams(db, FakeGitHub(members=[], admins=[]), "roe-ai", {})  # type: ignore[arg-type]
        assert db.scalar(select(GitHubUser.is_org_member).where(GitHubUser.login == "alice")) is True

        # Webhook organization.member_added and member_removed keep DB in sync.
        added = handle_github_webhook(
            db,
            settings,
            "organization",
            {
                "action": "member_added",
                "organization": {"login": "roe-ai"},
                "membership": {"role": "admin", "user": {"id": 3, "login": "eve", "type": "User"}},
            },
        )
        assert added["status"] == "ok" and added["org_role"] == "admin"
        assert db.scalar(select(GitHubUser.org_role).where(GitHubUser.login == "eve")) == "admin"

        removed = handle_github_webhook(
            db,
            settings,
            "organization",
            {
                "action": "member_removed",
                "organization": {"login": "roe-ai"},
                "membership": {"user": {"id": 3, "login": "eve", "type": "User"}},
            },
        )
        assert removed["status"] == "ok"
        eve = db.scalar(select(GitHubUser).where(GitHubUser.login == "eve"))
        assert eve is not None and eve.is_org_member is False and eve.org_role is None


def test_analytics_users_and_export_filter_by_org_role() -> None:
    settings = Settings(
        _env_file=None,
        backend="gemini-api",
        github_org="roe-ai",
        require_auth=False,
    )
    client, factory = _make_client(settings)
    now = datetime.now(UTC)

    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main")
        db.add(repo)
        db.add_all(
            [
                GitHubUser(login="alice", is_org_member=True, org_role="admin"),
                GitHubUser(login="bob", is_org_member=True, org_role="member"),
                GitHubUser(login="contractor", is_org_member=False, org_role=None),
            ]
        )
        db.flush()
        for num, author in enumerate(("alice", "bob", "contractor"), start=1):
            db.add(
                PullRequest(
                    repo_id=repo.id,
                    number=num,
                    title=f"PR {num}",
                    state="MERGED",
                    author_login=author,
                    created_at_github=now - timedelta(hours=3),
                    updated_at_github=now - timedelta(hours=2),
                    merged_at=now - timedelta(hours=1),
                )
            )
        db.commit()

    start = (now - timedelta(days=1)).isoformat()
    end = (now + timedelta(hours=1)).isoformat()

    all_resp = client.get("/api/analytics/users", params={"start_time": start, "end_time": end}).json()
    roles_by_login = {item["login"]: item["org_role"] for item in all_resp["items"]}
    assert roles_by_login == {"alice": "admin", "bob": "member", "contractor": None}

    admins = client.get("/api/analytics/users", params={"start_time": start, "end_time": end, "role": "admin"}).json()
    assert [u["login"] for u in admins["items"]] == ["alice"]

    members = client.get("/api/analytics/users", params={"start_time": start, "end_time": end, "role": "member"}).json()
    assert [u["login"] for u in members["items"]] == ["bob"]

    external = client.get("/api/analytics/users", params={"start_time": start, "end_time": end, "role": "external"}).json()
    assert [u["login"] for u in external["items"]] == ["contractor"]

    exported = client.get(
        "/api/analytics/export",
        params={"dataset": "users", "fmt": "json", "start_time": start, "end_time": end, "role": "admin"},
    ).json()
    assert [u["login"] for u in exported["items"]] == ["alice"]

    filters = client.get("/api/analytics/filters").json()
    assert {a["login"]: a["org_role"] for a in filters["authors"]} == {
        "alice": "admin",
        "bob": "member",
        "contractor": None,
    }


def test_mint_mcp_token_and_setup_code_for_other_org_does_not_carry_admin_role() -> None:
    from roe_bisect.models import Organization, OrgMembership

    settings = _auth_settings(deployment_mode="saas")
    client, factory = _make_client(settings)

    with factory() as db:
        org_a = Organization(
            github_account_id=101,
            github_login="org-a",
            account_type="Organization",
            installation_status="active",
        )
        org_b = Organization(
            github_account_id=102,
            github_login="org-b",
            account_type="Organization",
            installation_status="active",
        )
        alice = GitHubUser(github_id=42, login="alice", is_bot=False, is_org_member=True)
        db.add_all([org_a, org_b, alice])
        db.flush()
        db.add_all(
            [
                OrgMembership(org_id=org_a.id, user_id=alice.id, role="admin"),
                OrgMembership(org_id=org_b.id, user_id=alice.id, role="member"),
            ]
        )
        db.commit()
        org_a_id, org_b_id = org_a.id, org_b.id

    alice_org_a_cookie = sign_payload(
        {
            "login": "alice",
            "github_user_id": 42,
            "role": "admin",
            "org": "org-a",
            "active_org_id": org_a_id,
            "multi_org": True,
            "exp": int(time.time()) + 3600,
        },
        SECRET,
    )
    headers = {
        "Cookie": f"{SESSION_COOKIE}={alice_org_a_cookie}",
        "X-Bisect-Org": str(org_b_id),
    }

    tok_resp = client.post(
        "/api/auth/token",
        json={"label": "org-b token", "ttl_days": 7},
        headers=headers,
    )
    assert tok_resp.status_code == 200
    tok_body = tok_resp.json()
    assert tok_body["user"]["active_org_id"] == org_b_id
    assert tok_body["user"]["org"] == "org-b"
    assert tok_body["user"]["role"] == "member"
    assert not tok_body["user"].get("is_admin")

    with factory() as db:
        token_row = db.get(McpToken, tok_body["id"])
        assert token_row is not None
        assert token_row.org_id == org_b_id
        assert token_row.user_role == "member"

    code_resp = client.post(
        "/api/auth/mcp-codes",
        json={"label": "org-b code", "ttl_days": 7},
        headers=headers,
    )
    assert code_resp.status_code == 200
    ex_resp = client.post(
        "/api/auth/mcp-codes/exchange", json={"code": code_resp.json()["code"]}
    )
    assert ex_resp.status_code == 200
    with factory() as db:
        ex_row = db.get(McpToken, ex_resp.json()["id"])
        assert ex_row is not None
        assert ex_row.org_id == org_b_id
        assert ex_row.user_role == "member"

    # Using the Org B MCP token against /api/auth/me must NOT report admin.
    me_b = client.get(
        "/api/auth/me", headers={"Authorization": f"Bearer {tok_body['token']}"}
    ).json()
    assert me_b["authenticated"] is True
    assert me_b["is_admin"] is False
    assert me_b["user"]["role"] == "member"
    assert me_b["user"]["active_org_id"] == org_b_id


def test_personal_workspace_rejects_recycled_login_with_different_github_id(
    monkeypatch: Any,
) -> None:
    import httpx

    from roe_bisect.models import Organization, OrgMembership
    from roe_bisect.server.auth import (
        _match_verified_org_from_candidates,
        check_org_membership_role_for_org,
        check_org_membership_status,
        fetch_verified_multi_org_user,
        fetch_verified_org_user,
        resolve_effective_org_user,
    )
    from roe_bisect.server.webhooks import upsert_user_from_payload

    settings = _auth_settings(deployment_mode="saas")
    _client, factory = _make_client(settings)

    with factory() as db:
        victim_org = Organization(
            github_account_id=1001,
            github_login="alice",
            account_type="User",
            installation_id=501,
            installation_status="active",
        )
        victim_user = GitHubUser(
            github_id=1001, login="alice", is_bot=False, is_org_member=True
        )
        db.add_all([victim_org, victim_user])
        db.flush()
        db.add(OrgMembership(org_id=victim_org.id, user_id=victim_user.id, role="admin"))
        db.commit()

        # Attacker registered recycled login "alice" with a different immutable GitHub ID (9999).
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/user":
                return httpx.Response(
                    200, json={"id": 9999, "login": "alice", "name": "Mallory"}
                )
            if request.url.path == "/user/installations":
                return httpx.Response(200, json={"installations": []})
            return httpx.Response(404)

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        _payload, accessible = fetch_verified_multi_org_user(
            "gho_attacker", db, settings, client=mock_client
        )
        assert accessible == []
        db.refresh(victim_user)
        assert victim_user.github_id == 1001
        assert victim_user.login != "alice"
        attacker_user = db.scalar(select(GitHubUser).where(GitHubUser.github_id == 9999))
        assert attacker_user is not None
        assert attacker_user.id != victim_user.id
        assert attacker_user.login == "alice"
        # Victim's membership stays bound to victim_user, never transferred to attacker_user.
        attacker_mems = list(
            db.scalars(
                select(OrgMembership).where(OrgMembership.user_id == attacker_user.id)
            ).all()
        )
        assert attacker_mems == []

        orig_httpx_client = httpx.Client
        monkeypatch.setattr(
            httpx,
            "Client",
            lambda *a, **kw: orig_httpx_client(transport=httpx.MockTransport(handler)),
        )
        assert (
            fetch_verified_org_user(
                "gho_attacker", "alice", account_type="User", github_account_id=1001
            )
            is None
        )
        matched_user, matched_org = _match_verified_org_from_candidates(
            "gho_attacker", [victim_org]
        )
        assert matched_user is None and matched_org is None

        assert (
            resolve_effective_org_user(
                settings,
                {
                    "login": "alice",
                    "github_user_id": 9999,
                    "role": "admin",
                    "org": "alice",
                    "active_org_id": victim_org.id,
                    "account_type": "User",
                },
                use_cache=False,
                db=db,
            )
            is None
        )
        assert check_org_membership_role_for_org(
            settings,
            "alice",
            org_login="alice",
            account_type="User",
            github_account_id=1001,
            user_github_id=9999,
            db=db,
        ) == (False, None)
        assert (
            check_org_membership_status(
                settings,
                "alice",
                org_login="alice",
                account_type="User",
                github_account_id=1001,
                user_github_id=9999,
                db=db,
            )
            is False
        )

        # Webhook user upsert must also preserve existing immutable github_id on login collision.
        wb_user = upsert_user_from_payload(db, {"id": 8888, "login": "alice", "name": "Other"})
        assert wb_user is not None and wb_user.github_id == 8888
        db.refresh(attacker_user)
        assert attacker_user.github_id == 9999

        # Legitimate victim who renamed on GitHub (id=1001, login="alice-new") retains ownership.
        def victim_renamed_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/user":
                return httpx.Response(
                    200, json={"id": 1001, "login": "alice-new", "name": "Alice"}
                )
            if request.url.path == "/user/installations":
                return httpx.Response(200, json={"installations": []})
            return httpx.Response(404)

        victim_client = orig_httpx_client(
            transport=httpx.MockTransport(victim_renamed_handler)
        )
        victim_payload, victim_orgs = fetch_verified_multi_org_user(
            "gho_victim", db, settings, client=victim_client
        )
        assert victim_payload["login"] == "alice-new"
        assert len(victim_orgs) == 1
        assert victim_orgs[0][0].id == victim_org.id
        assert victim_orgs[0][1] == "admin"
        db.refresh(victim_user)
        assert victim_user.login == "alice-new"
        assert victim_user.github_id == 1001


def test_recycled_login_with_own_installation_cannot_hijack_victim_organization() -> None:
    import httpx

    from roe_bisect.models import Organization, OrgMembership, OrgSecret
    from roe_bisect.org_service import upsert_org_from_installation
    from roe_bisect.server.auth import fetch_verified_multi_org_user

    settings = _auth_settings(deployment_mode="saas")
    _client, factory = _make_client(settings)

    with factory() as db:
        victim_org = Organization(
            github_account_id=1001,
            github_login="alice",
            account_type="User",
            installation_id=501,
            installation_status="active",
        )
        victim_user = GitHubUser(
            github_id=1001, login="alice", is_bot=False, is_org_member=True
        )
        db.add_all([victim_org, victim_user])
        db.flush()
        db.add(OrgMembership(org_id=victim_org.id, user_id=victim_user.id, role="admin"))
        db.add(
            OrgSecret(
                org_id=victim_org.id,
                secret_kind="gemini_api_key",
                ciphertext="enc:victim-key",
                masked_preview="AIza...1234",
            )
        )
        db.commit()
        victim_org_id = victim_org.id

        # Attacker registers recycled login "alice" (id=9999), installs Bisect App (installation 901),
        # and logs in via OAuth in SaaS mode.
        def attacker_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/user":
                return httpx.Response(
                    200, json={"id": 9999, "login": "alice", "name": "Mallory"}
                )
            if request.url.path == "/user/installations":
                return httpx.Response(
                    200,
                    json={
                        "installations": [
                            {
                                "id": 901,
                                "account": {"id": 9999, "login": "alice", "type": "User"},
                            }
                        ]
                    },
                )
            return httpx.Response(404)

        attacker_client = httpx.Client(transport=httpx.MockTransport(attacker_handler))
        attacker_payload, attacker_orgs = fetch_verified_multi_org_user(
            "gho_attacker", db, settings, client=attacker_client
        )
        db.commit()

        assert len(attacker_orgs) == 1
        attacker_org, attacker_role = attacker_orgs[0]
        assert attacker_role == "admin"
        assert attacker_org.id != victim_org_id
        assert attacker_org.github_account_id == 9999
        assert attacker_org.installation_id == 901
        assert attacker_org.github_login == "alice"
        assert attacker_payload["active_org_id"] == attacker_org.id

        # Victim's org retains its original ID, immutable github_account_id, installation, and secrets.
        db.refresh(victim_org)
        assert victim_org.id == victim_org_id
        assert victim_org.github_account_id == 1001
        assert victim_org.installation_id == 501
        assert victim_org.github_login != "alice"
        attacker_secrets = list(
            db.scalars(select(OrgSecret).where(OrgSecret.org_id == attacker_org.id)).all()
        )
        assert attacker_secrets == []
        victim_secrets = list(
            db.scalars(select(OrgSecret).where(OrgSecret.org_id == victim_org_id)).all()
        )
        assert len(victim_secrets) == 1

        # Direct webhook / install-callback upsert for yet another recycled login (id=7777)
        # must also create an isolated org without overwriting attacker_org or victim_org.
        third_org = upsert_org_from_installation(
            db,
            github_account_id=7777,
            github_login="alice",
            account_type="User",
            installation_id=701,
            status="active",
            settings=settings,
        )
        db.commit()
        assert third_org.id not in (victim_org_id, attacker_org.id)
        assert third_org.github_account_id == 7777
        assert third_org.installation_id == 701
        db.refresh(attacker_org)
        assert attacker_org.github_account_id == 9999
        assert attacker_org.installation_id == 901

        # When the original victim (id=1001) renames on GitHub to "alice-new" and logs in with
        # installation 501, their original org row cleanly adopts "alice-new" and retains all data.
        def victim_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/user":
                return httpx.Response(
                    200, json={"id": 1001, "login": "alice-new", "name": "Alice"}
                )
            if request.url.path == "/user/installations":
                return httpx.Response(
                    200,
                    json={
                        "installations": [
                            {
                                "id": 501,
                                "account": {"id": 1001, "login": "alice-new", "type": "User"},
                            }
                        ]
                    },
                )
            return httpx.Response(404)

        victim_client = httpx.Client(transport=httpx.MockTransport(victim_handler))
        _v_payload, v_orgs = fetch_verified_multi_org_user(
            "gho_victim", db, settings, client=victim_client
        )
        db.commit()
        assert len(v_orgs) == 1
        assert v_orgs[0][0].id == victim_org_id
        assert v_orgs[0][1] == "admin"
        db.refresh(victim_org)
        assert victim_org.github_login == "alice-new"
        assert victim_org.github_account_id == 1001


def test_recycled_login_repo_collision_does_not_mutate_or_route_to_victim_repo() -> None:
    from roe_bisect.backfill.github_org import _upsert_repo
    from roe_bisect.models import Organization, PullRequest
    from roe_bisect.server.webhooks import handle_github_webhook, upsert_repo_from_payload

    settings = _auth_settings(deployment_mode="saas")
    _client, factory = _make_client(settings)

    with factory() as db:
        victim_org = Organization(
            github_account_id=1001,
            github_login="alice#ghid-1001",
            account_type="User",
            installation_id=501,
            installation_status="active",
        )
        attacker_org = Organization(
            github_account_id=9999,
            github_login="alice",
            account_type="User",
            installation_id=901,
            installation_status="active",
        )
        db.add_all([victim_org, attacker_org])
        db.flush()

        victim_repo = Repo(
            org_id=victim_org.id,
            github_id=10001,
            full_name="alice/app",
            name="app",
            default_branch="main",
            is_private=True,
            reviews_enabled=True,
        )
        victim_backfill_repo = Repo(
            org_id=victim_org.id,
            github_id=10002,
            full_name="alice/web",
            name="web",
            default_branch="main",
            is_private=True,
            reviews_enabled=True,
        )
        db.add_all([victim_repo, victim_backfill_repo])
        db.commit()
        victim_repo_id = victim_repo.id
        victim_backfill_repo_id = victim_backfill_repo.id

        # 1) Attacker sends a webhook for identically-named "alice/app" (new GitHub repo ID 99999).
        pr_res = handle_github_webhook(
            db,
            settings,
            "pull_request",
            {
                "action": "opened",
                "installation": {"id": 901},
                "repository": {
                    "id": 99999,
                    "full_name": "alice/app",
                    "name": "app",
                    "owner": {"id": 9999, "login": "alice"},
                    "default_branch": "evil-branch",
                    "private": False,
                },
                "pull_request": {
                    "id": 55501,
                    "number": 7,
                    "title": "Attacker PR",
                    "state": "open",
                    "draft": False,
                    "user": {"id": 9999, "login": "alice", "type": "User"},
                    "base": {"ref": "evil-branch", "sha": "1" * 40},
                    "head": {"ref": "feat", "sha": "2" * 40},
                    "created_at": "2026-12-28T10:00:00Z",
                    "updated_at": "2026-12-28T10:00:00Z",
                },
                "sender": {"id": 9999, "login": "alice"},
            },
        )
        db.commit()
        assert pr_res["status"] in ("ok", "skipped")
        assert pr_res["org_id"] == attacker_org.id

        attacker_repo = db.scalar(select(Repo).where(Repo.github_id == 99999))
        assert attacker_repo is not None
        assert attacker_repo.id != victim_repo_id
        assert attacker_repo.org_id == attacker_org.id
        assert attacker_repo.full_name == "alice/app"
        assert attacker_repo.default_branch == "evil-branch"

        # Attacker's PR belongs to attacker_repo, never victim_repo.
        attacker_pr = db.scalar(select(PullRequest).where(PullRequest.number == 7))
        assert attacker_pr is not None
        assert attacker_pr.repo_id == attacker_repo.id

        # Victim's repo keeps its original ID, org_id, github_id, and metadata untouched.
        db.refresh(victim_repo)
        assert victim_repo.id == victim_repo_id
        assert victim_repo.org_id == victim_org.id
        assert victim_repo.github_id == 10001
        assert victim_repo.default_branch == "main"
        assert victim_repo.is_private is True
        assert victim_repo.reviews_enabled is True
        assert victim_repo.full_name == "alice/app#ghid-10001"

        # 2) Removing "alice/app" from attacker's installation disables ONLY attacker_repo.
        rem_res = handle_github_webhook(
            db,
            settings,
            "installation_repositories",
            {
                "action": "removed",
                "installation": {
                    "id": 901,
                    "account": {"id": 9999, "login": "alice", "type": "User"},
                },
                "repositories_added": [],
                "repositories_removed": [{"id": 99999, "full_name": "alice/app"}],
            },
        )
        db.commit()
        assert rem_res["removed"] == 1
        db.refresh(attacker_repo)
        db.refresh(victim_repo)
        assert attacker_repo.reviews_enabled is False
        assert victim_repo.reviews_enabled is True

        # 3) A cross-org webhook referencing victim's immutable repo github_id is cleanly ignored.
        conflict_res = handle_github_webhook(
            db,
            settings,
            "repository",
            {
                "action": "edited",
                "installation": {"id": 901},
                "repository": {
                    "id": 10001,
                    "full_name": "alice/hijack",
                    "name": "hijack",
                    "owner": {"id": 9999, "login": "alice"},
                    "default_branch": "pwned",
                },
            },
        )
        db.commit()
        assert conflict_res["status"] == "ignored"
        assert conflict_res["reason"] == "repo_org_mismatch"
        db.refresh(victim_repo)
        assert victim_repo.default_branch == "main"
        assert victim_repo.org_id == victim_org.id

        # 4) Backfill `_upsert_repo` also isolates recycled-login repo slug collisions.
        attacker_bf_repo = _upsert_repo(
            db,
            {
                "id": 99998,
                "full_name": "alice/web",
                "name": "web",
                "default_branch": "attacker-main",
                "private": False,
            },
            github_org="alice",
            org_id=attacker_org.id,
        )
        db.commit()
        assert attacker_bf_repo.id != victim_backfill_repo_id
        assert attacker_bf_repo.org_id == attacker_org.id
        assert attacker_bf_repo.full_name == "alice/web"
        db.refresh(victim_backfill_repo)
        assert victim_backfill_repo.org_id == victim_org.id
        assert victim_backfill_repo.default_branch == "main"
        assert victim_backfill_repo.full_name == "alice/web#ghid-10002"

        # 5) When victim's renamed repo sends a webhook with github_id=10001 and "alice-new/app",
        # it matches victim's original Repo row and updates its full_name cleanly.
        updated_victim_repo = upsert_repo_from_payload(
            db,
            {
                "id": 10001,
                "full_name": "alice-new/app",
                "name": "app",
                "default_branch": "main",
                "private": True,
            },
            org_id=victim_org.id,
            settings=settings,
        )
        db.commit()
        assert updated_victim_repo.id == victim_repo_id
        assert updated_victim_repo.org_id == victim_org.id
        assert updated_victim_repo.full_name == "alice-new/app"



