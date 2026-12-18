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
