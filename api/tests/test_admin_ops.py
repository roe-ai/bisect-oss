from __future__ import annotations

import time
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect import scheduler as sched_mod
from roe_bisect.backfill.github_org import _upsert_repo
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.kb.pipeline import KbBuildResult
from roe_bisect.models import (
    AppSetting,
    AutoMergeEvent,
    Base,
    BotReviewRun,
    GitHubTeam,
    GitHubUser,
    KbRefreshJob,
    KbSnapshot,
    LocalPrereview,
    McpToken,
    PullRequest,
    Repo,
    TeamMembership,
)
from roe_bisect.server import app as app_mod
from roe_bisect.server import auth as auth_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import (
    SESSION_COOKIE,
    clear_org_role_cache,
    create_mcp_setup_code,
    create_persisted_mcp_token,
    sign_payload,
)
from roe_bisect.server.webhooks import (
    KB_DIRTY_REPOS_KEY,
    handle_github_webhook,
    upsert_repo_from_payload,
)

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


def _cookie(login: str, role: str = "member", **extra: Any) -> dict[str, str]:
    payload: dict[str, Any] = {
        "login": login,
        "role": role,
        "org": "roe-ai",
        "exp": int(time.time()) + 3600,
        **extra,
    }
    return {"Cookie": f"{SESSION_COOKIE}={sign_payload(payload, SECRET)}"}


def test_middleware_revokes_removed_cookie_and_webhook_revokes_mcp_credentials(
    monkeypatch: Any,
) -> None:
    settings = _auth_settings()
    client, factory = _make_client(settings)

    member_hdr = _cookie("bob", "member")
    monkeypatch.setattr(auth_mod, "check_org_membership_role", lambda _s, _u: (True, "member"))
    assert client.get("/api/jobs", headers=member_hdr).status_code == 200

    # Once cache clears and GitHub reports removal, even read endpoints reject with 401 and drop cookie.
    clear_org_role_cache()
    monkeypatch.setattr(auth_mod, "check_org_membership_role", lambda _s, _u: (False, None))
    denied = client.get("/api/jobs", headers=member_hdr)
    assert denied.status_code == 401
    assert SESSION_COOKIE in (denied.headers.get("set-cookie") or "")

    # Webhook organization.member_removed immediately revokes active MCP tokens and setup codes.
    with factory() as db:
        db.add(GitHubUser(github_id=77, login="Carol", is_org_member=True, org_role="member"))
        db.commit()
        tok = create_persisted_mcp_token(
            db, user={"login": "Carol", "role": "member", "org": "roe-ai"}, label="stdio", ttl_days=30
        )["token"]
        code = create_mcp_setup_code(
            db, user={"login": "Carol", "role": "member", "org": "roe-ai"}, label="setup", ttl_days=30
        )["code"]

    assert client.get("/api/jobs", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
    with factory() as db:
        res = handle_github_webhook(
            db,
            settings,
            "organization",
            {
                "action": "member_removed",
                "organization": {"login": "roe-ai"},
                "membership": {"user": {"id": 77, "login": "carol-renamed", "type": "User"}},
            },
        )
        db.commit()
        assert res["mcp_tokens_revoked"] == 1

    assert client.get("/api/jobs", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
    assert client.post("/api/auth/mcp-codes/exchange", json={"code": code}).status_code == 401


def test_delegated_admin_teams_live_and_db_fallback_and_forged_cookie(monkeypatch: Any) -> None:
    settings = _auth_settings(admin_teams="platform-eng, @roe-ai/infra")
    assert settings.admin_team_set == frozenset({"platform-eng", "infra"})
    client, factory = _make_client(settings)

    with factory() as db:
        repo = Repo(full_name="roe-ai/core", name="core", reviews_enabled=True)
        user = GitHubUser(login="jordan", is_org_member=True, org_role="member")
        team = GitHubTeam(slug="platform-eng", name="Platform Eng")
        db.add_all([repo, user, team])
        db.flush()
        db.add(TeamMembership(team_id=team.id, user_id=user.id))
        db.commit()
        repo_id = repo.id

    jordan_hdr = _cookie("jordan", "member")
    outsider_forged = _cookie("dave", "member", is_admin=True, admin_reason="admin_team")

    # Without live GitHub team response (None), synced DB team membership grants admin access.
    monkeypatch.setattr(auth_mod, "check_org_membership_role", lambda _s, _u: (True, "member"))
    monkeypatch.setattr(auth_mod, "check_admin_team_membership", lambda _s, _u: None)
    me_j = client.get("/api/auth/me", headers=jordan_hdr).json()
    assert me_j["is_admin"] is True
    assert me_j["can_edit_settings"] is True
    assert me_j["user"]["admin_reason"] == "admin_team"
    assert me_j["admin_teams"] == ["infra", "platform-eng"]
    assert client.patch(f"/api/settings/repos/{repo_id}", json={"review_drafts": True}, headers=jordan_hdr).status_code == 200

    # Forged cookie claims for a non-team member are always stripped and rejected.
    assert client.patch(f"/api/settings/repos/{repo_id}", json={"review_drafts": False}, headers=outsider_forged).status_code == 403

    # Explicit live False from GitHub overrides stale DB TeamMembership immediately.
    monkeypatch.setattr(auth_mod, "check_admin_team_membership", lambda _s, _u: False)
    assert client.patch(f"/api/settings/repos/{repo_id}", json={"review_drafts": False}, headers=jordan_hdr).status_code == 403

    # Live True grants access even without a DB TeamMembership row.
    dave_hdr = _cookie("dave", "member")
    monkeypatch.setattr(auth_mod, "check_admin_team_membership", lambda _s, login: login == "dave")
    assert client.patch(f"/api/settings/repos/{repo_id}", json={"review_drafts": False}, headers=dave_hdr).status_code == 200


def test_repo_defaults_bulk_patch_and_audit_log() -> None:
    settings = _auth_settings()
    client, factory = _make_client(settings)
    admin_hdr = _cookie("alice", "admin")
    member_hdr = _cookie("bob", "member")

    with factory() as db:
        r1 = Repo(full_name="roe-ai/alpha", name="alpha", kb_enabled=True, trigger_mode="mention")
        r2 = Repo(full_name="roe-ai/beta", name="beta", kb_enabled=True, trigger_mode="mention")
        db.add_all([r1, r2])
        db.add(
            AppSetting(
                key=KB_DIRTY_REPOS_KEY,
                value_json={"roe-ai/alpha": {"head_sha": "1" * 40}, "roe-ai/beta": {"head_sha": "2" * 40}},
            )
        )
        db.commit()
        r1_id, r2_id = r1.id, r2.id

    # Defaults readable by members, editable only by admins.
    assert client.get("/api/settings/defaults", headers=member_hdr).status_code == 200
    assert client.put("/api/settings/defaults", json={"trigger_mode": "push"}, headers=member_hdr).status_code == 403
    # Legacy 'opened' trigger_mode is rejected.
    assert client.put("/api/settings/defaults", json={"trigger_mode": "opened"}, headers=admin_hdr).status_code == 422
    saved_def = client.put(
        "/api/settings/defaults",
        json={
            "trigger_mode": "push",
            "thinking_level": "high",
            "require_human_paths": ["**/auth/**", "**/auth/**"],
            "auto_merge_opt_in_label": "  ship-it  ",
        },
        headers=admin_hdr,
    )
    assert saved_def.status_code == 200
    body_def = saved_def.json()
    assert body_def["trigger_mode"] == "push"
    assert body_def["thinking_level"] == "high"
    assert body_def["require_human_paths"] == ["**/auth/**"]
    assert body_def["auto_merge_opt_in_label"] == "ship-it"

    # Both backfill _upsert_repo and webhook upsert_repo_from_payload inherit saved defaults.
    with factory() as db:
        repo_bf = _upsert_repo(db, {"id": 501, "full_name": "roe-ai/gamma", "name": "gamma"})
        repo_wh = upsert_repo_from_payload(db, {"id": 502, "full_name": "roe-ai/delta", "name": "delta"})
        db.commit()
        for created_repo in (repo_bf, repo_wh):
            assert created_repo.trigger_mode == "push"
            assert created_repo.thinking_level == "high"
            assert created_repo.require_human_paths == ["**/auth/**"]
            assert created_repo.auto_merge_opt_in_label == "ship-it"

    # No-op patch does not record a redundant audit row.
    assert client.patch(f"/api/settings/repos/{r1_id}", json={"trigger_mode": "mention"}, headers=admin_hdr).status_code == 200
    assert client.get("/api/settings/audit", params={"resource_type": "repo"}, headers=member_hdr).json()["total"] == 0

    # Bulk update requires admin and at least one field, clears KB dirty markers when turning KB off.
    assert client.patch("/api/settings/repos/bulk", json={"repo_ids": [r1_id], "patch": {"kb_enabled": False}}, headers=member_hdr).status_code == 403
    assert client.patch("/api/settings/repos/bulk", json={"repo_ids": [r1_id], "patch": {}}, headers=admin_hdr).status_code == 400
    bulk = client.patch(
        "/api/settings/repos/bulk",
        json={"repo_ids": [r1_id, r2_id], "patch": {"kb_enabled": False, "trigger_mode": "push"}},
        headers=admin_hdr,
    )
    assert bulk.status_code == 200
    assert bulk.json()["updated"] == 2
    with factory() as db:
        dirty = db.get(AppSetting, KB_DIRTY_REPOS_KEY)
        assert dirty is not None and dirty.value_json == {}

    audit = client.get("/api/settings/audit", headers=member_hdr).json()
    actions = [item["action"] for item in audit["items"]]
    assert actions == ["repo_settings.bulk_updated", "repo_defaults.updated"]
    assert audit["items"][0]["actor_login"] == "alice"

    # LIKE wildcard characters in search must be escaped literally.
    wildcard = client.get("/api/settings/audit", params={"search": "100%"}, headers=member_hdr).json()
    assert wildcard["total"] == 0


def test_rules_validation_edit_delete_and_audit() -> None:
    settings = _auth_settings()
    client, factory = _make_client(settings)
    admin_hdr = _cookie("alice", "admin")
    member_hdr = _cookie("bob", "member")

    with factory() as db:
        repo = Repo(full_name="roe-ai/web", name="web")
        db.add(repo)
        db.commit()
        repo_id = repo.id

    assert client.post("/api/rules", json={"scope": "organization", "title": "   ", "body": "x"}, headers=admin_hdr).status_code == 422
    assert client.post("/api/rules", json={"scope": "repository", "title": "No repo", "body": "x"}, headers=admin_hdr).status_code == 422
    assert client.post("/api/rules", json={"scope": "repository", "repo_id": 9999, "title": "Bad", "body": "x"}, headers=admin_hdr).status_code == 404

    created = client.post(
        "/api/rules",
        json={"scope": "repository", "repo_id": repo_id, "title": "Initial", "body": "Body v1"},
        headers=admin_hdr,
    )
    assert created.status_code == 200
    rule_id = created.json()["id"]

    assert client.patch(f"/api/rules/{rule_id}", json={"title": "  "}, headers=admin_hdr).status_code == 422
    updated = client.patch(
        f"/api/rules/{rule_id}",
        json={"scope": "organization", "title": "Org-wide", "body": "Body v2"},
        headers=admin_hdr,
    )
    assert updated.status_code == 200
    items = client.get("/api/rules", headers=member_hdr).json()["items"]
    assert items[0]["scope"] == "organization" and items[0]["repo_id"] is None and items[0]["title"] == "Org-wide"

    assert client.delete(f"/api/rules/{rule_id}", headers=member_hdr).status_code == 403
    assert client.delete(f"/api/rules/{rule_id}", headers=admin_hdr).status_code == 200
    assert client.get("/api/rules", headers=member_hdr).json()["items"] == []

    audit = client.get("/api/settings/audit", params={"resource_type": "rule"}, headers=member_hdr).json()
    assert [i["action"] for i in audit["items"]] == ["rule.deleted", "rule.updated", "rule.created"]


def test_manual_kb_refresh_queue_scheduler_and_org_sync(monkeypatch: Any, tmp_path: Path) -> None:
    settings = _auth_settings(github_token="ghp_test", kb_dir=tmp_path / "kb", data_dir=tmp_path)
    client, factory = _make_client(settings)
    admin_hdr = _cookie("alice", "admin")
    member_hdr = _cookie("bob", "member")
    monkeypatch.setattr(auth_mod, "check_org_membership_role", lambda _s, u: (True, "admin" if u == "alice" else "member"))

    now = datetime.now(UTC)
    with factory() as db:
        repo = Repo(full_name="roe-ai/api", name="api", kb_tier="standard")
        archived = Repo(full_name="roe-ai/old", name="old", is_archived=True)
        db.add_all([repo, archived])
        db.flush()
        db.add(
            AppSetting(
                key=KB_DIRTY_REPOS_KEY,
                value_json={"roe-ai/api": {"head_sha": "b" * 40}},
            )
        )
        db.commit()
        repo_id, archived_id = repo.id, archived.id

    assert client.post(f"/api/settings/repos/{repo_id}/kb-refresh", json={"mode": "incremental"}, headers=member_hdr).status_code == 403
    assert client.post(f"/api/settings/repos/{archived_id}/kb-refresh", json={"mode": "full"}, headers=admin_hdr).status_code == 409

    # Unindexed repo promotes incremental request to full initial build and deduplicates active jobs.
    q1 = client.post(f"/api/settings/repos/{repo_id}/kb-refresh", json={"mode": "incremental"}, headers=admin_hdr)
    assert q1.status_code == 200
    assert q1.json()["status"] == "queued"
    assert q1.json()["job"]["mode"] == "full"
    q2 = client.post(f"/api/settings/repos/{repo_id}/kb-refresh", json={"mode": "full"}, headers=admin_hdr)
    assert q2.status_code == 200
    assert q2.json()["status"] == "already_queued"
    assert q2.json()["job"]["id"] == q1.json()["job"]["id"]

    # Process the queued job through scheduler.process_next_kb_refresh_job.
    class FakeSandbox:
        def __init__(self, root: Path) -> None:
            self.root = root

    class FakeMirrorManager:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        @contextmanager
        def checkout_worktree(self, _repo: str, **_kw: Any) -> Generator[FakeSandbox, None, None]:
            yield FakeSandbox(tmp_path)

    class FakeGh:
        token = "ghp_test"

        def __enter__(self) -> FakeGh:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def get_branch_head_sha(self, _o: str, _n: str, _b: str) -> str:
            return "a" * 40

        def rest_paginate(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
            if path == "orgs/roe-ai/members" and (params or {}).get("role") == "admin":
                return [{"id": 1, "login": "alice", "type": "User"}]
            if path == "orgs/roe-ai/members":
                return [{"id": 1, "login": "alice", "type": "User"}, {"id": 2, "login": "bob", "type": "User"}]
            return []

    seen_modes: list[str] = []

    def fake_bootstrap(*_a: Any, resume: bool = True, **_kw: Any) -> KbBuildResult:
        assert resume is False
        seen_modes.append("full")
        return KbBuildResult("roe-ai/api", "v1", "a" * 40, "standard", 5, 0, 1.25, str(tmp_path))

    monkeypatch.setattr(sched_mod, "MirrorManager", FakeMirrorManager)
    monkeypatch.setattr(sched_mod, "bootstrap_kb", fake_bootstrap)
    with factory() as db:
        result = sched_mod.process_next_kb_refresh_job(db, settings, FakeGh())  # type: ignore[arg-type]
        assert result is not None and result["status"] == "completed" and result["docs_written"] == 5
        assert seen_modes == ["full"]
        # Dirty marker for a newer commit ('b' * 40) was NOT wiped by finishing 'a' * 40.
        dirty = db.get(AppSetting, KB_DIRTY_REPOS_KEY)
        assert dirty is not None and "roe-ai/api" in dirty.value_json

        # Stale running job recovery marks jobs stuck > 30m as failed.
        stale = KbRefreshJob(
            repo_id=repo_id,
            mode="incremental",
            status="running",
            requested_by="alice",
            started_at=now - timedelta(minutes=45),
        )
        db.add(stale)
        db.add(KbSnapshot(repo_id=repo_id, version_id="v1", commit_sha="a" * 40, is_current=True, cost_usd=1.25))
        db.commit()
        assert sched_mod.recover_stale_kb_refresh_jobs(db) == 1
        assert db.get(KbRefreshJob, stale.id).status == "failed"  # type: ignore[union-attr]

    # /api/settings/repos exposes cost estimate and spend summary.
    listing = client.get("/api/settings/repos", headers=member_hdr).json()
    assert listing["kb_spend_summary"]["today_kb_utc_usd"] == 1.25
    assert listing["items"][0]["kb_cost_estimate"]["last_initial_cost_usd"] == 1.25

    # Manual org sync enforces admin and returns counts.
    monkeypatch.setattr(app_mod, "create_github_client", lambda _s: FakeGh())
    assert client.post("/api/settings/sync-org", headers=member_hdr).status_code == 403
    sync_resp = client.post("/api/settings/sync-org", headers=admin_hdr)
    assert sync_resp.status_code == 200
    assert sync_resp.json()["admins_count"] == 1
    assert sync_resp.json()["members_count"] == 1


def test_auto_merge_events_and_user_mcp_adoption_filters() -> None:
    settings = Settings(
        _env_file=None,
        backend="gemini-api",
        github_org="roe-ai",
        require_auth=False,
        admin_teams="core",
    )
    client, factory = _make_client(settings)
    now = datetime.now(UTC)

    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main")
        alice = GitHubUser(login="alice", is_org_member=True, org_role="admin")
        bob = GitHubUser(login="bob", is_org_member=True, org_role="member")
        carol = GitHubUser(login="carol", is_org_member=True, org_role="member")
        team = GitHubTeam(slug="core", name="Core")
        db.add_all([repo, alice, bob, carol, team])
        db.flush()
        db.add(TeamMembership(team_id=team.id, user_id=bob.id))

        for num, author in ((1, "alice"), (2, "bob"), (3, "carol")):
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
        run = BotReviewRun(
            repo_id=repo.id,
            backend="gemini-api",
            pr_number=1,
            pr_author_login="alice",
            head_sha="c" * 40,
            confidence_score=5,
            status="completed",
            started_at=now - timedelta(hours=2),
        )
        db.add(run)
        db.flush()
        run_id = run.id
        db.add_all(
            [
                AutoMergeEvent(
                    repo_id=repo.id,
                    pr_number=1,
                    run_id=run_id,
                    head_sha="c" * 40,
                    action="blocked",
                    reasons=["touches_require_human_path"],
                ),
                AutoMergeEvent(
                    repo_id=repo.id,
                    pr_number=2,
                    head_sha="d" * 40,
                    action="enabled",
                    reasons=[],
                ),
                McpToken(
                    user_login="alice",
                    user_role="admin",
                    label="stdio",
                    token_prefix="bmcp_11111111",
                    token_hash="1" * 64,
                    last_transport="stdio",
                    last_seen_at=now - timedelta(minutes=5),
                    expires_at=now + timedelta(days=30),
                ),
                McpToken(
                    user_login="bob",
                    user_role="member",
                    label="unused",
                    token_prefix="bmcp_22222222",
                    token_hash="2" * 64,
                    last_seen_at=None,
                    expires_at=now + timedelta(days=30),
                ),
                McpToken(
                    user_login="carol",
                    user_role="member",
                    label="revoked",
                    token_prefix="bmcp_33333333",
                    token_hash="3" * 64,
                    last_seen_at=now - timedelta(minutes=1),
                    revoked_at=now - timedelta(seconds=30),
                    expires_at=now + timedelta(days=30),
                ),
                LocalPrereview(
                    repo_id=repo.id,
                    pr_number=1,
                    head_sha="c" * 40,
                    reviewer_login="Alice",
                    lenses_completed=["A", "B", "C", "D"],
                    verifier_completed=True,
                    local_confidence_score=5,
                ),
            ]
        )
        db.commit()

    ev_blocked = client.get("/api/auto-merge/events", params={"action": "blocked"}).json()
    assert ev_blocked["total"] == 1
    assert ev_blocked["items"][0]["pr_title"] == "PR 1"
    assert ev_blocked["items"][0]["reasons"] == ["touches_require_human_path"]

    detail = client.get(f"/api/pulls/{run_id}").json()
    assert len(detail["auto_merge_events"]) == 1
    assert detail["auto_merge_events"][0]["action"] == "blocked"

    start = (now - timedelta(days=1)).isoformat()
    end = (now + timedelta(hours=1)).isoformat()
    by_login = {
        u["login"]: u
        for u in client.get("/api/analytics/users", params={"start_time": start, "end_time": end}).json()["items"]
    }
    assert by_login["alice"]["mcp_connected"] is True
    assert by_login["alice"]["local_prereviews"] == 1
    assert by_login["bob"]["mcp_has_active_token"] is True
    assert by_login["bob"]["mcp_connected"] is False
    assert by_login["bob"]["is_bisect_admin"] is True
    assert by_login["carol"]["mcp_has_active_token"] is False
    assert by_login["carol"]["mcp_connected"] is False

    connected = client.get(
        "/api/analytics/users", params={"start_time": start, "end_time": end, "mcp": "connected"}
    ).json()
    assert [u["login"] for u in connected["items"]] == ["alice"]

    exported = client.get(
        "/api/analytics/export",
        params={"dataset": "users", "fmt": "json", "start_time": start, "end_time": end, "mcp": "unconnected"},
    ).json()
    assert {u["login"] for u in exported["items"]} == {"bob", "carol"}
