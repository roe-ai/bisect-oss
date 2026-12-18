from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.clusters_service import load_cluster_sibling_kb_context
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.linear_integration import (
    LinearIssueContext,
    extract_linear_identifiers,
    fetch_linear_issues,
    format_linear_issues_block,
    resolve_linear_config,
    save_linear_settings,
    serialize_linear_settings,
)
from roe_bisect.linear_integration import test_linear_connection as probe_linear_connection
from roe_bisect.mcp_server import build_server_review_context
from roe_bisect.models import (
    AdminAuditLog,
    Base,
    KbDoc,
    KbSnapshot,
    Repo,
)
from roe_bisect.repo_settings import sanitize_routing_rules, sanitize_summary_settings
from roe_bisect.reviewer.auto_merge import AutoMergeInput, evaluate_auto_merge
from roe_bisect.reviewer.formatter import merge_pr_description_summary, render_summary_comment
from roe_bisect.reviewer.routing import (
    choose_thinking_level,
    evaluate_routing_rules,
    should_run_swarm,
)
from roe_bisect.reviewer.schemas import (
    AblationConfig,
    CandidateFinding,
    ReviewResult,
)
from roe_bisect.server.app import create_app


def _make_session_factory():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def _make_test_client(session_factory, settings: Settings) -> TestClient:
    app = create_app(settings_override=settings)

    def _override_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app)


def test_clusters_crud_suggestions_and_sibling_kb_context(tmp_path: Path) -> None:
    session_factory = _make_session_factory()
    settings = Settings(
        _env_file=None,
        require_auth=False,
        kb_dir=tmp_path / "roe-kb",
    )

    with session_factory() as db:
        r1 = Repo(full_name="roe-ai/core-api", name="core-api", kb_enabled=True, reviews_enabled=True)
        r2 = Repo(full_name="roe-ai/core-web", name="core-web", kb_enabled=True, reviews_enabled=True)
        r3 = Repo(full_name="roe-ai/core-sdk", name="core-sdk", kb_enabled=False, reviews_enabled=True)
        r_arch = Repo(full_name="roe-ai/core-old", name="core-old", is_archived=True)
        r_other = Repo(full_name="roe-ai/standalone", name="standalone")
        db.add_all([r1, r2, r3, r_arch, r_other])
        db.flush()

        snap = KbSnapshot(
            repo_id=r2.id,
            version_id="v1",
            commit_sha="b" * 40,
            is_current=True,
            created_at=datetime.now(UTC),
        )
        db.add(snap)
        db.flush()
        db.add(
            KbDoc(
                snapshot_id=snap.id,
                repo_id=r2.id,
                section="index",
                path="index.md",
                title="core-web Overview",
                content="# core-web\nConsumes `/v2/exports` from `core-api` with `X-Org-Id` header.",
                character_count=80,
            )
        )
        db.commit()
        r1_id, r2_id, r3_id = r1.id, r2.id, r3.id

    client = _make_test_client(session_factory, settings)

    # Auto-suggestion picks up core-* (excluding archived core-old)
    resp = client.get("/api/clusters")
    assert resp.status_code == 200
    data = resp.json()
    assert data["items"] == []
    assert len(data["suggestions"]) == 1
    assert data["suggestions"][0]["key"] == "prefix:core"
    assert set(data["suggestions"][0]["repo_ids"]) == {r1_id, r2_id, r3_id}

    # <2 repos rejected with 422
    bad = client.post(
        "/api/clusters",
        json={"name": "Too Small", "description": "", "repo_ids": [r1_id]},
    )
    assert bad.status_code == 422

    # Create cluster
    created = client.post(
        "/api/clusters",
        json={
            "name": "Core Stack",
            "description": "Shared API & Web contract",
            "repo_ids": [r1_id, r2_id],
        },
    )
    assert created.status_code == 200
    cluster_id = created.json()["id"]

    # Duplicate name rejected with 409 (case-insensitive)
    dup = client.post(
        "/api/clusters",
        json={"name": "core stack", "description": "", "repo_ids": [r1_id, r3_id]},
    )
    assert dup.status_code == 409

    # Sibling KB context loads core-web's DB KB overview when reviewing core-api
    with session_factory() as db:
        block, siblings = load_cluster_sibling_kb_context(db, settings, r1_id)
        assert siblings == ["roe-ai/core-web"]
        assert "<cross_repo_cluster_context" in block
        assert "/v2/exports" in block

        # MCP prepare_local_review context also exposes cluster siblings
        ctx = build_server_review_context(
            db,
            settings,
            repo_key="roe-ai/core-api",
            changed_files=["api/routes.py"],
        )
        assert ctx["cluster_siblings"] == ["roe-ai/core-web"]
        assert "/v2/exports" in ctx["cluster_context"]

    # Local filesystem KB takes precedence when present
    kb_index = tmp_path / "roe-kb" / "core-web" / "index.md"
    kb_index.parent.mkdir(parents=True, exist_ok=True)
    kb_index.write_text("# Local KB\nRequires `idempotency_key` on POST /v2/exports.", encoding="utf-8")
    with session_factory() as db:
        block_fs, siblings_fs = load_cluster_sibling_kb_context(db, settings, r1_id)
        assert siblings_fs == ["roe-ai/core-web"]
        assert "idempotency_key" in block_fs

    # Update cluster members to include r3 -> now suggestion prefix:core is completely covered
    patched = client.patch(
        f"/api/clusters/{cluster_id}",
        json={"name": "Core Stack v2", "repo_ids": [r1_id, r2_id, r3_id]},
    )
    assert patched.status_code == 200
    after_patch = client.get("/api/clusters").json()
    assert len(after_patch["items"]) == 1
    assert after_patch["items"][0]["name"] == "Core Stack v2"
    assert after_patch["suggestions"] == []

    # Delete cluster -> suggestion returns -> dismiss hides it
    deleted = client.delete(f"/api/clusters/{cluster_id}")
    assert deleted.status_code == 200
    assert len(client.get("/api/clusters").json()["suggestions"]) == 1

    dismissed = client.post("/api/clusters/suggestions/dismiss", json={"key": "prefix:core"})
    assert dismissed.status_code == 200
    assert "prefix:core" in dismissed.json()["dismissed"]
    assert client.get("/api/clusters").json()["suggestions"] == []

    # Audit log captured create/update/delete
    with session_factory() as db:
        actions = list(db.scalars(select(AdminAuditLog.action).order_by(AdminAuditLog.id.asc())).all())
        assert "cluster.created" in actions
        assert "cluster.updated" in actions
        assert "cluster.deleted" in actions


def test_linear_extraction_encryption_and_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    # Identifier extraction ignores technical standards and honors team prefix allowlist
    ids = extract_linear_identifiers(
        [
            "feat/roe-412-oauth-refresh",
            "Fix UTF-8 encoding and CWE-79 check (closes ENG-99, PR-42)",
            "See https://linear.app/roe-ai/issue/ROE-412/oauth-refresh and OPS-7",
        ]
    )
    assert ids == ["ROE-412", "ENG-99", "OPS-7"]

    filtered = extract_linear_identifiers(
        ["feat/roe-412 and ENG-99 and OPS-7"],
        allowed_prefixes=["ROE", "OPS"],
    )
    assert filtered == ["ROE-412", "OPS-7"]

    # Encrypted settings lifecycle + secret rotation detection + env fallback
    session_factory = _make_session_factory()
    settings = Settings(
        _env_file=None,
        require_auth=False,
        session_secret="super-secret-session-key-for-testing-1234",
        linear_api_key="lin_api_env_fallback_999999",
    )

    with session_factory() as db:
        # Initially falls back to env var
        info = serialize_linear_settings(db, settings)
        assert info["configured"] is True
        assert info["effective_source"] == "env"
        assert info["has_saved_key"] is False
        assert "999999" not in (info["api_key_masked"] or "")

        # Save encrypted key
        saved = save_linear_settings(
            db,
            settings,
            enabled=True,
            api_key="lin_api_saved_secret_abcdef1234",
            team_prefixes=["roe", "ENG", "bad-1"],
            updated_by="jordan",
        )
        db.commit()
        assert saved.effective_source == "settings"
        assert saved.api_key == "lin_api_saved_secret_abcdef1234"
        assert saved.team_prefixes == ["ROE", "ENG"]
        assert saved.decrypt_error is False

    # Wrong session_secret triggers decrypt_error and falls back cleanly to env
    rotated_settings = Settings(
        _env_file=None,
        require_auth=False,
        session_secret="different-session-secret-key",
        linear_api_key="lin_api_env_fallback_999999",
    )
    with session_factory() as db:
        resolved = resolve_linear_config(db, rotated_settings)
        assert resolved.decrypt_error is True
        assert resolved.effective_source == "env"

    # Mocked Linear GraphQL fetch & test connection
    def _fake_post(url: str, *, headers=None, json=None, timeout=None):
        assert url == "https://api.linear.app/graphql"
        if "viewer" in (json or {}).get("query", ""):
            return httpx.Response(
                200,
                request=httpx.Request("POST", url),
                json={
                    "data": {
                        "viewer": {"id": "u1", "name": "Jordan Roe", "email": "j@example.com"},
                        "organization": {"name": "Roe AI", "urlKey": "roe-ai"},
                    }
                },
            )
        ident = (json or {}).get("variables", {}).get("id")
        return httpx.Response(
            200,
            request=httpx.Request("POST", url),
            json={
                "data": {
                    "issue": {
                        "identifier": ident,
                        "title": "Enforce tenant isolation on export",
                        "description": "Must check org_id before querying exports.",
                        "url": f"https://linear.app/roe-ai/issue/{ident}",
                        "priorityLabel": "High",
                        "state": {"name": "In Progress"},
                        "labels": {"nodes": [{"name": "security"}]},
                        "comments": {
                            "nodes": [
                                {"body": "Also cover background CSV jobs.", "user": {"name": "Alice"}}
                            ]
                        },
                    }
                }
            },
        )

    monkeypatch.setattr(httpx, "post", _fake_post)
    monkeypatch.setattr(httpx.Client, "post", lambda self, url, **kw: _fake_post(url, **kw))

    conn = probe_linear_connection("lin_api_saved_secret_abcdef1234")
    assert conn == {"ok": True, "viewer_name": "Jordan Roe", "organization": "Roe AI"}

    issues = fetch_linear_issues("lin_api_saved_secret_abcdef1234", ["ROE-412"])
    assert len(issues) == 1
    assert isinstance(issues[0], LinearIssueContext)
    assert issues[0].identifier == "ROE-412"
    block = format_linear_issues_block(issues)
    assert "<linked_linear_issues" in block
    assert "Must check org_id" in block
    assert "Also cover background CSV jobs." in block

    # FastAPI endpoints for Linear integration
    client = _make_test_client(session_factory, settings)
    g = client.get("/api/settings/integrations/linear")
    assert g.status_code == 200
    assert g.json()["effective_source"] == "settings"

    t = client.post("/api/settings/integrations/linear/test", json={})
    assert t.status_code == 200
    assert t.json()["organization"] == "Roe AI"

    p = client.put(
        "/api/settings/integrations/linear",
        json={"enabled": False, "team_prefixes": ["ROE"]},
    )
    assert p.status_code == 200
    assert p.json()["enabled"] is False
    assert p.json()["team_prefixes"] == ["ROE"]

    d = client.delete("/api/settings/integrations/linear/key")
    assert d.status_code == 200
    assert d.json()["has_saved_key"] is False
    assert d.json()["effective_source"] == "env"


def test_routing_rules_swarm_strictness_summary_and_automerge() -> None:
    rules = sanitize_routing_rules(
        [
            {"field": "path", "operator": "matches", "value": "api/alembic/**", "effort": "xhigh"},
            {"field": "branch", "operator": "contains", "value": "release/", "effort": "high"},
            {"field": "label", "operator": "equals", "value": "hotfix", "effort": "high"},
            {"field": "author", "operator": "equals", "value": "dependabot[bot]", "effort": "low"},
            {"field": "invalid", "operator": "matches", "value": "*", "effort": "high"},
        ]
    )
    assert len(rules) == 4

    # Path rule wins over later rules
    matched = evaluate_routing_rules(
        rules,
        changed_files=["api/alembic/versions/0017_foo.py"],
        base_ref="main",
        head_ref="feat/migration",
        labels=[],
        author_login="alice",
    )
    assert matched is not None
    assert matched.level == "xhigh"

    # Branch rule matches target or source branch
    branch_match = evaluate_routing_rules(
        rules,
        changed_files=["README.md"],
        base_ref="release/2026-12",
        head_ref="chore/bump",
        labels=[],
        author_login="alice",
    )
    assert branch_match is not None
    assert branch_match.level == "high"

    # Label rule matches case-insensitively
    label_match = evaluate_routing_rules(
        rules,
        changed_files=["README.md"],
        base_ref="main",
        head_ref="fix/typo",
        labels=["HotFix"],
        author_login="alice",
    )
    assert label_match is not None
    assert label_match.level == "high"

    # Author rule matches
    author_match = evaluate_routing_rules(
        rules,
        changed_files=["package.json"],
        base_ref="main",
        head_ref="deps/bump",
        labels=[],
        author_login="dependabot[bot]",
    )
    assert author_match is not None
    assert author_match.level == "low"

    # choose_thinking_level honors routing rules even when repo default is pinned (medium),
    # steps xhigh down only one tier to high (never low!) when local prereview is present,
    # and falls back to pinned mode when no rule matches or rules are omitted (explicit @bisect override).
    assert (
        choose_thinking_level(
            mode="medium",
            changed_files=["api/alembic/versions/0017_foo.py"],
            adds=10,
            dels=0,
            routing_rules=rules,
            base_ref="main",
            head_ref="feat/mig",
            pr_labels=[],
            pr_author_login="alice",
        ).level
        == "xhigh"
    )
    assert (
        choose_thinking_level(
            mode="medium",
            changed_files=["api/alembic/versions/0017_foo.py"],
            adds=10,
            dels=0,
            has_local_prereview=True,
            routing_rules=rules,
            base_ref="main",
            head_ref="feat/mig",
            pr_labels=[],
            pr_author_login="alice",
        ).level
        == "high"
    )
    assert (
        choose_thinking_level(
            mode="low",
            changed_files=["api/alembic/versions/0017_foo.py"],
            adds=10,
            dels=0,
            routing_rules=[],
        ).level
        == "low"
    )

    # Swarm mode triggers
    assert (
        should_run_swarm(
            "off",
            changed_files=["auth/jwt.py"] * 20,
            churn=2000,
            is_nontrivial=True,
            local_prereview_ok=False,
        )
        is False
    )
    assert (
        should_run_swarm(
            "always",
            changed_files=["README.md"],
            churn=5,
            is_nontrivial=True,
            local_prereview_ok=True,
        )
        is True
    )
    assert (
        should_run_swarm(
            "auto",
            changed_files=["README.md"],
            churn=20,
            is_nontrivial=True,
            local_prereview_ok=False,
        )
        is False
    )
    assert (
        should_run_swarm(
            "auto",
            changed_files=["api/auth/session.py"],
            churn=10,
            is_nontrivial=True,
            local_prereview_ok=False,
        )
        is True
    )
    assert (
        should_run_swarm(
            "auto",
            changed_files=[f"f{i}.py" for i in range(12)],
            churn=100,
            is_nontrivial=True,
            local_prereview_ok=False,
        )
        is True
    )

    # Summary customization & PR description upsert
    result = ReviewResult(
        repo_full_name="roe-ai/bisect",
        pr_number=101,
        base_sha="a" * 40,
        head_sha="c" * 40,
        model="gemini-4-neon",
        thinking_level="medium",
        confidence_score=4,
        impact_level="medium",
        summary_bullets=["Updates auth middleware and drops dead session helper."],
        findings=[
            CandidateFinding(
                path="api/auth.py",
                start_line=10,
                end_line=12,
                severity="P2",
                title="Minor header mismatch",
                body="Header casing could be normalized.",
                verification_note="Checked auth.py:10-12.",
            )
        ],
        mermaid_diagram="flowchart LR\n    A[Request] --> B[Auth]",
    )
    summary_cfg = sanitize_summary_settings(
        {
            "include_diagram": True,
            "include_findings_table": False,
            "collapsible_summary": True,
            "collapsible_diagram": True,
            "update_pr_description": True,
            "comment_header": "Team Security Policy: P0/P1 findings block release.",
        }
    )
    rendered = render_summary_comment(
        result,
        summary_settings=summary_cfg,
    )
    assert "Team Security Policy: P0/P1 findings block release." in rendered
    assert "<details>\n<summary>Summary</summary>" in rendered
    assert "<details>\n<summary>Diagram</summary>" in rendered
    assert "| Severity | Location | Issue |" not in rendered

    pr_body = merge_pr_description_summary(
        "Original PR body.",
        summary_bullets=result.summary_bullets,
        confidence_score=4,
        impact_level="medium",
    )
    assert "Original PR body." in pr_body
    assert "<!-- bisect_pr_desc_start -->" in pr_body
    assert result.summary_bullets[0] in pr_body
    # Updating again replaces in place without duplicating markers
    pr_body2 = merge_pr_description_summary(
        pr_body,
        summary_bullets=["Revised summary text."],
        confidence_score=5,
        impact_level="low",
    )
    assert pr_body2.count("<!-- bisect_pr_desc_start -->") == 1
    assert "Revised summary text." in pr_body2
    assert result.summary_bullets[0] not in pr_body2

    # Auto-merge impact ceiling & branch allowlist
    from dataclasses import replace

    base_inp = AutoMergeInput(
        repo_auto_merge_enabled=True,
        shadow_mode=False,
        run_status="completed",
        verifier_completed=True,
        budget_exhausted=False,
        injection_detected=False,
        reviewed_head_sha="a" * 40,
        live_head_sha="a" * 40,
        confidence_score=5,
        open_finding_count=0,
        unresolved_bot_threads=0,
        pr_state="OPEN",
        is_draft=False,
        is_fork=False,
        author_authorized=True,
        changed_files=["api/views.py"],
        require_human_paths=[],
        has_human_approval=False,
        impact_level="high",
        max_impact_level="medium",
        base_ref="main",
        allowed_branches=["main", "release/*"],
    )
    dec_impact = evaluate_auto_merge(base_inp)
    assert dec_impact.eligible is False
    assert "impact_exceeds_cap:high>medium" in dec_impact.reasons

    # Human approval overrides impact ceiling
    approved_inp = replace(base_inp, has_human_approval=True)
    assert evaluate_auto_merge(approved_inp).eligible is True

    # Non-allowed or missing target branch is blocked regardless of human approvals (fail-closed)
    dec_branch = evaluate_auto_merge(replace(approved_inp, base_ref="staging"))
    assert dec_branch.eligible is False
    assert "base_branch_not_allowed:staging" in dec_branch.reasons

    dec_missing_branch = evaluate_auto_merge(replace(approved_inp, base_ref=""))
    assert dec_missing_branch.eligible is False
    assert "base_branch_not_allowed:unknown" in dec_missing_branch.reasons

    assert evaluate_auto_merge(replace(approved_inp, base_ref="release/v2")).eligible is True


def test_repo_settings_endpoint_persists_milestone2_controls() -> None:
    session_factory = _make_session_factory()
    settings = Settings(_env_file=None, require_auth=False)
    with session_factory() as db:
        repo = Repo(full_name="roe-ai/bisect", name="bisect", reviews_enabled=True)
        db.add(repo)
        db.commit()
        repo_id = repo.id

    client = _make_test_client(session_factory, settings)
    resp = client.patch(
        f"/api/settings/repos/{repo_id}",
        json={
            "strictness_level": "low",
            "swarm_mode": "auto",
            "auto_merge_max_impact": "medium",
            "auto_merge_branches": ["main", "release/*"],
            "summary_settings": {
                "include_diagram": False,
                "include_findings_table": True,
                "collapsible_summary": True,
                "collapsible_diagram": False,
                "update_pr_description": True,
                "comment_header": "Hello team",
            },
            "routing_rules": [
                {"field": "path", "operator": "matches", "value": "api/**", "effort": "high"}
            ],
        },
    )
    assert resp.status_code == 200

    listed = client.get("/api/settings/repos").json()["items"]
    assert len(listed) == 1
    item = listed[0]
    assert item["strictness_level"] == "low"
    assert item["swarm_mode"] == "auto"
    assert item["auto_merge_max_impact"] == "medium"
    assert item["auto_merge_branches"] == ["main", "release/*"]
    assert item["summary_settings"]["include_diagram"] is False
    assert item["summary_settings"]["update_pr_description"] is True
    assert item["summary_settings"]["comment_header"] == "Hello team"
    assert item["routing_rules"] == [
        {"field": "path", "operator": "matches", "value": "api/**", "effort": "high"}
    ]

    # Verify AblationConfig defaults preserve strictness_level and swarm_mode
    cfg = AblationConfig(name="custom", strictness_level="high", swarm_mode="always")
    assert cfg.strictness_level == "high"
    assert cfg.swarm_mode == "always"


def test_cluster_and_linear_endpoints_require_org_admin_when_auth_enabled() -> None:
    session_factory = _make_session_factory()
    settings = Settings(
        _env_file=None,
        require_auth=True,
        session_secret="test-secret-0123456789",
        github_oauth_client_id="client-id",
        github_oauth_client_secret="client-secret",
    )
    with session_factory() as db:
        r1 = Repo(full_name="roe-ai/a-one", name="a-one")
        r2 = Repo(full_name="roe-ai/a-two", name="a-two")
        db.add_all([r1, r2])
        db.commit()
        r1_id, r2_id = r1.id, r2.id

    client = _make_test_client(session_factory, settings)
    # Without browser session cookie, mutating admin endpoints return 401/403
    assert client.post(
        "/api/clusters",
        json={"name": "Test", "repo_ids": [r1_id, r2_id]},
    ).status_code in (401, 403)
    assert client.put(
        "/api/settings/integrations/linear",
        json={"enabled": True},
    ).status_code in (401, 403)
    assert client.post("/api/settings/integrations/linear/test", json={}).status_code in (401, 403)


def test_large_cluster_suggestion_hides_after_acceptance() -> None:
    session_factory = _make_session_factory()
    settings = Settings(_env_file=None, require_auth=False)
    with session_factory() as db:
        for i in range(10):
            db.add(
                Repo(
                    full_name=f"roe-ai/svc-{i:02d}",
                    name=f"svc-{i:02d}",
                    kb_enabled=True,
                    reviews_enabled=True,
                )
            )
        db.commit()

    client = _make_test_client(session_factory, settings)
    before = client.get("/api/clusters").json()
    assert len(before["suggestions"]) == 1
    sug = before["suggestions"][0]
    assert len(sug["repo_ids"]) == 8

    created = client.post(
        "/api/clusters",
        json={
            "name": sug["name"],
            "description": sug["description"],
            "repo_ids": sug["repo_ids"],
            "auto_suggested": True,
        },
    )
    assert created.status_code == 200

    # Suggestion must disappear once accepted even though 10 repos share the prefix
    after = client.get("/api/clusters").json()
    assert after["suggestions"] == []

