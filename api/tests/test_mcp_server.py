from __future__ import annotations

import json
import os
import stat
import subprocess
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.mcp_server import (
    LocalBisectMcpClient,
    inspect_local_repo,
    load_cached_token,
    login_with_setup_code,
    parse_github_repo_from_remote,
    save_cached_token,
)
from roe_bisect.models import (
    Base,
    BotFinding,
    BotReviewRun,
    LocalPrereview,
    McpToken,
    PullRequest,
    Repo,
    ReviewJob,
    Rule,
)
from roe_bisect.reviewer.routing import choose_thinking_level, evaluate_local_prereview
from roe_bisect.reviewer.schemas import ReviewResult
from roe_bisect.server import auth as auth_mod
from roe_bisect.server.app import create_app
from roe_bisect.worker import process_review_job

SECRET = "test-bisect-mcp-secret-32-bytes!!"


def _make_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _seed_kb(kb_dir: Path) -> None:
    repo_dir = kb_dir / "roe-main"
    (repo_dir / "docs").mkdir(parents=True)
    (repo_dir / "reverts").mkdir(parents=True)
    (repo_dir / "learnings").mkdir(parents=True)
    (repo_dir / "manifest.json").write_text(
        json.dumps(
            {
                "repository": "roe-ai/roe-main",
                "version_id": "v-test-1",
                "tracked_file_count": 200,
                "domains": [
                    {
                        "path": "docs/auth.md",
                        "title": "Authentication & Sessions",
                        "summary": "Session cookies and org checks.",
                        "globs": ["backend/auth/**"],
                        "file_count": 12,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (repo_dir / "index.md").write_text("# roe-main KB\n- `docs/auth.md`\n", encoding="utf-8")
    (repo_dir / "docs" / "auth.md").write_text(
        "# Auth\nLine 2 invariant: always enforce org membership.\nLine 3 checklist.\n",
        encoding="utf-8",
    )
    (repo_dir / "reverts" / "20261201-auth-cookie.md").write_text(
        "---\naffected_globs:\n  - backend/auth/**\n---\n# Revert: missing cookie domain\n",
        encoding="utf-8",
    )


def _make_app_client(tmp_path: Path, *, require_auth: bool = True) -> tuple[TestClient, sessionmaker[Session]]:
    kb_dir = tmp_path / "roe-kb"
    _seed_kb(kb_dir)
    factory = _make_factory()
    settings = Settings(
        _env_file=None,
        BISECT_BACKEND="gemini-api",
        BISECT_AUTH_SCOPE="org",
        GITHUB_ORG="roe-ai",
        BISECT_KB_DIR=kb_dir,
        BISECT_REQUIRE_AUTH=require_auth,
        BISECT_SESSION_SECRET=SECRET,
        GITHUB_OAUTH_CLIENT_ID="cid",
        GITHUB_OAUTH_CLIENT_SECRET="csec",
    )
    app = create_app(settings_override=settings)

    def _override_db() -> Generator[Session, None, None]:
        with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main", reviews_enabled=True, kb_tier="full")
        db.add(repo)
        db.flush()
        db.add_all(
            [
                Rule(scope="organization", title="Explicit timeouts", body="Always set outbound HTTP timeouts.", enabled=True),
                Rule(repo_id=repo.id, scope="repository", title="Top-level imports", body="Keep imports at module scope.", enabled=True),
            ]
        )
        pr = PullRequest(
            repo_id=repo.id,
            number=77,
            title="Harden session checks",
            state="OPEN",
            author_login="example-dev",
            base_ref="main",
            head_ref="feat/auth",
            created_at_github=datetime.now(UTC),
            updated_at_github=datetime.now(UTC),
        )
        db.add(pr)
        db.flush()
        run = BotReviewRun(
            source="bisect",
            backend="gemini-api",
            external_id="job-77",
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=77,
            pr_author_login="example-dev",
            confidence_score=4,
            model="gemini-4-neon",
            status="completed",
            summary_markdown="Summary body",
        )
        db.add(run)
        db.flush()
        db.add(
            BotFinding(
                source="bisect",
                external_id="job-77-0",
                run_id=run.id,
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=77,
                pr_author_login="example-dev",
                fingerprint="fp-77",
                path="backend/auth/session.py",
                start_line=12,
                end_line=15,
                severity="P1",
                title="Cookie domain omitted",
                body="Pass COOKIE_DOMAIN explicitly.",
                status="open",
                created_at_github=datetime.now(UTC),
            )
        )
        db.commit()
    return TestClient(app), factory


def test_github_token_exchange_and_streamable_http_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, factory = _make_app_client(tmp_path, require_auth=True)

    # Unauthenticated MCP call is rejected.
    assert client.post("/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401
    assert client.post("/api/auth/github-token").status_code == 401

    def _fake_verify(token: str, org: str) -> dict[str, Any] | None:
        if token == "gho_outsider":
            return None
        if token == "gho_valid_member":
            return {"login": "example-dev", "name": "Jordan", "role": "member", "org": org}
        raise AssertionError(f"unexpected token {token}")

    monkeypatch.setattr(auth_mod, "fetch_verified_org_user", _fake_verify)
    assert client.post("/api/auth/github-token", headers={"Authorization": "Bearer gho_outsider"}).status_code == 403

    ex = client.post("/api/auth/github-token", headers={"Authorization": "Bearer gho_valid_member"})
    assert ex.status_code == 200
    tok = ex.json()["token"]
    assert tok and tok.startswith("bmcp_") and "gho_valid_member" not in tok
    assert ex.json()["expires_in"] == 14 * 86400
    headers = {"Authorization": f"Bearer {tok}"}

    # Bearer MCP tokens cannot mint additional tokens or setup codes (cookie session required).
    assert client.post("/api/auth/token", json={"ttl_days": 14}, headers=headers).status_code == 403
    assert client.post("/api/auth/mcp-codes", json={"label": "x"}, headers=headers).status_code == 403

    session_cookie = auth_mod.sign_payload(
        {"login": "example-dev", "role": "member", "org": "roe-ai", "exp": 4_102_444_800},
        SECRET,
    )
    cookie_headers = {"Cookie": f"{auth_mod.SESSION_COOKIE}={session_cookie}"}
    minted = client.post("/api/auth/token", json={"label": "Laptop HTTP", "ttl_days": 90}, headers=cookie_headers)
    assert minted.status_code == 200
    assert minted.json()["expires_in"] == 90 * 86400
    assert minted.json()["token"].startswith("bmcp_")

    # MCP protocol lifecycle + Streamable HTTP verbs.
    assert client.get("/api/mcp", headers=headers).status_code == 405
    assert client.delete("/api/mcp", headers=headers).status_code == 204
    init = client.post(
        "/api/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
        headers=headers,
    ).json()
    assert init["result"]["protocolVersion"] == "2025-03-26"
    assert init["result"]["serverInfo"]["name"] == "bisect"
    assert client.post("/api/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=headers).status_code == 202

    tools_resp = client.post("/api/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers).json()
    tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {"whoami", "list_knowledge_bases", "prepare_local_review", "submit_local_prereview", "get_my_stats"} <= tool_names

    def _call(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        r = client.post(
            "/api/mcp",
            json={"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name, "arguments": arguments or {}}},
            headers=headers,
        )
        assert r.status_code == 200
        res = r.json()["result"]
        assert not res.get("isError"), res
        return json.loads(res["content"][0]["text"])

    assert _call("whoami")["user"]["login"] == "example-dev"
    assert _call("list_knowledge_bases")["repositories"][0]["namespaceId"] == "roe-main"
    sliced = _call("get_knowledge_base_document", {"namespaceId": "roe-main", "path": "docs/auth.md", "start_line": 2, "end_line": 2})
    assert "enforce org membership" in sliced["document"]["content"]
    assert len(_call("search_knowledge_base", {"namespaceId": "roe-main", "query": "membership"})["results"]) == 1
    assert _call("list_custom_rules", {"repo": "roe-main"})["total"] == 2

    ctx = _call(
        "prepare_local_review",
        {
            "repo": "roe-main",
            "changed_files": ["backend/auth/session.py", "backend/auth/cookies.py"],
            "lines_added": 90,
            "lines_deleted": 10,
            "pr_number": 77,
        },
    )
    assert ctx["is_high_risk"] is True
    assert ctx["required_kb_paths"] == ["docs/auth.md"]
    assert ctx["matched_revert_dossiers"][0]["path"] == "reverts/20261201-auth-cookie.md"
    assert len(ctx["prior_open_findings"]) == 1
    assert len(ctx["review_protocol"]["steps"]) == 4
    assert "specialist_security_reliability_prompt" in ctx["review_protocol"]

    sha = "a" * 40
    # Reviewer login in body must be ignored in favor of authenticated GitHub identity.
    receipt = _call(
        "submit_local_prereview",
        {
            "repo": "roe-main",
            "pr_number": 77,
            "head_sha": sha,
            "reviewer_login": "spoofed-user",
            "lenses_completed": ["A", "B", "C", "D"],
            "verifier_completed": True,
            "files_reviewed": ["backend/auth/session.py", "backend/auth/cookies.py"],
            "kb_docs_read": ["docs/auth.md"],
            "local_confidence_score": 5,
        },
    )
    assert receipt["reviewer_login"] == "example-dev"
    assert receipt["qualifies_for_light_review"] is True
    assert len(_call("get_local_prereviews", {"repo": "roe-main", "head_sha": sha})["items"]) == 1

    assert _call("get_my_stats")["user"]["login"] == "example-dev"
    assert _call("list_pr_reviews", {"repo": "roe-main"})["items"][0]["pr_number"] == 77
    assert _call("list_findings", {"repo": ["roe-main"], "severity": ["P1"]})["total"] == 1

    # Verify /api/pulls and /api/pulls/{run_id} surface effort_reason & repo-scoped local_prereview safely.
    with factory() as db:
        run_row = db.scalar(select(BotReviewRun).where(BotReviewRun.pr_number == 77))
        assert run_row is not None
        run_id = run_row.id
        run_row.trace_json = {
            "effort_reason": "auto:local_prereview_stepdown(medium->low,auto:standard_diff)",
            "local_prereview_id": receipt["id"],
            "local_prereview_by": "example-dev",
        }
        other_repo = Repo(full_name="roe-ai/other", name="other", reviews_enabled=True)
        db.add(other_repo)
        db.flush()
        other_run = BotReviewRun(
            source="bisect",
            backend="gemini-api",
            external_id="job-other",
            repo_id=other_repo.id,
            pr_number=2,
            model="gemini-4-neon",
            status="completed",
            trace_json={"local_prereview_id": receipt["id"]},
        )
        legacy_run = BotReviewRun(
            source="bisect",
            backend="gemini-api",
            external_id="job-legacy",
            repo_id=other_repo.id,
            pr_number=3,
            model="gemini-4-neon",
            status="completed",
            trace_json=[{"turn": 1}],  # type: ignore[arg-type]
        )
        db.add_all([other_run, legacy_run])
        db.commit()
        other_run_id, legacy_run_id = other_run.id, legacy_run.id

    pulls_list = client.get("/api/pulls?repo=roe-main", headers=headers).json()["items"]
    assert pulls_list[0]["local_prereview_id"] == receipt["id"]
    assert pulls_list[0]["local_prereview_by"] == "example-dev"
    assert "local_prereview_stepdown" in pulls_list[0]["effort_reason"]

    detail = client.get(f"/api/pulls/{run_id}", headers=headers).json()
    assert detail["local_prereview"]["id"] == receipt["id"]
    assert detail["local_prereview"]["reviewer_login"] == "example-dev"
    other_detail = client.get(f"/api/pulls/{other_run_id}", headers=headers).json()
    assert other_detail["local_prereview"] is None
    assert other_detail["local_prereview_id"] is None
    assert other_detail["local_prereview_by"] is None
    assert client.get(f"/api/pulls/{legacy_run_id}", headers=headers).json()["local_prereview"] is None

    prompt = client.post(
        "/api/mcp",
        json={"jsonrpc": "2.0", "id": 10, "method": "prompts/get", "params": {"name": "bisect_local_review"}},
        headers=headers,
    ).json()
    assert "prepare_local_review" in prompt["result"]["messages"][0]["content"]["text"]


def test_local_prereview_routing_and_worker_injection() -> None:
    sha = "d" * 40
    complete = {
        "head_sha": sha,
        "lenses_completed": ["A", "B", "C", "D"],
        "verifier_completed": True,
        "local_confidence_score": 5,
        "files_reviewed": ["svc/orders.py", "svc/pricing.py"],
        "remaining_findings": [],
    }
    ok, reasons, uncovered = evaluate_local_prereview(
        complete, ["svc/orders.py", "svc/pricing.py", "tests/test_orders.py"], expected_head_sha=sha
    )
    assert ok and reasons == [] and uncovered == []

    # Uncovered non-test file blocks step-down.
    ok_partial, reasons_partial, uncovered_partial = evaluate_local_prereview(
        complete, ["svc/orders.py", "svc/shipping.py"], expected_head_sha=sha
    )
    assert not ok_partial and uncovered_partial == ["svc/shipping.py"]
    assert any(r.startswith("uncovered_files:") for r in reasons_partial)

    # Non-risk medium steps down to low; high steps down to medium.
    med_step = choose_thinking_level(
        mode="auto", changed_files=["svc/a.py", "svc/b.py"], adds=80, dels=20, has_local_prereview=True
    )
    assert med_step.level == "low"
    high_step = choose_thinking_level(
        mode="auto", changed_files=[f"svc/f{i}.py" for i in range(9)], adds=200, dels=20, has_local_prereview=True
    )
    assert high_step.level == "medium"

    # High-risk diff never drops below medium.
    risk_floor = choose_thinking_level(
        mode="auto", changed_files=["backend/auth/tokens.py"], adds=45, dels=10, has_local_prereview=True
    )
    assert risk_floor.level == "medium"

    # Worker fetches matching LocalPrereview and threads it into reviewer + summary footer + trace_json.
    factory = _make_factory()
    settings = Settings(BISECT_BACKEND="gemini-api", BISECT_AUTH_SCOPE="org", GITHUB_ORG="roe-ai", BISECT_REQUIRE_AUTH=False)
    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main", reviews_enabled=True)
        db.add(repo)
        db.flush()
        db.add(
            LocalPrereview(
                repo_id=repo.id,
                pr_number=88,
                head_sha=sha,
                reviewer_login="example-dev",
                lenses_completed=["A", "B", "C", "D"],
                verifier_completed=True,
                files_reviewed=["svc/orders.py"],
                local_confidence_score=5,
            )
        )
        job = ReviewJob(repo_id=repo.id, pr_number=88, head_sha=sha, triggered_by="example-dev", status="queued")
        db.add(job)
        db.commit()
        job_id = job.id

    captured: dict[str, Any] = {}

    class _StubGh:
        token = "t"
        created: list[str] = []

        def close(self) -> None:
            pass

        def get_pull_request(self, *_a: Any) -> dict[str, Any]:
            return {
                "id": 8800,
                "node_id": "PR_88",
                "number": 88,
                "title": "Orders fix",
                "state": "open",
                "draft": False,
                "author_association": "MEMBER",
                "user": {"login": "example-dev"},
                "base": {"ref": "main", "sha": "0" * 40},
                "head": {"ref": "feat", "sha": sha, "repo": {"full_name": "roe-ai/roe-main"}},
                "labels": [],
            }

        def list_pr_issue_comments(self, *_a: Any) -> list[dict[str, Any]]:
            return []

        def create_issue_comment(self, _o: str, _n: str, _p: int, body: str) -> dict[str, Any]:
            self.created.append(body)
            return {"id": 901}

        def create_check_run(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"id": 55}

        def update_check_run(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"id": 55}

    class _StubMirrors:
        @contextmanager
        def checkout_worktree(self, *_a: Any, **_kw: Any) -> Generator[object, None, None]:
            yield object()

    class _StubReviewer:
        def review(self, *_a: Any, **kwargs: Any) -> ReviewResult:
            captured["local_prereview"] = kwargs.get("local_prereview")
            return ReviewResult(
                repo_full_name="roe-ai/roe-main",
                pr_number=88,
                base_sha="0" * 40,
                head_sha=sha,
                model="gemini-4-neon",
                thinking_level="low",
                effort_reason="auto:local_prereview_stepdown(medium->low,auto:standard_diff)",
                confidence_score=5,
                verifier_completed=True,
                findings=[],
            )

    gh = _StubGh()
    assert (
        process_review_job(
            factory,
            settings,
            job_id,
            gh_factory=lambda: gh,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _StubMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _StubReviewer(),
        )
        == "completed"
    )
    assert captured["local_prereview"]["reviewer_login"] == "example-dev"
    assert "local pre-review by `@example-dev`" in gh.created[0]
    with factory() as db:
        run = db.scalar(select(BotReviewRun).where(BotReviewRun.pr_number == 88))
        assert run is not None and run.trace_json is not None
        assert run.trace_json["local_prereview_by"] == "example-dev"


def test_local_repo_inspection_credentials_and_stdio_client(tmp_path: Path) -> None:
    assert parse_github_repo_from_remote("git@github.com:roe-ai/roe-main.git") == "roe-ai/roe-main"
    assert parse_github_repo_from_remote("https://github.com/roe-ai/bisect.git") == "roe-ai/bisect"

    # Credential cache permissions & expiry handling.
    creds = tmp_path / "creds" / "credentials.json"
    save_cached_token(
        "https://bisect.example.com/",
        {"token": "signed-abc", "expires_at": "2099-01-01T00:00:00+00:00", "user": {"login": "example-dev"}},
        creds_path=creds,
    )
    assert load_cached_token("https://bisect.example.com", creds_path=creds) == "signed-abc"
    assert stat.S_IMODE(os.stat(creds).st_mode) == 0o600

    # Initialize a scratch git repository to exercise inspect_local_repo & LocalBisectMcpClient.
    repo_dir = tmp_path / "roe-main"
    repo_dir.mkdir()
    git = lambda *args: subprocess.run(["git", *args], cwd=repo_dir, check=True, capture_output=True, text=True)  # noqa: E731
    git("init", "-b", "main")
    git("config", "user.email", "dev@example.com")
    git("config", "user.name", "Dev")
    git("remote", "add", "origin", "git@github.com:roe-ai/roe-main.git")
    (repo_dir / "AGENTS.md").write_text("Always write unit tests.", encoding="utf-8")
    (repo_dir / "README.md").write_text("hello\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "init")
    git("checkout", "-b", "feat/auth")
    (repo_dir / "backend" / "auth").mkdir(parents=True)
    (repo_dir / "backend" / "auth" / "session.py").write_text("def check():\n    return True\n", encoding="utf-8")
    (repo_dir / "backend" / "auth" / "cookies.py").write_text("COOKIE = 'sid'\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "add auth")
    (repo_dir / "notes.txt").write_text("uncommitted\n", encoding="utf-8")

    info = inspect_local_repo(repo_dir, base_ref="main", include_semgrep=False)
    assert info["repository"] == "roe-ai/roe-main"
    assert info["branch"] == "feat/auth"
    assert info["working_tree_dirty"] is True
    assert "backend/auth/session.py" in info["changed_files"]
    assert "notes.txt" in info["changed_files"]
    assert any(r["path"] == "AGENTS.md" for r in info["repo_instruction_files"])

    with pytest.raises(ValueError, match="Invalid base_ref"):
        inspect_local_repo(repo_dir, base_ref="--upload-pack=evil", include_semgrep=False)

    http_client, _ = _make_app_client(tmp_path / "srv", require_auth=True)
    signed = auth_mod.mint_mcp_token({"login": "example-dev", "role": "member", "org": "roe-ai"}, SECRET)["token"]
    mcp_client = LocalBisectMcpClient("http://testserver", token=signed, http_client=http_client)

    pack = mcp_client.call_tool(
        "prepare_local_review",
        {"repo_path": str(repo_dir), "base_ref": "main", "pr_number": 77, "include_semgrep": False},
    )
    assert pack["repository"] == "roe-ai/roe-main"
    assert pack["local_git"]["head_sha"] == info["head_sha"]
    assert pack["required_kb_paths"] == ["docs/auth.md"]

    submitted = mcp_client.call_tool(
        "submit_local_prereview",
        {
            "repo_path": str(repo_dir),
            "lenses_completed": ["A", "B", "C", "D"],
            "verifier_completed": True,
            "files_reviewed": ["backend/auth/session.py", "backend/auth/cookies.py"],
            "local_confidence_score": 5,
            "client_name": "antigravity",
        },
    )
    assert submitted["head_sha"] == info["head_sha"]
    assert submitted["qualifies_for_light_review"] is True
    assert submitted["working_tree_dirty"] is True


def test_mcp_setup_code_revocation_telemetry_and_org_reverify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, factory = _make_app_client(tmp_path, require_auth=True)
    jordan_cookie = {
        "Cookie": f"{auth_mod.SESSION_COOKIE}="
        + auth_mod.sign_payload(
            {"login": "example-dev", "role": "member", "org": "roe-ai", "exp": 4_102_444_800},
            SECRET,
        )
    }
    other_cookie = {
        "Cookie": f"{auth_mod.SESSION_COOKIE}="
        + auth_mod.sign_payload(
            {"login": "teammate", "role": "member", "org": "roe-ai", "exp": 4_102_444_800},
            SECRET,
        )
    }

    # Initial status is unconnected.
    initial = client.get("/api/mcp/status", headers=jordan_cookie).json()
    assert initial["connected"] is False
    assert initial["tokens"] == []
    assert len(initial["tools"]) >= 17

    # Mint single-use setup code from browser session and redeem via CLI helper.
    code_resp = client.post(
        "/api/auth/mcp-codes",
        json={"label": "Antigravity (stdio)", "ttl_days": 90},
        headers=jordan_cookie,
    )
    assert code_resp.status_code == 200
    raw_code = code_resp.json()["code"]
    assert raw_code.startswith("bsetup_")

    creds_path = tmp_path / "creds.json"
    monkeypatch.setattr(auth_mod, "check_org_membership_status", lambda _s, _u: True)
    info = login_with_setup_code(
        raw_code, server_url="http://testserver", creds_path=creds_path, http_client=client  # type: ignore[arg-type]
    )
    assert info["user"]["login"] == "example-dev"
    assert "token" not in info
    saved_tok = load_cached_token("http://testserver", creds_path=creds_path)
    assert saved_tok and saved_tok.startswith("bmcp_")

    # Replaying the single-use setup code must fail with 401.
    assert client.post("/api/auth/mcp-codes/exchange", json={"code": raw_code}).status_code == 401

    # Calling /api/auth/me with stdio headers flips status to connected with last_tool telemetry.
    me = client.get(
        "/api/auth/me",
        headers={
            "Authorization": f"Bearer {saved_tok}",
            "X-Bisect-MCP-Transport": "stdio",
            "X-Bisect-MCP-Tool": "whoami",
        },
    )
    assert me.status_code == 200 and me.json()["authenticated"] is True
    st = client.get("/api/mcp/status", headers=jordan_cookie).json()
    assert st["connected"] is True
    assert st["last_transport"] == "stdio"
    assert st["last_tool"] == "whoami"
    tok_id = st["tokens"][0]["id"]
    assert "token_hash" not in st["tokens"][0]

    # Another user cannot revoke Jordan's token; bearer token also cannot revoke tokens.
    assert client.delete(f"/api/mcp/tokens/{tok_id}", headers=other_cookie).status_code == 404
    assert (
        client.delete(f"/api/mcp/tokens/{tok_id}", headers={"Authorization": f"Bearer {saved_tok}"}).status_code
        == 403
    )

    # Stale org_verified_at (> 6h) allows transient GitHub outage within 24h, fails closed past 24h.
    with factory() as db:
        row = db.get(McpToken, tok_id)
        assert row is not None
        row.org_verified_at = datetime.now(UTC) - timedelta(hours=8)
        db.commit()
    monkeypatch.setattr(auth_mod, "check_org_membership_status", lambda _s, _u: None)
    assert client.get("/api/mcp/status", headers={"Authorization": f"Bearer {saved_tok}"}).status_code == 200

    with factory() as db:
        row = db.get(McpToken, tok_id)
        assert row is not None
        row.org_verified_at = datetime.now(UTC) - timedelta(hours=25)
        db.commit()
    assert client.get("/api/mcp/status", headers={"Authorization": f"Bearer {saved_tok}"}).status_code == 401

    # Confirmed org removal (404 -> False) immediately revokes the token.
    with factory() as db:
        row = db.get(McpToken, tok_id)
        assert row is not None
        row.org_verified_at = datetime.now(UTC) - timedelta(hours=7)
        db.commit()
    monkeypatch.setattr(auth_mod, "check_org_membership_status", lambda _s, _u: False)
    assert client.get("/api/mcp/status", headers={"Authorization": f"Bearer {saved_tok}"}).status_code == 401
    with factory() as db:
        row = db.get(McpToken, tok_id)
        assert row is not None and row.revoked_at is not None

    # Interactive browser revocation immediately invalidates a fresh active token.
    fresh = client.post("/api/auth/token", json={"label": "Revoke me"}, headers=jordan_cookie).json()
    assert client.get("/api/mcp/status", headers={"Authorization": f"Bearer {fresh['token']}"}).status_code == 200
    assert client.delete(f"/api/mcp/tokens/{fresh['id']}", headers=jordan_cookie).status_code == 200
    assert client.get("/api/mcp/status", headers={"Authorization": f"Bearer {fresh['token']}"}).status_code == 401

