"""Tests for Phase 1B: DbKbReader, WorkspaceClient/BareMirrorWorkspace, AsyncGitHubClient,
high-concurrency asyncio worker supervisor, DB-leak fixes, internal dispatch, and multi-provider settings.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import subprocess
import threading
import time
from collections.abc import Generator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect import scheduler as sched_mod
from roe_bisect import worker as worker_mod
from roe_bisect.async_github import AsyncGitHubAppAuth, AsyncGitHubClient
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.kb.db_reader import DbKbReader, load_kb_reader
from roe_bisect.models import (
    Base,
    BotFinding,
    BotReviewRun,
    KbDoc,
    KbRefreshJob,
    KbSnapshot,
    Repo,
    RepoAuditRun,
    ReviewJob,
)
from roe_bisect.reviewer.context import LocalKbReader, assemble_static_context
from roe_bisect.reviewer.schemas import ABLATION_PRESETS
from roe_bisect.reviewer.workspace import (
    BareMirrorWorkspace,
    FetchSingleflight,
    LocalWorktreeWorkspace,
    WorkspaceClient,
)
from roe_bisect.reviewer.worktree import WorktreeSandbox
from roe_bisect.server import app as app_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import SESSION_COOKIE, sign_payload


def _make_session_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _settings(**kwargs: Any) -> Settings:
    defaults: dict[str, Any] = {
        "require_auth": False,
        "enable_agy": False,
        "backend": "gemini-api",
        "gemini_api_key": "test-gemini-key",
        "github_org": "acme",
        "session_secret": "phase1b-test-secret-0123456789",
    }
    defaults.update(kwargs)
    return Settings(_env_file=None, **defaults)


def _make_client(
    settings: Settings,
) -> tuple[TestClient, sessionmaker[Session]]:
    factory = _make_session_factory()
    app = create_app(settings_override=settings)

    def _override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), factory


def _admin_headers(settings: Settings, login: str = "alice") -> dict[str, str]:
    payload = {
        "login": login,
        "name": login.title(),
        "avatar_url": "",
        "org": settings.github_org,
        "role": "admin",
        "exp": int(time.time()) + 3600,
    }
    token = sign_payload(payload, settings.session_secret or "secret")
    return {"Cookie": f"{SESSION_COOKIE}={token}"}


def _git(cwd: Path, *args: str) -> str:
    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
        "GIT_AUTHOR_NAME": "Alice Dev",
        "GIT_AUTHOR_EMAIL": "12345+alicedev@users.noreply.github.com",
        "GIT_COMMITTER_NAME": "Alice Dev",
        "GIT_COMMITTER_EMAIL": "12345+alicedev@users.noreply.github.com",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _build_temp_bare_repo(tmp_path: Path) -> tuple[Path, Path, str, str]:
    """Create a real local working repo + pushed bare mirror with 2 commits."""
    work = tmp_path / "work"
    bare = tmp_path / "mirror.git"
    work.mkdir()
    _git(work, "init", "-b", "main")
    _git(bare.parent, "init", "--bare", str(bare))
    _git(work, "remote", "add", "origin", str(bare))

    # Commit 1 (base)
    (work / "AGENTS.md").write_text("# Root Rules\nAlways validate external inputs.\n", encoding="utf-8")
    (work / ".cursor" / "rules").mkdir(parents=True)
    (work / ".cursor" / "rules" / "python.mdc").write_text(
        "Use strict typing and explicit error handling.\n", encoding="utf-8"
    )
    (work / ".github").mkdir()
    (work / ".github" / "CODEOWNERS").write_text("src/auth/** @bobsec @acme/security\n", encoding="utf-8")
    (work / "src" / "auth").mkdir(parents=True)
    (work / "src" / "auth" / "tokens.py").write_text(
        "def verify_token(tok: str) -> bool:\n    return bool(tok)\n", encoding="utf-8"
    )
    (work / "src" / "untouched").mkdir(parents=True)
    (work / "src" / "untouched" / "big_module.py").write_text(
        "# Untouched module\n" + "\n".join(f"VALUE_{i} = {i}" for i in range(50)) + "\n",
        encoding="utf-8",
    )
    _git(work, "add", ".")
    _git(work, "commit", "-m", "initial commit")
    base_sha = _git(work, "rev-parse", "HEAD")

    # Commit 2 (head)
    (work / "src" / "auth" / "AGENTS.md").write_text(
        "# Auth Rules\nNever log bearer tokens or raw secrets.\n", encoding="utf-8"
    )
    (work / "src" / "auth" / "tokens.py").write_text(
        "def verify_token(tok: str) -> bool:\n"
        "    cleaned = tok.strip()\n"
        "    return len(cleaned) >= 16\n",
        encoding="utf-8",
    )
    (work / "src" / "auth" / "helper.py").write_text(
        "def helper_marker(x: int) -> int:\n    return x * 2\n", encoding="utf-8"
    )
    _git(work, "add", ".")
    _git(work, "commit", "-m", "tighten token length check")
    head_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "origin", "main")
    return bare, work, base_sha, head_sha


# ---------------------------------------------------------------------------
# 1. DbKbReader Tests
# ---------------------------------------------------------------------------


def test_db_kb_reader_reads_lists_searches_ranks_and_assembles_without_disk(tmp_path: Path) -> None:
    factory = _make_session_factory()
    with factory() as db:
        repo = Repo(full_name="acme/platform", name="platform", kb_enabled=True)
        db.add(repo)
        db.flush()
        snap = KbSnapshot(
            repo_id=repo.id,
            version_id="2026-12-15-abc1234",
            commit_sha="abc1234" * 5 + "abcde",
            is_current=True,
            manifest_json={
                "tracked_file_count": 500,
                "domains": [
                    {
                        "path": "docs/backend/umbrella.md",
                        "title": "Backend Umbrella",
                        "summary": "Broad backend overview",
                        "globs": ["src/**"],
                        "file_count": 300,
                    },
                    {
                        "path": "docs/backend/auth.md",
                        "title": "Auth Subsystem",
                        "summary": "Token signing and session invariants",
                        "globs": ["src/auth/**"],
                        "file_count": 12,
                    },
                ],
            },
        )
        db.add(snap)
        db.flush()
        db.add_all(
            [
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    section="overview",
                    path="index.md",
                    title="Platform KB",
                    globs=[],
                    content="# Platform KB\nCore index overview.\n",
                    character_count=34,
                ),
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    section="docs",
                    path="docs/backend/umbrella.md",
                    title="Backend Umbrella",
                    globs=["src/**"],
                    content="# Backend Umbrella\nGeneral backend notes.\n",
                    character_count=42,
                ),
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    section="docs",
                    path="docs/backend/auth.md",
                    title="Auth Subsystem",
                    globs=["src/auth/**"],
                    content="# Auth Subsystem\nLine 2: Always use hmac.compare_digest.\nLine 3: Rotate keys.\n",
                    character_count=78,
                ),
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    section="reverts",
                    path="reverts/20261201-auth-cookie.md",
                    title="Auth Cookie Revert",
                    globs=["src/auth/**"],
                    content="---\naffected_globs: [\"src/auth/**\"]\n---\n# Revert\nCookie SameSite bug.\n",
                    character_count=71,
                ),
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    section="reverts",
                    path="reverts/20261220-future-revert.md",
                    title="Future Revert",
                    globs=["src/auth/**"],
                    content="---\naffected_globs: [\"src/auth/**\"]\n---\n# Future\nShould be hidden by max_revert_date.\n",
                    character_count=85,
                ),
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    section="learnings",
                    path="learnings/conventions.md",
                    title="Review Learnings",
                    globs=[],
                    content="# Review Learnings\nDo not flag test mocks.\n",
                    character_count=43,
                ),
            ]
        )
        db.commit()
        repo_id = repo.id

    reader = DbKbReader.from_session_factory(
        factory, repo_id=repo_id, max_revert_date=date(2026, 12, 15)
    )
    assert reader.exists is True
    assert reader.read_index() == "# Platform KB\nCore index overview."
    assert reader.list_docs() == [
        "index.md",
        "docs/backend/auth.md",
        "docs/backend/umbrella.md",
        "reverts/20261201-auth-cookie.md",
        "learnings/conventions.md",
    ]
    # Future revert is filtered out by max_revert_date
    assert "ERROR:" in reader.read_doc("reverts/20261220-future-revert.md")
    # Path traversal is rejected
    assert "ERROR:" in reader.read_doc("../secrets.md")
    # Line-range read works identically to LocalKbReader
    sliced = reader.read_doc("docs/backend/auth.md", start_line=2, end_line=3)
    assert "2: Line 2: Always use hmac.compare_digest." in sliced
    assert "3: Line 3: Rotate keys." in sliced
    # Search works in memory
    search_hits = reader.search("compare_digest")
    assert "docs/backend/auth.md:2:" in search_hits
    assert reader.search("x").startswith("ERROR:")
    assert reader.search("nonexistent_token_xyz") == "(no KB matches)"

    # Specificity ranking puts narrow auth doc ahead of umbrella doc
    ranked, matched_reverts = reader.recommend_for_files(["src/auth/tokens.py"])
    assert [d["path"] for d in ranked] == ["docs/backend/auth.md", "docs/backend/umbrella.md"]
    assert matched_reverts == ["reverts/20261201-auth-cookie.md"]

    # assemble_static_context works with DbKbReader with ZERO disk materialization
    ctx = assemble_static_context(
        worktree_root=None,
        changed_files=["src/auth/tokens.py"],
        custom_rules=[],
        kb_reader=reader,
        ablation=ABLATION_PRESETS["A4"],
        inline_kb_docs=False,
        kb_tool_name="read_kb_doc",
        require_kb_read=True,
    )
    assert "index.md" in ctx.kb_docs_loaded
    assert "learnings/conventions.md" in ctx.kb_docs_loaded
    assert "reverts/20261201-auth-cookie.md" in ctx.kb_docs_loaded
    assert ctx.required_kb_paths == ["docs/backend/auth.md"]
    assert reader._materialized_dir is None  # Zero disk coupling!

    # load_kb_reader prefers DbKbReader over LocalKbReader when snapshot exists,
    # and falls back to LocalKbReader ONLY when no DB snapshot exists.
    kb_dir = tmp_path / "local-kb"
    (kb_dir / "platform").mkdir(parents=True)
    (kb_dir / "platform" / "index.md").write_text("# Disk Index\n", encoding="utf-8")
    (kb_dir / "diskonly").mkdir(parents=True)
    (kb_dir / "diskonly" / "index.md").write_text("# Disk Only Repo\n", encoding="utf-8")
    settings = _settings(kb_dir=kb_dir)

    chosen_db = load_kb_reader(factory, settings, repo_id=repo_id, repo_full_name="acme/platform")
    assert isinstance(chosen_db, DbKbReader)
    assert chosen_db.read_index() == "# Platform KB\nCore index overview."

    chosen_fallback = load_kb_reader(factory, settings, repo_full_name="acme/diskonly")
    assert isinstance(chosen_fallback, LocalKbReader)
    assert chosen_fallback.read_index() == "# Disk Only Repo"


# ---------------------------------------------------------------------------
# 2. BareMirrorWorkspace, LocalWorktreeWorkspace & FetchSingleflight Tests
# ---------------------------------------------------------------------------


def test_bare_mirror_workspace_git_ops_and_minimal_staging(tmp_path: Path) -> None:
    bare, _work, base_sha, head_sha = _build_temp_bare_repo(tmp_path)

    async def _run() -> None:
        async with BareMirrorWorkspace(bare, base_sha=base_sha, head_sha=head_sha) as ws:
            assert isinstance(ws, WorkspaceClient)
            assert ws.stage_dir is None  # Pure git ops need ZERO staging dir!

            # read_file, count_lines, verify_line_anchor, ls_tree
            content = await ws.read_file("src/auth/tokens.py", start_line=1, end_line=10)
            assert "1: def verify_token(tok: str) -> bool:" in content
            assert "3:     return len(cleaned) >= 16" in content
            assert (await ws.read_file("src/auth")).startswith("ERROR:")
            assert (await ws.read_file("does/not/exist.py")).startswith("ERROR:")
            with pytest.raises(ValueError):
                await ws.read_file("../../etc/passwd")
            assert await ws.count_lines("src/auth/tokens.py") == 3
            assert await ws.verify_line_anchor("src/auth/tokens.py", 1, 3) is True
            assert await ws.verify_line_anchor("src/auth/tokens.py", 1, 99) is False

            tree_files = await ws.ls_tree("src/auth")
            assert "src/auth/tokens.py" in tree_files
            assert "src/auth/helper.py" in tree_files

            # diff & changed files
            changed = await ws.list_changed_files()
            assert changed == [
                "src/auth/AGENTS.md",
                "src/auth/helper.py",
                "src/auth/tokens.py",
            ]
            adds, dels, stat = await ws.diff_stat()
            assert adds > 0 and dels >= 1 and "tokens.py" in stat
            churn_adds, churn_dels = await ws.diff_code_churn(changed)
            assert churn_adds > 0 and churn_dels >= 1
            diff_text = await ws.get_diff()
            assert "len(cleaned) >= 16" in diff_text
            between_diff = await ws.diff_between(base_sha, head_sha)
            assert "len(cleaned) >= 16" in between_diff
            assert await ws.changed_files_between(base_sha, head_sha) == changed
            assert len(await ws.commits_between(base_sha, head_sha)) == 1
            added_lines = await ws.diff_added_lines()
            assert "src/auth/tokens.py" in added_lines
            assert 2 in added_lines["src/auth/tokens.py"]

            # git_log, pr_commits, git_blame, ancestry
            log_out = await ws.git_log("src/auth/tokens.py", limit=5)
            assert "tighten token length check" in log_out
            commits_out = await ws.pr_commits(limit=5)
            assert "tighten token length check" in commits_out
            blame_out = await ws.git_blame("src/auth/tokens.py", start_line=1, end_line=3)
            assert "Alice Dev" in blame_out
            assert await ws.has_commit(head_sha) is True
            assert await ws.is_ancestor(base_sha, head_sha) is True
            assert await ws.resolve_parent(head_sha) == base_sha
            assert await ws.parent_count(head_sha) == 1

            # grep / rg_search directly against bare mirror
            grep_hits = await ws.grep("helper_marker", path="src/auth", glob="*.py")
            assert "src/auth/helper.py:1:" in grep_hits
            assert head_sha not in grep_hits  # Stripped sha prefix to match WorktreeSandbox

            # suggest_reviewers reads CODEOWNERS & git log directly from bare mirror
            suggested = await ws.suggest_reviewers(["src/auth/tokens.py"], pr_author="otherdev")
            assert "bobsec" in suggested["reviewers"]
            assert "@acme/security" in suggested["teams"]
            assert suggested["source"] == "codeowners"

            # Minimal staging: ONLY changed PR files + rule files are staged, NOT untouched files!
            rules = await ws.collect_rule_files(changed)
            rule_paths = [p for p, _ in rules]
            assert "AGENTS.md" in rule_paths
            assert ".cursor/rules/python.mdc" in rule_paths
            assert "src/auth/AGENTS.md" in rule_paths

            stage = ws.stage_dir
            assert stage is not None and stage.is_dir()
            assert (stage / "src" / "auth" / "tokens.py").is_file()
            assert not (stage / "src" / "untouched" / "big_module.py").exists()

            # Runtime verify runs python3 ast.parse on staged changed files
            rv = await ws.run_runtime_verify(changed)
            assert rv and rv[0]["name"] == "python_syntax_check" and rv[0]["passed"] is True

            # Prechecks run cleanly without a full checkout
            warnings = await ws.run_prechecks(changed, enable_semgrep=False)
            assert warnings == []

        # Leaving context manager deletes temporary staging dir
        assert not stage.exists()

    asyncio.run(_run())


def test_local_worktree_workspace_and_fetch_singleflight(tmp_path: Path) -> None:
    _bare, work, base_sha, head_sha = _build_temp_bare_repo(tmp_path)

    async def _run() -> None:
        ws = LocalWorktreeWorkspace(WorktreeSandbox(work, base_sha=base_sha, head_sha=head_sha))
        assert isinstance(ws, WorkspaceClient)
        changed = await ws.list_changed_files()
        assert "src/auth/tokens.py" in changed
        assert "tighten token length check" in await ws.git_log(limit=2)

        # FetchSingleflight deduplicates concurrent fetches for the same (repo, sha)
        sf = FetchSingleflight()
        calls: dict[str, int] = {}

        async def _fake_fetch(sha: str) -> str:
            calls[sha] = calls.get(sha, 0) + 1
            await asyncio.sleep(0.05)
            return f"fetched:{sha}"

        results = await asyncio.gather(
            *[sf.run("acme/repo", head_sha, lambda: _fake_fetch(head_sha)) for _ in range(8)],
            sf.run("acme/repo", base_sha, lambda: _fake_fetch(base_sha)),
        )
        assert results[:8] == [f"fetched:{head_sha}"] * 8
        assert results[8] == f"fetched:{base_sha}"
        assert calls[head_sha] == 1
        assert calls[base_sha] == 1

        # Errors do not poison subsequent retries
        attempts = 0

        async def _flaky() -> str:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise RuntimeError("transient network drop")
            return "ok"

        with pytest.raises(RuntimeError, match="transient network drop"):
            await sf.run("acme/repo", "deadbeef", _flaky)
        assert await sf.run("acme/repo", "deadbeef", _flaky) == "ok"
        assert attempts == 2

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. AsyncGitHubClient & AsyncGitHubAppAuth Tests
# ---------------------------------------------------------------------------


def test_async_github_client_retries_rate_limits_and_caches_app_token() -> None:
    sleeps: list[float] = []

    async def _fake_sleep(secs: float) -> None:
        sleeps.append(secs)

    call_counts = {"pr": 0, "mint": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/acme/app/pulls/42":
            call_counts["pr"] += 1
            if call_counts["pr"] == 1:
                return httpx.Response(429, headers={"Retry-After": "3"}, json={"message": "slow down"})
            if call_counts["pr"] == 2:
                return httpx.Response(
                    403,
                    headers={
                        "X-RateLimit-Remaining": "0",
                        "X-RateLimit-Reset": str(int(time.time()) + 10),
                    },
                    json={"message": "rate limit exceeded"},
                )
            return httpx.Response(200, json={"number": 42, "title": "Async GH works"})
        if request.url.path == "/app/installations/99/access_tokens":
            call_counts["mint"] += 1
            expires = (datetime.now(UTC) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
            return httpx.Response(
                201,
                json={"token": f"ghs_tok_{call_counts['mint']}", "expires_at": expires},
            )
        return httpx.Response(404, json={"message": "not found"})

    # Generate an ephemeral test RSA key in memory (never touches real PEM files)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_text = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")

    async def _run() -> None:
        transport = httpx.MockTransport(_handler)
        async with httpx.AsyncClient(transport=transport) as mock_http:
            auth = AsyncGitHubAppAuth(
                app_id="12345",
                private_key_pem=pem_text,
                org="acme",
                installation_id=99,
                http_client=mock_http,
            )
            tokens = await asyncio.gather(
                *[auth.get_installation_token() for _ in range(6)]
            )
            assert tokens == ["ghs_tok_1"] * 6
            assert call_counts["mint"] == 1

            gh = AsyncGitHubClient(
                token_provider=auth.get_installation_token,
                http_client=mock_http,
                max_retries=4,
                sleep_fn=_fake_sleep,
            )
            pr = await gh.get_pull_request("acme", "app", 42)
            assert pr["number"] == 42
            assert pr["title"] == "Async GH works"
            assert call_counts["pr"] == 3
            assert len(sleeps) == 2
            assert sleeps[0] == 3.0
            assert sleeps[1] >= 5.0

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. Async Worker Supervisor, Batched Heartbeats, Reclaim Separation, Stop Event & DB Leaks
# ---------------------------------------------------------------------------


def test_async_worker_loop_concurrency_batched_heartbeats_reclaim_and_stop_event(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Use file-backed SQLite so concurrent worker threads each get their own pooled connection
    # (StaticPool shares a single raw sqlite3.Connection object, which isn't thread-concurrent).
    db_file = tmp_path / "async_worker.db"
    engine = create_engine(
        f"sqlite+pysqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    settings = _settings(autofix_enabled=False, worker_stale_lock_minutes=15, worker_max_attempts=3)

    # Verify default concurrency rules: 1 for agy, 16 for API mode, env override respected
    monkeypatch.delenv("BISECT_WORKER_CONCURRENCY", raising=False)
    assert worker_mod.resolve_worker_concurrency(_settings(backend="agy", enable_agy=True)) == 1
    assert worker_mod.resolve_worker_concurrency(_settings(backend="gemini-api")) == 16
    monkeypatch.setenv("BISECT_WORKER_CONCURRENCY", "24")
    assert worker_mod.resolve_worker_concurrency(_settings(backend="gemini-api")) == 24
    monkeypatch.delenv("BISECT_WORKER_CONCURRENCY", raising=False)

    with factory() as db:
        repo = Repo(full_name="acme/api", name="api")
        db.add(repo)
        db.flush()
        # 1 stale running job (locked 45m ago) that should ONLY be reclaimed by the periodic reclaim loop,
        # NOT by `claim_next_jobs(..., reclaim_stale=False)`.
        stale_ts = datetime.now(UTC) - timedelta(minutes=45)
        stale_job = ReviewJob(
            repo_id=repo.id,
            pr_number=999,
            head_sha="9" * 40,
            status="running",
            attempts=1,
            locked_at=stale_ts,
            heartbeat_at=stale_ts,
        )
        db.add(stale_job)
        queued_jobs = [
            ReviewJob(repo_id=repo.id, pr_number=100 + i, head_sha=f"{i:040x}", status="queued")
            for i in range(6)
        ]
        db.add_all(queued_jobs)
        db.commit()
        stale_id = stale_job.id

    # Confirm claim_next_jobs(reclaim_stale=False) leaves stale job untouched!
    with factory() as db:
        first_batch = worker_mod.claim_next_jobs(db, limit=2, reclaim_stale=False)
        assert len(first_batch) == 2
        stale_check = db.get(ReviewJob, stale_id)
        assert stale_check is not None and stale_check.status == "running"
        # Reset claimed back to queued for supervisor test
        for j in first_batch:
            j.status = "queued"
            j.locked_at = None
            j.heartbeat_at = None
            j.attempts = 0
        db.commit()

    active = 0
    peak_active = 0
    active_lock = threading.Lock()
    processed_ids: list[int] = []
    release_barrier = threading.Event()
    four_started = threading.Event()
    stop_event = threading.Event()

    # Count SQL UPDATE statements to verify batched heartbeat emits ONE UPDATE for multiple jobs
    hb_update_sqls: list[str] = []

    @event.listens_for(engine, "before_cursor_execute")
    def _track_sql(_conn: Any, _cursor: Any, statement: str, _params: Any, _ctx: Any, _many: Any) -> None:
        lower = statement.lower()
        if lower.startswith("update review_jobs") and "heartbeat_at" in lower and "where review_jobs.id in" in lower:
            hb_update_sqls.append(statement)

    def _fake_processor(sf: sessionmaker[Session], _cfg: Settings, job_id: int) -> str:
        nonlocal active, peak_active
        with active_lock:
            active += 1
            peak_active = max(peak_active, active)
            if active >= 4:
                four_started.set()
        release_barrier.wait(timeout=3.0)
        with sf() as s:
            row = s.get(ReviewJob, job_id)
            if row is not None:
                row.status = "completed"
                row.completed_at = datetime.now(UTC)
                s.commit()
        with active_lock:
            active -= 1
            processed_ids.append(job_id)
        return "completed"

    def _run_in_bg_thread() -> None:
        # Runs in a NON-MAIN thread to verify signal.signal is skipped cleanly!
        asyncio.run(
            worker_mod.run_async_worker_loop(
                settings,
                max_concurrency=4,
                stop_event=stop_event,
                session_factory=factory,
                job_processor=_fake_processor,
                reclaim_interval_seconds=0.12,
                heartbeat_interval_seconds=0.08,
                poll_seconds=0.05,
            )
        )

    thread = threading.Thread(target=_run_in_bg_thread, daemon=True)
    thread.start()
    try:
        # Wait until 4 jobs are simultaneously in flight
        assert four_started.wait(timeout=3.0), "Worker did not dispatch 4 concurrent jobs"
        # Let batched heartbeat and periodic reclaim fire while 4 jobs are in flight
        time.sleep(0.25)
        release_barrier.set()
        # Wait for all 7 jobs (6 initial + 1 reclaimed stale job) to finish
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            with active_lock:
                if len(processed_ids) >= 7:
                    break
            time.sleep(0.05)
    finally:
        release_barrier.set()
        stop_event.set()
        thread.join(timeout=5.0)
        engine.dispose()

    assert not thread.is_alive(), "Worker thread failed to shut down promptly on stop_event"
    assert peak_active == 4
    assert len(processed_ids) == 7  # All 6 queued + the 1 reclaimed stale job!
    assert len(hb_update_sqls) >= 1  # Single batched UPDATE review_jobs ... WHERE id IN (...) ran


def test_scheduler_off_main_thread_stop_event_and_thin_enqueue_helpers() -> None:
    factory = _make_session_factory()
    settings = _settings(
        kb_refresh_enabled=False,
        security_audit_enabled=False,
        test_audit_enabled=False,
        autofix_enabled=False,
        finding_reconcile_enabled=False,
    )
    with factory() as db:
        repo = Repo(
            full_name="acme/svc",
            name="svc",
            kb_enabled=True,
            security_audit_cadence="daily",
            test_audit_cadence="weekly",
        )
        db.add(repo)
        db.commit()

        kb_ids = sched_mod.enqueue_scheduled_kb_refreshes(db, settings)
        assert len(kb_ids) == 1
        # Idempotent: calling again while queued does not duplicate
        assert sched_mod.enqueue_scheduled_kb_refreshes(db, settings) == []

        claimed = sched_mod.claim_next_kb_refresh_job(db)
        assert claimed is not None and claimed.id == kb_ids[0] and claimed.status == "running"

        audit_ids = sched_mod.enqueue_scheduled_audits(
            db, settings, audit_kind="security", cadences=("daily",)
        )
        assert len(audit_ids) == 1
        db.commit()

    # Verify run_scheduler_loop exits cleanly on stop_event inside a non-main thread (no signal.signal error)
    stop_ev = threading.Event()
    stop_ev.set()
    errors: list[BaseException] = []

    def _run_sched() -> None:
        try:
            sched_mod.run_scheduler_loop(settings, stop_event=stop_ev)
        except BaseException as exc:
            errors.append(exc)

    t = threading.Thread(target=_run_sched, daemon=True)
    t.start()
    t.join(timeout=3.0)
    assert not t.is_alive()
    assert errors == []


def test_process_review_job_closes_outer_session_before_non_review_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory = _make_session_factory()
    settings = _settings()
    with factory() as db:
        repo = Repo(full_name="acme/leakcheck", name="leakcheck")
        db.add(repo)
        db.flush()
        job = ReviewJob(
            repo_id=repo.id,
            pr_number=7,
            head_sha="a" * 40,
            trigger_type="teach_rule",
            status="running",
        )
        db.add(job)
        db.commit()
        job_id = job.id

    open_sessions = 0
    seen_open_inside_handler: list[int] = []

    class _CountingSessionWrapper:
        def __init__(self) -> None:
            self._sess = factory()

        def __enter__(self) -> Session:
            nonlocal open_sessions
            open_sessions += 1
            return self._sess.__enter__()

        def __exit__(self, *args: object) -> None:
            nonlocal open_sessions
            try:
                self._sess.__exit__(*args)
            finally:
                open_sessions -= 1

    def _tracked_factory() -> _CountingSessionWrapper:
        return _CountingSessionWrapper()

    def _fake_teach(
        _sf: Any, _cfg: Settings, _jid: int, *, gh_factory: Any = None
    ) -> str:
        seen_open_inside_handler.append(open_sessions)
        return "completed"

    monkeypatch.setattr(worker_mod, "_process_teach_rule_job", _fake_teach)
    res = worker_mod.process_review_job(_tracked_factory, settings, job_id)  # type: ignore[arg-type]
    assert res == "completed"
    assert seen_open_inside_handler == [0]  # Outer session was CLOSED before dispatching!
    assert open_sessions == 0


def test_reconcile_prior_threads_runs_github_fetch_outside_open_db_session() -> None:
    factory = _make_session_factory()
    with factory() as db:
        repo = Repo(full_name="acme/reconcile", name="reconcile")
        db.add(repo)
        db.flush()
        run = BotReviewRun(
            source="bisect",
            repo_id=repo.id,
            pr_number=5,
            head_sha="b" * 40,
            status="completed",
        )
        db.add(run)
        db.flush()
        finding = BotFinding(
            source="bisect",
            run_id=run.id,
            repo_id=repo.id,
            pr_number=5,
            fingerprint="fp-1",
            path="app.py",
            start_line=10,
            title="Bug",
            body="Details",
            status="open",
            github_comment_id=555,
        )
        db.add(finding)
        db.commit()

        class _FailIfCalledGh:
            def list_pr_review_threads(self, *_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
                raise AssertionError("Should not call GitHub HTTP when prefetched_threads is passed!")

        prefetched = [
            {
                "id": "THREAD_1",
                "isResolved": True,
                "isOutdated": False,
                "comments": {"nodes": [{"databaseId": 555, "body": "Bug"}]},
            }
        ]
        prior, unresolved = worker_mod.reconcile_prior_threads(
            db,
            _FailIfCalledGh(),  # type: ignore[arg-type]
            repo,
            5,
            prefetched_threads=prefetched,
        )
        assert unresolved == 0
        assert len(prior) == 1 and prior[0].is_resolved is True


# ---------------------------------------------------------------------------
# 5. Internal Dispatch Endpoint, Webhook Offload & Multi-Provider Settings Tests
# ---------------------------------------------------------------------------


def test_internal_jobs_run_constant_time_auth_and_dispatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Unset secret -> 404
    monkeypatch.delenv("BISECT_INTERNAL_DISPATCH_SECRET", raising=False)
    client_disabled, _ = _make_client(_settings())
    resp_unset = client_disabled.post(
        "/internal/jobs/run", json={"job_type": "review", "job_id": 1}
    )
    assert resp_unset.status_code == 404

    # 2. Secret set -> missing/bad header returns 401; valid header executes job (200)
    monkeypatch.setenv("BISECT_INTERNAL_DISPATCH_SECRET", "super-secret-cf-token")
    client, factory = _make_client(_settings())

    with factory() as db:
        repo = Repo(full_name="acme/cf", name="cf")
        db.add(repo)
        db.flush()
        rjob = ReviewJob(repo_id=repo.id, pr_number=11, head_sha="c" * 40, status="queued")
        kjob = KbRefreshJob(repo_id=repo.id, mode="incremental", status="queued")
        arun = RepoAuditRun(repo_id=repo.id, audit_kind="security", status="queued")
        db.add_all([rjob, kjob, arun])
        db.commit()
        rjob_id, kjob_id, arun_id = rjob.id, kjob.id, arun.id

    assert (
        client.post("/internal/jobs/run", json={"job_type": "review", "job_id": rjob_id}).status_code
        == 401
    )
    assert (
        client.post(
            "/internal/jobs/run",
            json={"job_type": "review", "job_id": rjob_id},
            headers={"X-Bisect-Internal-Secret": "wrong-secret"},
        ).status_code
        == 401
    )

    called: list[tuple[str, int]] = []

    def _fake_review(_sf: Any, _cfg: Settings, jid: int) -> str:
        called.append(("review", jid))
        return "completed"

    def _fake_kb(_sf: Any, _cfg: Settings, jid: int) -> dict[str, Any]:
        called.append(("kb_refresh", jid))
        return {"job_id": jid, "status": "completed"}

    def _fake_audit(_sf: Any, _cfg: Settings, rid: int) -> dict[str, Any]:
        called.append(("audit", rid))
        return {"run_id": rid, "status": "completed"}

    monkeypatch.setattr(app_mod, "process_review_job", _fake_review)
    monkeypatch.setattr(app_mod, "process_kb_refresh_job", _fake_kb)
    monkeypatch.setattr(app_mod, "process_audit_run_by_id", _fake_audit)

    valid_hdr = {"X-Bisect-Internal-Secret": "super-secret-cf-token"}

    r1 = client.post(
        "/internal/jobs/run", json={"job_type": "review", "job_id": rjob_id}, headers=valid_hdr
    )
    assert r1.status_code == 200 and r1.json()["status"] == "completed"

    r2 = client.post(
        "/internal/jobs/run", json={"job_type": "kb_refresh", "job_id": kjob_id}, headers=valid_hdr
    )
    assert r2.status_code == 200 and r2.json()["status"] == "completed"

    r3 = client.post(
        "/internal/jobs/run", json={"job_type": "audit", "job_id": arun_id}, headers=valid_hdr
    )
    assert r3.status_code == 200 and r3.json()["status"] == "completed"

    r_missing = client.post(
        "/internal/jobs/run", json={"job_type": "review", "job_id": 99999}, headers=valid_hdr
    )
    assert r_missing.status_code == 404

    assert called == [("review", rjob_id), ("kb_refresh", kjob_id), ("audit", arun_id)]

    # Already-completed review job is idempotently skipped without re-running
    with factory() as db:
        j_done = db.get(ReviewJob, rjob_id)
        assert j_done is not None
        j_done.status = "completed"
        db.commit()
    r_dup = client.post(
        "/internal/jobs/run", json={"job_type": "review", "job_id": rjob_id}, headers=valid_hdr
    )
    assert r_dup.status_code == 200
    assert r_dup.json()["already_terminal"] is True
    assert len(called) == 3


def test_kb_http_endpoints_serve_from_db_reader_without_local_disk_dir(tmp_path: Path) -> None:
    empty_kb_dir = tmp_path / "does-not-exist-kb"
    client, factory = _make_client(_settings(kb_dir=empty_kb_dir))
    with factory() as db:
        repo = Repo(full_name="acme/cloud", name="cloud", kb_enabled=True)
        db.add(repo)
        db.flush()
        snap = KbSnapshot(
            repo_id=repo.id,
            version_id="2026-12-15-dbonly",
            commit_sha="d" * 40,
            is_current=True,
            manifest_json={},
        )
        db.add(snap)
        db.flush()
        db.add_all(
            [
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    section="overview",
                    path="index.md",
                    title="Cloud Overview",
                    globs=[],
                    content="# Cloud Overview\nStateless Postgres KB works.\n",
                    character_count=46,
                ),
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    section="docs",
                    path="docs/queue.md",
                    title="Queue Architecture",
                    globs=["queue/**"],
                    content="# Queue Architecture\nSKIP LOCKED dispatch details.\n",
                    character_count=51,
                ),
            ]
        )
        db.commit()

    doc_resp = client.get("/api/kb/cloud/doc?path=docs/queue.md")
    assert doc_resp.status_code == 200
    assert "SKIP LOCKED dispatch details" in doc_resp.json()["content"]

    search_resp = client.get("/api/kb/cloud/search?q=SKIP%20LOCKED")
    assert search_resp.status_code == 200
    assert search_resp.json()["results"][0]["path"] == "docs/queue.md"


def test_reviewer_settings_multi_provider_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-never-echo")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("BISECT_LLM_PROVIDER", raising=False)

    settings = _settings(require_auth=True, github_oauth_client_id="cid", github_oauth_client_secret="csec")
    client, _factory = _make_client(settings)
    admin_hdr = _admin_headers(settings)

    initial = client.get("/api/settings/reviewer", headers=admin_hdr)
    assert initial.status_code == 200
    body = initial.json()
    assert body["provider"] == "gemini"
    assert body["configured_providers"] == {
        "gemini": True,
        "anthropic": True,
        "openai": False,
    }
    # Never leaks raw API keys in response
    assert "sk-ant-test-never-echo" not in initial.text
    assert "test-gemini-key" not in initial.text
    assert set(body["available_models"].keys()) == {"gemini", "anthropic", "openai"}
    assert body["available_models"]["anthropic"]["review"] == [
        "claude-opus-5-5",
        "claude-sonnet-5-5",
        "claude-fable-5-2",
    ]
    assert body["available_models"]["anthropic"]["fast"] == [
        "claude-haiku-5-5",
        "claude-sonnet-5-5",
    ]
    assert body["available_models"]["openai"]["review"] == [
        "gpt-6.3-astra",
        "gpt-6.2-sol",
        "gpt-6.1-terra",
    ]
    assert body["available_models"]["openai"]["fast"] == [
        "gpt-6-luna",
        "gpt-6.1-terra",
    ]

    # Switch provider + models
    updated = client.put(
        "/api/settings/reviewer",
        json={
            "provider": "anthropic",
            "review_model": "claude-sonnet-4-6",
            "fast_model": "claude-haiku-4-5",
        },
        headers=admin_hdr,
    )
    assert updated.status_code == 200
    u_data = updated.json()
    assert u_data["provider"] == "anthropic"
    assert u_data["review_model"] == "claude-sonnet-4-6"
    assert u_data["fast_model"] == "claude-haiku-4-5"
    assert u_data["api_key_configured"] is True

    # Subsequent model-only PUT preserves persisted provider!
    partial = client.put(
        "/api/settings/reviewer",
        json={"fast_model": "claude-sonnet-4-6"},
        headers=admin_hdr,
    )
    assert partial.status_code == 200
    assert partial.json()["provider"] == "anthropic"
    assert partial.json()["fast_model"] == "claude-sonnet-4-6"

    # Switching to unconfigured OpenAI reflects api_key_configured=False
    oai = client.put(
        "/api/settings/reviewer",
        json={"provider": "openai"},
        headers=admin_hdr,
    )
    assert oai.status_code == 200
    assert oai.json()["provider"] == "openai"
    assert oai.json()["api_key_configured"] is False

    # Invalid provider rejected with 422
    assert (
        client.put(
            "/api/settings/reviewer", json={"provider": "unknown-llm"}, headers=admin_hdr
        ).status_code
        == 422
    )

    # DELETE resets provider and models back to deployment defaults
    reset = client.delete("/api/settings/reviewer", headers=admin_hdr)
    assert reset.status_code == 200
    assert reset.json()["provider"] == "gemini"
    assert reset.json()["review_model"] == settings.review_model
    assert reset.json()["fast_model"] == settings.fast_model


def test_github_webhook_offloads_handler_off_event_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "wh-offload-secret"
    settings = _settings(github_webhook_secret=secret)
    client, _ = _make_client(settings)

    seen_threads: list[int] = []
    real_handler = app_mod.handle_github_webhook

    def _spy_handler(*args: Any, **kwargs: Any) -> dict[str, Any]:
        seen_threads.append(threading.get_ident())
        return real_handler(*args, **kwargs)

    monkeypatch.setattr(app_mod, "handle_github_webhook", _spy_handler)

    raw = json.dumps({"zen": "Async all the things"}).encode("utf-8")
    sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    resp = client.post(
        "/webhooks/github",
        content=raw,
        headers={
            "X-Hub-Signature-256": sig,
            "X-GitHub-Event": "ping",
            "Content-Type": "application/json",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
    assert len(seen_threads) == 1
