from __future__ import annotations

import subprocess
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.config import Settings
from roe_bisect.mcp_server import call_server_mcp_tool
from roe_bisect.models import (
    Base,
    BotFinding,
    BotReviewRun,
    PullRequest,
    Repo,
    ReviewJob,
)
from roe_bisect.reviewer import reconciler as reconciler_mod
from roe_bisect.reviewer.reconciler import (
    RECONCILE_TRIGGER_TYPE,
    ReconciliationVerdict,
    extract_referenced_pr_numbers,
    is_verified_fixed,
    sweep_stale_open_findings,
)
from roe_bisect.reviewer.worktree import WorktreeSandbox
from roe_bisect.server.analytics import AnalyticsFilters, list_analytics_findings
from roe_bisect.server.webhooks import (
    _recompute_finding_status,
    handle_github_webhook,
    is_preserved_bisect_disposition,
)
from roe_bisect.worker import claim_next_job, process_review_job, reconcile_prior_threads


def _make_session_factory():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.name", "Test Author")
    _git(repo_dir, "config", "user.email", "test@example.com")
    (repo_dir / "README.md").write_text("# test repo\n", encoding="utf-8")
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "chore: initial commit")
    return _git(repo_dir, "rev-parse", "HEAD")


def _commit_files(repo_dir: Path, files: dict[str, str], message: str) -> str:
    for rel, content in files.items():
        dest = repo_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", message)
    return _git(repo_dir, "rev-parse", "HEAD")


class _LocalGitMirrors:
    """Checks out real read-only WorktreeSandbox instances directly from a temp git repo."""

    def __init__(self, git_repo: Path, worktrees_root: Path):
        self.git_repo = git_repo
        self.worktrees_root = worktrees_root
        self.worktrees_root.mkdir(parents=True, exist_ok=True)
        self._counter = 0

    @contextmanager
    def checkout_worktree(
        self,
        repo_full_name: str,
        *,
        base_sha: str,
        head_sha: str,
        prev_reviewed_sha: str | None = None,
        pr_number: int | None = None,
        local_source_repo: Path | None = None,
    ):
        self._counter += 1
        wt = self.worktrees_root / f"wt-{self._counter}"
        _git(self.git_repo, "worktree", "add", "--detach", "--force", str(wt), head_sha)
        try:
            yield WorktreeSandbox(wt, base_sha=base_sha, head_sha=head_sha)
        finally:
            subprocess.run(
                ["git", "worktree", "remove", "--force", str(wt)],
                cwd=self.git_repo,
                capture_output=True,
                check=False,
            )


class _FakeReconcileGitHub:
    def __init__(
        self,
        *,
        files_by_pr: dict[int, list[dict[str, Any]]] | None = None,
        commits_by_pr: dict[int, list[dict[str, Any]]] | None = None,
        threads_by_pr: dict[int, list[dict[str, Any]]] | None = None,
        branch_head_sha: str = "",
        pr_meta_by_num: dict[int, dict[str, Any]] | None = None,
        fail_resolve_thread: bool = False,
    ) -> None:
        self.token = "ghs_test"
        self.files_by_pr = files_by_pr or {}
        self.commits_by_pr = commits_by_pr or {}
        self.threads_by_pr = threads_by_pr or {}
        self.branch_head_sha = branch_head_sha
        self.pr_meta_by_num = pr_meta_by_num or {}
        self.fail_resolve_thread = fail_resolve_thread
        self.replies: list[tuple[int, int, str]] = []
        self.resolved_threads: list[str] = []

    def close(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args: object) -> None:
        pass

    def list_pull_request_files(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return list(self.files_by_pr.get(number, []))

    def list_pull_request_commits(
        self, owner: str, repo: str, number: int, *, max_pages: int = 5
    ) -> list[dict[str, Any]]:
        return list(self.commits_by_pr.get(number, []))

    def list_pr_review_threads(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return list(self.threads_by_pr.get(number, []))

    def get_branch_head_sha(self, owner: str, repo: str, branch: str) -> str:
        return self.branch_head_sha

    def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        return self.pr_meta_by_num.get(number, {})

    def reply_to_pull_request_review_comment(
        self, owner: str, repo: str, number: int, comment_id: int, body: str
    ) -> dict[str, Any]:
        cid = 88000 + len(self.replies)
        self.replies.append((number, comment_id, body))
        return {"id": cid}

    def resolve_review_thread(self, thread_node_id: str) -> dict[str, Any]:
        if self.fail_resolve_thread:
            raise RuntimeError("403 Resource not accessible by integration")
        self.resolved_threads.append(thread_node_id)
        return {"resolveReviewThread": {"thread": {"id": thread_node_id, "isResolved": True}}}


def _pr_closed_webhook_payload(
    *,
    repo_full_name: str,
    pr_number: int,
    merged: bool,
    base_ref: str = "main",
    head_sha: str = "1" * 40,
    base_sha: str = "0" * 40,
    merge_commit_sha: str | None = None,
    title: str = "Fix bug",
    body: str = "",
) -> dict[str, Any]:
    now_iso = datetime.now(UTC).isoformat()
    owner, name = repo_full_name.split("/", 1)
    return {
        "action": "closed",
        "sender": {"login": "alice", "type": "User"},
        "repository": {
            "id": 101,
            "name": name,
            "full_name": repo_full_name,
            "default_branch": "main",
            "private": True,
            "owner": {"login": owner},
        },
        "pull_request": {
            "id": 5000 + pr_number,
            "node_id": f"PR_{pr_number}",
            "number": pr_number,
            "state": "closed",
            "merged": merged,
            "merged_at": now_iso if merged else None,
            "closed_at": now_iso,
            "created_at": now_iso,
            "updated_at": now_iso,
            "title": title,
            "body": body,
            "user": {"login": "alice", "type": "User"},
            "base": {"ref": base_ref, "sha": base_sha},
            "head": {"ref": f"feat/pr-{pr_number}", "sha": head_sha, "repo": {"full_name": repo_full_name}},
            "merge_commit_sha": merge_commit_sha,
            "html_url": f"https://github.com/{repo_full_name}/pull/{pr_number}",
        },
    }


def test_fail_closed_verdict_and_preserved_disposition_helpers() -> None:
    assert is_preserved_bisect_disposition("fixed_before_merge") is True
    assert is_preserved_bisect_disposition("fixed_in_followup_pr") is True
    assert is_preserved_bisect_disposition("cleared_on_rereview") is True
    assert is_preserved_bisect_disposition("verified_resolved_in_thread") is True
    assert is_preserved_bisect_disposition("retracted_by_bisect: false positive") is True
    assert is_preserved_bisect_disposition("posted") is False
    assert is_preserved_bisect_disposition("unresolved") is False

    assert extract_referenced_pr_numbers(
        ["fix follow-up from #951 and https://github.com/roe-ai/repo/pull/952 (#954)"],
        exclude_pr_number=954,
    ) == {951, 952}
    assert reconciler_mod.normalize_repo_path("../../etc/passwd") == ""
    assert reconciler_mod.normalize_repo_path("./src/api.mjs") == "src/api.mjs"

    # Fail-closed acceptance rules
    assert is_verified_fixed(
        ReconciliationVerdict(
            verdict="fixed",
            confidence="high",
            evidence="src/api.mjs:1844 restricts sort to ['risk', 'recent'].",
        )
    )
    assert not is_verified_fixed(
        ReconciliationVerdict(
            verdict="fixed",
            confidence="medium",
            evidence="src/api.mjs:1844 looks fixed.",
        )
    )
    assert not is_verified_fixed(
        ReconciliationVerdict(verdict="fixed", confidence="high", evidence="too short")
    )
    assert not is_verified_fixed(
        ReconciliationVerdict(
            verdict="fixed",
            confidence="high",
            evidence="src/api.mjs:1844 restricts sort to ['risk', 'recent'].",
            injection_detected=True,
        )
    )
    assert not is_verified_fixed(
        ReconciliationVerdict(
            verdict="still_open",
            confidence="high",
            evidence="Bug is still present at src/api.mjs:1844.",
        )
    )


def test_webhook_queues_reconcile_job_on_merge_and_ignores_unmerged_or_non_default() -> None:
    session_factory = _make_session_factory()
    settings = Settings(github_org="roe-ai", auth_scope="org", backend="agy")
    now = datetime.now(UTC)

    with session_factory() as db:
        repo = Repo(full_name="roe-ai/roe-crawlspace", name="roe-crawlspace", default_branch="main")
        db.add(repo)
        db.flush()
        pr = PullRequest(
            repo_id=repo.id,
            number=948,
            title="feat: sort counterfeit",
            state="OPEN",
            author_login="alice",
            base_ref="main",
            head_sha="a" * 40,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(pr)
        db.flush()
        run = BotReviewRun(
            source="bisect",
            external_id="run-948-1",
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=948,
            pr_author_login="alice",
            head_sha="a" * 40,
            status="completed",
            confidence_score=4,
        )
        db.add(run)
        db.flush()
        db.add(
            BotFinding(
                source="bisect",
                external_id="finding-2900",
                run_id=run.id,
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=948,
                pr_author_login="alice",
                fingerprint="fp-2900",
                path="src/api.mjs",
                start_line=10,
                end_line=20,
                severity="P2",
                title="Echo unsupported counterfeit sort",
                body="Sort echoes counterfeit.",
                status="open",
                status_reason="posted",
                github_comment_id=None,
            )
        )
        db.commit()

    # 1. Closed UNMERGED PR -> ignored, no reconciliation job queued
    with session_factory() as db:
        res_unmerged = handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_closed_webhook_payload(
                repo_full_name="roe-ai/roe-crawlspace",
                pr_number=948,
                merged=False,
                head_sha="b" * 40,
                merge_commit_sha=None,
            ),
        )
        db.commit()
        assert res_unmerged["reconcile_job_id"] is None
        assert db.scalars(select(ReviewJob)).all() == []

    # 2. Merged into NON-DEFAULT branch -> ignored
    with session_factory() as db:
        res_non_default = handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_closed_webhook_payload(
                repo_full_name="roe-ai/roe-crawlspace",
                pr_number=948,
                merged=True,
                base_ref="release/v2",
                head_sha="b" * 40,
                merge_commit_sha="c" * 40,
            ),
        )
        db.commit()
        assert res_non_default["reconcile_job_id"] is None
        assert db.scalars(select(ReviewJob)).all() == []

    # 3. Merged into default_branch -> queues one deduplicated reconcile_merged_pr job
    merge_sha = "d" * 40
    with session_factory() as db:
        res_merged = handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_closed_webhook_payload(
                repo_full_name="roe-ai/roe-crawlspace",
                pr_number=948,
                merged=True,
                base_ref="main",
                head_sha="b" * 40,
                merge_commit_sha=merge_sha,
            ),
        )
        db.commit()
        job_id = res_merged["reconcile_job_id"]
        assert job_id is not None

        # Duplicate webhook for the same merge_commit_sha coalesces cleanly
        res_dup = handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_closed_webhook_payload(
                repo_full_name="roe-ai/roe-crawlspace",
                pr_number=948,
                merged=True,
                base_ref="main",
                head_sha="b" * 40,
                merge_commit_sha=merge_sha,
            ),
        )
        db.commit()
        assert res_dup["reconcile_job_id"] is None
        jobs = db.scalars(select(ReviewJob)).all()
        assert len(jobs) == 1
        assert jobs[0].trigger_type == RECONCILE_TRIGGER_TYPE
        assert jobs[0].head_sha == merge_sha


def test_case_a_summary_only_finding_fixed_before_merge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Summary-only finding (github_comment_id=None) fixed in post-review commit before merge."""
    repo_dir = tmp_path / "repo"
    base_sha = _init_git_repo(repo_dir)
    _git(repo_dir, "checkout", "-b", "feat/pr-948")
    reviewed_sha = _commit_files(
        repo_dir,
        {
            "src/api.mjs": "import { ITEM_SORTS, getStreamLots } from './lib/db.mjs';\n"
            "export function handleStreamItems(q) {\n"
            "  const items = getStreamLots(q.sort);\n"
            "  return { ...q, items };\n"
            "}\n",
            "src/lib/db.mjs": "export const ITEM_SORTS = ['risk', 'recent', 'counterfeit'];\n"
            "export function getStreamLots(sort) {\n"
            "  return sort === 'recent' ? 'recent_sql' : 'risk_sql';\n"
            "}\n",
        },
        "feat(whatnot): sort=counterfeit on item reads",
    )
    fix_sha = _commit_files(
        repo_dir,
        {
            "src/api.mjs": "import { STREAM_ITEM_SORTS, getStreamLots } from './lib/db.mjs';\n"
            "export function handleStreamItems(q) {\n"
            "  const sort = STREAM_ITEM_SORTS.includes(q.sort) ? q.sort : 'risk';\n"
            "  const items = getStreamLots(sort);\n"
            "  return { ...q, sort, items };\n"
            "}\n",
            "src/lib/db.mjs": "export const ITEM_SORTS = ['risk', 'recent', 'counterfeit'];\n"
            "export const STREAM_ITEM_SORTS = ['risk', 'recent'];\n"
            "export function getStreamLots(sort) {\n"
            "  return sort === 'recent' ? 'recent_sql' : 'risk_sql';\n"
            "}\n",
        },
        "fix(whatnot): stream items keep sort=risk|recent",
    )
    _git(repo_dir, "checkout", "main")
    _git(repo_dir, "merge", "--no-ff", "feat/pr-948", "-m", "Merge PR #948")
    merge_sha = _git(repo_dir, "rev-parse", "HEAD")

    session_factory = _make_session_factory()
    settings = Settings(github_org="roe-ai", auth_scope="org", backend="agy")
    now = datetime.now(UTC)

    with session_factory() as db:
        repo = Repo(full_name="roe-ai/roe-crawlspace", name="roe-crawlspace", default_branch="main")
        db.add(repo)
        db.flush()
        pr = PullRequest(
            repo_id=repo.id,
            number=948,
            title="feat(whatnot): sort=counterfeit",
            state="OPEN",
            author_login="Chen-ROE",
            base_ref="main",
            base_sha=base_sha,
            head_sha=reviewed_sha,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(pr)
        db.flush()
        run = BotReviewRun(
            source="bisect",
            external_id="run-948",
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=948,
            pr_author_login="Chen-ROE",
            head_sha=reviewed_sha,
            status="completed",
            confidence_score=4,
        )
        db.add(run)
        db.flush()
        finding = BotFinding(
            source="bisect",
            external_id="finding-2900",
            run_id=run.id,
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=948,
            pr_author_login="Chen-ROE",
            fingerprint="fp-2900",
            path="src/api.mjs",
            start_line=2,
            end_line=5,
            severity="P2",
            title="Stream items echo unsupported counterfeit sort",
            body="Calling `handleStreamItems` forwards `counterfeit` to `getStreamLots` in `lib/db.mjs:2`.",
            verification_note="Verified `src/api.mjs:2-5` and `lib/db.mjs:1-4`.",
            status="open",
            status_reason="posted",
            github_comment_id=None,
            github_thread_id=None,
        )
        db.add(finding)
        db.commit()
        finding_id = finding.id

    captured_prompts: list[str] = []

    def _fake_structured_llm(_settings, *, prompt: str, **_kwargs):
        captured_prompts.append(prompt)
        return ReconciliationVerdict(
            verdict="fixed",
            confidence="high",
            fix_origin="before_merge",
            fixing_commit_sha=fix_sha,
            evidence="src/api.mjs:3 validates sort against STREAM_ITEM_SORTS (`['risk', 'recent']` in src/lib/db.mjs:2).",
            summary="Stream item sort is now restricted to risk|recent before echoing.",
        )

    monkeypatch.setattr(reconciler_mod, "_run_structured_llm", _fake_structured_llm)

    with session_factory() as db:
        wh_res = handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_closed_webhook_payload(
                repo_full_name="roe-ai/roe-crawlspace",
                pr_number=948,
                merged=True,
                base_ref="main",
                base_sha=base_sha,
                head_sha=fix_sha,
                merge_commit_sha=merge_sha,
                title="feat(whatnot): sort=counterfeit",
            ),
        )
        db.commit()
        assert wh_res["reconcile_job_id"] is not None

    with session_factory() as db:
        job = claim_next_job(db)
        assert job is not None
        job_id = job.id
        db.commit()

    fake_gh = _FakeReconcileGitHub(
        files_by_pr={
            948: [{"filename": "src/api.mjs"}, {"filename": "src/lib/db.mjs"}],
        },
        commits_by_pr={
            948: [
                {"sha": reviewed_sha, "commit": {"message": "feat(whatnot): sort=counterfeit"}},
                {"sha": fix_sha, "commit": {"message": "fix(whatnot): stream items keep sort=risk|recent"}},
            ]
        },
        branch_head_sha=merge_sha,
    )
    mirrors = _LocalGitMirrors(repo_dir, tmp_path / "worktrees")
    assert (
        process_review_job(
            session_factory,
            settings,
            job_id,
            gh_factory=lambda: fake_gh,
            mirror_factory=lambda _tok: mirrors,
        )
        == "completed"
    )

    # Prompt included both primary file, sibling referenced file (lib/db.mjs), and pre-merge diff
    assert len(captured_prompts) == 1
    assert "STREAM_ITEM_SORTS" in captured_prompts[0]
    assert "src/lib/db.mjs" in captured_prompts[0]
    assert "Before-merge commits in PR #948" in captured_prompts[0]

    with session_factory() as db:
        f = db.get(BotFinding, finding_id)
        assert f is not None
        assert f.status == "addressed"
        assert f.status_reason == "fixed_before_merge"
        assert f.resolved_by_pr_number == 948
        assert f.resolved_by_commit_sha == fix_sha
        assert f.resolution_note and "Fixed before merge" in f.resolution_note
        assert f.last_reconciled_sha == merge_sha

        # Preserved disposition guard prevents syncs from flipping it back to open
        _recompute_finding_status(db, f)
        assert f.status == "addressed"
        assert f.status_reason == "fixed_before_merge"

        # Surface in analytics API and MCP list_findings
        flt = AnalyticsFilters(
            start_time=datetime(2025, 1, 1, tzinfo=UTC),
            end_time=datetime(2028, 1, 1, tzinfo=UTC),
        )
        api_res = list_analytics_findings(db, flt)
        assert api_res["total"] == 1
        item = api_res["items"][0]
        assert item["status"] == "addressed"
        assert item["status_reason"] == "fixed_before_merge"
        assert item["resolved_by_pr_number"] == 948
        assert item["resolved_by_commit_sha"] == fix_sha
        assert item["resolved_by_commit_url"] == f"https://github.com/roe-ai/roe-crawlspace/commit/{fix_sha}"
        assert item["resolution_note"]

        mcp_res = call_server_mcp_tool(
            db,
            settings,
            user={"login": "alice", "role": "admin"},
            name="list_findings",
            args={"repo": ["roe-ai/roe-crawlspace"], "status": ["addressed"], "days": 30},
        )
        assert mcp_res["total"] == 1
        assert mcp_res["items"][0]["status_reason"] == "fixed_before_merge"
        assert mcp_res["items"][0]["resolved_by_commit_sha"] == fix_sha


def test_case_b_followup_pr_clears_earlier_finding_resolves_thread_and_preserves_disposition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Earlier merged PR finding cleared as fixed_in_followup_pr + thread reply/resolve + webhook safety."""
    repo_dir = tmp_path / "repo"
    base_sha = _init_git_repo(repo_dir)
    pr951_sha = _commit_files(
        repo_dir,
        {
            "src/stream-evidence-store.mjs": "export function saveEvidence(row) {\n"
            "  return db.insert(row); // missing null guard\n"
            "}\n"
        },
        "feat: add stream evidence store (#951)",
    )
    pr954_sha = _commit_files(
        repo_dir,
        {
            "src/stream-evidence-store.mjs": "export function saveEvidence(row) {\n"
            "  if (!row || !row.streamId) return null;\n"
            "  return db.insert(row);\n"
            "}\n"
        },
        "fix: guard null streamId in stream evidence store (#954)",
    )

    session_factory = _make_session_factory()
    settings = Settings(github_org="roe-ai", auth_scope="org", backend="agy")
    now = datetime.now(UTC)

    with session_factory() as db:
        repo = Repo(full_name="roe-ai/roe-crawlspace", name="roe-crawlspace", default_branch="main")
        db.add(repo)
        db.flush()
        pr951 = PullRequest(
            repo_id=repo.id,
            number=951,
            title="feat: add stream evidence store",
            state="MERGED",
            author_login="alice",
            base_ref="main",
            base_sha=base_sha,
            head_sha=pr951_sha,
            merge_commit_sha=pr951_sha,
            merged_at=now,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(pr951)
        db.flush()
        run951 = BotReviewRun(
            source="bisect",
            external_id="run-951",
            repo_id=repo.id,
            pull_request_id=pr951.id,
            pr_number=951,
            pr_author_login="alice",
            head_sha=pr951_sha,
            status="completed",
            confidence_score=3,
        )
        db.add(run951)
        db.flush()
        finding = BotFinding(
            source="bisect",
            external_id="finding-3015",
            run_id=run951.id,
            repo_id=repo.id,
            pull_request_id=pr951.id,
            pr_number=951,
            pr_author_login="alice",
            fingerprint="fp-3015",
            path="src/stream-evidence-store.mjs",
            start_line=1,
            end_line=3,
            severity="P1",
            title="Missing null guard on streamId",
            body="`saveEvidence` crashes when `row` or `row.streamId` is null.",
            status="open",
            status_reason="posted",
            thread_resolved=False,
            github_comment_id=77001,
            github_thread_id="PRRT_thread_3015",
        )
        db.add(finding)
        db.commit()
        finding_id = finding.id

    def _fake_structured_llm(_settings, **_kwargs):
        return ReconciliationVerdict(
            verdict="fixed",
            confidence="high",
            fix_origin="followup_pr",
            fixing_commit_sha=pr954_sha,
            evidence="src/stream-evidence-store.mjs:2 now guards `if (!row || !row.streamId) return null;`.",
            summary="Follow-up PR #954 added a null/streamId guard in saveEvidence.",
        )

    monkeypatch.setattr(reconciler_mod, "_run_structured_llm", _fake_structured_llm)

    # Merge follow-up PR #954 -> queues reconciliation job
    with session_factory() as db:
        wh_res = handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_closed_webhook_payload(
                repo_full_name="roe-ai/roe-crawlspace",
                pr_number=954,
                merged=True,
                base_ref="main",
                base_sha=pr951_sha,
                head_sha=pr954_sha,
                merge_commit_sha=pr954_sha,
                title="fix: guard null streamId in stream evidence store",
            ),
        )
        db.commit()
        assert wh_res["reconcile_job_id"] is not None

    with session_factory() as db:
        job = claim_next_job(db)
        assert job is not None
        job_id = job.id
        db.commit()

    fake_gh = _FakeReconcileGitHub(
        files_by_pr={954: [{"filename": "src/stream-evidence-store.mjs"}]},
        commits_by_pr={
            954: [{"sha": pr954_sha, "commit": {"message": "fix: guard null streamId (#954)"}}]
        },
        branch_head_sha=pr954_sha,
    )
    mirrors = _LocalGitMirrors(repo_dir, tmp_path / "worktrees")
    assert (
        process_review_job(
            session_factory,
            settings,
            job_id,
            gh_factory=lambda: fake_gh,
            mirror_factory=lambda _tok: mirrors,
        )
        == "completed"
    )

    with session_factory() as db:
        f = db.get(BotFinding, finding_id)
        assert f is not None
        assert f.status == "addressed"
        assert f.status_reason == "fixed_in_followup_pr"
        assert f.resolved_by_pr_number == 954
        assert f.resolved_by_commit_sha == pr954_sha
        assert f.thread_resolved is True
        assert f.resolution_note and "#954" in f.resolution_note

    # GitHub reply + thread resolution invoked cleanly
    assert len(fake_gh.replies) == 1
    assert fake_gh.replies[0][0] == 951
    assert fake_gh.replies[0][1] == 77001
    assert "#954" in fake_gh.replies[0][2]
    assert fake_gh.resolved_threads == ["PRRT_thread_3015"]

    # Subsequent thread webhooks (both resolved and unresolved) MUST NOT clobber fixed_in_followup_pr
    with session_factory() as db:
        handle_github_webhook(
            db,
            settings,
            "pull_request_review_thread",
            {
                "action": "resolved",
                "repository": {"full_name": "roe-ai/roe-crawlspace", "owner": {"login": "roe-ai"}},
                "thread": {"node_id": "PRRT_thread_3015", "comments": [{"id": 77001}]},
            },
        )
        f = db.get(BotFinding, finding_id)
        assert f is not None
        assert f.status == "addressed"
        assert f.status_reason == "fixed_in_followup_pr"

        handle_github_webhook(
            db,
            settings,
            "pull_request_review_thread",
            {
                "action": "unresolved",
                "repository": {"full_name": "roe-ai/roe-crawlspace", "owner": {"login": "roe-ai"}},
                "thread": {"node_id": "PRRT_thread_3015", "comments": [{"id": 77001}]},
            },
        )
        f = db.get(BotFinding, finding_id)
        assert f is not None
        assert f.status == "addressed"
        assert f.status_reason == "fixed_in_followup_pr"

        # Periodic reconcile_prior_threads must also preserve fixed_in_followup_pr
        repo_row = db.scalar(select(Repo).where(Repo.full_name == "roe-ai/roe-crawlspace"))
        assert repo_row is not None
        sync_gh = _FakeReconcileGitHub(
            threads_by_pr={
                951: [
                    {
                        "id": "PRRT_thread_3015",
                        "isResolved": False,
                        "isOutdated": False,
                        "comments": {"nodes": [{"databaseId": 77001, "body": "original"}]},
                    }
                ]
            }
        )
        reconcile_prior_threads(db, sync_gh, repo_row, 951, pr_merged=True)
        f = db.get(BotFinding, finding_id)
        assert f is not None
        assert f.status == "addressed"
        assert f.status_reason == "fixed_in_followup_pr"


def test_negative_followup_touching_same_file_without_fixing_leaves_finding_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Follow-up PR touching the same file without fixing the bug must keep finding open."""
    repo_dir = tmp_path / "repo"
    base_sha = _init_git_repo(repo_dir)
    pr952_sha = _commit_files(
        repo_dir,
        {
            "src/lot-analysis-worker.mjs": "export function processLot(lot) {\n"
            "  return lot.price / lot.count; // division by zero when count === 0\n"
            "}\n"
            "export function logMetric() { return 'v1'; }\n"
        },
        "feat: add lot analysis worker (#952)",
    )
    pr960_sha = _commit_files(
        repo_dir,
        {
            "src/lot-analysis-worker.mjs": "export function processLot(lot) {\n"
            "  return lot.price / lot.count; // division by zero when count === 0\n"
            "}\n"
            "export function logMetric() { return 'v2'; }\n"
        },
        "chore: tweak logMetric label (#960)",
    )

    session_factory = _make_session_factory()
    settings = Settings(github_org="roe-ai", auth_scope="org", backend="agy")
    now = datetime.now(UTC)

    with session_factory() as db:
        repo = Repo(full_name="roe-ai/roe-crawlspace", name="roe-crawlspace", default_branch="main")
        db.add(repo)
        db.flush()
        pr952 = PullRequest(
            repo_id=repo.id,
            number=952,
            title="feat: lot analysis worker",
            state="MERGED",
            author_login="alice",
            base_ref="main",
            base_sha=base_sha,
            head_sha=pr952_sha,
            merge_commit_sha=pr952_sha,
            merged_at=now,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(pr952)
        db.flush()
        run952 = BotReviewRun(
            source="bisect",
            external_id="run-952",
            repo_id=repo.id,
            pull_request_id=pr952.id,
            pr_number=952,
            pr_author_login="alice",
            head_sha=pr952_sha,
            status="completed",
            confidence_score=3,
        )
        db.add(run952)
        db.flush()
        finding = BotFinding(
            source="bisect",
            external_id="finding-3014",
            run_id=run952.id,
            repo_id=repo.id,
            pull_request_id=pr952.id,
            pr_number=952,
            pr_author_login="alice",
            fingerprint="fp-3014",
            path="src/lot-analysis-worker.mjs",
            start_line=1,
            end_line=3,
            severity="P1",
            title="Division by zero when lot.count is 0",
            body="`processLot` divides by `lot.count` without checking for zero.",
            status="open",
            status_reason="posted",
            github_comment_id=77002,
            github_thread_id="PRRT_thread_3014",
        )
        db.add(finding)
        db.commit()
        finding_id = finding.id

    def _fake_still_open(_settings, **_kwargs):
        return ReconciliationVerdict(
            verdict="still_open",
            confidence="high",
            evidence="src/lot-analysis-worker.mjs:2 still computes `lot.price / lot.count` without a zero guard; PR #960 only changed logMetric.",
            summary="The division-by-zero bug in processLot is still present on main.",
        )

    monkeypatch.setattr(reconciler_mod, "_run_structured_llm", _fake_still_open)

    with session_factory() as db:
        wh_res = handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_closed_webhook_payload(
                repo_full_name="roe-ai/roe-crawlspace",
                pr_number=960,
                merged=True,
                base_ref="main",
                base_sha=pr952_sha,
                head_sha=pr960_sha,
                merge_commit_sha=pr960_sha,
                title="chore: tweak logMetric label",
            ),
        )
        db.commit()
        assert wh_res["reconcile_job_id"] is not None

    with session_factory() as db:
        job = claim_next_job(db)
        assert job is not None
        job_id = job.id
        db.commit()

    fake_gh = _FakeReconcileGitHub(
        files_by_pr={960: [{"filename": "src/lot-analysis-worker.mjs"}]},
        commits_by_pr={960: [{"sha": pr960_sha, "commit": {"message": "chore: tweak logMetric"}}]},
        branch_head_sha=pr960_sha,
    )
    mirrors = _LocalGitMirrors(repo_dir, tmp_path / "worktrees")
    assert (
        process_review_job(
            session_factory,
            settings,
            job_id,
            gh_factory=lambda: fake_gh,
            mirror_factory=lambda _tok: mirrors,
        )
        == "completed"
    )

    with session_factory() as db:
        f = db.get(BotFinding, finding_id)
        assert f is not None
        assert f.status == "open"
        assert f.status_reason == "posted"
        assert f.resolved_by_pr_number is None
        assert f.last_reconciled_sha == pr960_sha
        assert f.thread_resolved is False
    assert fake_gh.replies == []
    assert fake_gh.resolved_threads == []


def test_case_b_thread_resolve_failure_is_non_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """GitHub permission/API error while resolving thread must not undo DB addressed status."""
    repo_dir = tmp_path / "repo"
    base_sha = _init_git_repo(repo_dir)
    pr1_sha = _commit_files(repo_dir, {"src/db.mjs": "export const x = 1;\n"}, "pr1")
    pr2_sha = _commit_files(repo_dir, {"src/db.mjs": "export const x = 2;\n"}, "fix (#955)")

    session_factory = _make_session_factory()
    settings = Settings(github_org="roe-ai", auth_scope="org", backend="agy")
    now = datetime.now(UTC)

    with session_factory() as db:
        repo = Repo(full_name="roe-ai/roe-crawlspace", name="roe-crawlspace", default_branch="main")
        db.add(repo)
        db.flush()
        pr1 = PullRequest(
            repo_id=repo.id,
            number=952,
            title="pr 952",
            state="MERGED",
            author_login="alice",
            base_ref="main",
            base_sha=base_sha,
            head_sha=pr1_sha,
            merge_commit_sha=pr1_sha,
            merged_at=now,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(pr1)
        db.flush()
        run1 = BotReviewRun(
            source="bisect",
            external_id="run-952-err",
            repo_id=repo.id,
            pull_request_id=pr1.id,
            pr_number=952,
            pr_author_login="alice",
            head_sha=pr1_sha,
            status="completed",
        )
        db.add(run1)
        db.flush()
        finding = BotFinding(
            source="bisect",
            external_id="finding-3013",
            run_id=run1.id,
            repo_id=repo.id,
            pull_request_id=pr1.id,
            pr_number=952,
            pr_author_login="alice",
            fingerprint="fp-3013",
            path="src/db.mjs",
            start_line=1,
            end_line=1,
            severity="P1",
            title="Wrong default constant",
            body="x must be 2.",
            status="open",
            status_reason="posted",
            github_comment_id=77003,
            github_thread_id="PRRT_thread_3013",
        )
        db.add(finding)
        db.commit()
        finding_id = finding.id

    monkeypatch.setattr(
        reconciler_mod,
        "_run_structured_llm",
        lambda *_a, **_kw: ReconciliationVerdict(
            verdict="fixed",
            confidence="high",
            fix_origin="followup_pr",
            evidence="src/db.mjs:1 now sets `export const x = 2;`.",
            summary="Constant updated to 2 in PR #955.",
        ),
    )

    with session_factory() as db:
        handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_closed_webhook_payload(
                repo_full_name="roe-ai/roe-crawlspace",
                pr_number=955,
                merged=True,
                base_ref="main",
                base_sha=pr1_sha,
                head_sha=pr2_sha,
                merge_commit_sha=pr2_sha,
                title="fix: set x=2",
            ),
        )
        db.commit()
        job = claim_next_job(db)
        assert job is not None
        job_id = job.id
        db.commit()

    fake_gh = _FakeReconcileGitHub(
        files_by_pr={955: [{"filename": "src/db.mjs"}]},
        branch_head_sha=pr2_sha,
        fail_resolve_thread=True,
    )
    mirrors = _LocalGitMirrors(repo_dir, tmp_path / "worktrees")
    assert (
        process_review_job(
            session_factory,
            settings,
            job_id,
            gh_factory=lambda: fake_gh,
            mirror_factory=lambda _tok: mirrors,
        )
        == "completed"
    )
    with session_factory() as db:
        f = db.get(BotFinding, finding_id)
        assert f is not None
        assert f.status == "addressed"
        assert f.status_reason == "fixed_in_followup_pr"
        assert f.resolved_by_pr_number == 955
        assert f.thread_resolved is False


def test_historical_sweep_attributes_fixed_before_merge_despite_later_commits_and_caches_cursor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Historical sweep clears PR #948 as fixed_before_merge even after later commits touch api.mjs."""
    repo_dir = tmp_path / "repo"
    base_sha = _init_git_repo(repo_dir)
    _git(repo_dir, "checkout", "-b", "feat/pr-948")
    reviewed_sha = _commit_files(
        repo_dir,
        {"src/api.mjs": "export const SORTS = ['risk', 'recent', 'counterfeit'];\nexport const v = 1;\n"},
        "feat: sort=counterfeit",
    )
    fix_sha = _commit_files(
        repo_dir,
        {"src/api.mjs": "export const SORTS = ['risk', 'recent'];\nexport const v = 1;\n"},
        "fix: stream items keep sort=risk|recent",
    )
    _git(repo_dir, "checkout", "main")
    _git(repo_dir, "merge", "--no-ff", "feat/pr-948", "-m", "feat: sort=counterfeit (#948)")
    merge948_sha = _git(repo_dir, "rev-parse", "HEAD")
    # Later unrelated commit touches src/api.mjs on main (mirroring PR #966 in roe-crawlspace)
    later_sha = _commit_files(
        repo_dir,
        {"src/api.mjs": "export const SORTS = ['risk', 'recent'];\nexport const v = 2;\n"},
        "perf(tests): unrelated pool teardown tweak (#966)",
    )
    # Also add an untouched file with an open finding on an already-reviewed merged PR (should skip)
    pr900_sha = _commit_files(repo_dir, {"src/untouched.mjs": "export const y = 0;\n"}, "pr 900 (#900)")

    session_factory = _make_session_factory()
    settings = Settings(github_org="roe-ai", auth_scope="org", backend="agy")
    now = datetime.now(UTC)

    with session_factory() as db:
        repo = Repo(full_name="roe-ai/roe-crawlspace", name="roe-crawlspace", default_branch="main")
        db.add(repo)
        db.flush()
        pr948 = PullRequest(
            repo_id=repo.id,
            number=948,
            title="feat: sort=counterfeit",
            state="MERGED",
            author_login="Chen-ROE",
            base_ref="main",
            base_sha=base_sha,
            head_sha=fix_sha,
            merge_commit_sha=merge948_sha,
            merged_at=now,
            created_at_github=now,
            updated_at_github=now,
        )
        pr900 = PullRequest(
            repo_id=repo.id,
            number=900,
            title="untouched PR",
            state="MERGED",
            author_login="alice",
            base_ref="main",
            base_sha=later_sha,
            head_sha=pr900_sha,
            merge_commit_sha=pr900_sha,
            merged_at=now,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add_all([pr948, pr900])
        db.flush()
        run948 = BotReviewRun(
            source="bisect",
            external_id="run-948-sweep",
            repo_id=repo.id,
            pull_request_id=pr948.id,
            pr_number=948,
            pr_author_login="Chen-ROE",
            head_sha=reviewed_sha,
            status="completed",
        )
        run900 = BotReviewRun(
            source="bisect",
            external_id="run-900-sweep",
            repo_id=repo.id,
            pull_request_id=pr900.id,
            pr_number=900,
            pr_author_login="alice",
            head_sha=pr900_sha,
            status="completed",
        )
        db.add_all([run948, run900])
        db.flush()
        f2900 = BotFinding(
            source="bisect",
            external_id="f-2900-sweep",
            run_id=run948.id,
            repo_id=repo.id,
            pull_request_id=pr948.id,
            pr_number=948,
            pr_author_login="Chen-ROE",
            fingerprint="fp-2900-sweep",
            path="src/api.mjs",
            start_line=1,
            end_line=2,
            severity="P2",
            title="Stream items echo unsupported counterfeit sort",
            body="SORTS includes counterfeit.",
            status="open",
            status_reason="posted",
            github_comment_id=None,
        )
        f900 = BotFinding(
            source="bisect",
            external_id="f-900-sweep",
            run_id=run900.id,
            repo_id=repo.id,
            pull_request_id=pr900.id,
            pr_number=900,
            pr_author_login="alice",
            fingerprint="fp-900-sweep",
            path="src/untouched.mjs",
            start_line=1,
            end_line=1,
            severity="P2",
            title="Unfixed issue on untouched file",
            body="y is 0.",
            status="open",
            status_reason="posted",
        )
        db.add_all([f2900, f900])
        db.commit()
        f2900_id, f900_id = f2900.id, f900.id

    llm_calls = 0

    def _fake_sweep_llm(_settings, **_kwargs):
        nonlocal llm_calls
        llm_calls += 1
        return ReconciliationVerdict(
            verdict="fixed",
            confidence="high",
            fix_origin="before_merge",
            fixing_commit_sha=fix_sha,
            evidence="src/api.mjs:1 now defines SORTS = ['risk', 'recent'] without counterfeit.",
            summary="Removed counterfeit sort before merge in PR #948.",
        )

    monkeypatch.setattr(reconciler_mod, "_run_structured_llm", _fake_sweep_llm)
    fake_gh = _FakeReconcileGitHub(branch_head_sha=pr900_sha)
    mirrors = _LocalGitMirrors(repo_dir, tmp_path / "worktrees")

    # 1. Dry run verifies without mutating DB
    dry_report = sweep_stale_open_findings(
        session_factory,
        settings,
        fake_gh,
        mirrors=mirrors,
        only_repos=["roe-ai/roe-crawlspace"],
        dry_run=True,
    )
    assert dry_report["checked"] == 1
    assert dry_report["addressed_before_merge"] == 1
    assert dry_report["skipped"] == 1
    assert llm_calls == 1
    with session_factory() as db:
        assert db.get(BotFinding, f2900_id).status == "open"  # type: ignore[union-attr]

    # 2. Live sweep marks #2900 fixed_before_merge (not misattributed to #966) and skips untouched PR #900
    live_report = sweep_stale_open_findings(
        session_factory,
        settings,
        fake_gh,
        mirrors=mirrors,
        only_repos=["roe-ai/roe-crawlspace"],
        dry_run=False,
    )
    assert live_report["checked"] == 1
    assert live_report["addressed_before_merge"] == 1
    assert live_report["addressed_followup"] == 0
    assert live_report["skipped"] == 1
    assert llm_calls == 2

    with session_factory() as db:
        row2900 = db.get(BotFinding, f2900_id)
        row900 = db.get(BotFinding, f900_id)
        assert row2900 is not None
        assert row2900.status == "addressed"
        assert row2900.status_reason == "fixed_before_merge"
        assert row2900.resolved_by_pr_number == 948
        assert row2900.resolved_by_commit_sha == fix_sha
        assert row900 is not None
        assert row900.status == "open"
        assert row900.last_reconciled_sha == pr900_sha

    # 3. Re-running sweep at same HEAD skips already-reconciled finding at zero LLM cost
    repeat_report = sweep_stale_open_findings(
        session_factory,
        settings,
        fake_gh,
        mirrors=mirrors,
        only_repos=["roe-ai/roe-crawlspace"],
        dry_run=False,
    )
    assert repeat_report["checked"] == 0
    assert repeat_report["skipped"] == 1
    assert llm_calls == 2


def test_case_b_pr_reference_matching_unrelated_skip_and_candidate_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR reference matches across files, unrelated files are skipped, and max_per_merge caps work."""
    repo_dir = tmp_path / "repo"
    base_sha = _init_git_repo(repo_dir)
    pr1_sha = _commit_files(
        repo_dir,
        {
            "src/a.py": "def a(): return 1\n",
            "src/b.py": "def b(): return 1\n",
            "src/c.py": "def c(): return 1\n",
        },
        "pr1",
    )
    pr2_sha = _commit_files(
        repo_dir,
        {"src/helper.py": "def helper(): return 2\n", "src/b.py": "def b(): return 2\n"},
        "fix: address issue from #101 via helper",
    )

    session_factory = _make_session_factory()
    settings = Settings(
        github_org="roe-ai",
        auth_scope="org",
        backend="agy",
        finding_reconcile_max_per_merge=1,
    )
    now = datetime.now(UTC)

    with session_factory() as db:
        repo = Repo(full_name="roe-ai/roe-crawlspace", name="roe-crawlspace", default_branch="main")
        db.add(repo)
        db.flush()
        pr101 = PullRequest(
            repo_id=repo.id,
            number=101,
            title="pr 101",
            state="MERGED",
            author_login="alice",
            base_ref="main",
            base_sha=base_sha,
            head_sha=pr1_sha,
            merge_commit_sha=pr1_sha,
            merged_at=now,
            created_at_github=now,
            updated_at_github=now,
        )
        pr102 = PullRequest(
            repo_id=repo.id,
            number=102,
            title="pr 102",
            state="MERGED",
            author_login="alice",
            base_ref="main",
            base_sha=base_sha,
            head_sha=pr1_sha,
            merge_commit_sha=pr1_sha,
            merged_at=now,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add_all([pr101, pr102])
        db.flush()
        run101 = BotReviewRun(
            source="bisect",
            external_id="run-101",
            repo_id=repo.id,
            pull_request_id=pr101.id,
            pr_number=101,
            pr_author_login="alice",
            head_sha=pr1_sha,
            status="completed",
        )
        run102 = BotReviewRun(
            source="bisect",
            external_id="run-102",
            repo_id=repo.id,
            pull_request_id=pr102.id,
            pr_number=102,
            pr_author_login="alice",
            head_sha=pr1_sha,
            status="completed",
        )
        db.add_all([run101, run102])
        db.flush()
        # Finding on src/a.py on PR #101 (NOT in PR #200 changed files, but PR #101 IS referenced!)
        f_ref = BotFinding(
            source="bisect",
            external_id="f-ref",
            run_id=run101.id,
            repo_id=repo.id,
            pull_request_id=pr101.id,
            pr_number=101,
            pr_author_login="alice",
            fingerprint="fp-ref",
            path="src/a.py",
            start_line=1,
            end_line=1,
            severity="P2",
            title="Ref matched finding",
            body="Fixed via helper.",
            status="open",
            status_reason="posted",
        )
        # Finding on src/b.py on PR #102 (path matched, should be capped because max_per_merge=1 & ref has priority)
        f_path = BotFinding(
            source="bisect",
            external_id="f-path",
            run_id=run102.id,
            repo_id=repo.id,
            pull_request_id=pr102.id,
            pr_number=102,
            pr_author_login="alice",
            fingerprint="fp-path",
            path="src/b.py",
            start_line=1,
            end_line=1,
            severity="P1",
            title="Path matched finding",
            body="Touched by PR #200.",
            status="open",
            status_reason="posted",
        )
        # Finding on src/c.py on PR #102 (unrelated file AND unreferenced PR -> never checked)
        f_unrelated = BotFinding(
            source="bisect",
            external_id="f-unrelated",
            run_id=run102.id,
            repo_id=repo.id,
            pull_request_id=pr102.id,
            pr_number=102,
            pr_author_login="alice",
            fingerprint="fp-unrelated",
            path="src/c.py",
            start_line=1,
            end_line=1,
            severity="P0",
            title="Unrelated finding",
            body="Untouched.",
            status="open",
            status_reason="posted",
        )
        db.add_all([f_ref, f_path, f_unrelated])
        db.commit()
        f_ref_id, f_path_id, f_unrelated_id = f_ref.id, f_path.id, f_unrelated.id

    checked_prompts: list[str] = []

    def _fake_llm(_settings, *, prompt: str, **_kwargs):
        checked_prompts.append(prompt)
        return ReconciliationVerdict(
            verdict="fixed",
            confidence="high",
            fix_origin="followup_pr",
            evidence="src/helper.py:1 resolves the defect referenced for PR #101.",
            summary="Fixed via helper in PR #200.",
        )

    monkeypatch.setattr(reconciler_mod, "_run_structured_llm", _fake_llm)

    with session_factory() as db:
        handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_closed_webhook_payload(
                repo_full_name="roe-ai/roe-crawlspace",
                pr_number=200,
                merged=True,
                base_ref="main",
                base_sha=pr1_sha,
                head_sha=pr2_sha,
                merge_commit_sha=pr2_sha,
                title="fix: follow-up for #101",
                body="Resolves #101 via helper.",
            ),
        )
        db.commit()
        job = claim_next_job(db)
        assert job is not None
        job_id = job.id
        db.commit()

    fake_gh = _FakeReconcileGitHub(
        files_by_pr={200: [{"filename": "src/helper.py"}, {"filename": "src/b.py"}]},
        branch_head_sha=pr2_sha,
    )
    mirrors = _LocalGitMirrors(repo_dir, tmp_path / "worktrees")
    assert (
        process_review_job(
            session_factory,
            settings,
            job_id,
            gh_factory=lambda: fake_gh,
            mirror_factory=lambda _tok: mirrors,
        )
        == "completed"
    )
    assert len(checked_prompts) == 1
    assert "Ref matched finding" in checked_prompts[0]
    with session_factory() as db:
        assert db.get(BotFinding, f_ref_id).status == "addressed"  # type: ignore[union-attr]
        assert db.get(BotFinding, f_ref_id).status_reason == "fixed_in_followup_pr"  # type: ignore[union-attr]
        assert db.get(BotFinding, f_path_id).status == "open"  # type: ignore[union-attr]
        assert db.get(BotFinding, f_unrelated_id).status == "open"  # type: ignore[union-attr]


def test_squash_merge_with_multiple_commits_does_not_sweep_unrelated_prs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Multi-commit squash merge must diff parent1..merge_sha, never sweeping stale base_sha..merge_sha."""
    repo_dir = tmp_path / "repo"
    base_sha = _init_git_repo(repo_dir)
    # Earlier merged PR #499 introduces src/other.py
    pr499_sha = _commit_files(
        repo_dir, {"src/other.py": "def other(): return 0\n"}, "feat: add other (#499)"
    )
    # Unrelated concurrent PR #500 merges into main touching src/other.py while PR #501 is open
    pr500_sha = _commit_files(
        repo_dir, {"src/other.py": "def other(): return 1\n"}, "fix: update other (#500)"
    )
    # PR #501 (had 2 branch commits) is squash-merged onto main touching ONLY src/feature.py
    pr501_squash_sha = _commit_files(
        repo_dir,
        {"src/feature.py": "def feature(): return 'ok'\n"},
        "feat: add feature (#501)",
    )

    session_factory = _make_session_factory()
    settings = Settings(github_org="roe-ai", auth_scope="org", backend="agy")
    now = datetime.now(UTC)

    with session_factory() as db:
        repo = Repo(full_name="roe-ai/roe-crawlspace", name="roe-crawlspace", default_branch="main")
        db.add(repo)
        db.flush()
        pr499 = PullRequest(
            repo_id=repo.id,
            number=499,
            title="add other",
            state="MERGED",
            author_login="alice",
            base_ref="main",
            base_sha=base_sha,
            head_sha=pr499_sha,
            merge_commit_sha=pr499_sha,
            merged_at=now,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(pr499)
        db.flush()
        run499 = BotReviewRun(
            source="bisect",
            external_id="run-499",
            repo_id=repo.id,
            pull_request_id=pr499.id,
            pr_number=499,
            pr_author_login="alice",
            head_sha=pr499_sha,
            status="completed",
        )
        db.add(run499)
        db.flush()
        f499 = BotFinding(
            source="bisect",
            external_id="f-499",
            run_id=run499.id,
            repo_id=repo.id,
            pull_request_id=pr499.id,
            pr_number=499,
            pr_author_login="alice",
            fingerprint="fp-499",
            path="src/other.py",
            start_line=1,
            end_line=1,
            severity="P1",
            title="Other bug",
            body="other() returns 0.",
            status="open",
            status_reason="posted",
        )
        db.add(f499)
        db.commit()
        f499_id = f499.id

    llm_calls = 0

    def _unexpected_llm(*_a, **_kw):
        nonlocal llm_calls
        llm_calls += 1
        return ReconciliationVerdict(
            verdict="fixed",
            confidence="high",
            evidence="src/other.py:1 updated to return 1.",
            summary="Should not be called for unrelated PR #501.",
        )

    monkeypatch.setattr(reconciler_mod, "_run_structured_llm", _unexpected_llm)

    payload = _pr_closed_webhook_payload(
        repo_full_name="roe-ai/roe-crawlspace",
        pr_number=501,
        merged=True,
        base_ref="main",
        base_sha=pr499_sha,  # Stale base_sha before PR #500!
        head_sha="e" * 40,
        merge_commit_sha=pr501_squash_sha,
        title="feat: add feature",
    )
    payload["pull_request"]["commits"] = 2  # Multi-commit PR squash-merged as 1 commit

    with session_factory() as db:
        wh = handle_github_webhook(db, settings, "pull_request", payload)
        db.commit()
        assert wh["reconcile_job_id"] is not None
        job = claim_next_job(db)
        assert job is not None
        job_id = job.id
        db.commit()

    # Even if GitHub pr_files were empty, diff_base must pick parent1 (pr500_sha), NOT stale pr499_sha
    fake_gh = _FakeReconcileGitHub(
        files_by_pr={501: []},
        commits_by_pr={501: []},
        branch_head_sha=pr501_squash_sha,
    )
    mirrors = _LocalGitMirrors(repo_dir, tmp_path / "worktrees")
    assert (
        process_review_job(
            session_factory,
            settings,
            job_id,
            gh_factory=lambda: fake_gh,
            mirror_factory=lambda _tok: mirrors,
        )
        == "completed"
    )
    assert llm_calls == 0
    with session_factory() as db:
        f = db.get(BotFinding, f499_id)
        assert f is not None
        assert f.status == "open"
    assert pr500_sha != pr499_sha


def test_non_default_branch_merged_finding_is_ignored_on_default_branch_merge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Open findings from PRs merged into non-default branches must not be queued or resolved."""
    repo_dir = tmp_path / "repo"
    base_sha = _init_git_repo(repo_dir)
    main_pr_sha = _commit_files(
        repo_dir, {"src/shared.py": "def shared(): return 'main'\n"}, "feat: update shared (#701)"
    )

    session_factory = _make_session_factory()
    settings = Settings(github_org="roe-ai", auth_scope="org", backend="agy")
    now = datetime.now(UTC)

    with session_factory() as db:
        repo = Repo(full_name="roe-ai/roe-crawlspace", name="roe-crawlspace", default_branch="main")
        db.add(repo)
        db.flush()
        pr700 = PullRequest(
            repo_id=repo.id,
            number=700,
            title="release branch PR",
            state="MERGED",
            author_login="alice",
            base_ref="release/v2",  # Non-default branch!
            base_sha=base_sha,
            head_sha="a" * 40,
            merge_commit_sha="b" * 40,
            merged_at=now,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(pr700)
        db.flush()
        run700 = BotReviewRun(
            source="bisect",
            external_id="run-700",
            repo_id=repo.id,
            pull_request_id=pr700.id,
            pr_number=700,
            pr_author_login="alice",
            head_sha="a" * 40,
            status="completed",
        )
        db.add(run700)
        db.flush()
        f700 = BotFinding(
            source="bisect",
            external_id="f-700",
            run_id=run700.id,
            repo_id=repo.id,
            pull_request_id=pr700.id,
            pr_number=700,
            pr_author_login="alice",
            fingerprint="fp-700",
            path="src/shared.py",
            start_line=1,
            end_line=1,
            severity="P1",
            title="Release-branch bug",
            body="Bug on release/v2.",
            status="open",
            status_reason="posted",
        )
        db.add(f700)
        db.commit()
        repo_id, f700_id = repo.id, f700.id

    # 1. Webhook pre-filter must NOT queue a job when the only open finding is on release/v2
    with session_factory() as db:
        wh = handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_closed_webhook_payload(
                repo_full_name="roe-ai/roe-crawlspace",
                pr_number=701,
                merged=True,
                base_ref="main",
                base_sha=base_sha,
                head_sha=main_pr_sha,
                merge_commit_sha=main_pr_sha,
                title="feat: update shared",
            ),
        )
        db.commit()
        assert wh["reconcile_job_id"] is None

    # 2. Direct reconcile_merged_pr call also excludes non-default-branch findings
    llm_calls = 0

    def _unexpected_llm(*_a, **_kw):
        nonlocal llm_calls
        llm_calls += 1
        return ReconciliationVerdict(
            verdict="fixed",
            confidence="high",
            evidence="src/shared.py:1 does not contain release bug.",
            summary="Should never run.",
        )

    monkeypatch.setattr(reconciler_mod, "_run_structured_llm", _unexpected_llm)
    fake_gh = _FakeReconcileGitHub(
        files_by_pr={701: [{"filename": "src/shared.py"}]},
        branch_head_sha=main_pr_sha,
    )
    mirrors = _LocalGitMirrors(repo_dir, tmp_path / "worktrees")
    res = reconciler_mod.reconcile_merged_pr(
        session_factory,
        settings,
        repo_id=repo_id,
        pr_number=701,
        merge_sha=main_pr_sha,
        hint_meta={"merge_commit_sha": main_pr_sha, "pr_head_sha": main_pr_sha, "base_sha": base_sha},
        gh=fake_gh,
        mirrors=mirrors,
    )
    assert res.checked == 0
    assert llm_calls == 0
    with session_factory() as db:
        assert db.get(BotFinding, f700_id).status == "open"  # type: ignore[union-attr]


def test_try_fetch_refs_handles_timeout_gracefully(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from roe_bisect.reviewer import worktree as wt_mod

    mirrors = wt_mod.MirrorManager(tmp_path / "mirrors", tmp_path / "worktrees")
    git_dir = mirrors._mirror_path("roe-ai/roe-crawlspace")
    git_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(mirrors, "_has_commit", lambda _gd, _sha: False)

    calls = 0

    def _timeout_run(*_args, **_kwargs):
        nonlocal calls
        calls += 1
        raise subprocess.TimeoutExpired(cmd=["git", "fetch"], timeout=1.0)

    monkeypatch.setattr(wt_mod.subprocess, "run", _timeout_run)
    # Must swallow TimeoutExpired cleanly without raising
    mirrors.try_fetch_refs(
        "roe-ai/roe-crawlspace",
        shas=["a" * 40, "b" * 40],
        pr_numbers=[948, 949],
        total_timeout_seconds=5.0,
    )
    assert calls >= 1


