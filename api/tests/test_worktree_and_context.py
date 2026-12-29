from datetime import date
from pathlib import Path

import pytest

from roe_bisect.reviewer.context import LocalKbReader, collect_repo_rule_files
from roe_bisect.reviewer.worktree import WorktreeSandbox


def test_worktree_blocks_path_escape_and_checks_lines(tmp_path: Path) -> None:
    outside = tmp_path / "secret.txt"
    outside.write_text("nope")
    repo = tmp_path / "repo"
    repo.mkdir()
    src = repo / "app.py"
    src.write_text("line1\nline2\nline3\n")
    link = repo / "escape.txt"
    link.symlink_to(outside)

    sb = WorktreeSandbox(repo, base_sha="0000000", head_sha="1111111")
    with pytest.raises(ValueError):
        sb.resolve_safe("../secret.txt")
    with pytest.raises(ValueError):
        sb.resolve_safe("escape.txt")

    assert sb.verify_line_anchor("app.py", 1, 3) is True
    assert sb.verify_line_anchor("app.py", 1, 4) is False
    assert sb.verify_line_anchor("missing.py", 1, 1) is False


def test_collect_repo_rule_files_walks_ancestors(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("root rule")
    rules = tmp_path / ".cursor" / "rules"
    rules.mkdir(parents=True)
    (rules / "general.mdc").write_text("cursor rule")
    nested = tmp_path / "backend" / "billing"
    nested.mkdir(parents=True)
    (tmp_path / "backend" / "CLAUDE.md").write_text("backend rule")
    other = tmp_path / "frontend"
    other.mkdir()
    (other / "CLAUDE.md").write_text("frontend rule should not load")

    loaded = [p for p, _ in collect_repo_rule_files(tmp_path, ["backend/billing/views.py"])]
    assert loaded == ["AGENTS.md", ".cursor/rules/general.mdc", "backend/CLAUDE.md"]


def test_kb_reader_hides_future_reverts_for_leakage_safety(tmp_path: Path) -> None:
    rev_dir = tmp_path / "roe-main" / "reverts"
    rev_dir.mkdir(parents=True)
    past = rev_dir / "incident-mitigation_100-20261101-old-aaa1111.md"
    future = rev_dir / "incident-mitigation_200-20261206-new-bbb2222.md"
    past.write_text("---\naffected_globs: ['backend/**']\n---\nold incident")
    future.write_text("---\naffected_globs: ['backend/**']\n---\nfuture incident")

    reader = LocalKbReader(tmp_path, "roe-ai/roe-main", max_revert_date=date(2026, 12, 1))
    docs = reader.list_docs()
    assert docs == ["reverts/incident-mitigation_100-20261101-old-aaa1111.md"]


def _run_git(cwd: Path, *args: str) -> str:
    import subprocess

    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
        "GIT_AUTHOR_NAME": "Test Dev",
        "GIT_AUTHOR_EMAIL": "dev@example.com",
        "GIT_COMMITTER_NAME": "Test Dev",
        "GIT_COMMITTER_EMAIL": "dev@example.com",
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


def test_worktree_and_workspaces_use_merge_base_when_main_advances(tmp_path: Path) -> None:
    import asyncio

    from roe_bisect.reviewer.routing import (
        choose_thinking_level,
        evaluate_local_prereview,
        should_run_swarm,
    )
    from roe_bisect.reviewer.workspace import BareMirrorWorkspace, LocalWorktreeWorkspace

    work = tmp_path / "work"
    bare = tmp_path / "mirror.git"
    work.mkdir()
    _run_git(work, "init", "-b", "main")
    _run_git(tmp_path, "init", "--bare", str(bare))
    _run_git(work, "remote", "add", "origin", str(bare))

    # Common ancestor commit on main
    (work / "ucurl").mkdir()
    (work / "ucurl" / "base.go").write_text("package ucurl\n", encoding="utf-8")
    (work / "whatnot" / "whatnot-stream").mkdir(parents=True)
    (work / "whatnot" / "whatnot-stream" / "adjudicator.py").write_text("LIMIT = 2\n", encoding="utf-8")
    _run_git(work, "add", ".")
    _run_git(work, "commit", "-m", "base commit")
    common_ancestor = _run_git(work, "rev-parse", "HEAD")

    # Feature branch PR #1143 cut from common_ancestor touching only ucurl/
    _run_git(work, "checkout", "-b", "feat/india-tempid")
    (work / "ucurl" / "gsttempid.go").write_text(
        "package ucurl\nfunc Lookup() string { return \"ok\" }\n", encoding="utf-8"
    )
    _run_git(work, "add", ".")
    _run_git(work, "commit", "-m", "add india tempid")
    pr_round1_sha = _run_git(work, "rev-parse", "HEAD")

    (work / "ucurl" / "gsttempid.go").write_text(
        "package ucurl\nfunc Lookup() string { return \"ok-v2\" }\n", encoding="utf-8"
    )
    _run_git(work, "add", ".")
    _run_git(work, "commit", "-m", "refine india tempid")
    pr_head_sha = _run_git(work, "rev-parse", "HEAD")

    # Meanwhile main advances (simulating PR #1142 merging into main before PR #1143 is reviewed)
    _run_git(work, "checkout", "main")
    (work / "whatnot" / "whatnot-stream" / "adjudicator.py").write_text(
        "LIMIT = 4\nEXTRA = True\n", encoding="utf-8"
    )
    _run_git(work, "add", ".")
    _run_git(work, "commit", "-m", "merge PR 1142 into main")
    main_tip_sha = _run_git(work, "rev-parse", "HEAD")
    _run_git(work, "push", "origin", "main", "feat/india-tempid")
    _run_git(work, "checkout", pr_head_sha)

    # 1. WorktreeSandbox resolves merge-base and excludes main's unrelated commit
    sb = WorktreeSandbox(work, base_sha=main_tip_sha, head_sha=pr_head_sha)
    assert sb.effective_base_sha == common_ancestor
    assert sb.list_changed_files() == ["ucurl/gsttempid.go"]
    adds, dels, stat = sb.diff_stat()
    assert adds == 2 and dels == 0
    assert "whatnot/whatnot-stream/adjudicator.py" not in stat
    assert sb.diff_code_churn(["ucurl/gsttempid.go"]) == (2, 0)
    diff_text = sb.get_diff()
    assert "ucurl/gsttempid.go" in diff_text
    assert "adjudicator.py" not in diff_text
    assert set(sb.diff_added_lines().keys()) == {"ucurl/gsttempid.go"}

    # Incremental diff since pr_round1_sha still diffs pr_round1_sha..pr_head_sha directly
    assert sb.list_changed_files(since_sha=pr_round1_sha) == ["ucurl/gsttempid.go"]
    assert "ok-v2" in sb.get_diff(since_sha=pr_round1_sha)

    # Local pre-review + routing + swarm decision match the true PR scope (no false whatnot match!)
    lp_ok, reasons, uncovered = evaluate_local_prereview(
        {
            "head_sha": pr_head_sha,
            "lenses_completed": ["A", "B", "C", "D"],
            "verifier_completed": True,
            "local_confidence_score": 5,
            "remaining_findings": [],
            "files_reviewed": ["ucurl/gsttempid.go"],
        },
        sb.list_changed_files(),
        expected_head_sha=pr_head_sha,
    )
    assert lp_ok is True
    assert reasons == []
    assert uncovered == []
    decision = choose_thinking_level(
        mode="auto",
        changed_files=sb.list_changed_files(),
        adds=adds,
        dels=dels,
        has_local_prereview=lp_ok,
        routing_rules=[
            {"field": "path", "operator": "matches", "value": "whatnot/whatnot-stream/**", "effort": "high"}
        ],
    )
    assert decision.level == "low"
    assert "whatnot" not in decision.reason
    assert (
        should_run_swarm(
            "auto",
            changed_files=sb.list_changed_files(),
            churn=adds + dels,
            is_nontrivial=True,
            local_prereview_ok=lp_ok,
        )
        is False
    )

    # 2. LocalWorktreeWorkspace and BareMirrorWorkspace match the same merge-base behavior
    async def _check_async_workspaces() -> None:
        local_ws = LocalWorktreeWorkspace(WorktreeSandbox(work, base_sha=main_tip_sha, head_sha=pr_head_sha))
        assert await local_ws.list_changed_files() == ["ucurl/gsttempid.go"]
        l_adds, l_dels, l_stat = await local_ws.diff_stat()
        assert (l_adds, l_dels) == (2, 0)
        assert "adjudicator.py" not in l_stat
        assert "adjudicator.py" not in await local_ws.get_diff()

        async with BareMirrorWorkspace(bare, base_sha=main_tip_sha, head_sha=pr_head_sha) as bare_ws:
            assert await bare_ws.list_changed_files() == ["ucurl/gsttempid.go"]
            b_adds, b_dels, b_stat = await bare_ws.diff_stat()
            assert (b_adds, b_dels) == (2, 0)
            assert "adjudicator.py" not in b_stat
            assert "adjudicator.py" not in await bare_ws.get_diff()

    asyncio.run(_check_async_workspaces())

    # 3. Unrelated histories (orphan branch with no common ancestor) falls back cleanly to base_sha
    _run_git(work, "checkout", "--orphan", "orphan-branch")
    _run_git(work, "rm", "-rf", ".")
    (work / "orphan.txt").write_text("hello\n", encoding="utf-8")
    _run_git(work, "add", "orphan.txt")
    _run_git(work, "commit", "-m", "orphan root")
    orphan_sha = _run_git(work, "rev-parse", "HEAD")

    orphan_sb = WorktreeSandbox(work, base_sha=main_tip_sha, head_sha=orphan_sha)
    assert orphan_sb.effective_base_sha == main_tip_sha
    assert "orphan.txt" in orphan_sb.list_changed_files()


def test_mirror_manager_fetch_args_and_timeouts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    from roe_bisect.reviewer import worktree as wt_mod
    from roe_bisect.reviewer.worktree import MirrorManager, _git_fetch_args

    args = _git_fetch_args()
    assert "http.lowSpeedLimit=1000" in args
    assert "http.lowSpeedTime=30" in args

    mgr = MirrorManager(tmp_path / "mirrors", tmp_path / "worktrees")
    recorded_timeouts: list[float | None] = []
    real_run = subprocess.run

    def _timeout_clone(cmd, **kwargs):
        recorded_timeouts.append(kwargs.get("timeout"))
        if "clone" in cmd:
            Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs.get("timeout", 180.0))
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(wt_mod.subprocess, "run", _timeout_clone)
    with pytest.raises(RuntimeError, match="git clone --bare timed out"):
        mgr.ensure_commits("acme/demo", ["a" * 40], clone_timeout_seconds=12.0)
    assert recorded_timeouts == [12.0]
    assert not (tmp_path / "mirrors" / "acme__demo.git").exists()

    # Worktree teardown timeout must NOT mask caller results or leak wt_path on disk.
    monkeypatch.setattr(wt_mod.subprocess, "run", real_run)
    local_repo = tmp_path / "src-repo"
    local_repo.mkdir()
    _run_git(local_repo, "init")
    _run_git(local_repo, "config", "user.email", "t@example.com")
    _run_git(local_repo, "config", "user.name", "Tester")
    (local_repo / "a.txt").write_text("v1\n", encoding="utf-8")
    _run_git(local_repo, "add", "a.txt")
    _run_git(local_repo, "commit", "-m", "c1")
    sha1 = _run_git(local_repo, "rev-parse", "HEAD")

    def _timeout_on_remove(cmd, *args, **kwargs):
        if "worktree" in cmd and "remove" in cmd:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs.get("timeout", 60.0))
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(wt_mod.subprocess, "run", _timeout_on_remove)
    with mgr.checkout_worktree(
        "acme/demo", base_sha=sha1, head_sha=sha1, local_source_repo=local_repo
    ) as sandbox:
        wt_dir = sandbox.root
        assert wt_dir.exists()
    # Context manager exited cleanly without raising TimeoutExpired and removed wt_dir.
    assert not wt_dir.exists()

