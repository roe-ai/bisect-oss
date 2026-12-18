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
