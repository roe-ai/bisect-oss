"""Shared provider-agnostic tool schemas & safe read-only worktree tool dispatchers."""
from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from roe_bisect.llm.types import LlmToolDef
from roe_bisect.reviewer.worktree import WorktreeSandbox, _sanitized_env

READONLY_WORKTREE_TOOL_NAMES: frozenset[str] = frozenset(
    {"read_file", "rg_search", "list_files"}
)

WORKTREE_READONLY_TOOLS: tuple[LlmToolDef, ...] = (
    LlmToolDef(
        name="read_file",
        description="Read 1-based line-numbered text from a file inside the checked-out repository worktree.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Repo-relative file path."},
                "start_line": {"type": "integer", "minimum": 1},
                "end_line": {"type": "integer", "minimum": 1},
            },
            "required": ["path"],
        },
    ),
    LlmToolDef(
        name="rg_search",
        description="Search the repository worktree using ripgrep regex to locate callers, imports, or symbols.",
        parameters={
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Ripgrep regex pattern."},
                "path": {
                    "type": "string",
                    "description": "Optional repo-relative subdirectory or file to scope search.",
                },
                "glob": {"type": "string", "description": "Optional glob filter e.g. '*.py'."},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            "required": ["pattern"],
        },
    ),
    LlmToolDef(
        name="list_files",
        description="List tracked files in the repository worktree matching an optional path prefix or substring.",
        parameters={
            "type": "object",
            "properties": {
                "prefix": {
                    "type": "string",
                    "description": "Optional repo-relative path prefix or substring filter.",
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
        },
    ),
)

AUTOFIX_TOOL_DEFS: tuple[LlmToolDef, ...] = (
    LlmToolDef(
        name="read_file",
        description="Read 1-based line range from a file inside the repository worktree.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "start_line": {"type": "integer", "minimum": 1},
                "end_line": {"type": "integer", "minimum": 1},
            },
            "required": ["path"],
        },
    ),
    LlmToolDef(
        name="rg_search",
        description="Run ripgrep inside the repository worktree to locate symbols, imports, or callers.",
        parameters={
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "path": {"type": "string"},
            },
            "required": ["pattern"],
        },
    ),
    LlmToolDef(
        name="list_files",
        description="List tracked files matching an optional substring filter.",
        parameters={
            "type": "object",
            "properties": {
                "glob_prefix": {"type": "string"},
            },
        },
    ),
    LlmToolDef(
        name="replace_in_file",
        description="Replace one unique exact substring inside a repository file.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "target": {"type": "string"},
                "replacement": {"type": "string"},
            },
            "required": ["path", "target", "replacement"],
        },
    ),
    LlmToolDef(
        name="write_file",
        description="Create or overwrite a file inside the repository worktree.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["path", "content"],
        },
    ),
    LlmToolDef(
        name="delete_file",
        description="Delete an obsolete file inside the repository worktree (e.g. confirmed dead test or dead prod module).",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
            },
            "required": ["path"],
        },
    ),
    LlmToolDef(
        name="run_command",
        description=(
            "Run one allowlisted local verification or lockfile command without shell operators "
            "(e.g. `uv lock --upgrade-package foo`, `npm install --package-lock-only`, `ruff check src/`, "
            "`pytest -q`, `npx tsc --noEmit`). Use `subdir` (e.g. `api` or `web`) instead of `cd ... &&`."
        ),
        parameters={
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "subdir": {"type": "string"},
            },
            "required": ["command"],
        },
    ),
)


def build_worktree_readonly_tools() -> list[LlmToolDef]:
    """Return bounded read-only worktree inspection tool definitions (KB & Audit parity)."""
    return list(WORKTREE_READONLY_TOOLS)


def _list_worktree_files(root: Path, *, prefix: str = "", limit: int = 120) -> str:
    cap = max(1, min(int(limit or 120), 200))
    filt = (prefix or "").strip().lstrip("./").lower()
    files: list[str] = []
    if (root / ".git").exists():
        proc = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "ls-files"],
            cwd=root,
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15.0,
            check=False,
        )
        if proc.returncode == 0:
            files = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not files:
        resolved_root = root.resolve()
        for p in sorted(resolved_root.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(resolved_root).as_posix()
            if rel.startswith(".git/") or "/.git/" in rel:
                continue
            files.append(rel)
            if len(files) >= 2000:
                break

    if filt:
        files = [f for f in files if filt in f.lower()]
    if not files:
        return "(no matching files)"
    shown = files[:cap]
    if len(files) > cap:
        shown.append(f"... [{len(files) - cap} more files omitted]")
    return "\n".join(shown)


def make_worktree_readonly_dispatcher(
    worktree_root: Path,
    *,
    commit_sha: str = "HEAD",
) -> Callable[[str, dict[str, Any]], str]:
    """Build a read-only `WorktreeSandbox` tool dispatcher for KB synthesis and security/CI audits."""
    sandbox = WorktreeSandbox(worktree_root, base_sha=commit_sha, head_sha=commit_sha)

    def _dispatch(name: str, args: dict[str, Any]) -> str:
        try:
            if name == "read_file":
                return sandbox.read_file(
                    str(args.get("path") or ""),
                    start_line=int(args.get("start_line") or 1),
                    end_line=int(args.get("end_line") or 250),
                )
            if name == "rg_search":
                return sandbox.rg_search(
                    str(args.get("pattern") or ""),
                    path=(args.get("path") or args.get("path_filter") or None),
                    glob=(args.get("glob") or None),
                    max_results=int(args.get("max_results") or 25),
                )
            if name == "list_files":
                return _list_worktree_files(
                    worktree_root,
                    prefix=str(args.get("prefix") or args.get("glob_prefix") or ""),
                    limit=int(args.get("limit") or 120),
                )
            return f"ERROR: unknown read-only tool {name!r}"
        except Exception as exc:
            return f"ERROR executing {name}: {exc}"

    return _dispatch
