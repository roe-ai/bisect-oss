"""Async WorkspaceClient protocol, CPU-semaphored worktree wrapper, and zero-checkout BareMirrorWorkspace."""
from __future__ import annotations

import asyncio
import fcntl
import logging
import os
import posixpath
import shutil
import tempfile
import threading
import time
import uuid
import weakref
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Protocol, TypeVar, runtime_checkable

from roe_bisect.reviewer.context import INSTRUCTION_FILENAMES, collect_repo_rule_files
from roe_bisect.reviewer.prechecks import (
    BUNDLED_SEMGREP_RULES,
    SEMGREP_EXTENSIONS,
    check_django_migration_leaves,
    check_paired_artifacts,
    parse_semgrep_json,
)
from roe_bisect.reviewer.reviewer_routing import (
    _CODEOWNERS_LOCATIONS,
    _NOREPLY_EMAIL_RE,
    _TEAM_HANDLE_RE,
    _USER_HANDLE_RE,
    _load_codeowners_file,
    match_codeowners_pattern,
    parse_codeowners,
)
from roe_bisect.reviewer.routing import is_non_test_code_path
from roe_bisect.reviewer.runtime_verify import _PY_AST_CHECK_SCRIPT, _safe_worktree_file
from roe_bisect.reviewer.schemas import PrecheckWarning
from roe_bisect.reviewer.worktree import (
    _UNTRUSTED_GIT_CONFIG_ARGS,
    DEFAULT_DIFF_EXCLUDES,
    DIFF_FILE_RE,
    HUNK_HEADER_RE,
    SHA_RE,
    MirrorManager,
    WorktreeSandbox,
    _git_fetch_args,
    _sanitized_env,
    git_network_env,
)

logger = logging.getLogger(__name__)

T = TypeVar("T")

DEFAULT_SEMGREP_CONCURRENCY = 2
DEFAULT_GIT_CONCURRENCY = 6
MAX_BARE_STAGED_FILES = 80
MAX_BARE_STAGED_FILE_BYTES = 2 * 1024 * 1024  # 2 MB safety ceiling per staged file

_semgrep_sems: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)
_git_sems: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val >= 1 else default
    except ValueError:
        return default


def get_semgrep_semaphore(limit: int | None = None) -> asyncio.Semaphore:
    """Return the process-wide (per-loop) Semgrep concurrency semaphore (default 2)."""
    loop = asyncio.get_running_loop()
    sem = _semgrep_sems.get(loop)
    if sem is None:
        cap = max(1, int(limit)) if limit is not None else _env_int(
            "BISECT_SEMGREP_CONCURRENCY", DEFAULT_SEMGREP_CONCURRENCY
        )
        sem = asyncio.Semaphore(cap)
        _semgrep_sems[loop] = sem
    return sem


def get_git_semaphore(limit: int | None = None) -> asyncio.Semaphore:
    """Return the process-wide (per-loop) git/rg/ruff subprocess semaphore (default 6)."""
    loop = asyncio.get_running_loop()
    sem = _git_sems.get(loop)
    if sem is None:
        cap = max(1, int(limit)) if limit is not None else _env_int(
            "BISECT_GIT_CONCURRENCY", DEFAULT_GIT_CONCURRENCY
        )
        sem = asyncio.Semaphore(cap)
        _git_sems[loop] = sem
    return sem


class FetchSingleflight:
    """Deduplicates concurrent async `git fetch` calls per `(repo_full_name, sha)`."""

    def __init__(self) -> None:
        self._loops: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, dict[tuple[str, str], asyncio.Future[Any]]
        ] = weakref.WeakKeyDictionary()

    def _table(self) -> dict[tuple[str, str], asyncio.Future[Any]]:
        loop = asyncio.get_running_loop()
        tbl = self._loops.get(loop)
        if tbl is None:
            tbl = {}
            self._loops[loop] = tbl
        return tbl

    async def run(
        self,
        repo_full_name: str,
        sha: str,
        fn: Callable[[], Awaitable[T]],
    ) -> T:
        key = (repo_full_name.strip().lower(), sha.strip().lower())
        table = self._table()
        existing = table.get(key)
        if existing is not None:
            return await asyncio.shield(existing)

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[T] = loop.create_future()
        # Prevent "Future exception was never retrieved" if only the leader observes an error.
        fut.add_done_callback(lambda f: f.exception() if not f.cancelled() else None)
        table[key] = fut
        try:
            result = await fn()
            if not fut.done():
                fut.set_result(result)
            return result
        except BaseException as exc:
            if not fut.done():
                fut.set_exception(exc)
            raise
        finally:
            if table.get(key) is fut:
                table.pop(key, None)


_global_fetch_singleflight = FetchSingleflight()


def get_fetch_singleflight() -> FetchSingleflight:
    return _global_fetch_singleflight


def _cleanup_temp_dir(path: str) -> None:
    shutil.rmtree(path, ignore_errors=True)


def _is_valid_sha(sha: str | None) -> bool:
    return bool(
        isinstance(sha, str)
        and "\n" not in sha
        and "\r" not in sha
        and SHA_RE.fullmatch(sha)
    )


def _validate_sha(sha: str, label: str = "sha") -> str:
    if not _is_valid_sha(sha):
        raise ValueError(f"Invalid {label}: {sha!r}")
    return sha


def _normalize_repo_path(rel_path: str) -> str:
    """Validate and normalize a repo-relative POSIX path without allowing traversal or flag injection."""
    if (
        not isinstance(rel_path, str)
        or "\x00" in rel_path
        or "\n" in rel_path
        or "\r" in rel_path
        or "\\" in rel_path
    ):
        raise ValueError(f"Invalid path: {rel_path!r}")
    raw = rel_path.strip()
    if not raw:
        raise ValueError(f"Invalid path: {rel_path!r}")
    stripped = raw.lstrip("/")
    while stripped.startswith("./"):
        stripped = stripped[2:]
    if not stripped or stripped.startswith("-"):
        raise ValueError(f"Invalid path: {rel_path!r}")
    norm = posixpath.normpath(stripped)
    if norm in ("", ".", "..") or norm.startswith("../") or "/../" in norm:
        raise ValueError(f"Path escapes repository root: {rel_path!r}")
    return norm


def _resolve_git_dir(path: Path) -> Path:
    resolved = path.resolve()
    dot_git = resolved / ".git"
    if dot_git.is_dir():
        return dot_git.resolve()
    return resolved


async def _run_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    semaphore: asyncio.Semaphore | None = None,
    timeout: float = 20.0,
    stdin_bytes: bytes | None = None,
) -> tuple[int, bytes, bytes]:
    """Run a subprocess asynchronously with optional semaphore gating and timeout cleanup."""

    async def _exec() -> tuple[int, bytes, bytes]:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes),
                timeout=max(1.0, float(timeout)),
            )
        except TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
            raise
        return int(proc.returncode or 0), stdout or b"", stderr or b""

    if semaphore is None:
        return await _exec()
    async with semaphore:
        return await _exec()


def _decode_truncated(
    rc: int, stdout_b: bytes, stderr_b: bytes, *, max_chars: int = 40_000
) -> str:
    stdout = stdout_b.decode("utf-8", errors="replace")
    stderr = stderr_b.decode("utf-8", errors="replace")
    out = stdout if rc in (0, 1) else (stdout + "\n" + stderr)
    if len(out) > max_chars:
        out = out[:max_chars] + f"\n... [truncated at {max_chars} chars]"
    return out


async def _run_semgrep_async(
    root: Path,
    changed_files: list[str],
    *,
    semgrep_bin: str = "semgrep",
    extra_configs: Sequence[str] = (),
    hunk_map: dict[str, set[int]] | None = None,
    timeout: float = 30.0,
    max_files: int = 80,
    semaphore: asyncio.Semaphore | None = None,
) -> list[PrecheckWarning]:
    resolved_bin = shutil.which(semgrep_bin)
    if not resolved_bin:
        return []
    resolved_root = root.resolve()
    targets: list[str] = []
    for rel in changed_files:
        if not is_non_test_code_path(rel):
            continue
        p = Path(rel)
        if p.suffix.lower() not in SEMGREP_EXTENSIONS and p.name != "Dockerfile":
            continue
        full = (resolved_root / rel).resolve()
        try:
            full.relative_to(resolved_root)
        except ValueError:
            continue
        if full.is_file():
            targets.append(str(full.relative_to(resolved_root)))
        if len(targets) >= max_files:
            break
    if not targets:
        return []

    configs: list[str] = []
    if BUNDLED_SEMGREP_RULES.is_file():
        configs.append(str(BUNDLED_SEMGREP_RULES))
    for cfg in extra_configs:
        cleaned = cfg.strip()
        if cleaned and cleaned not in configs:
            configs.append(cleaned)
    if not configs:
        return []

    cmd = [resolved_bin, "scan", "--metrics=off", "--no-git-ignore", "--quiet", "--json"]
    for cfg in configs:
        cmd.extend(["--config", cfg])
    cmd.extend(["--", *targets])

    env = _sanitized_env()
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    sem = semaphore or get_semgrep_semaphore()
    try:
        rc, stdout_b, stderr_b = await _run_subprocess(
            cmd,
            cwd=resolved_root,
            env=env,
            semaphore=sem,
            timeout=max(5.0, timeout),
        )
    except (OSError, TimeoutError) as exc:
        logger.warning("Async Semgrep precheck skipped (%s).", exc)
        return []

    if rc not in (0, 1):
        logger.warning(
            "Semgrep exited with code %d: %s",
            rc,
            stderr_b.decode("utf-8", errors="replace").strip()[:240],
        )
        return []
    return parse_semgrep_json(
        stdout_b.decode("utf-8", errors="replace"),
        resolved_root,
        hunk_map=hunk_map,
    )


async def _run_runtime_verify_async(
    root: Path,
    changed_files: Sequence[str],
    *,
    timeout_seconds: float = 45.0,
    semaphore: asyncio.Semaphore | None = None,
) -> list[dict[str, Any]]:
    resolved_root = root.resolve()
    env = _sanitized_env()
    sem = semaphore or get_git_semaphore()
    py_files: list[str] = []
    for rel in changed_files:
        safe = _safe_worktree_file(resolved_root, rel)
        if safe is None:
            continue
        rel_str = str(safe.relative_to(resolved_root))
        if rel_str.startswith("-"):
            continue
        if rel_str.endswith(".py") and len(py_files) < 30:
            py_files.append(rel_str)

    if not py_files:
        return []

    async def _exec(name: str, cmd: list[str], display_cmd: str) -> dict[str, Any]:
        started = time.monotonic()
        try:
            rc, stdout_b, stderr_b = await _run_subprocess(
                cmd,
                cwd=resolved_root,
                env=env,
                semaphore=sem,
                timeout=timeout_seconds,
            )
            elapsed_ms = int((time.monotonic() - started) * 1000)
            combined = (
                stdout_b.decode("utf-8", errors="replace")
                + "\n"
                + stderr_b.decode("utf-8", errors="replace")
            ).strip()
            return {
                "name": name,
                "command": display_cmd,
                "passed": rc == 0,
                "returncode": rc,
                "duration_ms": elapsed_ms,
                "output": combined[:2_000],
            }
        except TimeoutError:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            return {
                "name": name,
                "command": display_cmd,
                "passed": False,
                "returncode": -1,
                "duration_ms": elapsed_ms,
                "output": f"Timed out after {int(timeout_seconds)}s.",
            }
        except OSError as exc:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            return {
                "name": name,
                "command": display_cmd,
                "passed": False,
                "returncode": -1,
                "duration_ms": elapsed_ms,
                "output": f"Command unavailable: {exc}",
            }

    results: list[dict[str, Any]] = []
    python_bin = shutil.which("python3") or "python3"
    results.append(
        await _exec(
            "python_syntax_check",
            [python_bin, "-I", "-c", _PY_AST_CHECK_SCRIPT, *py_files],
            f"python3 ast.parse ({len(py_files)} file{'s' if len(py_files) != 1 else ''})",
        )
    )
    ruff_bin = shutil.which("ruff")
    if ruff_bin and len(results) < 2:
        results.append(
            await _exec(
                "ruff_check",
                [ruff_bin, "check", "--no-fix", "--quiet", "--", *py_files],
                f"ruff check ({len(py_files)} file{'s' if len(py_files) != 1 else ''})",
            )
        )
    return results[:2]


def _extract_reviewers_from_codeowners_and_emails(
    raw_codeowners: str | None,
    git_author_emails: Sequence[str],
    touched_paths: Sequence[str],
    *,
    pr_author: str = "",
    max_reviewers: int = 3,
) -> dict[str, Any]:
    cleaned_paths = [p.strip().lstrip("/") for p in touched_paths if p and p.strip()]
    if not cleaned_paths:
        return {"reviewers": [], "teams": [], "source": "none", "matched_paths": []}

    exclude_lower = {pr_author.strip().lstrip("@").lower()} if pr_author else set()
    user_counts: Counter[str] = Counter()
    team_counts: Counter[str] = Counter()
    matched_paths: list[str] = []

    if raw_codeowners:
        rules = parse_codeowners(raw_codeowners)
        for path in cleaned_paths:
            winning_owners: list[str] = []
            for pattern, owners in rules:
                if match_codeowners_pattern(path, pattern):
                    winning_owners = owners
            if not winning_owners:
                continue
            matched_paths.append(path)
            for owner in winning_owners:
                um = _USER_HANDLE_RE.match(owner)
                if um:
                    login = um.group(1)
                    if login.lower() not in exclude_lower and not login.lower().endswith("-bot"):
                        user_counts[login] += 1
                    continue
                tm = _TEAM_HANDLE_RE.match(owner)
                if tm:
                    team_counts[f"@{tm.group(1)}"] += 1

    reviewers = [u for u, _ in user_counts.most_common(max_reviewers)]
    teams = [t for t, _ in team_counts.most_common(max_reviewers)]
    source = "codeowners" if (reviewers or teams) else "none"

    if len(reviewers) < max_reviewers and git_author_emails:
        seen_lower = {r.lower() for r in reviewers} | exclude_lower
        counts: Counter[str] = Counter()
        for email in git_author_emails:
            m = _NOREPLY_EMAIL_RE.match(email.strip())
            if not m:
                continue
            login = m.group(1)
            lower = login.lower()
            if lower in seen_lower or lower.endswith("[bot]") or lower.endswith("-bot"):
                continue
            counts[login] += 1
        git_candidates = [login for login, _ in counts.most_common(max_reviewers - len(reviewers))]
        if git_candidates:
            reviewers.extend(git_candidates)
            if source == "none":
                source = "git_history"

    return {
        "reviewers": reviewers[:max_reviewers],
        "teams": teams[:max_reviewers],
        "source": source,
        "matched_paths": matched_paths[:10],
    }


@runtime_checkable
class WorkspaceClient(Protocol):
    """Async repository inspection & deterministic verification protocol for PR review backends."""

    base_sha: str
    head_sha: str

    async def list_changed_files(self, *, since_sha: str | None = None) -> list[str]: ...

    async def diff_stat(
        self, *, since_sha: str | None = None, paths: list[str] | None = None
    ) -> tuple[int, int, str]: ...

    async def diff_code_churn(
        self, paths: list[str], *, since_sha: str | None = None
    ) -> tuple[int, int]: ...

    async def get_diff(
        self,
        *,
        since_sha: str | None = None,
        paths: list[str] | None = None,
        context_lines: int = 3,
        max_chars: int = 45_000,
        exclude_generated: bool | None = None,
    ) -> str: ...

    async def read_file(self, path: str, *, start_line: int = 1, end_line: int = 250) -> str: ...

    async def count_lines(self, path: str) -> int | None: ...

    async def verify_line_anchor(self, path: str, start_line: int, end_line: int) -> bool: ...

    async def diff_added_lines(self, *, since_sha: str | None = None) -> dict[str, set[int]]: ...

    async def rg_search(
        self,
        pattern: str,
        *,
        path: str | None = None,
        glob: str | None = None,
        max_results: int = 25,
    ) -> str: ...

    async def git_log(self, path: str | None = None, *, limit: int = 10) -> str: ...

    async def pr_commits(self, *, limit: int = 15) -> str: ...

    async def git_blame(self, path: str, *, start_line: int, end_line: int) -> str: ...

    async def has_commit(self, sha: str | None) -> bool: ...

    async def resolve_parent(self, sha: str, *, parent_index: int = 1) -> str | None: ...

    async def parent_count(self, sha: str) -> int: ...

    async def is_ancestor(self, ancestor_sha: str, descendant_sha: str) -> bool: ...

    async def changed_files_between(
        self, from_sha: str, to_sha: str, *, paths: list[str] | None = None
    ) -> list[str]: ...

    async def renamed_paths_between(self, from_sha: str, to_sha: str) -> dict[str, str]: ...

    async def diff_between(
        self,
        from_sha: str,
        to_sha: str,
        *,
        paths: list[str] | None = None,
        context_lines: int = 3,
        max_chars: int = 12_000,
    ) -> str: ...

    async def commits_between(
        self,
        from_sha: str,
        to_sha: str,
        *,
        paths: list[str] | None = None,
        limit: int = 20,
    ) -> list[tuple[str, str]]: ...

    async def run_prechecks(
        self,
        changed_files: list[str],
        *,
        repo_full_name: str | None = None,
        enable_semgrep: bool = False,
        semgrep_bin: str = "semgrep",
        semgrep_configs: Sequence[str] = (),
        hunk_map: dict[str, set[int]] | None = None,
        semgrep_timeout: float = 30.0,
    ) -> list[PrecheckWarning]: ...

    async def collect_rule_files(
        self, changed_files: list[str], *, max_total_chars: int = 50_000
    ) -> list[tuple[str, str]]: ...

    async def run_runtime_verify(
        self, changed_files: Sequence[str], *, timeout_seconds: float = 45.0
    ) -> list[dict[str, Any]]: ...

    async def suggest_reviewers(
        self,
        touched_paths: Sequence[str],
        *,
        pr_author: str = "",
        max_reviewers: int = 3,
    ) -> dict[str, Any]: ...

    async def aclose(self) -> None: ...


class LocalWorktreeWorkspace:
    """Async `WorkspaceClient` wrapping `WorktreeSandbox` with CPU semaphores and singleflight fetch."""

    def __init__(
        self,
        sandbox: WorktreeSandbox,
        *,
        git_semaphore: asyncio.Semaphore | None = None,
        semgrep_semaphore: asyncio.Semaphore | None = None,
    ) -> None:
        self.sandbox = sandbox
        self.root = sandbox.root
        self.base_sha = _validate_sha(sandbox.base_sha, "base_sha")
        self.head_sha = _validate_sha(sandbox.head_sha, "head_sha")
        self._env = _sanitized_env()
        self._git_sem = git_semaphore
        self._semgrep_sem = semgrep_semaphore
        self._merge_base_cache: tuple[str, str, str] | None = None

    def _resolve_base_sha(self, since_sha: str | None) -> str:
        if since_sha is None:
            return self.base_sha
        return _validate_sha(since_sha, "since_sha")

    async def _resolve_diff_base_sha(self, since_sha: str | None) -> str:
        if since_sha is not None:
            return _validate_sha(since_sha, "since_sha")
        if (
            self._merge_base_cache is not None
            and self._merge_base_cache[0] == self.base_sha
            and self._merge_base_cache[1] == self.head_sha
        ):
            return self._merge_base_cache[2]
        resolved = self.base_sha
        try:
            rc, stdout_b, _ = await _run_subprocess(
                [
                    "git",
                    *_UNTRUSTED_GIT_CONFIG_ARGS,
                    "merge-base",
                    self.base_sha,
                    self.head_sha,
                ],
                cwd=self.root,
                env=self._env,
                semaphore=self._git_semaphore(),
                timeout=10.0,
            )
            cand = stdout_b.decode("utf-8", errors="replace").strip()
            if rc == 0 and _is_valid_sha(cand):
                resolved = cand
        except (OSError, TimeoutError):
            pass
        self._merge_base_cache = (self.base_sha, self.head_sha, resolved)
        return resolved

    def _git_semaphore(self) -> asyncio.Semaphore:
        return self._git_sem or get_git_semaphore()

    def _semgrep_semaphore(self) -> asyncio.Semaphore:
        return self._semgrep_sem or get_semgrep_semaphore()

    async def _run(self, cmd: list[str], *, max_chars: int = 40_000, timeout: float = 20.0) -> str:
        rc, stdout_b, stderr_b = await _run_subprocess(
            cmd,
            cwd=self.root,
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=timeout,
        )
        return _decode_truncated(rc, stdout_b, stderr_b, max_chars=max_chars)

    async def list_changed_files(self, *, since_sha: str | None = None) -> list[str]:
        base = await self._resolve_diff_base_sha(since_sha)
        out = await self._run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "diff", "--name-only", f"{base}..{self.head_sha}"],
            max_chars=200_000,
        )
        return sorted(line.strip() for line in out.splitlines() if line.strip())

    async def diff_stat(
        self, *, since_sha: str | None = None, paths: list[str] | None = None
    ) -> tuple[int, int, str]:
        base = await self._resolve_diff_base_sha(since_sha)
        tail: list[str] = []
        if paths is not None:
            safe_paths = [
                str(self.sandbox.resolve_safe(p).relative_to(self.root)) for p in paths[:200]
            ]
            if not safe_paths:
                return 0, 0, ""
            tail = ["--", *safe_paths]
        numstat, stat = await asyncio.gather(
            self._run(
                ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "diff", "--numstat", f"{base}..{self.head_sha}", *tail],
                max_chars=100_000,
            ),
            self._run(
                ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "diff", "--stat", f"{base}..{self.head_sha}", *tail],
                max_chars=30_000,
            ),
        )
        adds = 0
        dels = 0
        for line in numstat.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
                adds += int(parts[0])
                dels += int(parts[1])
        return adds, dels, stat.strip()

    async def diff_code_churn(
        self, paths: list[str], *, since_sha: str | None = None
    ) -> tuple[int, int]:
        base = await self._resolve_diff_base_sha(since_sha)
        if not paths:
            return 0, 0
        safe_paths = [
            str(self.sandbox.resolve_safe(p).relative_to(self.root)) for p in paths[:200]
        ]
        if not safe_paths:
            return 0, 0
        cmd = [
            "git",
            *_UNTRUSTED_GIT_CONFIG_ARGS,
            "diff",
            "--numstat",
            f"{base}..{self.head_sha}",
            "--",
            *safe_paths,
            *(f":(exclude){pat}" for pat in DEFAULT_DIFF_EXCLUDES),
            *(f":(exclude)**/{pat}" for pat in DEFAULT_DIFF_EXCLUDES if "*" not in pat),
        ]
        numstat = await self._run(cmd, max_chars=100_000)
        adds = 0
        dels = 0
        for line in numstat.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
                adds += int(parts[0])
                dels += int(parts[1])
        return adds, dels

    async def get_diff(
        self,
        *,
        since_sha: str | None = None,
        paths: list[str] | None = None,
        context_lines: int = 3,
        max_chars: int = 45_000,
        exclude_generated: bool | None = None,
    ) -> str:
        base = await self._resolve_diff_base_sha(since_sha)
        cmd = [
            "git",
            *_UNTRUSTED_GIT_CONFIG_ARGS,
            "diff",
            f"-U{max(0, min(context_lines, 15))}",
            "--no-ext-diff",
            f"{base}..{self.head_sha}",
        ]
        drop_noise = (paths is None) if exclude_generated is None else exclude_generated
        cmd.append("--")
        if paths:
            safe_paths = [
                str(self.sandbox.resolve_safe(p).relative_to(self.root)) for p in paths[:200]
            ]
            cmd.extend(safe_paths)
        else:
            cmd.append(".")
        if drop_noise:
            cmd.extend(f":(exclude){pat}" for pat in DEFAULT_DIFF_EXCLUDES)
            cmd.extend(f":(exclude)**/{pat}" for pat in DEFAULT_DIFF_EXCLUDES if "*" not in pat)
        return await self._run(cmd, max_chars=max_chars)

    async def read_file(self, path: str, *, start_line: int = 1, end_line: int = 250) -> str:
        return await asyncio.to_thread(
            self.sandbox.read_file, path, start_line=start_line, end_line=end_line
        )

    async def count_lines(self, path: str) -> int | None:
        return await asyncio.to_thread(self.sandbox.count_lines, path)

    async def verify_line_anchor(self, path: str, start_line: int, end_line: int) -> bool:
        total = await self.count_lines(path)
        if total is None or total == 0:
            return False
        return 1 <= start_line <= end_line <= total

    async def diff_added_lines(self, *, since_sha: str | None = None) -> dict[str, set[int]]:
        raw = await self.get_diff(since_sha=since_sha, context_lines=3, max_chars=2_000_000)
        return _parse_diff_added_lines(raw)

    async def rg_search(
        self,
        pattern: str,
        *,
        path: str | None = None,
        glob: str | None = None,
        max_results: int = 25,
    ) -> str:
        if not pattern.strip():
            return "ERROR: pattern cannot be empty"
        target_rel = "."
        cleaned_path = (path or "").strip()
        if cleaned_path and cleaned_path not in (".", "./"):
            target = self.sandbox.resolve_safe(cleaned_path)
            if not target.exists():
                return f"ERROR: path not found: {path}"
            target_rel = str(target.relative_to(self.root)) or "."
        cap = max(1, min(max_results, 100))
        if shutil.which("rg"):
            cmd = [
                "rg",
                "--no-heading",
                "--line-number",
                "--color=never",
                f"--max-count={cap}",
                "--max-columns=240",
            ]
            if glob:
                cmd.extend(["--glob", glob])
            cmd.extend(["--", pattern, target_rel])
            out = await self._run(cmd, max_chars=12_000)
        else:
            cmd = ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "grep", "-n", "-E", "--", pattern]
            if glob:
                cmd.append(f"{target_rel}/{glob}" if target_rel != "." else glob)
            elif target_rel != ".":
                cmd.append(target_rel)
            out = await self._run(cmd, max_chars=12_000)
        lines = out.splitlines()
        if len(lines) > cap:
            return "\n".join(lines[:cap]) + f"\n... [{len(lines) - cap} more matching lines omitted]"
        return out.strip() or "(no matches)"

    async def git_log(self, path: str | None = None, *, limit: int = 10) -> str:
        n = max(1, min(limit, 30))
        cmd = [
            "git",
            *_UNTRUSTED_GIT_CONFIG_ARGS,
            "log",
            f"-n{n}",
            "--format=%h %ad %an: %s",
            "--date=short",
            self.head_sha,
        ]
        if path:
            safe = str(self.sandbox.resolve_safe(path).relative_to(self.root))
            cmd.extend(["--", safe])
        return (await self._run(cmd, max_chars=12_000)).strip() or "(no commits)"

    async def pr_commits(self, *, limit: int = 15) -> str:
        n = max(1, min(limit, 30))
        out = (
            await self._run(
                [
                    "git",
                    *_UNTRUSTED_GIT_CONFIG_ARGS,
                    "log",
                    f"-n{n}",
                    "--format=%h\t%p\t%s",
                    f"{self.base_sha}..{self.head_sha}",
                ],
                max_chars=4_000,
            )
        ).strip()
        return _format_pr_commits(out)

    async def git_blame(self, path: str, *, start_line: int, end_line: int) -> str:
        safe = str(self.sandbox.resolve_safe(path).relative_to(self.root))
        start = max(1, start_line)
        end = max(start, min(end_line, start + 60))
        cmd = [
            "git",
            *_UNTRUSTED_GIT_CONFIG_ARGS,
            "blame",
            "--date=short",
            f"-L{start},{end}",
            self.head_sha,
            "--",
            safe,
        ]
        return (await self._run(cmd, max_chars=16_000)).strip()

    async def has_commit(self, sha: str | None) -> bool:
        if not _is_valid_sha(sha):
            return False
        rc, _, _ = await _run_subprocess(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "cat-file", "-e", f"{sha}^{{commit}}"],
            cwd=self.root,
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=10.0,
        )
        return rc == 0

    async def resolve_parent(self, sha: str, *, parent_index: int = 1) -> str | None:
        if not _is_valid_sha(sha) or parent_index < 1:
            return None
        rc, stdout_b, _ = await _run_subprocess(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "rev-parse", "--verify", f"{sha}^{parent_index}"],
            cwd=self.root,
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=10.0,
        )
        if rc != 0:
            return None
        resolved = stdout_b.decode("utf-8", errors="replace").strip()
        return resolved if _is_valid_sha(resolved) else None

    async def parent_count(self, sha: str) -> int:
        if not _is_valid_sha(sha):
            return 0
        rc, stdout_b, _ = await _run_subprocess(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "rev-list", "--parents", "-n", "1", sha],
            cwd=self.root,
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=10.0,
        )
        if rc != 0:
            return 0
        parts = stdout_b.decode("utf-8", errors="replace").strip().split()
        return max(0, len(parts) - 1)

    async def is_ancestor(self, ancestor_sha: str, descendant_sha: str) -> bool:
        if not _is_valid_sha(ancestor_sha) or not _is_valid_sha(descendant_sha):
            return False
        rc, _, _ = await _run_subprocess(
            [
                "git",
                *_UNTRUSTED_GIT_CONFIG_ARGS,
                "merge-base",
                "--is-ancestor",
                ancestor_sha,
                descendant_sha,
            ],
            cwd=self.root,
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=10.0,
        )
        return rc == 0

    async def changed_files_between(
        self, from_sha: str, to_sha: str, *, paths: list[str] | None = None
    ) -> list[str]:
        if not _is_valid_sha(from_sha) or not _is_valid_sha(to_sha):
            return []
        cmd = ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "diff", "--name-only", f"{from_sha}..{to_sha}"]
        if paths is not None:
            safe_paths = [
                str(self.sandbox.resolve_safe(p).relative_to(self.root)) for p in paths[:200]
            ]
            if not safe_paths:
                return []
            cmd.extend(["--", *safe_paths])
        rc, stdout_b, _ = await _run_subprocess(
            cmd,
            cwd=self.root,
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=20.0,
        )
        if rc != 0:
            return []
        return sorted(
            line.strip()
            for line in stdout_b.decode("utf-8", errors="replace").splitlines()
            if line.strip()
        )

    async def renamed_paths_between(self, from_sha: str, to_sha: str) -> dict[str, str]:
        if not _is_valid_sha(from_sha) or not _is_valid_sha(to_sha):
            return {}
        rc, stdout_b, _ = await _run_subprocess(
            [
                "git",
                *_UNTRUSTED_GIT_CONFIG_ARGS,
                "diff",
                "-M",
                "--name-status",
                f"{from_sha}..{to_sha}",
            ],
            cwd=self.root,
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=20.0,
        )
        if rc != 0:
            return {}
        renames: dict[str, str] = {}
        for line in stdout_b.decode("utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].startswith("R"):
                renames[parts[1].strip()] = parts[2].strip()
        return renames

    async def diff_between(
        self,
        from_sha: str,
        to_sha: str,
        *,
        paths: list[str] | None = None,
        context_lines: int = 3,
        max_chars: int = 12_000,
    ) -> str:
        if not _is_valid_sha(from_sha) or not _is_valid_sha(to_sha):
            return ""
        cmd = [
            "git",
            *_UNTRUSTED_GIT_CONFIG_ARGS,
            "diff",
            f"-U{max(0, min(context_lines, 15))}",
            "--no-ext-diff",
            f"{from_sha}..{to_sha}",
            "--",
        ]
        if paths:
            safe_paths = [
                str(self.sandbox.resolve_safe(p).relative_to(self.root)) for p in paths[:200]
            ]
            if not safe_paths:
                return ""
            cmd.extend(safe_paths)
        else:
            cmd.append(".")
            cmd.extend(f":(exclude){pat}" for pat in DEFAULT_DIFF_EXCLUDES)
            cmd.extend(f":(exclude)**/{pat}" for pat in DEFAULT_DIFF_EXCLUDES if "*" not in pat)
        rc, stdout_b, _ = await _run_subprocess(
            cmd,
            cwd=self.root,
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=20.0,
        )
        if rc != 0:
            return ""
        out = stdout_b.decode("utf-8", errors="replace")
        if len(out) > max_chars:
            out = out[:max_chars] + f"\n... [truncated at {max_chars} chars]"
        return out

    async def commits_between(
        self,
        from_sha: str,
        to_sha: str,
        *,
        paths: list[str] | None = None,
        limit: int = 20,
    ) -> list[tuple[str, str]]:
        if not _is_valid_sha(from_sha) or not _is_valid_sha(to_sha):
            return []
        n = max(1, min(limit, 50))
        cmd = [
            "git",
            *_UNTRUSTED_GIT_CONFIG_ARGS,
            "log",
            f"-n{n}",
            "--format=%H\t%s",
            f"{from_sha}..{to_sha}",
        ]
        if paths:
            safe_paths = [
                str(self.sandbox.resolve_safe(p).relative_to(self.root)) for p in paths[:50]
            ]
            if safe_paths:
                cmd.extend(["--", *safe_paths])
        rc, stdout_b, _ = await _run_subprocess(
            cmd,
            cwd=self.root,
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=20.0,
        )
        if rc != 0:
            return []
        commits: list[tuple[str, str]] = []
        for line in stdout_b.decode("utf-8", errors="replace").splitlines():
            parts = line.split("\t", 1)
            if len(parts) == 2 and _is_valid_sha(parts[0].strip()):
                commits.append((parts[0].strip(), parts[1].strip()))
        return commits

    async def run_prechecks(
        self,
        changed_files: list[str],
        *,
        repo_full_name: str | None = None,
        enable_semgrep: bool = False,
        semgrep_bin: str = "semgrep",
        semgrep_configs: Sequence[str] = (),
        hunk_map: dict[str, set[int]] | None = None,
        semgrep_timeout: float = 30.0,
    ) -> list[PrecheckWarning]:
        def _sync_det() -> list[PrecheckWarning]:
            return [
                *check_django_migration_leaves(self.root, changed_files),
                *check_paired_artifacts(self.root, changed_files, repo_full_name=repo_full_name),
            ]

        warnings = await asyncio.to_thread(_sync_det)
        if enable_semgrep:
            warnings.extend(
                await _run_semgrep_async(
                    self.root,
                    changed_files,
                    semgrep_bin=semgrep_bin,
                    extra_configs=semgrep_configs,
                    hunk_map=hunk_map,
                    timeout=semgrep_timeout,
                    semaphore=self._semgrep_semaphore(),
                )
            )
        return warnings

    async def collect_rule_files(
        self, changed_files: list[str], *, max_total_chars: int = 50_000
    ) -> list[tuple[str, str]]:
        return await asyncio.to_thread(
            collect_repo_rule_files,
            self.root,
            changed_files,
            max_total_chars=max_total_chars,
        )

    async def run_runtime_verify(
        self, changed_files: Sequence[str], *, timeout_seconds: float = 45.0
    ) -> list[dict[str, Any]]:
        return await _run_runtime_verify_async(
            self.root,
            changed_files,
            timeout_seconds=timeout_seconds,
            semaphore=self._git_semaphore(),
        )

    async def suggest_reviewers(
        self,
        touched_paths: Sequence[str],
        *,
        pr_author: str = "",
        max_reviewers: int = 3,
    ) -> dict[str, Any]:
        cleaned_paths = [p.strip().lstrip("/") for p in touched_paths if p and p.strip()]
        if not cleaned_paths:
            return {"reviewers": [], "teams": [], "source": "none", "matched_paths": []}
        raw_codeowners = await asyncio.to_thread(_load_codeowners_file, self.root)
        safe_paths = [p for p in cleaned_paths[:20] if not p.startswith("-") and ".." not in p]
        emails: list[str] = []
        if safe_paths:
            try:
                rc, stdout_b, _ = await _run_subprocess(
                    [
                        "git",
                        *_UNTRUSTED_GIT_CONFIG_ARGS,
                        "log",
                        "-n",
                        "40",
                        "--no-merges",
                        "--format=%ae",
                        "--",
                        *safe_paths,
                    ],
                    cwd=self.root,
                    env=self._env,
                    semaphore=self._git_semaphore(),
                    timeout=10.0,
                )
                if rc == 0:
                    emails = stdout_b.decode("utf-8", errors="replace").splitlines()
            except (OSError, TimeoutError):
                emails = []
        return _extract_reviewers_from_codeowners_and_emails(
            raw_codeowners,
            emails,
            cleaned_paths,
            pr_author=pr_author,
            max_reviewers=max_reviewers,
        )

    async def aclose(self) -> None:
        return None

    async def __aenter__(self) -> LocalWorktreeWorkspace:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()


class BareMirrorWorkspace:
    """Zero-checkout read-only `WorkspaceClient` operating directly against `--git-dir <bare_mirror>`.

    Eliminates full detached worktree checkouts for PR reviews (~100x disk & inode reduction):
    all git inspection runs via `--git-dir`, while ONLY the <=80 changed PR files and
    touched instruction/rule files (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*`) are staged
    into a tiny temporary directory when needed for Semgrep / ast.parse / ruff.
    """

    def __init__(
        self,
        git_dir: Path,
        *,
        base_sha: str,
        head_sha: str,
        git_semaphore: asyncio.Semaphore | None = None,
        semgrep_semaphore: asyncio.Semaphore | None = None,
    ) -> None:
        self.git_dir = _resolve_git_dir(git_dir)
        self.base_sha = _validate_sha(base_sha, "base_sha")
        self.head_sha = _validate_sha(head_sha, "head_sha")
        self._env = _sanitized_env()
        self._git_sem = git_semaphore
        self._semgrep_sem = semgrep_semaphore
        self._stage_dir: Path | None = None
        self._stage_finalizer: weakref.finalize | None = None
        self._staged_paths: set[str] = set()
        self._merge_base_cache: tuple[str, str, str] | None = None

    def _resolve_base_sha(self, since_sha: str | None) -> str:
        if since_sha is None:
            return self.base_sha
        return _validate_sha(since_sha, "since_sha")

    async def _resolve_diff_base_sha(self, since_sha: str | None) -> str:
        if since_sha is not None:
            return _validate_sha(since_sha, "since_sha")
        if (
            self._merge_base_cache is not None
            and self._merge_base_cache[0] == self.base_sha
            and self._merge_base_cache[1] == self.head_sha
        ):
            return self._merge_base_cache[2]
        resolved = self.base_sha
        try:
            rc, stdout_b, _ = await self._git_raw(
                "merge-base", self.base_sha, self.head_sha, timeout=10.0
            )
            cand = stdout_b.decode("utf-8", errors="replace").strip()
            if rc == 0 and _is_valid_sha(cand):
                resolved = cand
        except (OSError, TimeoutError):
            pass
        self._merge_base_cache = (self.base_sha, self.head_sha, resolved)
        return resolved

    def _git_semaphore(self) -> asyncio.Semaphore:
        return self._git_sem or get_git_semaphore()

    def _semgrep_semaphore(self) -> asyncio.Semaphore:
        return self._semgrep_sem or get_semgrep_semaphore()

    def _git_cmd(self, *args: str) -> list[str]:
        return [
            "git",
            *_UNTRUSTED_GIT_CONFIG_ARGS,
            "--git-dir",
            str(self.git_dir),
            *args,
        ]

    async def _run_git(
        self, *args: str, max_chars: int = 40_000, timeout: float = 20.0
    ) -> str:
        rc, stdout_b, stderr_b = await _run_subprocess(
            self._git_cmd(*args),
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=timeout,
        )
        return _decode_truncated(rc, stdout_b, stderr_b, max_chars=max_chars)

    async def _git_raw(
        self,
        *args: str,
        timeout: float = 20.0,
        stdin_bytes: bytes | None = None,
    ) -> tuple[int, bytes, bytes]:
        return await _run_subprocess(
            self._git_cmd(*args),
            env=self._env,
            semaphore=self._git_semaphore(),
            timeout=timeout,
            stdin_bytes=stdin_bytes,
        )

    @property
    def stage_dir(self) -> Path | None:
        return self._stage_dir

    def _ensure_stage_dir(self) -> Path:
        if self._stage_dir is not None and self._stage_dir.is_dir():
            return self._stage_dir
        stage = Path(tempfile.mkdtemp(prefix="bisect-bare-stage-")).resolve()
        self._stage_dir = stage
        self._stage_finalizer = weakref.finalize(self, _cleanup_temp_dir, str(stage))
        return stage

    async def ls_tree(self, path: str | None = None, *, recursive: bool = True) -> list[str]:
        """List tracked blob paths at `head_sha` directly from the bare mirror."""
        args = ["ls-tree", "--name-only"]
        if recursive:
            args.append("-r")
        args.append(self.head_sha)
        if path and path.strip() not in (".", "./"):
            safe = _normalize_repo_path(path)
            args.extend(["--", safe])
        rc, stdout_b, _ = await self._git_raw(*args)
        if rc != 0:
            return []
        return sorted(
            line.strip()
            for line in stdout_b.decode("utf-8", errors="replace").splitlines()
            if line.strip()
        )

    async def _read_blob_bytes(self, rel_path: str) -> bytes | None:
        safe = _normalize_repo_path(rel_path)
        rc, ls_out, _ = await self._git_raw("ls-tree", "-z", self.head_sha, "--", safe)
        if rc != 0 or not ls_out:
            return None
        first_entry = ls_out.split(b"\x00", 1)[0]
        if not first_entry or b"\t" not in first_entry:
            return None
        meta_b, _ = first_entry.split(b"\t", 1)
        parts = meta_b.decode("utf-8", errors="replace").split()
        if len(parts) < 3:
            return None
        mode, obj_type, oid = parts[0], parts[1], parts[2]
        if obj_type != "blob" or mode == "120000" or not _is_valid_sha(oid):
            return None
        rc2, blob_bytes, _ = await self._git_raw("cat-file", "blob", oid)
        if rc2 != 0:
            return None
        return blob_bytes

    async def _batch_read_blobs(self, rel_paths: Sequence[str]) -> dict[str, bytes]:
        """Fetch multiple non-symlink blob contents in a single `git cat-file --batch` subprocess."""
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in rel_paths:
            try:
                safe = _normalize_repo_path(raw)
            except ValueError:
                continue
            if safe not in seen:
                seen.add(safe)
                cleaned.append(safe)
        if not cleaned:
            return {}

        # Filter to regular non-symlink blobs via one `ls-tree -z` call and resolve exact blob OIDs.
        rc, ls_out, _ = await self._git_raw("ls-tree", "-z", self.head_sha, "--", *cleaned)
        if rc != 0 or not ls_out:
            return {}
        valid_blobs: list[tuple[str, str]] = []
        for entry in ls_out.split(b"\x00"):
            if not entry or b"\t" not in entry:
                continue
            meta_b, path_b = entry.split(b"\t", 1)
            meta_parts = meta_b.decode("utf-8", errors="replace").split()
            if (
                len(meta_parts) >= 3
                and meta_parts[1] == "blob"
                and meta_parts[0] != "120000"
                and _is_valid_sha(meta_parts[2])
            ):
                rel = path_b.decode("utf-8", errors="replace")
                valid_blobs.append((rel, meta_parts[2]))
        if not valid_blobs:
            return {}

        stdin_payload = "".join(f"{oid}\n" for _, oid in valid_blobs).encode("utf-8")
        rc2, batch_out, _ = await self._git_raw(
            "cat-file", "--batch", stdin_bytes=stdin_payload, timeout=30.0
        )
        if rc2 != 0:
            return {}

        results: dict[str, bytes] = {}
        pos = 0
        total = len(batch_out)
        for rel, _oid in valid_blobs:
            nl = batch_out.find(b"\n", pos)
            if nl == -1:
                break
            header = batch_out[pos:nl].decode("utf-8", errors="replace")
            pos = nl + 1
            if header.endswith(" missing"):
                continue
            hdr_parts = header.split()
            if len(hdr_parts) < 3:
                break
            obj_type = hdr_parts[1]
            size = int(hdr_parts[2])
            if pos + size > total:
                break
            data = batch_out[pos : pos + size]
            pos += size
            if pos < total and batch_out[pos : pos + 1] == b"\n":
                pos += 1
            if obj_type == "blob" and size <= MAX_BARE_STAGED_FILE_BYTES:
                results[rel] = data
        return results

    async def stage_files_for_checks(
        self,
        changed_files: Sequence[str],
        *,
        include_rules: bool = True,
        max_changed_files: int = MAX_BARE_STAGED_FILES,
    ) -> Path:
        """Stage ONLY changed PR files (<=80) + touched rule files into a tiny temp dir (<2MB)."""
        stage = self._ensure_stage_dir()
        to_fetch: list[str] = []
        seen: set[str] = set()

        def _add(rel: str) -> None:
            try:
                norm = _normalize_repo_path(rel)
            except ValueError:
                return
            if norm not in seen and norm not in self._staged_paths:
                seen.add(norm)
                to_fetch.append(norm)

        normalized_changed: list[str] = []
        for rel in changed_files:
            try:
                norm = _normalize_repo_path(rel)
            except ValueError:
                continue
            normalized_changed.append(norm)
            if len(normalized_changed) <= max_changed_files:
                _add(norm)

        # Include sibling migration files in touched `migrations/` folders so Django leaf check works.
        mig_dirs: set[str] = set()
        for norm in normalized_changed[:max_changed_files]:
            p = Path(norm)
            if p.parent.name == "migrations" and p.suffix == ".py" and p.name != "__init__.py":
                mig_dirs.add(str(p.parent))
        for mdir in sorted(mig_dirs):
            for sib in (await self.ls_tree(mdir, recursive=False))[:60]:
                if sib.endswith(".py"):
                    _add(sib)

        if include_rules:
            rule_candidates = await self._discover_rule_file_paths(normalized_changed)
            for rp in rule_candidates:
                _add(rp)

        # Paired-artifact check marker if schema exporter changed.
        if "roe-common/src/roe_common/_schema_export.py" in set(normalized_changed):
            _add("roe-common/dist/roe-common-openapi.yml")

        if to_fetch:
            blobs = await self._batch_read_blobs(to_fetch)

            def _write_all() -> None:
                for rel, data in blobs.items():
                    dest = (stage / rel).resolve()
                    try:
                        dest.relative_to(stage)
                    except ValueError:
                        continue
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
                    self._staged_paths.add(rel)

            await asyncio.to_thread(_write_all)
        return stage

    async def _discover_rule_file_paths(self, changed_files: Sequence[str]) -> list[str]:
        dirs: set[str] = {""}
        for rel in changed_files:
            try:
                norm = _normalize_repo_path(rel)
            except ValueError:
                continue
            cur = posixpath.dirname(norm)
            while cur:
                dirs.add(cur)
                cur = posixpath.dirname(cur)

        candidates: list[str] = []
        cursor_dirs: list[str] = []
        for d in sorted(dirs):
            prefix = f"{d}/" if d else ""
            for fname in INSTRUCTION_FILENAMES:
                candidates.append(f"{prefix}{fname}")
            cursor_dirs.append(f"{prefix}.cursor/rules")

        found: set[str] = set()
        if candidates:
            rc, out, _ = await self._git_raw("ls-tree", "--name-only", self.head_sha, "--", *candidates)
            if rc == 0:
                for line in out.decode("utf-8", errors="replace").splitlines():
                    if line.strip():
                        found.add(line.strip())
        if cursor_dirs:
            rc, out, _ = await self._git_raw(
                "ls-tree", "-r", "--name-only", self.head_sha, "--", *cursor_dirs
            )
            if rc == 0:
                for line in out.decode("utf-8", errors="replace").splitlines():
                    cleaned = line.strip()
                    if cleaned.endswith(".mdc"):
                        found.add(cleaned)
        return sorted(found)

    async def list_changed_files(self, *, since_sha: str | None = None) -> list[str]:
        base = await self._resolve_diff_base_sha(since_sha)
        out = await self._run_git("diff", "--name-only", f"{base}..{self.head_sha}", max_chars=200_000)
        return sorted(line.strip() for line in out.splitlines() if line.strip())

    async def diff_stat(
        self, *, since_sha: str | None = None, paths: list[str] | None = None
    ) -> tuple[int, int, str]:
        base = await self._resolve_diff_base_sha(since_sha)
        tail: list[str] = []
        if paths is not None:
            safe_paths = [_normalize_repo_path(p) for p in paths[:200]]
            if not safe_paths:
                return 0, 0, ""
            tail = ["--", *safe_paths]
        numstat, stat = await asyncio.gather(
            self._run_git("diff", "--numstat", f"{base}..{self.head_sha}", *tail, max_chars=100_000),
            self._run_git("diff", "--stat", f"{base}..{self.head_sha}", *tail, max_chars=30_000),
        )
        adds = 0
        dels = 0
        for line in numstat.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
                adds += int(parts[0])
                dels += int(parts[1])
        return adds, dels, stat.strip()

    async def diff_code_churn(
        self, paths: list[str], *, since_sha: str | None = None
    ) -> tuple[int, int]:
        base = await self._resolve_diff_base_sha(since_sha)
        if not paths:
            return 0, 0
        safe_paths = [_normalize_repo_path(p) for p in paths[:200]]
        if not safe_paths:
            return 0, 0
        numstat = await self._run_git(
            "diff",
            "--numstat",
            f"{base}..{self.head_sha}",
            "--",
            *safe_paths,
            *(f":(exclude){pat}" for pat in DEFAULT_DIFF_EXCLUDES),
            *(f":(exclude)**/{pat}" for pat in DEFAULT_DIFF_EXCLUDES if "*" not in pat),
            max_chars=100_000,
        )
        adds = 0
        dels = 0
        for line in numstat.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
                adds += int(parts[0])
                dels += int(parts[1])
        return adds, dels

    async def get_diff(
        self,
        *,
        since_sha: str | None = None,
        paths: list[str] | None = None,
        context_lines: int = 3,
        max_chars: int = 45_000,
        exclude_generated: bool | None = None,
    ) -> str:
        base = await self._resolve_diff_base_sha(since_sha)
        args = [
            "diff",
            f"-U{max(0, min(context_lines, 15))}",
            "--no-ext-diff",
            f"{base}..{self.head_sha}",
        ]
        drop_noise = (paths is None) if exclude_generated is None else exclude_generated
        pathspecs: list[str] = []
        if paths:
            pathspecs.extend(_normalize_repo_path(p) for p in paths[:200])
        if drop_noise:
            pathspecs.extend(f":(exclude){pat}" for pat in DEFAULT_DIFF_EXCLUDES)
            pathspecs.extend(f":(exclude)**/{pat}" for pat in DEFAULT_DIFF_EXCLUDES if "*" not in pat)
        if pathspecs:
            args.append("--")
            args.extend(pathspecs)
        return await self._run_git(*args, max_chars=max_chars)

    async def read_file(self, path: str, *, start_line: int = 1, end_line: int = 250) -> str:
        blob = await self._read_blob_bytes(path)
        if blob is None:
            return f"ERROR: file not found: {path}"
        start = max(1, start_line)
        end = max(start, min(end_line, start + 399))
        lines = blob.decode("utf-8", errors="replace").splitlines()
        total = len(lines)
        if start > total:
            return f"ERROR: start_line {start} exceeds file length ({total} lines) in {path}"
        slice_lines = lines[start - 1 : end]
        numbered = "\n".join(f"{idx}: {text}" for idx, text in enumerate(slice_lines, start=start))
        header = f"# {path} (lines {start}-{min(end, total)} of {total})\n"
        return (header + numbered)[:36_000]

    async def count_lines(self, path: str) -> int | None:
        try:
            blob = await self._read_blob_bytes(path)
        except ValueError:
            return None
        if blob is None:
            return None
        if not blob:
            return 0
        return blob.count(b"\n") + (0 if blob.endswith(b"\n") else 1)

    async def verify_line_anchor(self, path: str, start_line: int, end_line: int) -> bool:
        total = await self.count_lines(path)
        if total is None or total == 0:
            return False
        return 1 <= start_line <= end_line <= total

    async def diff_added_lines(self, *, since_sha: str | None = None) -> dict[str, set[int]]:
        raw = await self.get_diff(since_sha=since_sha, context_lines=3, max_chars=2_000_000)
        return _parse_diff_added_lines(raw)

    async def rg_search(
        self,
        pattern: str,
        *,
        path: str | None = None,
        glob: str | None = None,
        max_results: int = 25,
    ) -> str:
        if not pattern.strip():
            return "ERROR: pattern cannot be empty"
        cap = max(1, min(max_results, 100))
        args = ["grep", "-n", "-E", "--", pattern, self.head_sha]
        target_rel: str | None = None
        cleaned_path = (path or "").strip()
        if cleaned_path and cleaned_path not in (".", "./"):
            target_rel = _normalize_repo_path(cleaned_path)
            # Check path exists in tree so error matches WorktreeSandbox.
            entries = await self.ls_tree(target_rel, recursive=False)
            if not entries:
                return f"ERROR: path not found: {path}"
        pathspec: str | None = None
        if glob:
            cleaned_glob = glob.strip().lstrip("/")
            if target_rel:
                pathspec = f":(glob){target_rel}/{cleaned_glob}"
            else:
                pathspec = f":(glob)**/{cleaned_glob}" if "/" not in cleaned_glob else f":(glob){cleaned_glob}"
        elif target_rel:
            pathspec = target_rel
        if pathspec:
            args.extend(["--", pathspec])

        rc, stdout_b, stderr_b = await self._git_raw(*args, timeout=20.0)
        if rc not in (0, 1):
            return _decode_truncated(rc, stdout_b, stderr_b, max_chars=12_000).strip() or "(no matches)"
        raw = stdout_b.decode("utf-8", errors="replace")
        sha_prefix = f"{self.head_sha}:"
        cleaned_lines: list[str] = []
        for line in raw.splitlines():
            if line.startswith(sha_prefix):
                line = line[len(sha_prefix) :]
            cleaned_lines.append(line[:240])
        if not cleaned_lines:
            return "(no matches)"
        if len(cleaned_lines) > cap:
            out = "\n".join(cleaned_lines[:cap]) + f"\n... [{len(cleaned_lines) - cap} more matching lines omitted]"
        else:
            out = "\n".join(cleaned_lines)
        return out[:12_000]

    async def grep(
        self,
        pattern: str,
        *,
        path: str | None = None,
        glob: str | None = None,
        max_results: int = 25,
    ) -> str:
        """Alias for `rg_search` executed directly via `git --git-dir ... grep`."""
        return await self.rg_search(pattern, path=path, glob=glob, max_results=max_results)

    async def git_log(self, path: str | None = None, *, limit: int = 10) -> str:
        n = max(1, min(limit, 30))
        args = [
            "log",
            f"-n{n}",
            "--format=%h %ad %an: %s",
            "--date=short",
            self.head_sha,
        ]
        if path:
            args.extend(["--", _normalize_repo_path(path)])
        return (await self._run_git(*args, max_chars=12_000)).strip() or "(no commits)"

    async def pr_commits(self, *, limit: int = 15) -> str:
        n = max(1, min(limit, 30))
        out = (
            await self._run_git(
                "log",
                f"-n{n}",
                "--format=%h\t%p\t%s",
                f"{self.base_sha}..{self.head_sha}",
                max_chars=4_000,
            )
        ).strip()
        return _format_pr_commits(out)

    async def git_blame(self, path: str, *, start_line: int, end_line: int) -> str:
        safe = _normalize_repo_path(path)
        start = max(1, start_line)
        end = max(start, min(end_line, start + 60))
        return (
            await self._run_git(
                "blame",
                "--date=short",
                f"-L{start},{end}",
                self.head_sha,
                "--",
                safe,
                max_chars=16_000,
            )
        ).strip()

    async def has_commit(self, sha: str | None) -> bool:
        if not _is_valid_sha(sha):
            return False
        rc, _, _ = await self._git_raw("cat-file", "-e", f"{sha}^{{commit}}", timeout=10.0)
        return rc == 0

    async def resolve_parent(self, sha: str, *, parent_index: int = 1) -> str | None:
        if not _is_valid_sha(sha) or parent_index < 1:
            return None
        rc, stdout_b, _ = await self._git_raw(
            "rev-parse", "--verify", f"{sha}^{parent_index}", timeout=10.0
        )
        if rc != 0:
            return None
        resolved = stdout_b.decode("utf-8", errors="replace").strip()
        return resolved if _is_valid_sha(resolved) else None

    async def parent_count(self, sha: str) -> int:
        if not _is_valid_sha(sha):
            return 0
        rc, stdout_b, _ = await self._git_raw("rev-list", "--parents", "-n", "1", sha, timeout=10.0)
        if rc != 0:
            return 0
        parts = stdout_b.decode("utf-8", errors="replace").strip().split()
        return max(0, len(parts) - 1)

    async def is_ancestor(self, ancestor_sha: str, descendant_sha: str) -> bool:
        if not _is_valid_sha(ancestor_sha) or not _is_valid_sha(descendant_sha):
            return False
        rc, _, _ = await self._git_raw(
            "merge-base", "--is-ancestor", ancestor_sha, descendant_sha, timeout=10.0
        )
        return rc == 0

    async def changed_files_between(
        self, from_sha: str, to_sha: str, *, paths: list[str] | None = None
    ) -> list[str]:
        if not _is_valid_sha(from_sha) or not _is_valid_sha(to_sha):
            return []
        args = ["diff", "--name-only", f"{from_sha}..{to_sha}"]
        if paths is not None:
            safe_paths = [_normalize_repo_path(p) for p in paths[:200]]
            if not safe_paths:
                return []
            args.extend(["--", *safe_paths])
        rc, stdout_b, _ = await self._git_raw(*args, timeout=20.0)
        if rc != 0:
            return []
        return sorted(
            line.strip()
            for line in stdout_b.decode("utf-8", errors="replace").splitlines()
            if line.strip()
        )

    async def renamed_paths_between(self, from_sha: str, to_sha: str) -> dict[str, str]:
        if not _is_valid_sha(from_sha) or not _is_valid_sha(to_sha):
            return {}
        rc, stdout_b, _ = await self._git_raw(
            "diff", "-M", "--name-status", f"{from_sha}..{to_sha}", timeout=20.0
        )
        if rc != 0:
            return {}
        renames: dict[str, str] = {}
        for line in stdout_b.decode("utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].startswith("R"):
                renames[parts[1].strip()] = parts[2].strip()
        return renames

    async def diff_between(
        self,
        from_sha: str,
        to_sha: str,
        *,
        paths: list[str] | None = None,
        context_lines: int = 3,
        max_chars: int = 12_000,
    ) -> str:
        if not _is_valid_sha(from_sha) or not _is_valid_sha(to_sha):
            return ""
        args = [
            "diff",
            f"-U{max(0, min(context_lines, 15))}",
            "--no-ext-diff",
            f"{from_sha}..{to_sha}",
        ]
        if paths:
            safe_paths = [_normalize_repo_path(p) for p in paths[:200]]
            if not safe_paths:
                return ""
            args.extend(["--", *safe_paths])
        else:
            args.append("--")
            args.extend(f":(exclude){pat}" for pat in DEFAULT_DIFF_EXCLUDES)
            args.extend(f":(exclude)**/{pat}" for pat in DEFAULT_DIFF_EXCLUDES if "*" not in pat)
        rc, stdout_b, _ = await self._git_raw(*args, timeout=20.0)
        if rc != 0:
            return ""
        out = stdout_b.decode("utf-8", errors="replace")
        if len(out) > max_chars:
            out = out[:max_chars] + f"\n... [truncated at {max_chars} chars]"
        return out

    async def commits_between(
        self,
        from_sha: str,
        to_sha: str,
        *,
        paths: list[str] | None = None,
        limit: int = 20,
    ) -> list[tuple[str, str]]:
        if not _is_valid_sha(from_sha) or not _is_valid_sha(to_sha):
            return []
        n = max(1, min(limit, 50))
        args = ["log", f"-n{n}", "--format=%H\t%s", f"{from_sha}..{to_sha}"]
        if paths:
            safe_paths = [_normalize_repo_path(p) for p in paths[:50]]
            if safe_paths:
                args.extend(["--", *safe_paths])
        rc, stdout_b, _ = await self._git_raw(*args, timeout=20.0)
        if rc != 0:
            return []
        commits: list[tuple[str, str]] = []
        for line in stdout_b.decode("utf-8", errors="replace").splitlines():
            parts = line.split("\t", 1)
            if len(parts) == 2 and _is_valid_sha(parts[0].strip()):
                commits.append((parts[0].strip(), parts[1].strip()))
        return commits

    async def collect_rule_files(
        self, changed_files: list[str], *, max_total_chars: int = 50_000
    ) -> list[tuple[str, str]]:
        stage = await self.stage_files_for_checks(changed_files, include_rules=True)
        return await asyncio.to_thread(
            collect_repo_rule_files,
            stage,
            changed_files,
            max_total_chars=max_total_chars,
        )

    async def run_prechecks(
        self,
        changed_files: list[str],
        *,
        repo_full_name: str | None = None,
        enable_semgrep: bool = False,
        semgrep_bin: str = "semgrep",
        semgrep_configs: Sequence[str] = (),
        hunk_map: dict[str, set[int]] | None = None,
        semgrep_timeout: float = 30.0,
    ) -> list[PrecheckWarning]:
        stage = await self.stage_files_for_checks(changed_files, include_rules=False)
        scoped = changed_files[:MAX_BARE_STAGED_FILES]

        def _sync_det() -> list[PrecheckWarning]:
            return [
                *check_django_migration_leaves(stage, scoped),
                *check_paired_artifacts(stage, scoped, repo_full_name=repo_full_name),
            ]

        warnings = await asyncio.to_thread(_sync_det)
        if enable_semgrep:
            warnings.extend(
                await _run_semgrep_async(
                    stage,
                    scoped,
                    semgrep_bin=semgrep_bin,
                    extra_configs=semgrep_configs,
                    hunk_map=hunk_map,
                    timeout=semgrep_timeout,
                    max_files=MAX_BARE_STAGED_FILES,
                    semaphore=self._semgrep_semaphore(),
                )
            )
        return warnings

    async def run_runtime_verify(
        self, changed_files: Sequence[str], *, timeout_seconds: float = 45.0
    ) -> list[dict[str, Any]]:
        py_changed = [p for p in changed_files if p.endswith(".py")][:30]
        if not py_changed:
            return []
        stage = await self.stage_files_for_checks(py_changed, include_rules=False)
        return await _run_runtime_verify_async(
            stage,
            py_changed,
            timeout_seconds=timeout_seconds,
            semaphore=self._git_semaphore(),
        )

    async def suggest_reviewers(
        self,
        touched_paths: Sequence[str],
        *,
        pr_author: str = "",
        max_reviewers: int = 3,
    ) -> dict[str, Any]:
        cleaned_paths = [p.strip().lstrip("/") for p in touched_paths if p and p.strip()]
        if not cleaned_paths:
            return {"reviewers": [], "teams": [], "source": "none", "matched_paths": []}

        raw_codeowners: str | None = None
        for rel in _CODEOWNERS_LOCATIONS:
            blob = await self._read_blob_bytes(rel)
            if blob is not None:
                raw_codeowners = blob.decode("utf-8", errors="replace")[:200_000]
                break

        safe_paths = [p for p in cleaned_paths[:20] if not p.startswith("-") and ".." not in p]
        emails: list[str] = []
        if safe_paths:
            try:
                rc, stdout_b, _ = await self._git_raw(
                    "log",
                    "-n",
                    "40",
                    "--no-merges",
                    "--format=%ae",
                    self.head_sha,
                    "--",
                    *safe_paths,
                    timeout=10.0,
                )
                if rc == 0:
                    emails = stdout_b.decode("utf-8", errors="replace").splitlines()
            except (OSError, TimeoutError):
                emails = []
        return _extract_reviewers_from_codeowners_and_emails(
            raw_codeowners,
            emails,
            cleaned_paths,
            pr_author=pr_author,
            max_reviewers=max_reviewers,
        )

    def close(self) -> None:
        if self._stage_finalizer is not None:
            self._stage_finalizer()
            self._stage_finalizer = None
        self._stage_dir = None
        self._staged_paths.clear()

    async def aclose(self) -> None:
        self.close()

    async def __aenter__(self) -> BareMirrorWorkspace:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()


def _acquire_flock_file(
    lock_path: Path, state: dict[str, Any], guard: threading.Lock
) -> Any:
    """Open `lock_path` and acquire an exclusive cross-process flock (cancellation-safe)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_file = open(lock_path, "a+")
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
    except BaseException:
        lock_file.close()
        raise
    with guard:
        if state["cancelled"]:
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            finally:
                lock_file.close()
            return None
        state["file"] = lock_file
        return lock_file


def _release_flock_file(lock_file: Any) -> None:
    """Release an exclusive flock and close the underlying lock file."""
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    finally:
        lock_file.close()


class AsyncMirrorManager:
    """Async mirror manager adding singleflight `git fetch` deduplication and bare-mirror workspaces."""

    def __init__(
        self,
        mirrors_dir: Path,
        worktrees_dir: Path,
        *,
        github_token: str | None = None,
        singleflight: FetchSingleflight | None = None,
        git_semaphore: asyncio.Semaphore | None = None,
        semgrep_semaphore: asyncio.Semaphore | None = None,
    ) -> None:
        self._sync = MirrorManager(mirrors_dir, worktrees_dir, github_token=github_token)
        self.mirrors_dir = self._sync.mirrors_dir
        self.worktrees_dir = self._sync.worktrees_dir
        self.github_token = github_token
        self._singleflight = singleflight or get_fetch_singleflight()
        self._git_sem = git_semaphore
        self._semgrep_sem = semgrep_semaphore
        self._loop_locks: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, dict[str, asyncio.Lock]
        ] = weakref.WeakKeyDictionary()

    def _git_semaphore(self) -> asyncio.Semaphore:
        return self._git_sem or get_git_semaphore()

    def _semgrep_semaphore(self) -> asyncio.Semaphore:
        return self._semgrep_sem or get_semgrep_semaphore()

    def _async_lock_for(self, slug: str) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        table = self._loop_locks.get(loop)
        if table is None:
            table = {}
            self._loop_locks[loop] = table
        lock = table.get(slug)
        if lock is None:
            lock = asyncio.Lock()
            table[slug] = lock
        return lock

    @asynccontextmanager
    async def _repo_lock(self, repo_full_name: str) -> AsyncIterator[None]:
        """Serialize git mirror mutations across both coroutines and separate worker processes."""
        slug = repo_full_name.replace("/", "__")
        lock_path = self.mirrors_dir / f"{slug}.lock"
        async with self._async_lock_for(slug):
            guard = threading.Lock()
            state: dict[str, Any] = {"cancelled": False, "file": None}
            lock_file: Any = None
            try:
                lock_file = await asyncio.to_thread(_acquire_flock_file, lock_path, state, guard)
            except BaseException:
                with guard:
                    state["cancelled"] = True
                    leaked = state["file"]
                    state["file"] = None
                if leaked is not None:
                    _release_flock_file(leaked)
                raise
            try:
                yield
            finally:
                with guard:
                    to_release = state["file"] or lock_file
                    state["file"] = None
                if to_release is not None:
                    _release_flock_file(to_release)

    async def _has_commit(self, git_dir: Path, sha: str) -> bool:
        _validate_sha(sha, "git SHA")
        rc, _, _ = await _run_subprocess(
            ["git", "--git-dir", str(git_dir), "cat-file", "-e", f"{sha}^{{commit}}"],
            env=_sanitized_env(),
            semaphore=self._git_semaphore(),
            timeout=10.0,
        )
        return rc == 0

    async def ensure_commits(
        self,
        repo_full_name: str,
        shas: list[str],
        *,
        pr_number: int | None = None,
        local_source_repo: Path | None = None,
    ) -> Path:
        """Ensure bare mirror has all `shas`, deduplicating concurrent fetches per `(repo, sha)`."""
        if local_source_repo and (local_source_repo / ".git").exists():
            git_dir = (local_source_repo / ".git").resolve()
        else:
            git_dir = self._sync._mirror_path(repo_full_name)
            if not git_dir.exists():

                async def _clone_bare() -> Path:
                    async with self._repo_lock(repo_full_name):
                        if git_dir.exists():
                            return git_dir
                        slug = repo_full_name.replace("/", "__")
                        tmp_dir = self.mirrors_dir / f".{slug}.tmp-{uuid.uuid4().hex}"
                        url = f"https://github.com/{repo_full_name}.git"
                        cmd = [*_git_fetch_args(), "clone", "--bare", url, str(tmp_dir)]
                        try:
                            with git_network_env(self.github_token) as net_env:
                                rc, _, stderr_b = await _run_subprocess(
                                    cmd,
                                    env=net_env,
                                    semaphore=self._git_semaphore(),
                                    timeout=180.0,
                                )
                            if rc != 0:
                                raise RuntimeError(
                                    f"git clone --bare failed for {repo_full_name} (exit {rc}): "
                                    f"{stderr_b.decode('utf-8', errors='replace').strip()[:400]}"
                                )
                            cfg_rc, _, cfg_stderr_b = await _run_subprocess(
                                [
                                    "git",
                                    *_UNTRUSTED_GIT_CONFIG_ARGS,
                                    "--git-dir",
                                    str(tmp_dir),
                                    "config",
                                    "core.symlinks",
                                    "false",
                                ],
                                env=_sanitized_env(),
                                semaphore=self._git_semaphore(),
                                timeout=10.0,
                            )
                            if cfg_rc != 0:
                                raise RuntimeError(
                                    f"git config core.symlinks failed for {repo_full_name} (exit {cfg_rc}): "
                                    f"{cfg_stderr_b.decode('utf-8', errors='replace').strip()[:400]}"
                                )
                            if git_dir.exists():
                                return git_dir
                            try:
                                os.replace(tmp_dir, git_dir)
                            except OSError:
                                if git_dir.exists():
                                    return git_dir
                                raise
                            return git_dir
                        finally:
                            if tmp_dir.exists():
                                await asyncio.to_thread(shutil.rmtree, tmp_dir, True)

                await self._singleflight.run(repo_full_name, "__clone__", _clone_bare)

        unique_shas = [s for s in dict.fromkeys(shas) if s]
        for sha in unique_shas:
            if await self._has_commit(git_dir, sha):
                continue

            async def _fetch_sha(target_sha: str = sha) -> Path:
                async with self._repo_lock(repo_full_name):
                    if await self._has_commit(git_dir, target_sha):
                        return git_dir
                    fetch_targets = [target_sha]
                    if pr_number is not None:
                        fetch_targets.append(
                            f"+refs/pull/{pr_number}/head:refs/bisect/pr-{pr_number}"
                        )
                    cmd = [
                        *_git_fetch_args(),
                        "--git-dir",
                        str(git_dir),
                        "fetch",
                        "--no-tags",
                        "origin",
                        *fetch_targets,
                    ]
                    with git_network_env(self.github_token) as net_env:
                        rc, _, stderr_b = await _run_subprocess(
                            cmd,
                            env=net_env,
                            semaphore=self._git_semaphore(),
                            timeout=90.0,
                        )
                        if rc != 0:
                            fb_cmd = [
                                *_git_fetch_args(),
                                "--git-dir",
                                str(git_dir),
                                "fetch",
                                "--no-tags",
                                "origin",
                            ]
                            rc2, _, stderr_b2 = await _run_subprocess(
                                fb_cmd,
                                env=net_env,
                                semaphore=self._git_semaphore(),
                                timeout=90.0,
                            )
                            if rc2 != 0:
                                raise RuntimeError(
                                    f"git fetch failed for {repo_full_name} (exit {rc2}): "
                                    f"{stderr_b2.decode('utf-8', errors='replace').strip()[:400]}"
                                )
                    return git_dir

            await self._singleflight.run(repo_full_name, sha, _fetch_sha)

        return git_dir

    @asynccontextmanager
    async def open_bare_workspace(
        self,
        repo_full_name: str,
        *,
        base_sha: str,
        head_sha: str,
        prev_reviewed_sha: str | None = None,
        pr_number: int | None = None,
        local_source_repo: Path | None = None,
    ) -> AsyncIterator[BareMirrorWorkspace]:
        shas = [s for s in (base_sha, head_sha, prev_reviewed_sha) if s]
        git_dir = await self.ensure_commits(
            repo_full_name, shas, pr_number=pr_number, local_source_repo=local_source_repo
        )
        ws = BareMirrorWorkspace(
            git_dir,
            base_sha=base_sha,
            head_sha=head_sha,
            git_semaphore=self._git_sem,
            semgrep_semaphore=self._semgrep_sem,
        )
        try:
            yield ws
        finally:
            await ws.aclose()

    @asynccontextmanager
    async def open_worktree_workspace(
        self,
        repo_full_name: str,
        *,
        base_sha: str,
        head_sha: str,
        prev_reviewed_sha: str | None = None,
        pr_number: int | None = None,
        local_source_repo: Path | None = None,
    ) -> AsyncIterator[LocalWorktreeWorkspace]:
        shas = [s for s in (base_sha, head_sha, prev_reviewed_sha) if s]
        git_dir = await self.ensure_commits(
            repo_full_name, shas, pr_number=pr_number, local_source_repo=local_source_repo
        )
        wt_path = self.worktrees_dir / f"{repo_full_name.replace('/', '__')}-{uuid.uuid4().hex[:10]}"
        try:
            async with self._repo_lock(repo_full_name):
                rc, _, stderr_b = await _run_subprocess(
                    [
                        "git",
                        *_UNTRUSTED_GIT_CONFIG_ARGS,
                        "--git-dir",
                        str(git_dir),
                        "worktree",
                        "add",
                        "--detach",
                        "--force",
                        str(wt_path),
                        head_sha,
                    ],
                    env=_sanitized_env(),
                    semaphore=self._git_semaphore(),
                    timeout=60.0,
                )
                if rc != 0:
                    raise RuntimeError(
                        f"git worktree add failed for {repo_full_name}@{head_sha[:7]}: "
                        f"{stderr_b.decode('utf-8', errors='replace').strip()[:400]}"
                    )
            ws = LocalWorktreeWorkspace(
                WorktreeSandbox(wt_path, base_sha=base_sha, head_sha=head_sha),
                git_semaphore=self._git_sem,
                semgrep_semaphore=self._semgrep_sem,
            )
            yield ws
        finally:
            if wt_path.exists():
                async with self._repo_lock(repo_full_name):
                    await _run_subprocess(
                        [
                            "git",
                            *_UNTRUSTED_GIT_CONFIG_ARGS,
                            "--git-dir",
                            str(git_dir),
                            "worktree",
                            "remove",
                            "--force",
                            str(wt_path),
                        ],
                        env=_sanitized_env(),
                        semaphore=self._git_semaphore(),
                        timeout=30.0,
                    )
                    await asyncio.to_thread(shutil.rmtree, wt_path, True)


def _parse_diff_added_lines(raw: str) -> dict[str, set[int]]:
    mapping: dict[str, set[int]] = {}
    current_file: str | None = None
    for line in raw.splitlines():
        file_m = DIFF_FILE_RE.match(line)
        if file_m:
            current_file = file_m.group(1)
            mapping.setdefault(current_file, set())
            continue
        hunk_m = HUNK_HEADER_RE.match(line)
        if hunk_m and current_file:
            start = int(hunk_m.group(1))
            count = int(hunk_m.group(2)) if hunk_m.group(2) is not None else 1
            mapping[current_file].update(range(start, start + max(count, 1)))
    return mapping


def _format_pr_commits(raw: str) -> str:
    if not raw:
        return "(no commits)"
    formatted: list[str] = []
    for line in raw.splitlines():
        parts = line.split("\t", 2)
        if len(parts) < 3:
            continue
        sha, parents, subject = parts
        kind = "merge" if len(parents.split()) > 1 else "commit"
        formatted.append(f"- {sha} [{kind}] {subject[:160]}")
    return "\n".join(formatted) if formatted else "(no commits)"
