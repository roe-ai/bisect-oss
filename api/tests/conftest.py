"""Pytest safeguards preventing tests from accidentally executing the real host `agy` CLI.

On macOS developer machines where `/Users/.../.local/bin/agy` is installed on PATH,
running `agy` with a temporary/isolated HOME (as `get_agy_usage()` does) triggers
`/usr/bin/security` Keychain prompts (`errSecNoDefaultKeychain`) and live network calls.
Tests should mock `agy` helpers or point `agy_bin` at a fake script inside `tmp_path`.
Set `BISECT_ALLOW_REAL_AGY_IN_TESTS=1` to opt into running the real binary explicitly.
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

from roe_bisect.server import app as app_mod

ALLOW_REAL_AGY_ENV = "BISECT_ALLOW_REAL_AGY_IN_TESTS"
_REAL_AGY_BASENAMES = frozenset({"agy", "agy.exe"})


def _allow_real_agy() -> bool:
    return os.environ.get(ALLOW_REAL_AGY_ENV, "").strip().lower() in {"1", "true", "yes"}


def _allowed_temp_roots(basetemp: Path) -> tuple[Path, ...]:
    candidates = [Path(tempfile.gettempdir()), basetemp]
    if Path("/tmp").exists():
        candidates.append(Path("/tmp"))
    roots: list[Path] = []
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved not in roots:
            roots.append(resolved)
    return tuple(roots)


def _is_within_roots(path_str: str, roots: tuple[Path, ...]) -> bool:
    try:
        resolved = Path(path_str).resolve(strict=False)
    except OSError:
        return False
    return any(resolved == root or resolved.is_relative_to(root) for root in roots)


def _is_real_agy_executable(
    exe: str,
    orig_which: Callable[..., str | None],
    temp_roots: tuple[Path, ...],
    *,
    path: str | None = None,
) -> bool:
    cleaned = exe.strip()
    if not cleaned:
        return False
    has_sep = os.path.sep in cleaned or (os.path.altsep is not None and os.path.altsep in cleaned)
    resolved = cleaned if has_sep else (orig_which(cleaned, path=path) or cleaned)
    if _is_within_roots(resolved, temp_roots):
        return False
    base = Path(cleaned).name.lower()
    if base in _REAL_AGY_BASENAMES:
        return True
    try:
        resolved_base = Path(resolved).resolve(strict=False).name.lower()
    except OSError:
        resolved_base = Path(resolved).name.lower()
    return resolved_base in _REAL_AGY_BASENAMES


def _extract_command_executables(args: Any, executable: Any) -> list[str]:
    if executable is not None:
        try:
            return [os.fsdecode(os.fspath(executable))]
        except TypeError:
            return [str(executable)]

    candidates: list[str] = []
    if isinstance(args, (str, bytes, os.PathLike)):
        raw = os.fsdecode(os.fspath(args))
        candidates.append(raw)
        try:
            parts = shlex.split(raw)
        except ValueError:
            parts = raw.split()
        if parts and parts[0] != raw:
            candidates.append(parts[0])
    elif isinstance(args, Sequence) and len(args) > 0:
        first = args[0]
        try:
            candidates.append(os.fsdecode(os.fspath(first)))
        except TypeError:
            candidates.append(str(first))
    return candidates


@pytest.fixture(autouse=True)
def _block_real_agy_cli(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[None]:
    """Prevent tests from accidentally discovering or spawning the real host `agy` binary."""
    app_mod._clear_agy_caches()
    temp_roots = _allowed_temp_roots(tmp_path_factory.getbasetemp())
    orig_which = shutil.which
    orig_popen = subprocess.Popen

    def _guarded_which(
        cmd: Any, mode: int = os.F_OK | os.X_OK, path: str | None = None
    ) -> str | None:
        resolved = orig_which(cmd, mode=mode, path=path)
        if resolved is None or _allow_real_agy():
            return resolved
        if _is_real_agy_executable(resolved, orig_which, temp_roots, path=path):
            return None
        return resolved

    class _GuardedPopen(orig_popen):  # type: ignore[type-arg,misc]
        def __init__(self, args: Any, *pargs: Any, **kwargs: Any) -> None:
            if not _allow_real_agy():
                env_arg = kwargs.get("env")
                env_path = env_arg.get("PATH") if isinstance(env_arg, dict) else None
                for exe in _extract_command_executables(args, kwargs.get("executable")):
                    if _is_real_agy_executable(exe, orig_which, temp_roots, path=env_path):
                        raise RuntimeError(
                            f"Blocked execution of real `agy` CLI in pytest ({exe!r}). "
                            "Mock `get_agy_usage` / `get_agy_auth_status` / `_run_agy_streaming`, "
                            "use a fake script inside `tmp_path`, or set "
                            f"{ALLOW_REAL_AGY_ENV}=1 to opt in."
                        )
            super().__init__(args, *pargs, **kwargs)

    monkeypatch.setattr(shutil, "which", _guarded_which)
    monkeypatch.setattr(subprocess, "Popen", _GuardedPopen)
    try:
        yield
    finally:
        app_mod._clear_agy_caches()
