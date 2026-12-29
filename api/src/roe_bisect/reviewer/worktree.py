"""Managed bare git mirrors and read-only ephemeral worktrees for PR review."""
from __future__ import annotations

import fcntl
import logging
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

logger = logging.getLogger(__name__)

SENSITIVE_ENV_KEYS = frozenset(
    {
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITHUB_APP_PRIVATE_KEY_PATH",
        "GITHUB_APP_PRIVATE_KEY_PEM",
        "GITHUB_APP_PRIVATE_KEY",
        "BISECT_ENCRYPTION_KEYS",
        "GREPTILE_API_KEY",
        "BISECT_LINEAR_API_KEY",
        "DATABASE_URL",
        "POSTGRES_PASSWORD",
        "GITHUB_WEBHOOK_SECRET",
        "GITHUB_OAUTH_CLIENT_SECRET",
        "BISECT_SESSION_SECRET",
        "BISECT_INTERNAL_DISPATCH_SECRET",
        "BISECT_SETUP_TOKEN",
        "BISECT_SLACK_WEBHOOK_URL",
        "BISECT_ONCALL_SLACK_WEBHOOK_URL",
        "BISECT_SLACK_BOT_TOKEN",
        "BISECT_SLACK_SIGNING_SECRET",
        "BISECT_SENTRY_WEBHOOK_SECRET",
        "BISECT_DATADOG_WEBHOOK_SECRET",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "BISECT_STRIPE_SECRET_KEY",
        "BISECT_STRIPE_WEBHOOK_SECRET",
        "BISECT_R2_ACCESS_KEY_ID",
        "BISECT_R2_SECRET_ACCESS_KEY",
        "BISECT_CF_SAAS_API_TOKEN",
        "BISECT_CF_SAAS_ZONE_ID",
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_API_KEY",
        "CLOUDFLARE_ACCOUNT_ID",
        "CF_API_TOKEN",
        "CF_API_KEY",
        "BISECT_SANDBOX_RUNNER_URL",
        "BISECT_CLOUDFLARE_COORDINATOR_URL",
    }
)

# Strict allowlist of non-secret runtime environment variables forwarded into
# subprocesses (git, scanners, local test runners). Everything else (including
# any newly added API keys, cloud tokens, or database URLs) is stripped by default.
SAFE_SUBPROCESS_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LANGUAGE",
        "LC_ALL",
        "LC_CTYPE",
        "LC_MESSAGES",
        "TERM",
        "TZ",
        "TMPDIR",
        "TMP",
        "TEMP",
        "CI",
        "NO_COLOR",
        "FORCE_COLOR",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_STATE_HOME",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "VIRTUAL_ENV",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
        "PYTHONDONTWRITEBYTECODE",
        "UV_CACHE_DIR",
        "UV_PYTHON_INSTALL_DIR",
        "UV_NO_PROGRESS",
        "NODE_ENV",
        "NPM_CONFIG_CACHE",
        "PNPM_HOME",
        "COREPACK_HOME",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "GOPATH",
        "GOMODCACHE",
        "GOCACHE",
        "GOROOT",
        "TRIVY_CACHE_DIR",
        "SEMGREP_USER_AGENT_APPEND",
    }
)

HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
DIFF_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")
SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
DEFAULT_DIFF_EXCLUDES: tuple[str, ...] = (
    "uv.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "*.min.js",
    "*.min.css",
    "*.map",
    "*.snap",
)


_UNTRUSTED_GIT_CONFIG_ARGS: tuple[str, ...] = (
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.symlinks=false",
    "-c",
    "submodule.recurse=false",
)


def _sanitized_env() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k in SAFE_SUBPROCESS_ENV_KEYS and k not in SENSITIVE_ENV_KEYS
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    return env


def _git_fetch_args(_token: str | None = None) -> list[str]:
    """Return hardened git invocation prefix for network ops (never embeds tokens in argv)."""
    return [
        "git",
        *_UNTRUSTED_GIT_CONFIG_ARGS,
        "-c",
        "protocol.version=2",
        "-c",
        "credential.helper=",
        "-c",
        "http.lowSpeedLimit=1000",
        "-c",
        "http.lowSpeedTime=30",
    ]


@contextmanager
def git_network_env(token: str | None) -> Generator[dict[str, str], None, None]:
    """Yield a sanitized git env with an ephemeral 0700 GIT_ASKPASS helper when `token` is set."""
    env = _sanitized_env()
    cleaned_token = (token or "").strip()
    if not cleaned_token:
        yield env
        return
    askpass_dir = Path(tempfile.mkdtemp(prefix="bisect-askpass-"))
    try:
        os.chmod(askpass_dir, 0o700)
        script_path = askpass_dir / "askpass.sh"
        quoted = shlex.quote(cleaned_token)
        script_body = (
            "#!/bin/sh\n"
            'case "$1" in\n'
            '  *[Uu]sername*"\'https://github.com\'"*|*[Uu]sername*"\'https://github.com/"*)\n'
            "    printf '%s\\n' 'x-access-token'\n"
            "    ;;\n"
            '  *[Pp]assword*"\'https://x-access-token@github.com\'"*'
            '|*[Pp]assword*"\'https://x-access-token@github.com/"*'
            '|*[Pp]assword*"\'https://github.com\'"*'
            '|*[Pp]assword*"\'https://github.com/"*)\n'
            f"    printf '%s\\n' {quoted}\n"
            "    ;;\n"
            "  *)\n"
            "    printf '%s\\n' ''\n"
            "    ;;\n"
            "esac\n"
        )
        fd = os.open(str(script_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        try:
            os.write(fd, script_body.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(script_path, 0o700)
        env["GIT_ASKPASS"] = str(script_path)
        env["GIT_TERMINAL_PROMPT"] = "0"
        yield env
    finally:
        shutil.rmtree(askpass_dir, ignore_errors=True)


class WorktreeSandbox:
    """Read-only inspection API strictly confined to a single checked-out directory."""

    def __init__(self, root: Path, base_sha: str, head_sha: str) -> None:
        self.root = root.resolve()
        self.base_sha = base_sha
        self.head_sha = head_sha
        self._env = _sanitized_env()
        self._merge_base_cache: tuple[str, str, str] | None = None

    @property
    def effective_base_sha(self) -> str:
        """Resolve `git merge-base <base_sha> <head_sha>` so PR diffs match GitHub's 3-dot view.

        Falls back to `self.base_sha` when commits share no common ancestor or SHAs are symbolic/invalid.
        """
        if (
            self._merge_base_cache is not None
            and self._merge_base_cache[0] == self.base_sha
            and self._merge_base_cache[1] == self.head_sha
        ):
            return self._merge_base_cache[2]
        resolved = self.base_sha
        if SHA_RE.match(self.base_sha) and SHA_RE.match(self.head_sha):
            try:
                proc = subprocess.run(
                    [
                        "git",
                        "-c",
                        "core.hooksPath=/dev/null",
                        "merge-base",
                        self.base_sha,
                        self.head_sha,
                    ],
                    cwd=self.root,
                    env=self._env,
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    check=False,
                )
                cand = proc.stdout.strip()
                if proc.returncode == 0 and SHA_RE.match(cand):
                    resolved = cand
            except (OSError, subprocess.TimeoutExpired):
                pass
        self._merge_base_cache = (self.base_sha, self.head_sha, resolved)
        return resolved

    def _diff_range(self, since_sha: str | None = None) -> str:
        base = since_sha or self.effective_base_sha
        return f"{base}..{self.head_sha}"

    def _run(self, cmd: list[str], *, max_chars: int = 40_000, timeout: float = 20.0) -> str:
        proc = subprocess.run(
            cmd,
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
        out = proc.stdout if proc.returncode in (0, 1) else (proc.stdout + "\n" + proc.stderr)
        if len(out) > max_chars:
            out = out[:max_chars] + f"\n... [truncated at {max_chars} chars]"
        return out

    def resolve_safe(self, rel_path: str) -> Path:
        cleaned = rel_path.lstrip("/")
        if not cleaned or "\x00" in cleaned:
            raise ValueError(f"Invalid path: {rel_path!r}")
        candidate = (self.root / cleaned).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError as exc:
            raise ValueError(f"Path escapes repository worktree: {rel_path!r}") from exc
        return candidate

    def list_changed_files(self, *, since_sha: str | None = None) -> list[str]:
        diff_range = self._diff_range(since_sha)
        out = self._run(
            ["git", "-c", "core.hooksPath=/dev/null", "diff", "--name-only", diff_range],
            max_chars=200_000,
        )
        return sorted(line.strip() for line in out.splitlines() if line.strip())

    def diff_stat(
        self, *, since_sha: str | None = None, paths: list[str] | None = None
    ) -> tuple[int, int, str]:
        diff_range = self._diff_range(since_sha)
        tail: list[str] = []
        if paths is not None:
            safe_paths = [str(self.resolve_safe(p).relative_to(self.root)) for p in paths[:200]]
            if not safe_paths:
                return 0, 0, ""
            tail = ["--", *safe_paths]
        numstat = self._run(
            ["git", "-c", "core.hooksPath=/dev/null", "diff", "--numstat", diff_range, *tail],
            max_chars=100_000,
        )
        adds = 0
        dels = 0
        for line in numstat.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
                adds += int(parts[0])
                dels += int(parts[1])
        stat = self._run(
            ["git", "-c", "core.hooksPath=/dev/null", "diff", "--stat", diff_range, *tail],
            max_chars=30_000,
        )
        return adds, dels, stat.strip()

    def diff_code_churn(
        self, paths: list[str], *, since_sha: str | None = None
    ) -> tuple[int, int]:
        """Count added/deleted lines across `paths` excluding lockfiles, maps, and snapshots."""
        if not paths:
            return 0, 0
        diff_range = self._diff_range(since_sha)
        safe_paths = [str(self.resolve_safe(p).relative_to(self.root)) for p in paths[:200]]
        if not safe_paths:
            return 0, 0
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "diff",
            "--numstat",
            diff_range,
            "--",
            *safe_paths,
            *(f":(exclude){pat}" for pat in DEFAULT_DIFF_EXCLUDES),
            *(f":(exclude)**/{pat}" for pat in DEFAULT_DIFF_EXCLUDES if "*" not in pat),
        ]
        numstat = self._run(cmd, max_chars=100_000)
        adds = 0
        dels = 0
        for line in numstat.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
                adds += int(parts[0])
                dels += int(parts[1])
        return adds, dels

    def get_diff(
        self,
        *,
        since_sha: str | None = None,
        paths: list[str] | None = None,
        context_lines: int = 3,
        max_chars: int = 45_000,
        exclude_generated: bool | None = None,
    ) -> str:
        diff_range = self._diff_range(since_sha)
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "diff",
            f"-U{max(0, min(context_lines, 15))}",
            "--no-ext-diff",
            diff_range,
        ]
        drop_noise = (paths is None) if exclude_generated is None else exclude_generated
        cmd.append("--")
        if paths:
            safe_paths = [str(self.resolve_safe(p).relative_to(self.root)) for p in paths[:200]]
            cmd.extend(safe_paths)
        else:
            cmd.append(".")
        if drop_noise:
            cmd.extend(f":(exclude){pat}" for pat in DEFAULT_DIFF_EXCLUDES)
            cmd.extend(f":(exclude)**/{pat}" for pat in DEFAULT_DIFF_EXCLUDES if "*" not in pat)
        return self._run(cmd, max_chars=max_chars)

    def read_file(self, path: str, *, start_line: int = 1, end_line: int = 250) -> str:
        target = self.resolve_safe(path)
        if not target.is_file():
            return f"ERROR: file not found: {path}"
        start = max(1, start_line)
        end = max(start, min(end_line, start + 399))
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        if start > total:
            return f"ERROR: start_line {start} exceeds file length ({total} lines) in {path}"
        slice_lines = lines[start - 1 : end]
        numbered = "\n".join(f"{idx}: {text}" for idx, text in enumerate(slice_lines, start=start))
        header = f"# {path} (lines {start}-{min(end, total)} of {total})\n"
        out = header + numbered
        return out[:36_000]

    def count_lines(self, path: str) -> int | None:
        try:
            target = self.resolve_safe(path)
        except ValueError:
            return None
        if not target.is_file():
            return None
        with target.open("rb") as fh:
            return sum(1 for _ in fh)

    def verify_line_anchor(self, path: str, start_line: int, end_line: int) -> bool:
        total = self.count_lines(path)
        if total is None or total == 0:
            return False
        return 1 <= start_line <= end_line <= total

    def diff_added_lines(self, *, since_sha: str | None = None) -> dict[str, set[int]]:
        """Map repo-relative file path -> set of 1-based right-side lines covered by diff hunks."""
        raw = self.get_diff(since_sha=since_sha, context_lines=3, max_chars=2_000_000)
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

    def rg_search(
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
            target = self.resolve_safe(cleaned_path)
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
            out = self._run(cmd, max_chars=12_000)
        else:
            cmd = ["git", "-c", "core.hooksPath=/dev/null", "grep", "-n", "-E", "--", pattern]
            if glob:
                cmd.append(f"{target_rel}/{glob}" if target_rel != "." else glob)
            elif target_rel != ".":
                cmd.append(target_rel)
            out = self._run(cmd, max_chars=12_000)
        lines = out.splitlines()
        if len(lines) > cap:
            return "\n".join(lines[:cap]) + f"\n... [{len(lines) - cap} more matching lines omitted]"
        return out.strip() or "(no matches)"

    def git_log(self, path: str | None = None, *, limit: int = 10) -> str:
        n = max(1, min(limit, 30))
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "log",
            f"-n{n}",
            "--format=%h %ad %an: %s",
            "--date=short",
            self.head_sha,
        ]
        if path:
            safe = str(self.resolve_safe(path).relative_to(self.root))
            cmd.extend(["--", safe])
        return self._run(cmd, max_chars=12_000).strip() or "(no commits)"

    def pr_commits(self, *, limit: int = 15) -> str:
        """Summarize commits unique to `base_sha..head_sha` with commit/merge kind and subject."""
        n = max(1, min(limit, 30))
        out = self._run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "log",
                f"-n{n}",
                "--format=%h\t%p\t%s",
                f"{self.base_sha}..{self.head_sha}",
            ],
            max_chars=4_000,
        ).strip()
        if not out:
            return "(no commits)"
        formatted: list[str] = []
        for line in out.splitlines():
            parts = line.split("\t", 2)
            if len(parts) < 3:
                continue
            sha, parents, subject = parts
            kind = "merge" if len(parents.split()) > 1 else "commit"
            formatted.append(f"- {sha} [{kind}] {subject[:160]}")
        return "\n".join(formatted) if formatted else "(no commits)"

    def git_blame(self, path: str, *, start_line: int, end_line: int) -> str:
        safe = str(self.resolve_safe(path).relative_to(self.root))
        start = max(1, start_line)
        end = max(start, min(end_line, start + 60))
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "blame",
            "--date=short",
            f"-L{start},{end}",
            self.head_sha,
            "--",
            safe,
        ]
        return self._run(cmd, max_chars=16_000).strip()

    def has_commit(self, sha: str | None) -> bool:
        if not sha or not SHA_RE.match(sha):
            return False
        proc = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "cat-file", "-e", f"{sha}^{{commit}}"],
            cwd=self.root,
            env=self._env,
            capture_output=True,
            timeout=10.0,
            check=False,
        )
        return proc.returncode == 0

    def resolve_parent(self, sha: str, *, parent_index: int = 1) -> str | None:
        if not sha or not SHA_RE.match(sha) or parent_index < 1:
            return None
        proc = subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "rev-parse",
                "--verify",
                f"{sha}^{parent_index}",
            ],
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if proc.returncode != 0:
            return None
        resolved = proc.stdout.strip()
        return resolved if SHA_RE.match(resolved) else None

    def parent_count(self, sha: str) -> int:
        if not sha or not SHA_RE.match(sha):
            return 0
        proc = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "rev-list", "--parents", "-n", "1", sha],
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if proc.returncode != 0:
            return 0
        parts = proc.stdout.strip().split()
        return max(0, len(parts) - 1)

    def is_ancestor(self, ancestor_sha: str, descendant_sha: str) -> bool:
        if not SHA_RE.match(ancestor_sha) or not SHA_RE.match(descendant_sha):
            return False
        proc = subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "merge-base",
                "--is-ancestor",
                ancestor_sha,
                descendant_sha,
            ],
            cwd=self.root,
            env=self._env,
            capture_output=True,
            timeout=10.0,
            check=False,
        )
        return proc.returncode == 0

    def changed_files_between(
        self, from_sha: str, to_sha: str, *, paths: list[str] | None = None
    ) -> list[str]:
        if not SHA_RE.match(from_sha) or not SHA_RE.match(to_sha):
            return []
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "diff",
            "--name-only",
            f"{from_sha}..{to_sha}",
        ]
        if paths is not None:
            safe_paths = [str(self.resolve_safe(p).relative_to(self.root)) for p in paths[:200]]
            if not safe_paths:
                return []
            cmd.extend(["--", *safe_paths])
        proc = subprocess.run(
            cmd,
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20.0,
            check=False,
        )
        if proc.returncode != 0:
            return []
        return sorted(line.strip() for line in proc.stdout.splitlines() if line.strip())

    def renamed_paths_between(self, from_sha: str, to_sha: str) -> dict[str, str]:
        if not SHA_RE.match(from_sha) or not SHA_RE.match(to_sha):
            return {}
        proc = subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "diff",
                "-M",
                "--name-status",
                f"{from_sha}..{to_sha}",
            ],
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20.0,
            check=False,
        )
        if proc.returncode != 0:
            return {}
        renames: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3 and parts[0].startswith("R"):
                renames[parts[1].strip()] = parts[2].strip()
        return renames

    def diff_between(
        self,
        from_sha: str,
        to_sha: str,
        *,
        paths: list[str] | None = None,
        context_lines: int = 3,
        max_chars: int = 12_000,
    ) -> str:
        if not SHA_RE.match(from_sha) or not SHA_RE.match(to_sha):
            return ""
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "diff",
            f"-U{max(0, min(context_lines, 15))}",
            "--no-ext-diff",
            f"{from_sha}..{to_sha}",
            "--",
        ]
        if paths:
            safe_paths = [str(self.resolve_safe(p).relative_to(self.root)) for p in paths[:200]]
            if not safe_paths:
                return ""
            cmd.extend(safe_paths)
        else:
            cmd.append(".")
            cmd.extend(f":(exclude){pat}" for pat in DEFAULT_DIFF_EXCLUDES)
            cmd.extend(f":(exclude)**/{pat}" for pat in DEFAULT_DIFF_EXCLUDES if "*" not in pat)
        proc = subprocess.run(
            cmd,
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20.0,
            check=False,
        )
        if proc.returncode != 0:
            return ""
        out = proc.stdout
        if len(out) > max_chars:
            out = out[:max_chars] + f"\n... [truncated at {max_chars} chars]"
        return out

    def commits_between(
        self,
        from_sha: str,
        to_sha: str,
        *,
        paths: list[str] | None = None,
        limit: int = 20,
    ) -> list[tuple[str, str]]:
        if not SHA_RE.match(from_sha) or not SHA_RE.match(to_sha):
            return []
        n = max(1, min(limit, 50))
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "log",
            f"-n{n}",
            "--format=%H\t%s",
            f"{from_sha}..{to_sha}",
        ]
        if paths:
            safe_paths = [str(self.resolve_safe(p).relative_to(self.root)) for p in paths[:50]]
            if safe_paths:
                cmd.extend(["--", *safe_paths])
        proc = subprocess.run(
            cmd,
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20.0,
            check=False,
        )
        if proc.returncode != 0:
            return []
        commits: list[tuple[str, str]] = []
        for line in proc.stdout.splitlines():
            parts = line.split("\t", 1)
            if len(parts) == 2 and SHA_RE.match(parts[0].strip()):
                commits.append((parts[0].strip(), parts[1].strip()))
        return commits


class MirrorManager:
    """Maintains bare git mirrors and dispenses detached read-only worktrees."""

    def __init__(self, mirrors_dir: Path, worktrees_dir: Path, github_token: str | None = None) -> None:
        self.mirrors_dir = mirrors_dir.resolve()
        self.worktrees_dir = worktrees_dir.resolve()
        self.github_token = github_token
        self._locks_guard = threading.Lock()
        self._repo_locks: dict[str, threading.Lock] = {}
        self.mirrors_dir.mkdir(parents=True, exist_ok=True)
        self.worktrees_dir.mkdir(parents=True, exist_ok=True)

    def _lock_for(self, repo_full_name: str) -> threading.Lock:
        with self._locks_guard:
            lock = self._repo_locks.get(repo_full_name)
            if lock is None:
                lock = threading.Lock()
                self._repo_locks[repo_full_name] = lock
            return lock

    @contextmanager
    def _locked_repo(self, repo_full_name: str) -> Generator[None, None, None]:
        """Serialize git mirror mutations across both threads and separate worker containers."""
        slug = repo_full_name.replace("/", "__")
        lock_path = self.mirrors_dir / f"{slug}.lock"
        with self._lock_for(repo_full_name), open(lock_path, "a+") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _mirror_path(self, repo_full_name: str) -> Path:
        slug = repo_full_name.replace("/", "__")
        return self.mirrors_dir / f"{slug}.git"

    def _has_commit(self, git_dir: Path, sha: str) -> bool:
        if not SHA_RE.match(sha):
            raise ValueError(f"Invalid git SHA: {sha!r}")
        proc = subprocess.run(
            ["git", "--git-dir", str(git_dir), "cat-file", "-e", f"{sha}^{{commit}}"],
            env=_sanitized_env(),
            capture_output=True,
            timeout=15.0,
            check=False,
        )
        return proc.returncode == 0

    def ensure_commits(
        self,
        repo_full_name: str,
        shas: list[str],
        *,
        pr_number: int | None = None,
        local_source_repo: Path | None = None,
        clone_timeout_seconds: float = 180.0,
        fetch_timeout_seconds: float = 120.0,
    ) -> Path:
        if local_source_repo and (local_source_repo / ".git").exists():
            git_dir = local_source_repo
        else:
            git_dir = self._mirror_path(repo_full_name)
            url = f"https://github.com/{repo_full_name}.git"
            if not git_dir.exists():
                cmd = [*_git_fetch_args(), "clone", "--bare", url, str(git_dir)]
                with git_network_env(self.github_token) as net_env:
                    try:
                        proc = subprocess.run(
                            cmd,
                            env=net_env,
                            capture_output=True,
                            text=True,
                            timeout=clone_timeout_seconds,
                            check=False,
                        )
                    except subprocess.TimeoutExpired as exc:
                        shutil.rmtree(git_dir, ignore_errors=True)
                        raise RuntimeError(
                            f"git clone --bare timed out after {int(clone_timeout_seconds)}s for {repo_full_name}"
                        ) from exc
                if proc.returncode != 0:
                    shutil.rmtree(git_dir, ignore_errors=True)
                    raise RuntimeError(
                        f"git clone --bare failed for {repo_full_name} (exit {proc.returncode}): "
                        f"{(proc.stderr or '').strip()[:400]}"
                    )
            subprocess.run(
                [
                    "git",
                    *_UNTRUSTED_GIT_CONFIG_ARGS,
                    "--git-dir",
                    str(git_dir),
                    "config",
                    "core.symlinks",
                    "false",
                ],
                env=_sanitized_env(),
                capture_output=True,
                timeout=15.0,
                check=True,
            )

        missing = [s for s in shas if s and not self._has_commit(git_dir if git_dir.suffix == ".git" else git_dir / ".git", s)]
        if missing:
            flag = ["--git-dir", str(git_dir)] if git_dir.suffix == ".git" else ["-C", str(git_dir)]
            fetch_targets = list(missing)
            if pr_number is not None:
                fetch_targets.append(f"+refs/pull/{pr_number}/head:refs/bisect/pr-{pr_number}")
            cmd = [*_git_fetch_args(), *flag, "fetch", "--no-tags", "origin", *fetch_targets]
            with git_network_env(self.github_token) as net_env:
                try:
                    proc = subprocess.run(
                        cmd,
                        env=net_env,
                        capture_output=True,
                        text=True,
                        timeout=fetch_timeout_seconds,
                        check=False,
                    )
                except subprocess.TimeoutExpired as exc:
                    raise RuntimeError(
                        f"git fetch timed out after {int(fetch_timeout_seconds)}s for {repo_full_name}"
                    ) from exc
                if proc.returncode != 0:
                    fallback = [*_git_fetch_args(), *flag, "fetch", "--no-tags", "origin"]
                    try:
                        fb = subprocess.run(
                            fallback,
                            env=net_env,
                            capture_output=True,
                            text=True,
                            timeout=fetch_timeout_seconds,
                            check=False,
                        )
                    except subprocess.TimeoutExpired as exc:
                        raise RuntimeError(
                            f"git fetch fallback timed out after {int(fetch_timeout_seconds)}s for {repo_full_name}"
                        ) from exc
                    if fb.returncode != 0:
                        raise RuntimeError(
                            f"git fetch failed for {repo_full_name} (exit {fb.returncode}): "
                            f"{(fb.stderr or '').strip()[:400]}"
                        )
        return git_dir

    def try_fetch_refs(
        self,
        repo_full_name: str,
        *,
        shas: list[str] | None = None,
        pr_numbers: list[int] | None = None,
        local_source_repo: Path | None = None,
        total_timeout_seconds: float = 25.0,
    ) -> None:
        """Best-effort fetch optional PR refs and historical SHAs with batched network calls and a strict time cap."""
        if local_source_repo and (local_source_repo / ".git").exists():
            return
        deadline = time.monotonic() + max(5.0, float(total_timeout_seconds))
        unique_prs = list(dict.fromkeys(int(p) for p in (pr_numbers or []) if int(p) > 0))[:20]
        unique_shas = list(
            dict.fromkeys(s.strip() for s in (shas or []) if s and SHA_RE.match(s.strip()))
        )[:30]
        if not unique_prs and not unique_shas:
            return

        def _run_fetch(
            flag: list[str], refspecs: list[str], net_env: dict[str, str], *, cap_s: float = 15.0
        ) -> bool:
            remaining = deadline - time.monotonic()
            if remaining <= 1.0 or not refspecs:
                return False
            try:
                proc = subprocess.run(
                    [
                        *_git_fetch_args(),
                        *flag,
                        "fetch",
                        "--no-tags",
                        "origin",
                        *refspecs,
                    ],
                    env=net_env,
                    capture_output=True,
                    text=True,
                    timeout=min(cap_s, remaining),
                    check=False,
                )
                return proc.returncode == 0
            except subprocess.TimeoutExpired:
                return False

        with self._locked_repo(repo_full_name):
            git_dir = self._mirror_path(repo_full_name)
            if not git_dir.exists():
                return
            flag = ["--git-dir", str(git_dir)]

            missing_shas = [s for s in unique_shas if not self._has_commit(git_dir, s)]
            if not missing_shas and not unique_prs:
                return

            with git_network_env(self.github_token) as net_env:
                if unique_prs and (missing_shas or not unique_shas):
                    pr_refspecs = [
                        f"+refs/pull/{pr_num}/head:refs/bisect/pr-{pr_num}" for pr_num in unique_prs
                    ]
                    if not _run_fetch(flag, pr_refspecs, net_env, cap_s=15.0):
                        # Retry only if time remains (e.g. one invalid PR ref in the batch).
                        for spec in pr_refspecs:
                            if time.monotonic() >= deadline - 1.0:
                                break
                            _run_fetch(flag, [spec], net_env, cap_s=8.0)

                still_missing = [s for s in missing_shas if not self._has_commit(git_dir, s)]
                if still_missing and time.monotonic() < deadline - 1.0:
                    if not _run_fetch(flag, still_missing, net_env, cap_s=15.0):
                        for sha in still_missing:
                            if time.monotonic() >= deadline - 1.0:
                                break
                            if self._has_commit(git_dir, sha):
                                continue
                            _run_fetch(flag, [sha], net_env, cap_s=6.0)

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
    ) -> Generator[WorktreeSandbox, None, None]:
        shas = [s for s in (base_sha, head_sha, prev_reviewed_sha) if s]
        wt_path = self.worktrees_dir / f"{repo_full_name.replace('/', '__')}-{uuid.uuid4().hex[:10]}"
        flag: list[str] = []
        try:
            with self._locked_repo(repo_full_name):
                git_dir = self.ensure_commits(
                    repo_full_name, shas, pr_number=pr_number, local_source_repo=local_source_repo
                )
                flag = ["--git-dir", str(git_dir)] if git_dir.suffix == ".git" else ["-C", str(git_dir)]
                subprocess.run(
                    [
                        "git",
                        *_UNTRUSTED_GIT_CONFIG_ARGS,
                        *flag,
                        "worktree",
                        "add",
                        "--detach",
                        "--force",
                        str(wt_path),
                        head_sha,
                    ],
                    env=_sanitized_env(),
                    timeout=60.0,
                    check=True,
                    capture_output=True,
                )
            yield WorktreeSandbox(wt_path, base_sha=base_sha, head_sha=head_sha)
        finally:
            self._cleanup_worktree(repo_full_name, flag, wt_path)

    def _cleanup_worktree(self, repo_full_name: str, flag: list[str], wt_path: Path) -> None:
        if not wt_path.exists():
            return
        try:
            if flag:
                with self._locked_repo(repo_full_name):
                    try:
                        subprocess.run(
                            [
                                "git",
                                *_UNTRUSTED_GIT_CONFIG_ARGS,
                                *flag,
                                "worktree",
                                "remove",
                                "--force",
                                str(wt_path),
                            ],
                            env=_sanitized_env(),
                            capture_output=True,
                            timeout=60.0,
                            check=False,
                        )
                    except (OSError, subprocess.TimeoutExpired) as exc:
                        logger.warning(
                            "git worktree remove failed/timed out for %s (%s): %s; removing directory directly.",
                            repo_full_name,
                            wt_path,
                            exc,
                        )
                    finally:
                        shutil.rmtree(wt_path, ignore_errors=True)
            else:
                shutil.rmtree(wt_path, ignore_errors=True)
        except OSError as exc:
            logger.warning(
                "Worktree cleanup lock/IO error for %s (%s): %s; removing directory directly.",
                repo_full_name,
                wt_path,
                exc,
            )
            shutil.rmtree(wt_path, ignore_errors=True)

    @contextmanager
    def writable_worktree(
        self,
        repo_full_name: str,
        *,
        start_ref: str,
        branch_name: str,
        pr_number: int | None = None,
        local_source_repo: Path | None = None,
    ) -> Generator[Path, None, None]:
        """Check out an isolated detached writable worktree starting at `start_ref`.

        Stays on detached HEAD inside the worktree (never mutates shared mirror branch refs)
        and validates `branch_name` up front. Credentials are never written into `.git/config`
        or exposed to subprocesses; use `push_branch()` afterward to push `HEAD:refs/heads/<branch_name>`.
        """
        if not re.fullmatch(r"bisect/autofix/[a-z0-9][a-z0-9._/-]{1,120}", branch_name):
            raise ValueError(f"Unsafe autofix branch name: {branch_name!r}")
        wt_path = self.worktrees_dir / f"autofix-{repo_full_name.replace('/', '__')}-{uuid.uuid4().hex[:10]}"
        flag: list[str] = []
        try:
            with self._locked_repo(repo_full_name):
                git_dir = self.ensure_commits(
                    repo_full_name,
                    [start_ref],
                    pr_number=pr_number,
                    local_source_repo=local_source_repo,
                )
                flag = ["--git-dir", str(git_dir)] if git_dir.suffix == ".git" else ["-C", str(git_dir)]
                subprocess.run(
                    [
                        "git",
                        *_UNTRUSTED_GIT_CONFIG_ARGS,
                        *flag,
                        "worktree",
                        "add",
                        "--detach",
                        "--force",
                        str(wt_path),
                        start_ref,
                    ],
                    env=_sanitized_env(),
                    timeout=60.0,
                    check=True,
                    capture_output=True,
                )
            yield wt_path
        finally:
            self._cleanup_worktree(repo_full_name, flag, wt_path)

    def push_branch(self, worktree_root: Path, branch_name: str) -> str:
        """Push HEAD of `worktree_root` to `origin/refs/heads/<branch_name>` and return HEAD SHA."""
        if not re.fullmatch(r"bisect/autofix/[a-z0-9][a-z0-9._/-]{1,120}", branch_name):
            raise ValueError(f"Refusing to push non-autofix branch: {branch_name!r}")
        sha_proc = subprocess.run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "rev-parse", "HEAD"],
            cwd=worktree_root,
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            timeout=15.0,
            check=True,
        )
        head_sha = sha_proc.stdout.strip()
        push_cmd = [
            *_git_fetch_args(),
            "push",
            "origin",
            f"HEAD:refs/heads/{branch_name}",
        ]
        with git_network_env(self.github_token) as net_env:
            proc = subprocess.run(
                push_cmd,
                cwd=worktree_root,
                env=net_env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=90.0,
                check=False,
            )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()[:500]
            raise RuntimeError(f"git push failed for {branch_name} (exit {proc.returncode}): {err}")
        return head_sha

    @contextmanager
    def writable_pr_worktree(
        self,
        repo_full_name: str,
        *,
        start_ref: str,
        pr_number: int,
        local_source_repo: Path | None = None,
    ) -> Generator[Path, None, None]:
        """Check out an isolated detached writable worktree starting at a PR head SHA."""
        if not SHA_RE.match(start_ref):
            raise ValueError(f"Invalid PR start SHA: {start_ref!r}")
        wt_path = (
            self.worktrees_dir
            / f"prfix-{repo_full_name.replace('/', '__')}-{pr_number}-{uuid.uuid4().hex[:8]}"
        )
        flag: list[str] = []
        try:
            with self._locked_repo(repo_full_name):
                git_dir = self.ensure_commits(
                    repo_full_name,
                    [start_ref],
                    pr_number=pr_number,
                    local_source_repo=local_source_repo,
                )
                flag = ["--git-dir", str(git_dir)] if git_dir.suffix == ".git" else ["-C", str(git_dir)]
                subprocess.run(
                    [
                        "git",
                        *_UNTRUSTED_GIT_CONFIG_ARGS,
                        *flag,
                        "worktree",
                        "add",
                        "--detach",
                        "--force",
                        str(wt_path),
                        start_ref,
                    ],
                    env=_sanitized_env(),
                    timeout=60.0,
                    check=True,
                    capture_output=True,
                )
            yield wt_path
        finally:
            self._cleanup_worktree(repo_full_name, flag, wt_path)

    def push_pr_branch(
        self,
        worktree_root: Path,
        *,
        target_branch: str,
        default_branch: str = "main",
    ) -> str:
        """Fast-forward push HEAD of `worktree_root` to an explicit non-protected PR head branch."""
        branch = target_branch.strip()
        lowered = branch.lower()
        disallowed = {
            "main",
            "master",
            "production",
            "prod",
            (default_branch or "main").strip().lower(),
        }
        if (
            not branch
            or lowered in disallowed
            or lowered.startswith("release/")
            or ".." in branch
            or "@{" in branch
            or branch.startswith("-")
            or branch.endswith(".lock")
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,160}", branch)
        ):
            raise ValueError(f"Refusing direct PR push to protected/unsafe branch: {branch!r}")
        sha_proc = subprocess.run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "rev-parse", "HEAD"],
            cwd=worktree_root,
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            timeout=15.0,
            check=True,
        )
        head_sha = sha_proc.stdout.strip()
        # Non-force push only: if the remote PR branch moved during remediation, GitHub rejects safely.
        push_cmd = [
            *_git_fetch_args(),
            "push",
            "origin",
            f"HEAD:refs/heads/{branch}",
        ]
        with git_network_env(self.github_token) as net_env:
            proc = subprocess.run(
                push_cmd,
                cwd=worktree_root,
                env=net_env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=90.0,
                check=False,
            )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()[:500]
            raise RuntimeError(f"git push failed for {branch} (exit {proc.returncode}): {err}")
        return head_sha
