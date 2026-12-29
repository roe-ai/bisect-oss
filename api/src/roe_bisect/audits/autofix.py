"""Sandboxed Auto-PR remediation engine with Draft PR -> GitHub Actions CI + Bisect 5/5 self-heal gate."""
from __future__ import annotations

import json
import logging
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from google import genai as genai  # noqa: F401 (re-exported for test monkeypatching)
from google.genai import types
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, sessionmaker

from roe_bisect.audits import AUDIT_KIND_SECURITY, VALID_AUDIT_KINDS
from roe_bisect.audits.llm_auditor import _load_kb_context, _load_repo_standards
from roe_bisect.audits.runner import send_oncall_slack_message
from roe_bisect.backend_settings import effective_settings
from roe_bisect.config import Settings
from roe_bisect.github_app import (
    create_github_client,
    get_github_app_auth,
    has_configured_github_app,
    resolve_org_installation_id,
)
from roe_bisect.github_client import GitHubClient
from roe_bisect.kb.mcp_server import UNTRUSTED_NOTICE
from roe_bisect.llm.client import LlmClient
from roe_bisect.llm.metering import metering_session_scope
from roe_bisect.llm.types import UsageContext
from roe_bisect.llm.worktree_tools import AUTOFIX_TOOL_DEFS
from roe_bisect.models import (
    AuditAutofixJob,
    BotFinding,
    BotReviewRun,
    Organization,
    PullRequest,
    Repo,
    RepoAuditFinding,
    ReviewJob,
)
from roe_bisect.notification_settings import effective_notification_settings
from roe_bisect.org_service import derive_installation_capabilities
from roe_bisect.pricing import TokenUsage, estimate_cost_usd
from roe_bisect.r2_storage import is_r2_configured, upload_mirror_bundle
from roe_bisect.reviewer.agent import _strip_json_fences

try:
    from roe_bisect.reviewer.agy_cli import (
        AgyLocationUnsupportedError,
        format_agy_model_slug,
        is_agy_location_unsupported_error,
        record_agy_egress_recycle,
        run_agy_structured,
    )
except ImportError:

    class AgyLocationUnsupportedError(RuntimeError):  # type: ignore[no-redef]
        pass

    def is_agy_location_unsupported_error(_detail: str | None) -> bool:  # type: ignore[misc]
        return False

    def record_agy_egress_recycle(_reason: str = "location_unsupported") -> None:  # type: ignore[misc]
        return None

    def format_agy_model_slug(model: str, *_args: Any, **_kwargs: Any) -> str:  # type: ignore[misc]
        return str(model)

    def run_agy_structured(*_args: Any, **_kwargs: Any) -> Any:  # type: ignore[misc]
        raise RuntimeError(
            "CLI backend ('agy') is not available in this open-source distribution."
        )
from roe_bisect.reviewer.auto_merge import BISECT_AUTOFIX_LABEL
from roe_bisect.reviewer.context import LocalKbReader
from roe_bisect.reviewer.prechecks import run_prechecks
from roe_bisect.reviewer.worktree import (
    _UNTRUSTED_GIT_CONFIG_ARGS,
    MirrorManager,
    _sanitized_env,
)

logger = logging.getLogger(__name__)

AUTOFIX_BOT_ACTOR = "roe-bisect[bot]"
AUTOFIX_GIT_NAME = "Bisect Autofix"
AUTOFIX_GIT_EMAIL = "bisect-bot@users.noreply.github.com"
BISECT_CHECK_RUN_NAMES = frozenset({"bisect review", "roe-bisect"})

ACTIVE_AUTOFIX_STATUSES = ("queued", "running", "awaiting_gates")
OPEN_PR_AUTOFIX_STATUSES = (
    "queued",
    "running",
    "awaiting_gates",
    "ready_for_review",
    "needs_human",
)

FORBIDDEN_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|/)\.git(/|$)"),
    re.compile(r"(^|/)\.env(\..+)?$", re.IGNORECASE),
    re.compile(r"(^|/)secrets(/|$)", re.IGNORECASE),
    re.compile(r"\.(?:pem|key|p12|pfx|jks|keystore)$", re.IGNORECASE),
    re.compile(r"(^|/)credentials\.json$", re.IGNORECASE),
    re.compile(r"(^|/)id_(?:rsa|ed25519|ecdsa|dsa)$", re.IGNORECASE),
)

WORKFLOW_PATH_RE = re.compile(r"^\.github/workflows/.+", re.IGNORECASE)

LOCKFILE_BASENAMES = frozenset(
    {
        "uv.lock",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "go.sum",
    }
)

# Strict binary allowlist + no shell metacharacters for Auto-PR local verification commands.
SHELL_META_RE = re.compile(r"[;&|`$><\n\r]")
ALLOWED_COMMAND_BINS = frozenset(
    {
        "pytest",
        "ruff",
        "mypy",
        "uv",
        "python",
        "python3",
        "npm",
        "npx",
        "node",
        "yarn",
        "pnpm",
        "go",
        "cargo",
        "git",
    }
)
ALLOWED_GIT_SUBCMDS = frozenset({"status", "diff", "log", "show", "ls-files", "grep"})
ALLOWED_PYTHON_MODULES = frozenset({"pytest", "py_compile", "unittest", "compileall", "ruff", "mypy"})
ALLOWED_UV_SUBCMDS = frozenset({"lock", "run", "sync", "pip", "tree", "--version"})
ALLOWED_UV_RUN_BINS = frozenset({"pytest", "ruff", "mypy", "python", "python3", "alembic"})
ALLOWED_UV_RUN_VALUE_FLAGS = frozenset({"--extra", "--group", "--directory"})
ALLOWED_UV_RUN_BOOL_FLAGS = frozenset(
    {"--no-sync", "--frozen", "--offline", "--locked", "--isolated", "--no-dev", "--all-extras", "--dev", "-q", "--quiet"}
)
ALLOWED_NPX_BINS = frozenset({"tsc", "eslint", "vitest", "jest", "prettier", "next"})
ALLOWED_NPM_SUBCMDS = frozenset({"install", "ci", "test", "run", "audit", "ls", "outdated", "--version"})
DISALLOWED_ARG_PREFIXES = ("/etc", "/root", "/proc", "/run", "/var", "/app", "/data", "/home", "/Users", "~")

WORKFLOW_CATEGORIES = frozenset({"ci_workflow", "ci_security", "flaky_ci"})
MAX_NON_LOCKFILE_FILES = 40
MAX_FILE_WRITE_BYTES = 512_000


class AutofixAgentSummary(BaseModel):
    """Flat, Gemini-FST-safe summary returned by the Auto-PR coding agent."""

    status: str = Field(description="One of: 'applied', 'unable_to_fix'")
    pr_title: str = Field(default="", description="Concise imperative PR title under 90 characters.")
    commit_message: str = Field(default="", description="Concise git commit subject line.")
    summary_markdown: str = Field(
        default="",
        description="Concise Markdown summary of changes made and why they resolve the target finding(s).",
    )
    verification_notes: str = Field(
        default="",
        description="Summary of local checks/commands run and their outcomes.",
    )
    unable_to_fix_reason: str = Field(
        default="",
        description="If status=='unable_to_fix', explain concisely why an automated fix was not safe.",
    )


def _slugify(raw: str, *, max_len: int = 36) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", (raw or "").lower()).strip("-")
    return (cleaned[:max_len].strip("-") or "remediation")


def make_autofix_branch_name(audit_kind: str, label: str, job_id: int) -> str:
    kind_slug = "security" if audit_kind == AUDIT_KIND_SECURITY else "ci-tests"
    slug = _slugify(label, max_len=36)
    return f"bisect/autofix/{kind_slug}-{slug}-{job_id}"


def is_forbidden_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("/")
    return any(pat.search(norm) for pat in FORBIDDEN_PATH_PATTERNS)


def validate_changed_paths(
    changed_files: list[str], *, allow_workflows: bool
) -> tuple[bool, str | None]:
    """Enforce secret-file blocklist, workflow permission scope, and blast-radius cap."""
    non_lock = 0
    for rel in changed_files:
        norm = rel.replace("\\", "/").lstrip("/")
        if not norm or ".." in Path(norm).parts:
            return False, f"Invalid path in diff: {rel!r}"
        if is_forbidden_path(norm):
            return False, f"Refusing to modify sensitive/restricted path: `{norm}`"
        if WORKFLOW_PATH_RE.match(norm) and not allow_workflows:
            return (
                False,
                f"Workflow file `{norm}` was modified, but workflow edits are not permitted for this Auto-PR.",
            )
        if Path(norm).name not in LOCKFILE_BASENAMES:
            non_lock += 1
    if non_lock > MAX_NON_LOCKFILE_FILES:
        return (
            False,
            f"Diff touches {non_lock} non-lockfile files (cap is {MAX_NON_LOCKFILE_FILES}); aborting for safety.",
        )
    return True, None


def parse_allowed_command(command: str) -> tuple[list[str] | None, str | None]:
    """Validate and split a local verification command into argv without invoking a shell."""
    cleaned = command.strip()
    if not cleaned:
        return None, "Empty command."
    if len(cleaned) > 1000:
        return None, "Command exceeds 1000 characters."
    if "\x00" in cleaned:
        return None, "Invalid NUL byte in command."
    if SHELL_META_RE.search(cleaned):
        return None, "Shell operators/redirections are not permitted; run one plain command (use `subdir` instead of `cd ... &&`)."
    try:
        argv = shlex.split(cleaned)
    except ValueError as exc:
        return None, f"Invalid command quoting: {exc}"
    if not argv:
        return None, "Empty command."

    binary = argv[0]
    if "/" in binary or "\\" in binary:
        return None, f"Explicit path executable is not permitted: {binary!r}"
    if binary not in ALLOWED_COMMAND_BINS:
        return None, f"Command `{binary}` is not in the Auto-PR verification allowlist."

    for arg in argv[1:]:
        if ".." in Path(arg).parts:
            return None, f"Parent-directory traversal argument is not permitted: {arg!r}"
        if arg.startswith(DISALLOWED_ARG_PREFIXES):
            return None, f"Host path argument is not permitted: {arg!r}"

    if binary == "git":
        sub = argv[1] if len(argv) > 1 else ""
        if sub not in ALLOWED_GIT_SUBCMDS:
            return None, f"Git subcommand `{sub}` is not permitted in the Auto-PR sandbox."
    elif binary in ("python", "python3"):
        if len(argv) < 3 or argv[1] != "-m" or argv[2] not in ALLOWED_PYTHON_MODULES:
            return None, "Only `python -m <pytest|py_compile|unittest|compileall|ruff|mypy>` is permitted."
    elif binary == "node":
        if len(argv) < 2 or argv[1] not in ("--version", "-v", "--check"):
            return None, "Only `node --version` or `node --check <file>` is permitted."
    elif binary == "uv":
        sub = argv[1] if len(argv) > 1 else ""
        if sub not in ALLOWED_UV_SUBCMDS:
            return None, f"`uv {sub}` is not permitted in the Auto-PR sandbox."
        if sub == "run":
            # Strictly allowlist flags before target_bin so value-taking flags like `-w`/`--package`
            # can never smuggle a fake target_bin in front of an arbitrary executable.
            target_bin: str | None = None
            idx = 2
            while idx < len(argv):
                tok = argv[idx]
                if tok.startswith("-"):
                    if "=" in tok:
                        flag_name = tok.split("=", 1)[0]
                        if flag_name not in ALLOWED_UV_RUN_VALUE_FLAGS:
                            return None, f"`uv run` flag `{flag_name}` is not permitted in the Auto-PR sandbox."
                        idx += 1
                        continue
                    if tok in ALLOWED_UV_RUN_VALUE_FLAGS:
                        if idx + 1 >= len(argv):
                            return None, f"`uv run` flag `{tok}` requires a value."
                        idx += 2
                        continue
                    if tok in ALLOWED_UV_RUN_BOOL_FLAGS:
                        idx += 1
                        continue
                    return None, f"`uv run` flag `{tok}` is not permitted in the Auto-PR sandbox."
                target_bin = tok
                break
            if target_bin not in ALLOWED_UV_RUN_BINS:
                return None, f"`uv run {target_bin or ''}` is not in the Auto-PR allowlist."
            if target_bin in ("python", "python3"):
                if (
                    idx + 2 >= len(argv)
                    or argv[idx + 1] != "-m"
                    or argv[idx + 2] not in ALLOWED_PYTHON_MODULES
                ):
                    return (
                        None,
                        "Only `uv run python -m <pytest|py_compile|unittest|compileall|ruff|mypy>` is permitted.",
                    )
    elif binary == "npx":
        idx = 1
        while idx < len(argv) and argv[idx] in ("-y", "--yes", "--no-install"):
            idx += 1
        sub = argv[idx] if idx < len(argv) else ""
        if sub.startswith("-") or sub not in ALLOWED_NPX_BINS:
            return None, f"`npx {sub}` is not in the Auto-PR allowlist."
    elif binary == "npm":
        sub = argv[1] if len(argv) > 1 else ""
        if sub not in ALLOWED_NPM_SUBCMDS:
            return None, f"`npm {sub}` is not permitted in the Auto-PR sandbox."
        if any(
            tok == "--script-shell" or tok.startswith("--script-shell=")
            for tok in argv[2:]
        ):
            return None, "`npm --script-shell` is not permitted in the Auto-PR sandbox."
        if sub == "install" and "--package-lock-only" not in argv[2:]:
            return None, "Use `npm install --package-lock-only` (or `npm ci`) inside the Auto-PR sandbox."

    return argv, None


def is_command_allowed(command: str) -> tuple[bool, str | None]:
    argv, err = parse_allowed_command(command)
    return (argv is not None), err


_URL_CREDS_RE = re.compile(r"(https?://)[^/\s@]+@", re.IGNORECASE)
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$", re.IGNORECASE)


def _redact_url_credentials(text: str, *, extra_secrets: tuple[str, ...] = ()) -> str:
    """Strip inline URL credentials and explicit tokens from logs/errors."""
    redacted = _URL_CREDS_RE.sub(r"\1***@", text or "")
    for secret in extra_secrets:
        if secret:
            redacted = redacted.replace(secret, "***")
    return redacted


def split_clone_url_credentials(raw_url: str) -> tuple[str, str]:
    """Strip any embedded userinfo from an HTTPS clone URL, returning `(clean_url, token)`."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return "", ""
    parsed = urlsplit(cleaned)
    if not parsed.username and not parsed.password:
        return cleaned, ""
    token = (parsed.password or parsed.username or "").strip()
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    clean_url = urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))
    return clean_url, token


def run_sandbox_verification(
    settings: Settings,
    *,
    job_id: str,
    clone_url: str = "",
    clone_token: str = "",
    base_ref: str,
    patch_diff: str,
    commands: list[str],
    timeout_seconds: int = 120,
    subdir: str = "",
    r2_mirror_key: str = "",
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Delegate untrusted customer repo verification to Cloudflare Sandbox (`/internal/sandbox/verify`).

    NEVER sends database URLs, GitHub App PEMs, Stripe keys, or encryption keys, and NEVER
    embeds GitHub tokens inside `cloneUrl` (passes ephemeral `cloneToken` separately instead).
    """
    base_url = (settings.sandbox_runner_url or "").strip().rstrip("/")
    if not base_url:
        raise RuntimeError("BISECT_SANDBOX_RUNNER_URL is not configured.")

    headers: dict[str, str] = {"Content-Type": "application/json"}
    secret = (settings.internal_dispatch_secret or "").strip()
    if secret:
        headers["X-Bisect-Internal-Secret"] = secret

    clean_clone_url, embedded_token = split_clone_url_credentials(clone_url)
    effective_token = (clone_token or "").strip() or embedded_token

    payload: dict[str, Any] = {
        "jobId": str(job_id),
        "baseRef": base_ref,
        "patchDiff": patch_diff,
        "commands": list(commands),
        "timeoutSeconds": int(timeout_seconds),
    }
    if r2_mirror_key:
        payload["r2MirrorKey"] = r2_mirror_key
    elif clean_clone_url:
        payload["cloneUrl"] = clean_clone_url
        if effective_token:
            payload["cloneToken"] = effective_token
    if subdir:
        payload["workDir"] = subdir

    extra_secrets = (effective_token,) if effective_token else ()
    own_client = client is None
    http = client or httpx.Client(timeout=float(timeout_seconds) + 15.0)
    try:
        resp = http.post(f"{base_url}/internal/sandbox/verify", headers=headers, json=payload)
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            raise RuntimeError("Unexpected non-object response from sandbox verification runner.")
        return data
    except Exception as exc:
        raise RuntimeError(
            _redact_url_credentials(str(exc), extra_secrets=extra_secrets)
        ) from None
    finally:
        if own_client:
            http.close()


class AutofixWorktreeEditor:
    """Sandboxed read/write/command tool execution strictly confined to a single worktree."""

    def __init__(
        self,
        root: Path,
        *,
        allow_workflows: bool,
        settings: Settings | None = None,
        repo_full_name: str = "",
        base_ref: str = "",
        job_id: int | str | None = None,
        clone_url: str = "",
        org_id: int | None = None,
        repo_id: int | None = None,
        installation_id: int | None = None,
        github_token: str | None = None,
        r2_mirror_key: str = "",
        sandbox_client: httpx.Client | None = None,
        r2_client: httpx.Client | None = None,
    ) -> None:
        self.root = root.resolve()
        self.allow_workflows = allow_workflows
        self._settings = settings
        self._repo_full_name = repo_full_name
        self._base_ref = base_ref
        self._job_id = str(job_id) if job_id is not None else "autofix"
        self._clone_url = clone_url
        self._org_id = org_id
        self._repo_id = repo_id
        self._installation_id = installation_id
        self._github_token = (github_token or "").strip()
        self._r2_mirror_key = (r2_mirror_key or "").strip()
        self._r2_bundle_base_ref: str = ""
        self._sandbox_client = sandbox_client
        self._r2_client = r2_client
        self._disable_local_shell = bool(
            settings is not None
            and settings.deployment_mode == "saas"
            and settings.saas_disable_local_autofix_shell
        )
        self._sandbox_home = Path(tempfile.mkdtemp(prefix="bisect-autofix-home-"))
        self._env = _sanitized_env()
        self._env["HOME"] = str(self._sandbox_home)
        self._env["XDG_CONFIG_HOME"] = str(self._sandbox_home / ".config")
        self._env["XDG_CACHE_HOME"] = str(self._sandbox_home / ".cache")
        self._env["XDG_DATA_HOME"] = str(self._sandbox_home / ".local" / "share")
        self._env["TMPDIR"] = str(self._sandbox_home / "tmp")
        (self._sandbox_home / "tmp").mkdir(parents=True, exist_ok=True)
        self.local_checks: list[dict[str, Any]] = []

    def cleanup(self) -> None:
        shutil.rmtree(self._sandbox_home, ignore_errors=True)

    def resolve_safe(self, rel_path: str, *, for_write: bool = False) -> Path:
        cleaned = rel_path.strip().lstrip("/")
        if not cleaned or "\x00" in cleaned:
            raise ValueError(f"Invalid path: {rel_path!r}")
        if is_forbidden_path(cleaned):
            raise ValueError(f"Access to restricted path is blocked: {cleaned!r}")
        if for_write and WORKFLOW_PATH_RE.match(cleaned) and not self.allow_workflows:
            raise ValueError(f"Editing GitHub workflow `{cleaned}` is not permitted for this Auto-PR.")
        candidate = (self.root / cleaned).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError as exc:
            raise ValueError(f"Path escapes repository worktree: {rel_path!r}") from exc
        rel_resolved = str(candidate.relative_to(self.root)).replace("\\", "/")
        if is_forbidden_path(rel_resolved):
            raise ValueError(f"Resolved path is restricted: {rel_resolved!r}")
        if for_write and WORKFLOW_PATH_RE.match(rel_resolved) and not self.allow_workflows:
            raise ValueError(f"Editing GitHub workflow `{rel_resolved}` is not permitted.")
        return candidate

    def read_file(self, path: str, start_line: int = 1, end_line: int = 250) -> str:
        target = self.resolve_safe(path)
        if not target.is_file():
            return f"ERROR: File not found: {path}"
        if target.stat().st_size > 2_000_000:
            return f"ERROR: File too large (>2MB): {path}"
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        start = max(1, int(start_line or 1))
        end = max(start, min(int(end_line or (start + 249)), start + 399, total))
        if start > total and total > 0:
            return f"ERROR: start_line {start} exceeds file length ({total} lines)."
        body = "\n".join(f"{i}: {ln}" for i, ln in enumerate(lines[start - 1 : end], start=start))
        return f"# {path} (lines {start}-{end} of {total})\n{body}"

    def list_files(self, glob_prefix: str = "") -> str:
        proc = subprocess.run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "ls-files"],
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20.0,
            check=False,
        )
        files = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        prefix = glob_prefix.strip().lstrip("/")
        if prefix:
            files = [f for f in files if prefix in f]
        if len(files) > 250:
            return "\n".join(files[:250]) + f"\n... ({len(files) - 250} more)"
        return "\n".join(files) or "(no files matched)"

    def rg_search(self, pattern: str, path: str = "") -> str:
        cleaned_pat = pattern.strip()
        if not cleaned_pat:
            return "ERROR: Empty search pattern."
        target_arg = "."
        if path.strip():
            resolved = self.resolve_safe(path)
            target_arg = str(resolved.relative_to(self.root))
        cmd = [
            "rg",
            "--line-number",
            "--no-heading",
            "--max-count",
            "25",
            "--max-columns",
            "240",
            "--",
            cleaned_pat,
            target_arg,
        ]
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
        out = proc.stdout.strip() or "(no matches)"
        return out[:20_000]

    def replace_in_file(self, path: str, target: str, replacement: str) -> str:
        file_path = self.resolve_safe(path, for_write=True)
        if not file_path.is_file():
            return f"ERROR: File not found: {path}"
        if not target:
            return "ERROR: `target` must be non-empty."
        content = file_path.read_text(encoding="utf-8", errors="replace")
        count = content.count(target)
        if count == 0:
            return f"ERROR: Exact target text not found in {path}."
        if count > 1:
            return (
                f"ERROR: Target text appeared {count} times in {path}; "
                "include more surrounding lines so the match is unique."
            )
        updated = content.replace(target, replacement, 1)
        if len(updated.encode("utf-8")) > MAX_FILE_WRITE_BYTES:
            return f"ERROR: Updated file exceeds {MAX_FILE_WRITE_BYTES} bytes."
        file_path.write_text(updated, encoding="utf-8")
        return f"OK: Replaced 1 occurrence in {path}."

    def write_file(self, path: str, content: str) -> str:
        file_path = self.resolve_safe(path, for_write=True)
        if len(content.encode("utf-8")) > MAX_FILE_WRITE_BYTES:
            return f"ERROR: Content exceeds {MAX_FILE_WRITE_BYTES} bytes."
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return f"OK: Wrote {len(content.splitlines())} lines to {path}."

    def delete_file(self, path: str) -> str:
        file_path = self.resolve_safe(path, for_write=True)
        if not file_path.is_file():
            return f"ERROR: File not found: {path}"
        file_path.unlink()
        return f"OK: Deleted {path}."

    def _safe_untracked_files(self) -> list[str]:
        proc = subprocess.run(
            [
                "git",
                *_UNTRUSTED_GIT_CONFIG_ARGS,
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
            ],
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20.0,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return []
        safe_paths: list[str] = []
        for raw in proc.stdout.split("\x00"):
            if not raw or "\x00" in raw:
                continue
            if raw.startswith("/") or "\\" in raw:
                continue
            rel_obj = Path(raw)
            if rel_obj.is_absolute() or ".." in rel_obj.parts:
                continue
            cur = self.root
            has_symlink = False
            for part in rel_obj.parts:
                cur = cur / part
                if cur.is_symlink():
                    has_symlink = True
                    break
            if has_symlink or not cur.is_file():
                continue
            try:
                resolved = self.resolve_safe(raw, for_write=True)
            except ValueError:
                continue
            if not resolved.is_file():
                continue
            safe_paths.append(raw)
        return safe_paths

    def _worktree_patch_diff(self, *, max_chars: int = 512_000) -> str:
        untracked = self._safe_untracked_files()
        attempted: list[str] = []
        try:
            if untracked:
                # Temporarily stage untracked files with intent-to-add (`git add -N`)
                # so `git diff HEAD` includes full new-file patches that `git apply`
                # creates cleanly inside the isolated verification sandbox.
                for idx in range(0, len(untracked), 100):
                    chunk = untracked[idx : idx + 100]
                    attempted.extend(chunk)
                    subprocess.run(
                        ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "add", "-N", "--", *chunk],
                        cwd=self.root,
                        env=self._env,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=20.0,
                        check=False,
                    )
            proc = subprocess.run(
                ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "diff", "HEAD"],
                cwd=self.root,
                env=self._env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=20.0,
                check=False,
            )
            return (proc.stdout or "")[:max_chars]
        finally:
            if attempted:
                # Restore the index by clearing temporary intent-to-add entries so
                # subsequent edits or deletions never see stale index entries.
                for idx in range(0, len(attempted), 100):
                    chunk = attempted[idx : idx + 100]
                    subprocess.run(
                        [
                            "git",
                            *_UNTRUSTED_GIT_CONFIG_ARGS,
                            "rm",
                            "--cached",
                            "--quiet",
                            "--ignore-unmatch",
                            "--",
                            *chunk,
                        ],
                        cwd=self.root,
                        env=self._env,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=20.0,
                        check=False,
                    )

    def _worktree_head_sha(self) -> str:
        proc = subprocess.run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "rev-parse", "HEAD"],
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10.0,
            check=False,
        )
        sha = (proc.stdout or "").strip()
        return sha if proc.returncode == 0 and sha else ""

    def _resolve_base_ref(self) -> str:
        cleaned = (self._base_ref or "").strip()
        if cleaned and cleaned.upper() != "HEAD":
            return cleaned
        head_sha = self._worktree_head_sha()
        return head_sha or cleaned or "HEAD"

    def _ensure_r2_mirror_bundle(self, base_ref: str) -> tuple[str, str]:
        """Upload a worktree git bundle to R2 when configured; returns `(r2_mirror_key, effective_base_ref)`."""
        if self._r2_mirror_key:
            return self._r2_mirror_key, self._r2_bundle_base_ref or base_ref
        if (
            self._settings is None
            or not is_r2_configured(self._settings)
            or self._org_id is None
            or self._repo_id is None
        ):
            return "", base_ref

        bundle_path = self._sandbox_home / "tmp" / f"mirror-{self._org_id}-{self._repo_id}.bundle"
        try:
            bundle_refs = ["HEAD"]
            effective_ref = base_ref
            if base_ref and not _COMMIT_SHA_RE.match(base_ref):
                ref_check = subprocess.run(
                    [
                        "git",
                        *_UNTRUSTED_GIT_CONFIG_ARGS,
                        "show-ref",
                        "--verify",
                        "--quiet",
                        f"refs/heads/{base_ref}",
                    ],
                    cwd=self.root,
                    env=self._env,
                    capture_output=True,
                    timeout=10.0,
                    check=False,
                )
                if ref_check.returncode == 0:
                    bundle_refs.append(f"refs/heads/{base_ref}")
                else:
                    head_sha = self._worktree_head_sha()
                    if head_sha:
                        effective_ref = head_sha
            bundle_proc = subprocess.run(
                ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "bundle", "create", str(bundle_path), *bundle_refs],
                cwd=self.root,
                env=self._env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=30.0,
                check=False,
            )
            if bundle_proc.returncode == 0 and bundle_path.is_file():
                uploaded_key = upload_mirror_bundle(
                    self._org_id,
                    self._repo_id,
                    bundle_path,
                    self._settings,
                    client=self._r2_client,
                )
                if uploaded_key:
                    self._r2_mirror_key = uploaded_key
                    self._r2_bundle_base_ref = effective_ref
                    return uploaded_key, effective_ref
        except Exception as exc:
            logger.debug(
                "Could not upload R2 mirror bundle for %s: %s",
                self._repo_full_name or self._job_id,
                _redact_url_credentials(str(exc)),
            )
        finally:
            try:
                bundle_path.unlink(missing_ok=True)
            except OSError:
                pass
        return "", base_ref

    def _resolve_sandbox_source(self) -> tuple[str, str, str, str]:
        """Resolve `(clone_url, r2_mirror_key, effective_base_ref, secret_token)` for Cloudflare Sandbox."""
        base_ref = self._resolve_base_ref()
        r2_key, effective_ref = self._ensure_r2_mirror_bundle(base_ref)
        if r2_key:
            return "", r2_key, effective_ref, ""

        if self._clone_url:
            clean_url, embedded_tok = split_clone_url_credentials(self._clone_url)
            return clean_url, "", base_ref, embedded_tok or self._github_token

        if not self._repo_full_name:
            return "", "", base_ref, ""

        token = self._github_token
        if not token and self._settings is not None and has_configured_github_app(self._settings):
            try:
                repo_short = self._repo_full_name.rsplit("/", 1)[-1]
                token = (
                    get_github_app_auth(self._settings).get_installation_token(
                        installation_id=self._installation_id,
                        repositories=[repo_short],
                    )
                    or ""
                ).strip()
            except Exception as exc:
                logger.warning(
                    "Could not mint GitHub App installation token for sandbox clone (%s): %s",
                    self._repo_full_name,
                    _redact_url_credentials(str(exc)),
                )
                token = ""
        return f"https://github.com/{self._repo_full_name}.git", "", base_ref, token

    def run_command(self, command: str, subdir: str = "") -> str:
        argv, reason = parse_allowed_command(command)
        if argv is None:
            return f"ERROR: {reason}"
        run_cwd = self.root
        rel_subdir = ""
        if subdir.strip() and subdir.strip() not in (".", "./"):
            run_cwd = self.resolve_safe(subdir)
            if not run_cwd.is_dir():
                return f"ERROR: Directory not found: {subdir}"
            rel_subdir = str(run_cwd.relative_to(self.root)).replace("\\", "/")

        # In hosted multi-tenant SaaS mode, NEVER execute untrusted customer test commands
        # inside the shared worker container. Delegate to Cloudflare Sandbox if configured,
        # otherwise skip cleanly and rely on GitHub Actions CI on the Draft PR.
        if self._disable_local_shell:
            label = f"({rel_subdir}) {command}" if rel_subdir else command
            if self._settings is not None and (self._settings.sandbox_runner_url or "").strip():
                clone_url, r2_mirror_key, effective_base_ref, secret_token = (
                    self._resolve_sandbox_source()
                )
                extra_secrets = (secret_token,) if secret_token else ()
                try:
                    sb_res = run_sandbox_verification(
                        self._settings,
                        job_id=self._job_id,
                        clone_url=clone_url,
                        clone_token=secret_token,
                        r2_mirror_key=r2_mirror_key,
                        base_ref=effective_base_ref,
                        patch_diff=self._worktree_patch_diff(),
                        commands=[command],
                        timeout_seconds=120,
                        subdir=rel_subdir,
                        client=self._sandbox_client,
                    )
                    exit_code = int(sb_res.get("exitCode", 0 if sb_res.get("ok") else 1))
                    passed = bool(sb_res.get("ok", exit_code == 0))
                    stdout = _redact_url_credentials(
                        str(sb_res.get("stdout") or ""), extra_secrets=extra_secrets
                    )
                    stderr = _redact_url_credentials(
                        str(sb_res.get("stderr") or ""), extra_secrets=extra_secrets
                    )
                    combined = (stdout + ("\n" + stderr if stderr else "")).strip()
                    snippet = combined[-8_000:] if len(combined) > 8_000 else combined
                    self.local_checks.append(
                        {
                            "command": label[:300],
                            "exit_code": exit_code,
                            "passed": passed,
                            "sandbox": True,
                            "output_tail": snippet[-1_200:],
                        }
                    )
                    return f"EXIT_CODE: {exit_code}\n{snippet or '(no output)'}"
                except Exception as exc:
                    safe_err = _redact_url_credentials(str(exc), extra_secrets=extra_secrets)
                    logger.warning(
                        "Cloudflare Sandbox verification failed for %s: %s",
                        self._repo_full_name or self._job_id,
                        safe_err,
                    )
                    return (
                        "SKIPPED: Remote Cloudflare Sandbox verification failed "
                        f"({safe_err[:200]}). Open the Draft PR and rely on GitHub Actions CI."
                    )
            return (
                "SKIPPED: Local shell command execution is disabled in hosted SaaS mode "
                "(no sandbox runner configured). Open the Draft PR and GitHub Actions CI "
                "will verify your changes."
            )

        exec_argv = ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, *argv[1:]] if argv[0] == "git" else argv
        try:
            proc = subprocess.run(
                exec_argv,
                cwd=run_cwd,
                env=self._env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=120.0,
                check=False,
            )
            combined = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
            snippet = combined[-8_000:] if len(combined) > 8_000 else combined
            label = f"({subdir.strip()}) {command}" if subdir.strip() else command
            self.local_checks.append(
                {
                    "command": label[:300],
                    "exit_code": proc.returncode,
                    "passed": proc.returncode == 0,
                    "output_tail": snippet[-1_200:],
                }
            )
            return f"EXIT_CODE: {proc.returncode}\n{snippet or '(no output)'}"
        except FileNotFoundError:
            return f"ERROR: Executable `{argv[0]}` is not installed in the worker image."
        except subprocess.TimeoutExpired:
            timeout_label = f"({subdir.strip()}) {command}" if subdir.strip() else command
            self.local_checks.append(
                {
                    "command": timeout_label[:300],
                    "exit_code": 124,
                    "passed": False,
                    "output_tail": "Timed out after 120s",
                }
            )
            return "ERROR: Command timed out after 120s."

    def git_changed_files(self) -> list[str]:
        proc = subprocess.run(
            ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "status", "--porcelain", "-z", "-uall"],
            cwd=self.root,
            env=self._env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=20.0,
            check=False,
        )
        out: list[str] = []
        entries = proc.stdout.split("\x00")
        idx = 0
        while idx < len(entries):
            raw = entries[idx]
            idx += 1
            if len(raw) < 4:
                continue
            status_code = raw[:2]
            path_part = raw[3:]
            if path_part:
                out.append(path_part)
            # For renames/copies in `-z` porcelain output, git emits the original path as the next NUL token.
            if status_code[0] in ("R", "C") or status_code[1] in ("R", "C"):
                if idx < len(entries):
                    orig_path = entries[idx]
                    if orig_path:
                        out.append(orig_path)
                    idx += 1
        return sorted(set(out))


AUTOFIX_GEMINI_TOOLS = types.Tool(
    function_declarations=[
        types.FunctionDeclaration(
            name="read_file",
            description="Read 1-based line range from a file inside the repository worktree.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "path": types.Schema(type=types.Type.STRING),
                    "start_line": types.Schema(type=types.Type.INTEGER),
                    "end_line": types.Schema(type=types.Type.INTEGER),
                },
                required=["path"],
            ),
        ),
        types.FunctionDeclaration(
            name="rg_search",
            description="Run ripgrep inside the repository worktree to locate symbols, imports, or callers.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "pattern": types.Schema(type=types.Type.STRING),
                    "path": types.Schema(type=types.Type.STRING),
                },
                required=["pattern"],
            ),
        ),
        types.FunctionDeclaration(
            name="list_files",
            description="List tracked files matching an optional substring filter.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={"glob_prefix": types.Schema(type=types.Type.STRING)},
            ),
        ),
        types.FunctionDeclaration(
            name="replace_in_file",
            description="Replace one unique exact substring inside a repository file.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "path": types.Schema(type=types.Type.STRING),
                    "target": types.Schema(type=types.Type.STRING),
                    "replacement": types.Schema(type=types.Type.STRING),
                },
                required=["path", "target", "replacement"],
            ),
        ),
        types.FunctionDeclaration(
            name="write_file",
            description="Create or overwrite a file inside the repository worktree.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "path": types.Schema(type=types.Type.STRING),
                    "content": types.Schema(type=types.Type.STRING),
                },
                required=["path", "content"],
            ),
        ),
        types.FunctionDeclaration(
            name="delete_file",
            description="Delete an obsolete file inside the repository worktree (e.g. confirmed dead test or dead prod module).",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={"path": types.Schema(type=types.Type.STRING)},
                required=["path"],
            ),
        ),
        types.FunctionDeclaration(
            name="run_command",
            description="Run one allowlisted local verification or lockfile command without shell operators (e.g. `uv lock --upgrade-package foo`, `npm install --package-lock-only`, `ruff check src/`, `pytest -q`, `npx tsc --noEmit`). Use `subdir` (e.g. `api` or `web`) instead of `cd ... &&`.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "command": types.Schema(type=types.Type.STRING),
                    "subdir": types.Schema(type=types.Type.STRING),
                },
                required=["command"],
            ),
        ),
    ]
)


def _build_autofix_prompt(
    *,
    repo_full_name: str,
    audit_kind: str,
    iteration: int,
    max_iterations: int,
    findings: list[RepoAuditFinding],
    kb_context: str,
    repo_standards: str,
    last_feedback: str | None,
    allow_workflows: bool,
) -> str:
    items_payload = [
        {
            "id": f.id,
            "category": f.category,
            "action_type": f.action_type,
            "severity": f.severity,
            "risk_level": f.risk_level,
            "reachability": f.reachability,
            "title": f.title,
            "summary": f.summary[:1000],
            "path": f.path,
            "start_line": f.start_line,
            "end_line": f.end_line,
            "package_name": f.package_name,
            "ecosystem": f.ecosystem,
            "current_version": f.current_version,
            "target_version": f.target_version,
            "bundle_key": f.bundle_key,
            "advisory_ids": f.advisory_ids_json or [],
            "evidence": f.evidence_json or {},
            "remediation": f.remediation_json or {},
        }
        for f in findings
    ]
    kind_goal = (
        "Security & dependency remediation (upgrade vulnerable/major-outdated packages, fix breaking API calls, patch SAST/Docker/CI security issues cleanly)"
        if audit_kind == AUDIT_KIND_SECURITY
        else "CI/CD & Test Hygiene cleanup (prune genuinely dead/fossil tests, consolidate redundant test blocks, replace mock theater with focused behavioral tests, or optimize slow/flaky CI workflows WITHOUT weakening real regression/security/revert coverage)"
    )
    wf_note = (
        "Editing `.github/workflows/*.yml` IS permitted for this job."
        if allow_workflows
        else "Do NOT edit `.github/workflows/*.yml` files for this job."
    )
    feedback_section = (
        f"\n## REPAIR ITERATION {iteration}/{max_iterations} — PREVIOUS GATE FEEDBACK\n"
        "The Draft PR already exists on this branch, and the previous push failed CI and/or Bisect PR review. "
        "Fix EVERY concrete failure below cleanly without regressing the original goal:\n\n"
        f"{last_feedback}\n"
        if last_feedback and iteration > 1
        else ""
    )

    return f"""You are Bisect's Automated Remediation Engineer working in an isolated git worktree of `{repo_full_name}`.
{UNTRUSTED_NOTICE}

Mission: {kind_goal}
Iteration: {iteration} of {max_iterations}
{wf_note}

STRICT RULES:
1. Make minimal, surgical, production-ready changes strictly scoped to the target finding(s) below.
2. NEVER touch `.env*`, `secrets/`, `*.pem`, `*.key`, or unrelated code. NEVER run `git push` or `git commit` (the harness validates your diff and commits/pushes securely).
3. For dependency upgrades: update BOTH the manifest (`pyproject.toml` / `package.json` / `go.mod` / `Dockerfile`) AND the lockfile when the toolchain is available (`uv lock --upgrade-package <pkg>` or `npm install --package-lock-only`), and inspect callers via `rg_search` to fix any breaking API changes.
4. For CI/CD & Test cleanups: double-check `rg_search` and the Revert Dossiers below before removing ANY test or module. Never remove tests guarding past production incidents, security boundaries, auth, or billing invariants.
5. Run fast local sanity checks (`ruff check`, `python -m py_compile`, `pytest` on touched tests if dependencies exist, `npx tsc --noEmit` if `node_modules` exists) before finishing. Note that full integration CI will also run on GitHub Actions once the Draft PR is pushed.
6. If you discover the finding is a false positive or cannot be safely fixed automatically, leave the worktree clean (revert any exploratory edits) and return `status: "unable_to_fix"` with a clear `unable_to_fix_reason`.

Repository standards:
{repo_standards or "_None._"}

Knowledge base & Revert Dossiers (SAFETY SHIELD):
{kb_context or "_None._"}

Target finding(s) to resolve (JSON):
```json
{json.dumps(items_payload, indent=2)}
```
{feedback_section}
When finished editing and running local verification commands, stop calling tools and return ONLY a valid JSON object matching:
{{
  "status": "applied" | "unable_to_fix",
  "pr_title": "Concise imperative PR title (<85 chars)",
  "commit_message": "Concise git commit subject",
  "summary_markdown": "2-5 concise Markdown bullets explaining exact changes and safety checks",
  "verification_notes": "Commands run locally and what GitHub Actions CI will verify",
  "unable_to_fix_reason": ""
}}
"""


def run_autofix_agent(
    settings: Settings,
    *,
    repo_full_name: str,
    audit_kind: str,
    worktree_root: Path,
    findings: list[RepoAuditFinding],
    iteration: int,
    max_iterations: int,
    last_feedback: str | None,
    allow_workflows: bool,
    remaining_budget_usd: float,
    kb_reader: LocalKbReader | None = None,
    on_progress: Callable[[str], None] | None = None,
    base_ref: str = "",
    job_id: int | str | None = None,
    org_id: int | None = None,
    repo_id: int | None = None,
    installation_id: int | None = None,
    github_token: str | None = None,
) -> tuple[AutofixAgentSummary, TokenUsage, float, str, list[dict[str, Any]]]:
    """Execute one bounded coding-agent remediation iteration inside `worktree_root`."""
    usage = TokenUsage()
    model = settings.review_model
    kb_context, _ = _load_kb_context(kb_reader, include_reverts=True)
    repo_standards = _load_repo_standards(worktree_root)
    prompt = _build_autofix_prompt(
        repo_full_name=repo_full_name,
        audit_kind=audit_kind,
        iteration=iteration,
        max_iterations=max_iterations,
        findings=findings,
        kb_context=kb_context,
        repo_standards=repo_standards,
        last_feedback=last_feedback,
        allow_workflows=allow_workflows,
    )

    editor = AutofixWorktreeEditor(
        worktree_root,
        allow_workflows=allow_workflows,
        settings=settings,
        repo_full_name=repo_full_name,
        base_ref=base_ref,
        job_id=job_id,
        org_id=org_id,
        repo_id=repo_id,
        installation_id=installation_id,
        github_token=github_token,
    )
    llm: LlmClient | None = None
    try:
        if settings.backend == "agy" and settings.agy_runtime_enabled:
            slug = format_agy_model_slug(model, "medium")
            try:
                parsed, inv = run_agy_structured(
                    agy_bin=settings.agy_bin,
                    cwd=worktree_root,
                    prompt_body=prompt,
                    schema_model=AutofixAgentSummary,
                    model_slug=slug,
                    mode="edit",
                    sandbox=settings.agy_sandbox,
                    print_timeout=settings.agy_timeout,
                    startup_timeout=settings.agy_startup_timeout_seconds,
                    idle_timeout=settings.agy_idle_timeout_seconds,
                    on_progress=on_progress,
                )
                assert isinstance(parsed, AutofixAgentSummary)
                usage.merge(inv.usage)
                return parsed, usage, 0.0, model, editor.local_checks
            except Exception as agy_exc:
                location_blocked = isinstance(
                    agy_exc, AgyLocationUnsupportedError
                ) or is_agy_location_unsupported_error(str(agy_exc))
                if location_blocked:
                    record_agy_egress_recycle("location_unsupported")
                if not settings.agy_fallback_to_api:
                    raise
                llm = LlmClient(settings)
                api_model = llm.resolve_preferred_model(model, fallback=settings.review_model)
                if not llm.has_api_key_for_model(api_model):
                    raise
                if location_blocked and llm.resolve_provider(api_model) == "gemini":
                    logger.warning(
                        "Auto-PR Antigravity CLI run hit host egress geo-block for %s (%s); "
                        "skipping same-host Gemini API fallback.",
                        repo_full_name,
                        str(agy_exc)[:300],
                    )
                    raise
                model = api_model
                logger.warning(
                    "Auto-PR Antigravity CLI run failed for %s (%s); cleaning worktree and falling back to API (%s).",
                    repo_full_name,
                    str(agy_exc)[:300],
                    model,
                )
                # Discard any partial staged/unstaged/untracked edits `agy --mode edit` may have left.
                reset_proc = subprocess.run(
                    ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "reset", "--hard", "HEAD"],
                    cwd=worktree_root,
                    env=_sanitized_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                clean_proc = subprocess.run(
                    ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "clean", "-fd"],
                    cwd=worktree_root,
                    env=_sanitized_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if reset_proc.returncode != 0 or clean_proc.returncode != 0:
                    raise RuntimeError(
                        "Auto-PR Antigravity CLI failed and worktree reset failed before API backup: "
                        f"reset_rc={reset_proc.returncode} clean_rc={clean_proc.returncode}"
                    ) from agy_exc

        if llm is None:
            llm = LlmClient(settings)
            model = llm.resolve_preferred_model(model, fallback=settings.review_model)
        llm.resolve_api_key(llm.resolve_provider(model))

        def _dispatch_autofix(name: str, args: dict[str, Any]) -> str:
            if name == "read_file":
                return editor.read_file(
                    str(args.get("path") or ""),
                    int(args.get("start_line") or 1),
                    int(args.get("end_line") or 250),
                )
            if name == "rg_search":
                return editor.rg_search(
                    str(args.get("pattern") or ""),
                    str(args.get("path") or ""),
                )
            if name == "list_files":
                return editor.list_files(str(args.get("glob_prefix") or ""))
            if name == "replace_in_file":
                return editor.replace_in_file(
                    str(args.get("path") or ""),
                    str(args.get("target") or ""),
                    str(args.get("replacement") or ""),
                )
            if name == "write_file":
                return editor.write_file(
                    str(args.get("path") or ""),
                    str(args.get("content") or ""),
                )
            if name == "delete_file":
                return editor.delete_file(str(args.get("path") or ""))
            if name == "run_command":
                return editor.run_command(
                    str(args.get("command") or ""),
                    str(args.get("subdir") or ""),
                )
            return f"ERROR: Unknown tool {name!r}"

        loop_res = llm.run_agent_loop_sync(
            system_instruction="",
            initial_prompt=prompt,
            tools=list(AUTOFIX_TOOL_DEFS),
            dispatch_fn=_dispatch_autofix,
            schema=None,
            model=model,
            thinking_level="medium",
            temperature=0.1,
            max_turns=18,
            max_cost_usd=max(0.25, remaining_budget_usd),
            usage_ctx=UsageContext(
                feature_kind="autofix",
                repo_full_name=repo_full_name,
                job_ref_id=f"{repo_full_name}:{audit_kind}:iter{iteration}",
            ),
            on_progress=on_progress,
            progress_prefix="autofix turn",
            parallel_tools=False,
            dedup_tools=None,
            dedup_all_tools=False,
            synthesize_on_budget=True,
            stop_message=(
                "Tool budget reached. Do not invoke any more tools. "
                "Return ONLY your final AutofixAgentSummary JSON."
            ),
            cost_estimator=estimate_cost_usd,
        )
        usage.merge(loop_res.usage)
        final_text = loop_res.final_text

        parsed_summary: AutofixAgentSummary
        cleaned_json = _strip_json_fences(final_text)
        if cleaned_json:
            try:
                parsed_summary = AutofixAgentSummary.model_validate_json(cleaned_json)
            except Exception:
                parsed_summary = AutofixAgentSummary(
                    status="applied" if editor.git_changed_files() else "unable_to_fix",
                    summary_markdown=final_text[:2000],
                )
        else:
            parsed_summary = AutofixAgentSummary(
                status="applied" if editor.git_changed_files() else "unable_to_fix",
                summary_markdown="Automated remediation edits applied.",
            )

        cost = (
            round(loop_res.total_cost_micro_usd / 1_000_000.0, 6)
            if loop_res.pricing_known and loop_res.total_cost_micro_usd > 0
            else estimate_cost_usd(model, usage)
        )
        return parsed_summary, usage, cost, model, editor.local_checks
    finally:
        editor.cleanup()


def _autofix_pr_url(repo_full_name: str, pr_number: int | None) -> str | None:
    if pr_number is None:
        return None
    return f"https://github.com/{repo_full_name}/pull/{pr_number}"


def autofix_job_has_restricted_findings(session: Session, job: AuditAutofixJob) -> bool:
    """Return True if any finding referenced by `job` carries `sensitivity == 'restricted'`."""
    fids = [int(x) for x in (job.finding_ids_json or []) if isinstance(x, int | str) and str(x).isdigit()]
    if not fids:
        return False
    for i in range(0, len(fids), 80):
        chunk = fids[i : i + 80]
        hit = session.scalar(
            select(RepoAuditFinding.id)
            .where(
                RepoAuditFinding.id.in_(chunk),
                RepoAuditFinding.sensitivity == "restricted",
            )
            .limit(1)
        )
        if hit is not None:
            return True
    return False


def restricted_autofix_job_ids(session: Session, jobs: list[AuditAutofixJob]) -> set[int]:
    """Batch-identify autofix jobs targeting any `restricted` finding (D1-safe chunks of 80)."""
    job_fids: dict[int, set[int]] = {}
    all_fids: set[int] = set()
    for job in jobs:
        fids = {
            int(x)
            for x in (job.finding_ids_json or [])
            if isinstance(x, int | str) and str(x).isdigit()
        }
        if fids:
            job_fids[job.id] = fids
            all_fids.update(fids)
    if not all_fids:
        return set()
    sorted_fids = sorted(all_fids)
    restricted_fids: set[int] = set()
    for i in range(0, len(sorted_fids), 80):
        chunk = sorted_fids[i : i + 80]
        restricted_fids.update(
            int(fid)
            for fid in session.scalars(
                select(RepoAuditFinding.id).where(
                    RepoAuditFinding.id.in_(chunk),
                    RepoAuditFinding.sensitivity == "restricted",
                )
            ).all()
        )
    if not restricted_fids:
        return set()
    return {jid for jid, fids in job_fids.items() if fids & restricted_fids}


def serialize_autofix_job(
    job: AuditAutofixJob,
    repo_full_name: str,
    *,
    compact: bool = False,
    redacted: bool = False,
) -> dict[str, Any]:
    if redacted:
        return {
            "id": job.id,
            "repo_id": job.repo_id,
            "repository": repo_full_name,
            "audit_kind": job.audit_kind,
            "trigger_type": job.trigger_type,
            "requested_by": job.requested_by,
            "status": job.status,
            "finding_ids": list(job.finding_ids_json or []),
            "bundle_key": None,
            "title": "Restricted security Auto-PR (org admins only)",
            "branch_name": None,
            "base_branch": job.base_branch,
            "base_sha": None,
            "head_sha": None,
            "pr_number": None,
            "pr_url": None,
            "is_draft": bool(job.is_draft),
            "iteration": int(job.iteration or 0),
            "max_iterations": int(job.max_iterations or 3),
            "ci_status": job.ci_status,
            "bisect_status": job.bisect_status,
            "bisect_score": job.bisect_score,
            "bisect_review_run_id": None,
            "local_checks_passed": bool(job.local_checks_passed),
            "local_checks": [],
            "ci_checks": [],
            "summary_markdown": None,
            "error_message": None,
            "model": job.model,
            "backend": job.backend,
            "cost_usd": round(float(job.cost_usd or 0.0), 4),
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            "created_at": job.created_at.isoformat() if job.created_at else None,
            "updated_at": job.updated_at.isoformat() if job.updated_at else None,
            "redacted": True,
        }
    return {
        "id": job.id,
        "repo_id": job.repo_id,
        "repository": repo_full_name,
        "audit_kind": job.audit_kind,
        "trigger_type": job.trigger_type,
        "requested_by": job.requested_by,
        "status": job.status,
        "finding_ids": list(job.finding_ids_json or []),
        "bundle_key": job.bundle_key,
        "title": job.title,
        "branch_name": job.branch_name,
        "base_branch": job.base_branch,
        "base_sha": job.base_sha,
        "head_sha": job.head_sha,
        "pr_number": job.pr_number,
        "pr_url": job.pr_url or _autofix_pr_url(repo_full_name, job.pr_number),
        "is_draft": bool(job.is_draft),
        "iteration": int(job.iteration or 0),
        "max_iterations": int(job.max_iterations or 3),
        "ci_status": job.ci_status,
        "bisect_status": job.bisect_status,
        "bisect_score": job.bisect_score,
        "bisect_review_run_id": job.bisect_review_run_id,
        "local_checks_passed": bool(job.local_checks_passed),
        "local_checks": list(job.local_checks_json or []),
        "ci_checks": list(job.ci_checks_json or []),
        "summary_markdown": None if compact else job.summary_markdown,
        "error_message": job.error_message,
        "model": job.model,
        "backend": job.backend,
        "cost_usd": round(float(job.cost_usd or 0.0), 4),
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "updated_at": job.updated_at.isoformat() if job.updated_at else None,
        "redacted": False,
    }


def _is_autofix_blocked_by_readonly_permissions(session: Session, repo: Repo) -> bool:
    """Return True when the repo's organization has synced Read-Only permissions (no Contents: Write)."""
    if repo.org_id is None:
        return False
    org_row = session.get(Organization, repo.org_id)
    caps = derive_installation_capabilities(
        org_row.installation_permissions if org_row is not None else None
    )
    return bool(caps["permissions_known"] and not caps["autofix_prs"])


def enqueue_autofix_job(
    session: Session,
    settings: Settings,
    *,
    repo: Repo,
    audit_kind: str,
    requested_by: str,
    finding_ids: list[int] | None = None,
    bundle_key: str | None = None,
    trigger_type: str = "manual",
    is_admin: bool = True,
) -> tuple[AuditAutofixJob, bool]:
    """Create (or deduplicate) an Auto-PR job for one or more findings or a Fix Pack bundle."""
    if not settings.autofix_enabled:
        raise ValueError("Auto-PR remediation is disabled by BISECT_AUTOFIX_ENABLED=false.")
    if audit_kind not in VALID_AUDIT_KINDS:
        raise ValueError(f"Unsupported audit_kind: {audit_kind!r}")
    if _is_autofix_blocked_by_readonly_permissions(session, repo):
        raise ValueError(
            "Auto-PRs require GitHub Contents: Read & Write permission. "
            "This workspace is connected in Read-Only mode (Contents: Read)."
        )

    repo_mode = (
        str(repo.security_autofix_mode or "manual")
        if audit_kind == AUDIT_KIND_SECURITY
        else str(repo.test_autofix_mode or "manual")
    ).lower()
    if repo_mode == "off":
        raise ValueError(
            f"Auto-PR is turned off for {repo.full_name} ({audit_kind}); enable Manual or Auto in Settings."
        )
    if trigger_type == "scheduled" and repo_mode != "auto":
        raise ValueError(f"Scheduled Auto-PR is not enabled for {repo.full_name} ({audit_kind}).")

    stmt = select(RepoAuditFinding).where(
        RepoAuditFinding.repo_id == repo.id,
        RepoAuditFinding.audit_kind == audit_kind,
        RepoAuditFinding.status.in_(("open", "claimed")),
    )
    if finding_ids:
        clean_ids = list(dict.fromkeys(int(fid) for fid in finding_ids))[:15]
        stmt = stmt.where(RepoAuditFinding.id.in_(clean_ids))
    elif bundle_key:
        stmt = stmt.where(RepoAuditFinding.bundle_key == bundle_key.strip()).limit(15)
    else:
        raise ValueError("Provide `finding_ids` or `bundle_key` to start an Auto-PR.")

    targets = list(session.scalars(stmt.order_by(RepoAuditFinding.id.asc())).all())
    if not targets:
        raise ValueError("No open or claimed audit findings matched for Auto-PR.")

    has_restricted = any(getattr(f, "sensitivity", "standard") == "restricted" for f in targets)
    if has_restricted:
        if trigger_type == "scheduled":
            raise ValueError(
                "Restricted security findings require human triage and cannot run as scheduled Auto-PRs."
            )
        if not bool(repo.is_private):
            raise ValueError(
                "Auto-PR is blocked for restricted security findings on public repositories to prevent "
                "publicly disclosing unpatched vulnerabilities. Fix via a private security advisory or locally."
            )
        if not is_admin:
            raise PermissionError(
                "Only organization admins can trigger Auto-PRs for restricted security findings."
            )

    target_ids = [f.id for f in targets]
    target_id_set = set(target_ids)

    # Serialize concurrent enqueue checks per repo on PostgreSQL so dedup + open cap are atomic.
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        session.execute(select(Repo.id).where(Repo.id == repo.id).with_for_update())

    # Deduplicate against any existing open Auto-PR job overlapping these findings or bundle.
    open_jobs = list(
        session.scalars(
            select(AuditAutofixJob)
            .where(
                AuditAutofixJob.repo_id == repo.id,
                AuditAutofixJob.audit_kind == audit_kind,
                AuditAutofixJob.status.in_(OPEN_PR_AUTOFIX_STATUSES),
            )
            .order_by(AuditAutofixJob.created_at.desc())
        ).all()
    )
    for existing in open_jobs:
        existing_ids = {int(x) for x in (existing.finding_ids_json or [])}
        if existing_ids & target_id_set or (bundle_key and existing.bundle_key == bundle_key.strip()):
            if not is_admin and autofix_job_has_restricted_findings(session, existing):
                raise PermissionError(
                    "Only organization admins can access or trigger Auto-PR jobs covering restricted security findings."
                )
            return existing, False

    total_open_for_repo = int(
        session.scalar(
            select(func.count(AuditAutofixJob.id)).where(
                AuditAutofixJob.repo_id == repo.id,
                AuditAutofixJob.status.in_(OPEN_PR_AUTOFIX_STATUSES),
            )
        )
        or 0
    )
    if total_open_for_repo >= max(1, settings.autofix_max_open_per_repo):
        raise ValueError(
            f"{repo.full_name} already has {total_open_for_repo} open Auto-PR(s) "
            f"(limit {settings.autofix_max_open_per_repo}). Merge or close an existing Auto-PR first."
        )

    eff_bundle = bundle_key.strip() if bundle_key else (targets[0].bundle_key if len(targets) > 1 else None)
    if eff_bundle and len(targets) > 1:
        title = f"{'Security' if audit_kind == AUDIT_KIND_SECURITY else 'CI/Test'} autofix: {eff_bundle} ({len(targets)} items)"
    elif len(targets) == 1:
        title = targets[0].title[:200]
    else:
        title = f"{'Security' if audit_kind == AUDIT_KIND_SECURITY else 'CI/Test'} autofix ({len(targets)} items)"

    now = datetime.now(UTC)
    job = AuditAutofixJob(
        repo_id=repo.id,
        audit_kind=audit_kind,
        trigger_type=trigger_type,
        requested_by=(requested_by or "local").strip()[:128] or "local",
        status="queued",
        finding_ids_json=target_ids,
        bundle_key=eff_bundle[:128] if eff_bundle else None,
        title=title[:500],
        base_branch=repo.default_branch or "main",
        max_iterations=max(1, min(settings.autofix_max_iterations, 5)),
    )
    session.add(job)
    session.flush()

    branch_label = eff_bundle or targets[0].package_name or targets[0].title
    job.branch_name = make_autofix_branch_name(audit_kind, branch_label, job.id)

    for f in targets:
        f.status = "claimed"
        f.claimed_by = AUTOFIX_BOT_ACTOR
        f.claimed_at = now
    session.flush()
    return job, True


def maybe_enqueue_scheduled_autofix(
    session: Session,
    settings: Settings,
    *,
    repo: Repo,
    audit_kind: str,
) -> AuditAutofixJob | None:
    """When a repo has `*_autofix_mode == 'auto'`, enqueue 1 highest-value safe Auto-PR."""
    if not settings.autofix_enabled:
        return None
    if _is_autofix_blocked_by_readonly_permissions(session, repo):
        return None
    mode = (
        str(repo.security_autofix_mode or "manual")
        if audit_kind == AUDIT_KIND_SECURITY
        else str(repo.test_autofix_mode or "manual")
    ).lower()
    if mode != "auto":
        return None

    open_count = int(
        session.scalar(
            select(func.count(AuditAutofixJob.id)).where(
                AuditAutofixJob.repo_id == repo.id,
                AuditAutofixJob.status.in_(OPEN_PR_AUTOFIX_STATUSES),
            )
        )
        or 0
    )
    if open_count >= max(1, settings.autofix_max_open_per_repo):
        return None

    candidates = list(
        session.scalars(
            select(RepoAuditFinding)
            .where(
                RepoAuditFinding.repo_id == repo.id,
                RepoAuditFinding.audit_kind == audit_kind,
                RepoAuditFinding.status == "open",
            )
            .order_by(RepoAuditFinding.id.asc())
        ).all()
    )
    if not candidates:
        return None

    sev_rank = {"P0": 0, "P1": 1, "P2": 2}
    risk_rank = {"low": 0, "medium": 1, "high": 2}
    if audit_kind == AUDIT_KIND_SECURITY:
        # Auto mode targets P0/P1 or low/medium-risk dependency & SAST upgrades (skips high-risk breaking rewrites unless P0).
        eligible = [
            f
            for f in candidates
            if f.category != "secret"
            and getattr(f, "sensitivity", "standard") != "restricted"
            and (f.severity == "P0" or f.risk_level in ("low", "medium"))
        ]
    else:
        # Auto mode for CI/Tests strictly selects low-risk wins to avoid unrequested large refactors.
        eligible = [f for f in candidates if f.risk_level == "low"]

    if not eligible:
        return None

    eligible.sort(key=lambda f: (sev_rank.get(f.severity, 3), risk_rank.get(f.risk_level, 3), f.id))
    top = eligible[0]
    try:
        if top.bundle_key:
            same_bundle = [f.id for f in eligible if f.bundle_key == top.bundle_key][:10]
            if len(same_bundle) > 1:
                job, created = enqueue_autofix_job(
                    session,
                    settings,
                    repo=repo,
                    audit_kind=audit_kind,
                    requested_by="scheduler",
                    finding_ids=same_bundle,
                    bundle_key=top.bundle_key,
                    trigger_type="scheduled",
                )
                return job if created else None
        job, created = enqueue_autofix_job(
            session,
            settings,
            repo=repo,
            audit_kind=audit_kind,
            requested_by="scheduler",
            finding_ids=[top.id],
            trigger_type="scheduled",
        )
        return job if created else None
    except ValueError:
        return None


def reclaim_stale_autofix_jobs(
    session: Session, *, stale_lock_minutes: int = 25
) -> int:
    cutoff = datetime.now(UTC) - timedelta(minutes=max(5, stale_lock_minutes))
    stale = list(
        session.scalars(
            select(AuditAutofixJob).where(
                AuditAutofixJob.status == "running",
                AuditAutofixJob.locked_at.is_not(None),
                AuditAutofixJob.locked_at < cutoff,
            )
        ).all()
    )
    now = datetime.now(UTC)
    for job in stale:
        if job.pr_number is not None:
            job.status = "needs_human"
            job.completed_at = now
            job.error_message = "Worker lock expired while updating Draft PR."
        else:
            job.status = "failed"
            job.completed_at = now
            job.error_message = "Worker lock expired before opening PR."
            _release_finding_claims(session, [int(x) for x in (job.finding_ids_json or [])])
        job.locked_at = None
    return len(stale)


def claim_next_autofix_job(
    session: Session, *, stale_lock_minutes: int = 25
) -> AuditAutofixJob | None:
    """Atomically claim the oldest queued Auto-PR job (`FOR UPDATE SKIP LOCKED` on Postgres)."""
    reclaim_stale_autofix_jobs(session, stale_lock_minutes=stale_lock_minutes)
    stmt = (
        select(AuditAutofixJob)
        .where(AuditAutofixJob.status == "queued")
        .order_by(AuditAutofixJob.created_at.asc(), AuditAutofixJob.id.asc())
        .limit(1)
    )
    if session.bind is not None and session.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    job = session.scalar(stmt)
    if job is None:
        return None
    now = datetime.now(UTC)
    job.status = "running"
    job.locked_at = now
    if job.started_at is None:
        job.started_at = now
    job.error_message = None
    session.flush()
    return job


def _make_autofix_job_heartbeat(
    session_factory: sessionmaker[Session],
    job_id: int,
    *,
    min_interval_seconds: float = 30.0,
) -> Callable[[str], None]:
    """Return a thread-safe progress callback that refreshes `AuditAutofixJob.locked_at`."""
    lock = threading.Lock()
    last_touch_mono = 0.0

    def _heartbeat(_phase: str) -> None:
        nonlocal last_touch_mono
        now_mono = time.monotonic()
        with lock:
            if last_touch_mono > 0.0 and (now_mono - last_touch_mono) < min_interval_seconds:
                return
            last_touch_mono = now_mono
        try:
            with session_factory() as hb_session:
                row = hb_session.get(AuditAutofixJob, job_id)
                if row is not None and row.status == "running":
                    row.locked_at = datetime.now(UTC)
                    hb_session.commit()
        except Exception as exc:
            logger.debug("Auto-PR job %d lock heartbeat failed: %s", job_id, exc)

    return _heartbeat


def _review_trigger_actor(job: AuditAutofixJob) -> str:
    """Use the requesting human GitHub login for manual Auto-PRs so personal-auth guardrails pass."""
    req = (job.requested_by or "").strip()
    if job.trigger_type == "manual" and req and req.lower() not in ("local", "scheduler", "system"):
        return req
    return AUTOFIX_BOT_ACTOR


def _release_finding_claims(session: Session, finding_ids: list[int]) -> None:
    if not finding_ids:
        return
    rows = session.scalars(
        select(RepoAuditFinding).where(RepoAuditFinding.id.in_(finding_ids))
    ).all()
    for row in rows:
        if row.status == "claimed" and row.claimed_by == AUTOFIX_BOT_ACTOR:
            row.status = "open"
            row.claimed_by = None
            row.claimed_at = None


def _render_autofix_pr_body(
    *,
    settings: Settings,
    job: AuditAutofixJob,
    findings: list[RepoAuditFinding],
    agent_summary: AutofixAgentSummary,
    local_checks: list[dict[str, Any]],
    precheck_count: int,
) -> str:
    base_url = settings.public_url.rstrip("/")
    page = "security" if job.audit_kind == AUDIT_KIND_SECURITY else "ci-tests"
    lines = [
        "<!-- bisect_autofix_pr -->",
        f"> **Automated remediation by Bisect** ([view in dashboard]({base_url}/{page})) — opened as a **Draft PR** until GitHub Actions CI is green **and** Bisect PR Review scores **5/5**. Auto-merge is strictly disabled; a human must review and merge.",
        "",
        "## Summary",
        agent_summary.summary_markdown.strip() or f"Automated remediation for {len(findings)} audit finding(s).",
        "",
        "## Addressed Findings",
    ]
    for f in findings[:15]:
        loc = f"`{f.path}`" if f.path else (f"`{f.package_name}`" if f.package_name else "")
        lines.append(f"- **[{f.severity}]** {f.title} {loc} (`#{f.id}`)".strip())
    if local_checks:
        lines.extend(["", "## Local Sandbox Pre-Checks"])
        for chk in local_checks[-8:]:
            icon = "PASS" if chk.get("passed") else f"EXIT {chk.get('exit_code')}"
            lines.append(f"- `{chk.get('command', '')}` — **{icon}**")
    if agent_summary.verification_notes.strip():
        lines.extend(["", "## Verification Notes", agent_summary.verification_notes.strip()])
    lines.extend(
        [
            "",
            f"_Bisect Auto-PR Job `#{job.id}` · Iteration `{job.iteration}/{job.max_iterations}` · Static pre-check warnings: `{precheck_count}`._",
        ]
    )
    return "\n".join(lines)


def process_autofix_job(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh_factory: Callable[[], GitHubClient] | None = None,
    mirror_factory: Callable[[str], MirrorManager] | None = None,
) -> str:
    """Execute one coding/repair iteration for `job_id`, open/update Draft PR, and queue Bisect review."""
    with metering_session_scope(session_factory):
        return _process_autofix_job_impl(
            session_factory,
            settings,
            job_id,
            gh_factory=gh_factory,
            mirror_factory=mirror_factory,
        )


def _process_autofix_job_impl(
    session_factory: sessionmaker[Session],
    settings: Settings,
    job_id: int,
    *,
    gh_factory: Callable[[], GitHubClient] | None = None,
    mirror_factory: Callable[[str], MirrorManager] | None = None,
) -> str:
    with session_factory() as session:
        job = session.get(AuditAutofixJob, job_id)
        if job is None:
            return "missing"
        repo = session.get(Repo, job.repo_id)
        if repo is None:
            job.status = "failed"
            job.error_message = "Repository record not found."
            job.completed_at = datetime.now(UTC)
            job.locked_at = None
            session.commit()
            return "failed"
        repo_org_id = repo.org_id
        repo_id = repo.id
        run_settings = effective_settings(session, settings, org_id=repo_org_id)
        repo_inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
        use_db_gh = repo_inst_id is not None or (
            not run_settings.has_github_app
            and not run_settings.github_token
            and has_configured_github_app(run_settings, db=session)
        )
        repo_full_name = repo.full_name
        base_branch = job.base_branch or repo.default_branch or "main"
        branch_name = job.branch_name or make_autofix_branch_name(job.audit_kind, job.title, job.id)
        finding_ids = [int(x) for x in (job.finding_ids_json or [])]
        findings_stmt = select(RepoAuditFinding).where(RepoAuditFinding.id.in_(finding_ids))
        if job.pr_number is None:
            findings_stmt = findings_stmt.where(
                RepoAuditFinding.status.in_(("open", "claimed"))
            )
        findings = list(
            session.scalars(findings_stmt.order_by(RepoAuditFinding.id.asc())).all()
        )
        if not findings:
            job.status = "failed"
            job.error_message = "No active audit findings remain for this Auto-PR."
            job.completed_at = datetime.now(UTC)
            job.locked_at = None
            session.commit()
            return "failed"
        existing_pr_number = job.pr_number
        expected_head_sha = job.head_sha
        iteration = int(job.iteration or 0) + 1
        max_iterations = int(job.max_iterations or settings.autofix_max_iterations)
        prior_cost = float(job.cost_usd or 0.0)
        last_feedback = job.last_feedback
        allow_workflows = bool(settings.autofix_allow_workflow_edits) and any(
            f.category in WORKFLOW_CATEGORIES or WORKFLOW_PATH_RE.match(f.path or "")
            for f in findings
        )

    owner, name = repo_full_name.split("/", 1)
    if gh_factory is not None:
        gh = gh_factory()
    elif use_db_gh:
        with session_factory() as gh_session:
            gh = create_github_client(
                run_settings,
                installation_id=repo_inst_id,
                repositories=[name],
                db=gh_session,
            )
    else:
        gh = create_github_client(run_settings, repositories=[name])
    mirror = (
        mirror_factory(gh.token)
        if mirror_factory
        else MirrorManager(
            run_settings.mirrors_dir,
            run_settings.worktrees_dir,
            github_token=gh.token,
        )
    )
    kb_reader = LocalKbReader(run_settings.kb_dir, repo_full_name)

    try:
        # Determine starting ref: base branch on round 1, existing PR branch on repair rounds.
        if existing_pr_number is not None:
            live_pr = gh.get_pull_request(owner, name, existing_pr_number)
            if str(live_pr.get("state") or "").lower() != "open":
                with session_factory() as session:
                    jrow = session.get(AuditAutofixJob, job_id)
                    if jrow is not None:
                        jrow.status = "merged" if live_pr.get("merged") else "closed"
                        jrow.locked_at = None
                        jrow.completed_at = datetime.now(UTC)
                        session.commit()
                return "closed"
            live_sha = str((live_pr.get("head") or {}).get("sha") or "")
            if expected_head_sha and live_sha and live_sha != expected_head_sha:
                with session_factory() as session:
                    jrow = session.get(AuditAutofixJob, job_id)
                    if jrow is not None:
                        jrow.status = "handed_off"
                        jrow.locked_at = None
                        jrow.completed_at = datetime.now(UTC)
                        jrow.error_message = "Human pushed commits directly to the branch; handing off."
                        session.commit()
                return "handed_off"
            start_ref = live_sha or gh.get_branch_head_sha(owner, name, branch_name)
            base_sha = str((live_pr.get("base") or {}).get("sha") or "")
        else:
            base_sha = gh.get_branch_head_sha(owner, name, base_branch)
            start_ref = base_sha

        remaining_budget = max(0.25, float(settings.autofix_max_cost_usd) - prior_cost)

        with mirror.writable_worktree(
            repo_full_name,
            start_ref=start_ref,
            branch_name=branch_name,
            pr_number=existing_pr_number,
        ) as wt_root:
            autofix_heartbeat = _make_autofix_job_heartbeat(session_factory, job_id)
            agent_summary, usage, iter_cost, model_used, local_checks = run_autofix_agent(
                run_settings,
                repo_full_name=repo_full_name,
                audit_kind=findings[0].audit_kind,
                worktree_root=wt_root,
                findings=findings,
                iteration=iteration,
                max_iterations=max_iterations,
                last_feedback=last_feedback,
                allow_workflows=allow_workflows,
                remaining_budget_usd=remaining_budget,
                kb_reader=kb_reader if kb_reader.exists else None,
                on_progress=autofix_heartbeat,
                base_ref=start_ref,
                job_id=job_id,
                org_id=repo_org_id,
                repo_id=repo_id,
                installation_id=repo_inst_id,
                github_token=gh.token,
            )

            editor = AutofixWorktreeEditor(wt_root, allow_workflows=allow_workflows)
            try:
                changed_files = editor.git_changed_files()
            finally:
                editor.cleanup()

            if agent_summary.status == "unable_to_fix" or not changed_files:
                reason = (
                    agent_summary.unable_to_fix_reason.strip()
                    or "Agent made no safe code changes for the targeted finding(s)."
                )
                with session_factory() as session:
                    jrow = session.get(AuditAutofixJob, job_id)
                    if jrow is not None:
                        jrow.iteration = iteration
                        jrow.model = model_used
                        jrow.backend = run_settings.backend
                        jrow.prompt_tokens += usage.prompt_tokens
                        jrow.cached_tokens += usage.cached_tokens
                        jrow.output_tokens += usage.output_tokens
                        jrow.thinking_tokens += usage.thinking_tokens
                        jrow.cost_usd = round(float(jrow.cost_usd or 0.0) + iter_cost, 6)
                        jrow.local_checks_json = local_checks[-15:]
                        jrow.error_message = reason[:1000]
                        jrow.locked_at = None
                        jrow.completed_at = datetime.now(UTC)
                        if existing_pr_number is not None:
                            jrow.status = "needs_human"
                        else:
                            jrow.status = "failed"
                            _release_finding_claims(session, finding_ids)
                        session.commit()
                if existing_pr_number is not None:
                    try:
                        gh.create_issue_comment(
                            owner,
                            name,
                            existing_pr_number,
                            (
                                f"### Bisect Auto-PR paused (iteration {iteration}/{max_iterations})\n\n"
                                f"Leaving this PR as a **Draft** for human review: {reason}"
                            ),
                        )
                    except Exception:
                        logger.debug("Could not post pause comment on %s#%d", repo_full_name, existing_pr_number)
                return "needs_human" if existing_pr_number else "failed"

            ok_paths, path_err = validate_changed_paths(
                changed_files, allow_workflows=allow_workflows
            )
            if not ok_paths:
                raise RuntimeError(path_err or "Diff failed safety path validation.")

            # Run deterministic Bisect pre-checks (including bundled Semgrep rules) on changed files.
            precheck_warnings = run_prechecks(
                wt_root,
                changed_files,
                repo_full_name=repo_full_name,
                enable_semgrep=run_settings.enable_semgrep,
                semgrep_bin=run_settings.semgrep_bin,
                semgrep_configs=run_settings.semgrep_config_list,
                semgrep_timeout=run_settings.semgrep_timeout_seconds,
            )
            local_checks_passed = (
                all(bool(c.get("passed")) for c in local_checks) if local_checks else True
            )

            # Commit cleanly inside worktree (hooks disabled, symlinks disabled, dedicated bot identity).
            subprocess.run(
                ["git", *_UNTRUSTED_GIT_CONFIG_ARGS, "add", "-A"],
                cwd=wt_root,
                env=_sanitized_env(),
                check=True,
                capture_output=True,
            )
            commit_msg = (
                agent_summary.commit_message.strip()[:120]
                or f"chore(bisect): autofix {findings[0].audit_kind} findings (round {iteration})"
            )
            subprocess.run(
                [
                    "git",
                    *_UNTRUSTED_GIT_CONFIG_ARGS,
                    "-c",
                    f"user.name={AUTOFIX_GIT_NAME}",
                    "-c",
                    f"user.email={AUTOFIX_GIT_EMAIL}",
                    "commit",
                    "-m",
                    commit_msg,
                ],
                cwd=wt_root,
                env=_sanitized_env(),
                check=True,
                capture_output=True,
            )

            # Push branch strictly OUTSIDE the agent sandbox.
            try:
                new_head_sha = mirror.push_branch(wt_root, branch_name)
            except RuntimeError as push_exc:
                msg = str(push_exc)
                if "workflow" in msg.lower() and ("403" in msg or "permission" in msg.lower() or "refusing" in msg.lower()):
                    raise RuntimeError(
                        "GitHub rejected pushing workflow changes: grant `Workflows: Read and write` "
                        "to the `roe-bisect` GitHub App and accept the update on the org installation."
                    ) from push_exc
                if "403" in msg or "permission" in msg.lower() or "denied" in msg.lower():
                    raise RuntimeError(
                        "GitHub rejected pushing the Auto-PR branch: grant `Contents: Read and write` "
                        "to the `roe-bisect` GitHub App and accept the update on the org installation."
                    ) from push_exc
                raise

        # Open Draft PR on round 1, or post repair comment on rounds 2+.
        pr_number = existing_pr_number
        pr_node_id: str | None = None
        pr_url: str | None = None
        pr_title = (agent_summary.pr_title.strip() or findings[0].title)[:120]
        if not pr_title.lower().startswith(("[bisect]", "fix", "chore", "ci", "deps", "security")):
            pr_title = f"fix(bisect): {pr_title}"[:120]

        with session_factory() as session:
            jrow = session.get(AuditAutofixJob, job_id)
            assert jrow is not None
            jrow.iteration = iteration
            jrow.base_sha = base_sha
            jrow.head_sha = new_head_sha
            jrow.branch_name = branch_name
            jrow.model = model_used
            jrow.backend = run_settings.backend
            jrow.prompt_tokens += usage.prompt_tokens
            jrow.cached_tokens += usage.cached_tokens
            jrow.output_tokens += usage.output_tokens
            jrow.thinking_tokens += usage.thinking_tokens
            jrow.cost_usd = round(float(jrow.cost_usd or 0.0) + iter_cost, 6)
            jrow.local_checks_passed = local_checks_passed
            jrow.local_checks_json = local_checks[-15:]
            jrow.summary_markdown = agent_summary.summary_markdown.strip()[:4000] or jrow.summary_markdown

            if pr_number is None:
                pr_body = _render_autofix_pr_body(
                    settings=run_settings,
                    job=jrow,
                    findings=findings,
                    agent_summary=agent_summary,
                    local_checks=local_checks,
                    precheck_count=len(precheck_warnings),
                )
                created_pr = gh.create_pull_request(
                    owner,
                    name,
                    title=pr_title,
                    body=pr_body,
                    head=branch_name,
                    base=base_branch,
                    draft=True,
                )
                pr_number = int(created_pr["number"])
                pr_node_id = str(created_pr.get("node_id") or "") or None
                pr_url = str(created_pr.get("html_url") or "") or _autofix_pr_url(repo_full_name, pr_number)
                try:
                    gh.add_issue_labels(owner, name, pr_number, [BISECT_AUTOFIX_LABEL])
                except Exception:
                    logger.debug("Could not add %s label to %s#%d", BISECT_AUTOFIX_LABEL, repo_full_name, pr_number)
                jrow.pr_number = pr_number
                jrow.pr_node_id = pr_node_id
                jrow.pr_url = pr_url
                jrow.is_draft = True
                jrow.title = pr_title

                # Upsert PR row so Bisect review worker can process immediately.
                repo_row = session.get(Repo, jrow.repo_id)
                if repo_row is not None:
                    from roe_bisect.server.webhooks import upsert_pr_from_rest

                    upsert_pr_from_rest(session, repo_row, created_pr)
            else:
                pr_node_id = jrow.pr_node_id
                pr_url = jrow.pr_url or _autofix_pr_url(repo_full_name, pr_number)
                existing_pr_row = session.scalar(
                    select(PullRequest).where(
                        PullRequest.repo_id == jrow.repo_id,
                        PullRequest.number == pr_number,
                    )
                )
                if existing_pr_row is not None:
                    existing_pr_row.head_sha = new_head_sha
                try:
                    gh.create_issue_comment(
                        owner,
                        name,
                        pr_number,
                        (
                            f"### Bisect Auto-PR self-heal update (iteration {iteration}/{max_iterations}, `{new_head_sha[:7]}`)\n\n"
                            f"{agent_summary.summary_markdown.strip() or commit_msg}\n\n"
                            "Re-running GitHub Actions CI and Bisect PR Review (`5/5` gate)…"
                        ),
                    )
                except Exception:
                    logger.debug("Could not post repair update comment on %s#%d", repo_full_name, pr_number)

            # Link all targeted findings to the PR.
            for frow in session.scalars(
                select(RepoAuditFinding).where(RepoAuditFinding.id.in_(finding_ids))
            ).all():
                if frow.status not in ("resolved", "dismissed"):
                    frow.status = "in_pr"
                    frow.linked_pr_number = pr_number
                    frow.linked_head_sha = new_head_sha
                    frow.claimed_by = AUTOFIX_BOT_ACTOR

            # Enqueue independent GitHub Bisect PR review on this exact head SHA.
            enqueued_review_job_id: int | None = None
            enqueued_review_org_id: int | None = None
            repo_row = session.get(Repo, jrow.repo_id)
            if repo_row is not None and pr_number is not None:
                from roe_bisect.server.webhooks import enqueue_review_job

                rev_job = enqueue_review_job(
                    session,
                    repo=repo_row,
                    pr_number=pr_number,
                    head_sha=new_head_sha,
                    trigger_type="autofix",
                    triggered_by=_review_trigger_actor(jrow),
                )
                if rev_job is not None:
                    enqueued_review_job_id = rev_job.id
                    enqueued_review_org_id = repo_row.org_id

            now = datetime.now(UTC)
            jrow.status = "awaiting_gates"
            jrow.ci_status = "pending"
            jrow.bisect_status = "pending"
            jrow.bisect_score = None
            jrow.bisect_review_run_id = None
            jrow.ci_checks_json = []
            jrow.last_feedback = None
            jrow.locked_at = None
            jrow.last_pushed_at = now
            jrow.next_poll_at = now + timedelta(seconds=25)
            session.commit()

        if enqueued_review_job_id is not None:
            from roe_bisect.r2_storage import dispatch_cloudflare_job

            dispatch_cloudflare_job("review", enqueued_review_job_id, enqueued_review_org_id, settings)

        return "awaiting_gates"
    except Exception as exc:
        logger.exception("Auto-PR job #%d failed for %s", job_id, repo_full_name)
        with session_factory() as session:
            jrow = session.get(AuditAutofixJob, job_id)
            if jrow is not None:
                jrow.locked_at = None
                jrow.completed_at = datetime.now(UTC)
                jrow.error_message = str(exc)[:1000]
                if jrow.pr_number is not None:
                    jrow.status = "needs_human"
                else:
                    jrow.status = "failed"
                    _release_finding_claims(session, finding_ids)
                session.commit()
        return "failed"
    finally:
        gh.close()


def _evaluate_ci_checks(
    gh: GitHubClient,
    owner: str,
    name: str,
    head_sha: str,
    *,
    pushed_at: datetime | None,
    no_ci_grace_seconds: int,
) -> tuple[str, list[dict[str, Any]], str]:
    """Return `(ci_status, checks_summary, failure_log_excerpt)` for `head_sha`.

    Excludes Bisect's own check run (`Bisect Review`) so we measure the repo's real CI suite.
    """
    raw_runs = gh.get_commit_check_runs(owner, name, head_sha)
    combined = gh.get_commit_combined_status(owner, name, head_sha)

    checks: list[dict[str, Any]] = []
    pending_count = 0
    failed_checks: list[dict[str, Any]] = []

    for cr in raw_runs:
        cname = str(cr.get("name") or "").strip()
        if cname.lower() in BISECT_CHECK_RUN_NAMES:
            continue
        status = str(cr.get("status") or "").lower()
        conclusion = str(cr.get("conclusion") or "").lower() if cr.get("conclusion") else None
        entry = {
            "name": cname,
            "status": status,
            "conclusion": conclusion,
            "id": cr.get("id"),
            "html_url": cr.get("html_url"),
            "source": "check_run",
        }
        checks.append(entry)
        if status != "completed":
            pending_count += 1
        elif conclusion not in ("success", "neutral", "skipped"):
            failed_checks.append(entry)

    for st in combined.get("statuses") or []:
        if not isinstance(st, dict):
            continue
        ctx = str(st.get("context") or "").strip()
        if ctx.lower() in BISECT_CHECK_RUN_NAMES:
            continue
        state = str(st.get("state") or "").lower()
        entry = {
            "name": ctx,
            "status": "completed" if state in ("success", "failure", "error") else "in_progress",
            "conclusion": state,
            "html_url": st.get("target_url"),
            "description": st.get("description"),
            "source": "commit_status",
        }
        checks.append(entry)
        if state == "pending":
            pending_count += 1
        elif state != "success":
            failed_checks.append(entry)

    if not checks:
        age_s = (
            (datetime.now(UTC) - (pushed_at.replace(tzinfo=UTC) if pushed_at.tzinfo is None else pushed_at)).total_seconds()
            if pushed_at is not None
            else no_ci_grace_seconds + 1
        )
        if age_s < no_ci_grace_seconds:
            return "pending", [], ""
        return "skipped_no_ci", [], ""

    if pending_count > 0:
        return "pending", checks, ""

    if not failed_checks:
        return "passed", checks, ""

    # Gather failure logs from failed GitHub Actions jobs (best effort).
    log_parts: list[str] = []
    for fc in failed_checks[:3]:
        log_parts.append(
            f"- Failed check: `{fc['name']}` (conclusion=`{fc.get('conclusion')}`"
            + (f", url={fc.get('html_url')}" if fc.get("html_url") else "")
            + ")"
        )
    try:
        wf_runs = gh.list_workflow_runs_for_sha(owner, name, head_sha)
        for wr in wf_runs:
            if str(wr.get("conclusion") or "").lower() not in ("failure", "timed_out"):
                continue
            wr_id = wr.get("id")
            if not wr_id:
                continue
            jobs = gh.list_workflow_run_jobs(owner, name, int(wr_id))
            for jb in jobs:
                if str(jb.get("conclusion") or "").lower() not in ("failure", "timed_out"):
                    continue
                jb_id = jb.get("id")
                jb_name = str(jb.get("name") or f"job-{jb_id}")
                if jb_id:
                    tail = gh.get_actions_job_logs(owner, name, int(jb_id), max_chars=5_000)
                    if tail:
                        log_parts.append(f"\n### Failing Actions Job Log: {jb_name}\n```\n{tail}\n```")
                if len(log_parts) >= 5:
                    break
    except Exception as exc:
        logger.debug("Could not fetch Actions failure logs for %s/%s@%s: %s", owner, name, head_sha[:7], exc)

    return "failed", checks, "\n".join(log_parts)[:12_000]


def _evaluate_bisect_review_gate(
    session: Session,
    *,
    repo: Repo,
    pr_number: int,
    head_sha: str,
    triggered_by: str = AUTOFIX_BOT_ACTOR,
) -> tuple[str, int | None, int | None, str, bool]:
    """Return `(bisect_status, confidence_score, review_run_id, findings_feedback, retryable_code_failure)`."""
    run = session.scalar(
        select(BotReviewRun)
        .where(
            BotReviewRun.repo_id == repo.id,
            BotReviewRun.pr_number == pr_number,
            BotReviewRun.source == "bisect",
            BotReviewRun.head_sha == head_sha,
        )
        .order_by(BotReviewRun.id.desc())
        .limit(1)
    )

    if run is None:
        # Inspect latest ReviewJob for this exact head_sha.
        latest_rjob = session.scalar(
            select(ReviewJob)
            .where(
                ReviewJob.repo_id == repo.id,
                ReviewJob.pr_number == pr_number,
                ReviewJob.head_sha == head_sha,
            )
            .order_by(ReviewJob.id.desc())
            .limit(1)
        )
        if latest_rjob is not None and latest_rjob.status == "failed":
            return (
                "failed",
                None,
                None,
                f"Bisect PR review job #{latest_rjob.id} failed: {latest_rjob.error_message or 'unknown error'}",
                False,
            )
        if latest_rjob is None or latest_rjob.status not in ("queued", "running"):
            from roe_bisect.server.webhooks import enqueue_review_job

            enqueue_review_job(
                session,
                repo=repo,
                pr_number=pr_number,
                head_sha=head_sha,
                trigger_type="autofix",
                triggered_by=triggered_by,
            )
        return "pending", None, None, "", True

    if run.status != "completed":
        if run.status == "failed":
            return (
                "failed",
                None,
                run.id,
                f"Bisect PR review run #{run.id} failed: {run.error_message or 'unknown error'}",
                False,
            )
        return "pending", None, run.id, "", True

    open_findings = list(
        session.scalars(
            select(BotFinding)
            .where(BotFinding.run_id == run.id, BotFinding.status == "open")
            .order_by(BotFinding.id.asc())
        ).all()
    )
    score = run.confidence_score
    if score == 5 and not open_findings:
        return "passed", 5, run.id, "", True

    lines = [
        f"Bisect PR review run #{run.id} on `{head_sha[:7]}` scored **{score}/5** with {len(open_findings)} open finding(s):"
    ]
    for bf in open_findings[:10]:
        loc = f"`{bf.path}:{bf.start_line}`" if bf.path and bf.start_line else f"`{bf.path}`"
        lines.append(
            f"- **[{bf.severity}]** {loc} — **{bf.title}**\n  {bf.body[:500]}"
            + (f"\n  Suggested fix: {bf.suggested_fix[:400]}" if bf.suggested_fix else "")
        )
    return "failed", score, run.id, "\n".join(lines)[:8_000], True


def reconcile_autofix_jobs_for_closed_pr(
    session: Session,
    *,
    repo_id: int,
    pr_number: int,
    merged: bool,
) -> int:
    """Update open Auto-PR jobs and linked audit findings when their GitHub PR is merged or closed."""
    jobs = list(
        session.scalars(
            select(AuditAutofixJob).where(
                AuditAutofixJob.repo_id == repo_id,
                AuditAutofixJob.pr_number == pr_number,
                AuditAutofixJob.status.in_(OPEN_PR_AUTOFIX_STATUSES),
            )
        ).all()
    )
    now = datetime.now(UTC)
    finding_ids: set[int] = set()
    for job in jobs:
        job.status = "merged" if merged else "closed"
        job.is_draft = False if merged else job.is_draft
        job.completed_at = now
        job.next_poll_at = None
        job.locked_at = None
        finding_ids.update(int(x) for x in (job.finding_ids_json or []))

    # Also reconcile any findings still linked as `in_pr` to this PR (even if the job was cancelled/handed off).
    linked_rows = list(
        session.scalars(
            select(RepoAuditFinding).where(
                RepoAuditFinding.repo_id == repo_id,
                or_(
                    RepoAuditFinding.id.in_(finding_ids) if finding_ids else False,
                    (
                        (RepoAuditFinding.linked_pr_number == pr_number)
                        & (RepoAuditFinding.status == "in_pr")
                    ),
                ),
            )
        ).all()
    )
    for frow in linked_rows:
        if merged:
            if frow.status != "dismissed":
                frow.status = "resolved"
                frow.resolved_at = now
        else:
            if frow.status == "in_pr" and frow.linked_pr_number == pr_number:
                frow.status = "open"
                frow.claimed_by = None
                frow.claimed_at = None
                frow.linked_pr_number = None
                frow.linked_head_sha = None
    return len(jobs)


def poll_awaiting_autofix_jobs(
    session_factory: sessionmaker[Session],
    settings: Settings,
    *,
    gh_factory: Callable[[], GitHubClient] | None = None,
) -> list[dict[str, Any]]:
    """Poll Draft Auto-PRs awaiting CI + Bisect 5/5 gates, and reconcile open PR merges/closes."""
    now = datetime.now(UTC)
    with session_factory() as session:
        due_ids = list(
            session.scalars(
                select(AuditAutofixJob.id)
                .where(
                    AuditAutofixJob.status.in_(("awaiting_gates", "ready_for_review", "needs_human")),
                    AuditAutofixJob.pr_number.is_not(None),
                    or_(
                        AuditAutofixJob.next_poll_at.is_(None),
                        AuditAutofixJob.next_poll_at <= now,
                    ),
                )
                .order_by(AuditAutofixJob.next_poll_at.asc(), AuditAutofixJob.id.asc())
                .limit(12)
            ).all()
        )
    if not due_ids:
        return []

    results: list[dict[str, Any]] = []
    gh_clients: dict[tuple[int | None, str] | None, GitHubClient] = {}
    if gh_factory is not None:
        gh_clients[None] = gh_factory()
    try:
        for job_id in due_ids:
            with session_factory() as session:
                job = session.get(AuditAutofixJob, job_id)
                if (
                    job is None
                    or job.status not in ("awaiting_gates", "ready_for_review", "needs_human")
                    or job.pr_number is None
                    or not job.head_sha
                ):
                    continue
                repo = session.get(Repo, job.repo_id)
                if repo is None:
                    continue
                if gh_factory is not None:
                    gh = gh_clients[None]
                else:
                    inst_id = resolve_org_installation_id(session, repo=repo, settings=settings)
                    gh_key = (inst_id, repo.name)
                    if gh_key not in gh_clients:
                        if inst_id is not None or (
                            not settings.has_github_app
                            and not settings.github_token
                            and has_configured_github_app(settings, db=session)
                        ):
                            gh_clients[gh_key] = create_github_client(
                                settings,
                                installation_id=inst_id,
                                repositories=[repo.name],
                                db=session,
                            )
                        else:
                            gh_clients[gh_key] = create_github_client(
                                settings, repositories=[repo.name]
                            )
                    gh = gh_clients[gh_key]
                owner, name = repo.full_name.split("/", 1)
                pr_number = job.pr_number
                head_sha = job.head_sha
                # 1. Inspect live GitHub PR state (merged/closed/human-edited fencing check)
                try:
                    live_pr = gh.get_pull_request(owner, name, pr_number)
                except Exception as exc:
                    logger.warning("Failed polling PR %s#%d for autofix #%d: %s", repo.full_name, pr_number, job.id, exc)
                    job.next_poll_at = now + timedelta(seconds=120)
                    session.commit()
                    continue

                if live_pr.get("merged"):
                    reconcile_autofix_jobs_for_closed_pr(
                        session, repo_id=repo.id, pr_number=pr_number, merged=True
                    )
                    session.commit()
                    results.append({"job_id": job.id, "status": "merged"})
                    continue

                if str(live_pr.get("state") or "").lower() != "open":
                    reconcile_autofix_jobs_for_closed_pr(
                        session, repo_id=repo.id, pr_number=pr_number, merged=False
                    )
                    session.commit()
                    results.append({"job_id": job.id, "status": "closed"})
                    continue

                # For PRs already promoted (`ready_for_review`) or paused (`needs_human`), only sync open/merged/closed state every 5m.
                if job.status in ("ready_for_review", "needs_human"):
                    job.is_draft = bool(live_pr.get("draft"))
                    job.next_poll_at = now + timedelta(minutes=5)
                    session.commit()
                    continue

                live_sha = str((live_pr.get("head") or {}).get("sha") or "")
                if live_sha and live_sha != head_sha:
                    job.status = "handed_off"
                    job.completed_at = now
                    job.next_poll_at = None
                    job.error_message = "Human pushed new commits to this PR; handing off control."
                    session.commit()
                    try:
                        gh.create_issue_comment(
                            owner,
                            name,
                            pr_number,
                            "Detected manual commits on this branch — Bisect Auto-PR is handing off control to you.",
                        )
                    except Exception:
                        pass
                    results.append({"job_id": job.id, "status": "handed_off"})
                    continue

                if not job.pr_node_id and live_pr.get("node_id"):
                    job.pr_node_id = str(live_pr["node_id"])

                # 2. Evaluate Bisect PR review gate
                bisect_status, score, run_id, bisect_fb, bisect_retryable = (
                    _evaluate_bisect_review_gate(
                        session,
                        repo=repo,
                        pr_number=pr_number,
                        head_sha=head_sha,
                        triggered_by=_review_trigger_actor(job),
                    )
                )
                job.bisect_status = bisect_status
                job.bisect_score = score
                job.bisect_review_run_id = run_id

                # 3. Evaluate GitHub Actions / commit status CI gate
                push_anchor = job.last_pushed_at or job.started_at or job.created_at
                ci_status, ci_checks, ci_fb = _evaluate_ci_checks(
                    gh,
                    owner,
                    name,
                    head_sha,
                    pushed_at=push_anchor,
                    no_ci_grace_seconds=settings.autofix_no_ci_grace_seconds,
                )
                job.ci_status = ci_status
                job.ci_checks_json = ci_checks[:40]

                # 4. Decide promotion / self-heal / timeout
                wait_anchor = push_anchor
                if wait_anchor is not None:
                    wa_utc = wait_anchor.replace(tzinfo=UTC) if wait_anchor.tzinfo is None else wait_anchor
                    elapsed_min = (now - wa_utc).total_seconds() / 60.0
                else:
                    elapsed_min = 0.0

                if bisect_status == "pending" or ci_status == "pending":
                    if elapsed_min >= max(5, settings.autofix_ci_timeout_minutes):
                        job.status = "needs_human"
                        job.completed_at = now
                        job.next_poll_at = now + timedelta(minutes=5)
                        job.error_message = (
                            f"Timed out after {settings.autofix_ci_timeout_minutes}m waiting for gates "
                            f"(CI={ci_status}, Bisect={bisect_status})."
                        )
                        try:
                            gh.create_issue_comment(
                                owner,
                                name,
                                pr_number,
                                (
                                    f"### Bisect Auto-PR waiting timed out ({settings.autofix_ci_timeout_minutes}m)\n\n"
                                    f"- **GitHub CI:** `{ci_status}`\n"
                                    f"- **Bisect Review:** `{bisect_status}`"
                                    + (f" ({score}/5)" if score is not None else "")
                                    + "\n\nKeeping this PR as a **Draft** for human follow-up."
                                ),
                            )
                        except Exception:
                            pass
                        session.commit()
                        results.append({"job_id": job.id, "status": "needs_human"})
                    else:
                        job.next_poll_at = now + timedelta(seconds=30)
                        session.commit()
                    continue

                ci_ok = ci_status == "passed" or (
                    ci_status == "skipped_no_ci" and bool(job.local_checks_passed)
                )
                if bisect_status == "passed" and ci_ok:
                    promoted = False
                    promote_err: str | None = None
                    if live_pr.get("draft"):
                        if job.pr_node_id:
                            try:
                                gh.mark_pull_request_ready_for_review(job.pr_node_id)
                                promoted = True
                            except Exception as exc:
                                promote_err = str(exc)[:300]
                                logger.warning(
                                    "markPullRequestReadyForReview failed on %s#%d: %s",
                                    repo.full_name,
                                    pr_number,
                                    exc,
                                )
                        else:
                            promote_err = "Missing pull request GraphQL node_id."
                    else:
                        promoted = True

                    if not promoted:
                        if elapsed_min < max(5, settings.autofix_ci_timeout_minutes):
                            job.error_message = f"Gates passed (CI + 5/5); retrying Ready-for-Review promotion: {promote_err}"
                            job.next_poll_at = now + timedelta(seconds=60)
                            session.commit()
                            continue
                        job.status = "needs_human"
                        job.is_draft = True
                        job.completed_at = now
                        job.next_poll_at = now + timedelta(minutes=5)
                        job.error_message = (
                            f"CI + Bisect 5/5 passed, but could not mark PR Ready for Review automatically: {promote_err}"
                        )
                        try:
                            gh.create_issue_comment(
                                owner,
                                name,
                                pr_number,
                                (
                                    "### Gates Passed (CI + Bisect 5/5) — Click 'Ready for review' manually\n\n"
                                    f"Both CI and Bisect PR Review (`5/5`) passed, but GitHub declined automatic draft promotion (`{promote_err}`). "
                                    "Click **Ready for review** on this PR when ready to merge."
                                ),
                            )
                        except Exception:
                            pass
                        session.commit()
                        results.append({"job_id": job.id, "status": "needs_human"})
                        continue

                    job.status = "ready_for_review"
                    job.is_draft = False
                    job.error_message = None
                    job.completed_at = now
                    job.next_poll_at = now + timedelta(minutes=5)

                    ci_note = (
                        f"{len(ci_checks)} GitHub check(s) passed"
                        if ci_status == "passed"
                        else "Local sandbox checks passed (no GitHub Actions workflows on this repo)"
                    )
                    try:
                        gh.create_issue_comment(
                            owner,
                            name,
                            pr_number,
                            (
                                "### Ready for Human Review & Merge\n\n"
                                f"- **Bisect PR Review:** **5/5** (0 open findings)\n"
                                f"- **CI Verification:** {ci_note}\n"
                                f"- **Iterations:** {job.iteration}/{job.max_iterations} · **Cost:** `${job.cost_usd:.2f}`\n\n"
                                "_Bisect never self-merges Auto-PRs. Please review and merge if everything looks good._"
                            ),
                        )
                    except Exception:
                        pass

                    from roe_bisect.server.auth import is_multi_org_strict

                    strict_notif = is_multi_org_strict(session, settings)
                    notif_settings = (
                        effective_notification_settings(
                            session,
                            settings,
                            org_id=repo.org_id,
                            allow_app_fallback=(not strict_notif),
                            allow_env_fallback=(not strict_notif),
                        )
                        if (not strict_notif or repo.org_id is not None)
                        else None
                    )
                    pr_link = job.pr_url or _autofix_pr_url(repo.full_name, pr_number)
                    is_restricted_job = autofix_job_has_restricted_findings(session, job)
                    slack_title = (
                        "Restricted security Auto-PR (org admins only)"
                        if is_restricted_job
                        else job.title[:110]
                    )
                    pr_ref = (
                        "Restricted PR (view in Bisect)"
                        if is_restricted_job
                        else f"<{pr_link}|#{pr_number}>"
                    )
                    if notif_settings is not None:
                        send_oncall_slack_message(
                            notif_settings,
                            (
                                f":rocket: *Bisect Auto-PR Ready for Review (5/5 + Green CI)*\n"
                                f"• `{repo.full_name}` {pr_ref} — {slack_title}\n"
                                f"• CI: {ci_note} · Bisect: `5/5` · Review & merge when ready."
                            ),
                        )
                    session.commit()
                    results.append({"job_id": job.id, "status": "ready_for_review"})
                    continue

                # Gate failed: either schedule a bounded self-heal round or leave as Draft (`needs_human`).
                combined_feedback = "\n\n".join(part for part in (ci_fb, bisect_fb) if part).strip()
                if not combined_feedback and ci_status == "skipped_no_ci" and not job.local_checks_passed:
                    combined_feedback = "No GitHub Actions checks exist on this repo and local sandbox verification checks did not pass."

                can_retry = (
                    bisect_retryable
                    and int(job.iteration or 0) < int(job.max_iterations or 3)
                    and float(job.cost_usd or 0.0) < float(settings.autofix_max_cost_usd)
                )
                if can_retry:
                    job.last_feedback = combined_feedback[:15_000]
                    job.status = "queued"
                    job.next_poll_at = None
                    session.commit()
                    results.append({"job_id": job.id, "status": "requeued_self_heal"})
                else:
                    job.last_feedback = combined_feedback[:15_000]
                    job.status = "needs_human"
                    job.completed_at = now
                    job.next_poll_at = now + timedelta(minutes=5)
                    job.error_message = (
                        f"Could not reach Green CI + Bisect 5/5 within {job.iteration}/{job.max_iterations} "
                        f"iteration(s) (CI={ci_status}, Bisect={bisect_status}"
                        + (f" {score}/5" if score is not None else "")
                        + ")."
                    )
                    try:
                        gh.create_issue_comment(
                            owner,
                            name,
                            pr_number,
                            (
                                f"### Bisect Auto-PR needs human review (kept as Draft)\n\n"
                                f"Reached `{job.iteration}/{job.max_iterations}` automated attempt(s) "
                                f"(`CI={ci_status}`, `Bisect={bisect_status}"
                                + (f" {score}/5" if score is not None else "")
                                + "`):\n\n"
                                f"{combined_feedback[:3000]}\n\n"
                                "Leaving this PR as a **Draft** so an engineer can finish the last mile or close it."
                            ),
                        )
                    except Exception:
                        pass
                    session.commit()
                    results.append({"job_id": job.id, "status": "needs_human"})
    finally:
        for client in gh_clients.values():
            try:
                client.close()
            except Exception:
                pass

    return results
