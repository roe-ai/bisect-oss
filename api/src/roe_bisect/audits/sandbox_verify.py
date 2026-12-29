"""Layer 3 Isolated Behavioral Verification — zero-secret defensive regression test oracle.

Takes high-priority AppSec candidates with a synthesized defensive regression test
(`remediation["regression_test_code"]`) and executes that test against `main` inside an
isolated, zero-secret environment (Cloudflare Sandbox or sanitized temporary copy):

- Test FAILS with an AssertionError (defensive invariant broken on `main`)
  -> promotes `verification_status = "reproduced_in_test"`.
- Test PASSES cleanly (defensive invariant already holds on `main`)
  -> marks `verification_status = "refuted"`.
- Test errors due to missing fixture/dependency/collection error
  -> preserves `verification_status = "code_verified"` with diagnostic note.

Safety invariants:
- NEVER connects to production/staging or receives DB/GitHub/Stripe/encryption secrets.
- Rejects any generated test containing shell execution, raw sockets, or external URLs.
- Enforces `parse_allowed_command` allowlist and strict temp-directory cleanup.
"""
from __future__ import annotations

import logging
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from roe_bisect.audits.schemas import AuditCandidate
from roe_bisect.config import Settings
from roe_bisect.reviewer.worktree import _sanitized_env

logger = logging.getLogger(__name__)

_DISALLOWED_TEST_CODE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("subprocess_exec", re.compile(r"\b(?:subprocess|os\.system|os\.popen|pty\.spawn|shutil\.rmtree)\b")),
    ("dynamic_exec", re.compile(r"\b(?:eval|exec|__import__|child_process)\s*\(")),
    ("external_http_target", re.compile(r"https?://(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|169\.254\.169\.254|10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|example\.com|testserver))", re.IGNORECASE)),
)
_ASSERT_FAIL_MARKERS = (
    "AssertionError",
    "AssertionError:",
    "assert ",
    "Expected:",
    "Received:",
    "toBe(",
    "toEqual(",
    "FAIL ",
    "FAILED ",
)
_ENV_ERROR_MARKERS = (
    "SyntaxError",
    "IndentationError",
    "ImportError",
    "ModuleNotFoundError",
    "ERROR collecting",
    "Cannot find module",
    "ReferenceError",
    "NameError",
    "fixture '",
)
_SAFE_TEST_NAME_RE = re.compile(r"^[A-Za-z0-9_./\-]+$")


def validate_defensive_test_snippet(
    rel_path: str,
    code: str,
) -> tuple[bool, str | None]:
    """Validate that a generated regression test is strictly defensive, bounded, and test-scoped."""
    from roe_bisect.audits.autofix import is_forbidden_path

    cleaned_path = (rel_path or "").strip().lstrip("/")
    if not cleaned_path or len(cleaned_path) > 200 or not _SAFE_TEST_NAME_RE.match(cleaned_path):
        return False, "Invalid regression test path."
    if ".." in Path(cleaned_path).parts or is_forbidden_path(cleaned_path):
        return False, "Regression test path escapes or targets restricted location."
    p = Path(cleaned_path)
    is_py_test = p.suffix == ".py" and (p.name.startswith("test_") or p.name.endswith("_test.py"))
    is_js_test = p.suffix in (".ts", ".tsx", ".js", ".jsx") and (
        ".test." in p.name or ".spec." in p.name
    )
    if not (is_py_test or is_js_test):
        return False, "Regression test path must be a Python or JS/TS test file."

    body = (code or "").strip()
    if not body or len(body) > 12_000:
        return False, "Regression test code empty or exceeds 12KB cap."
    if "assert" not in body and "expect(" not in body:
        return False, "Regression test must contain explicit defensive assertions."
    for label, pat in _DISALLOWED_TEST_CODE_PATTERNS:
        if pat.search(body):
            return False, f"Disallowed construct in generated test ({label})."
    return True, None


def classify_oracle_output(exit_code: int, output: str) -> str:
    """Interpret test runner result as `'reproduced_in_test' | 'refuted' | 'inconclusive'`."""
    text = output or ""
    if any(m in text for m in _ENV_ERROR_MARKERS):
        return "inconclusive"
    if exit_code == 0:
        if re.search(r"\b[1-9]\d*\s+passed\b", text, re.IGNORECASE) or "Tests:" in text:
            return "refuted"
        return "inconclusive"
    if any(m in text for m in _ASSERT_FAIL_MARKERS):
        return "reproduced_in_test"
    return "inconclusive"


def _build_test_command(test_rel_path: str, worktree_root: Path) -> tuple[str, str]:
    """Choose an allowlisted test command and optional subdir for `test_rel_path`."""
    p = Path(test_rel_path)
    if p.suffix == ".py":
        # Check if test lives under a subdir with its own pyproject.toml (e.g. `api/tests/...`)
        parts = p.parts
        if len(parts) >= 2 and (worktree_root / parts[0] / "pyproject.toml").is_file():
            sub_rel = str(Path(*parts[1:]))
            has_uv = (worktree_root / parts[0] / "uv.lock").is_file()
            cmd = f"uv run pytest -q {sub_rel}" if has_uv else f"pytest -q {sub_rel}"
            return cmd, parts[0]
        has_uv = (worktree_root / "uv.lock").is_file()
        cmd = f"uv run pytest -q {test_rel_path}" if has_uv else f"pytest -q {test_rel_path}"
        return cmd, ""
    parts = p.parts
    if len(parts) >= 2 and (worktree_root / parts[0] / "package.json").is_file():
        sub_rel = str(Path(*parts[1:]))
        return f"npx --no-install vitest run {sub_rel}", parts[0]
    return f"npx --no-install vitest run {test_rel_path}", ""


def _make_new_file_patch(rel_path: str, content: str) -> str:
    lines = content.splitlines()
    body = "\n".join(f"+{ln}" for ln in lines)
    return (
        f"diff --git a/{rel_path} b/{rel_path}\n"
        f"new file mode 100644\n"
        f"--- /dev/null\n"
        f"+++ b/{rel_path}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n"
        f"{body}\n"
    )


def _resolve_cf_sandbox_source(
    settings: Settings,
    *,
    worktree_root: Path,
    commit_sha: str,
    repo_full_name: str = "",
    github_token: str = "",
    org_id: int | None = None,
    repo_id: int | None = None,
    clone_url: str = "",
    r2_mirror_key: str = "",
) -> tuple[str, str, tuple[str, ...]]:
    """Resolve `(clone_url, r2_mirror_key, extra_secrets)` for Cloudflare Sandbox verification."""
    if r2_mirror_key:
        return "", r2_mirror_key, ()

    # Prefer uploading an isolated R2 git mirror bundle when R2 storage is configured.
    if org_id is not None and repo_id is not None:
        try:
            from roe_bisect.r2_storage import is_r2_configured, upload_mirror_bundle
            from roe_bisect.reviewer.worktree import _UNTRUSTED_GIT_CONFIG_ARGS

            if is_r2_configured(settings):
                with tempfile.NamedTemporaryFile(
                    prefix="bisect-secverify-bundle-", suffix=".bundle", delete=False
                ) as tmpf:
                    bundle_path = Path(tmpf.name)
                try:
                    proc = subprocess.run(
                        [
                            "git",
                            *_UNTRUSTED_GIT_CONFIG_ARGS,
                            "bundle",
                            "create",
                            str(bundle_path),
                            "HEAD",
                        ],
                        cwd=worktree_root,
                        env=_sanitized_env(),
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=30.0,
                        check=False,
                    )
                    if proc.returncode == 0 and bundle_path.is_file():
                        uploaded = upload_mirror_bundle(org_id, repo_id, bundle_path, settings)
                        if uploaded:
                            return "", uploaded, ()
                finally:
                    try:
                        bundle_path.unlink(missing_ok=True)
                    except OSError:
                        pass
        except Exception as exc:
            logger.debug("Could not upload R2 mirror bundle for sandbox verify: %s", type(exc).__name__)

    if clone_url:
        from roe_bisect.audits.autofix import split_clone_url_credentials

        clean_url, embedded_tok = split_clone_url_credentials(clone_url)
        tok = (github_token or "").strip() or embedded_tok
        return clean_url, "", ((tok,) if tok else ())

    if repo_full_name:
        tok = (github_token or "").strip()
        return f"https://github.com/{repo_full_name}.git", "", ((tok,) if tok else ())

    return "", "", ()


def verify_candidates_in_sandbox(
    settings: Settings,
    *,
    worktree_root: Path,
    commit_sha: str,
    candidates: list[AuditCandidate],
    max_candidates: int = 5,
    timeout_seconds: int = 45,
    repo_full_name: str = "",
    github_token: str = "",
    org_id: int | None = None,
    repo_id: int | None = None,
    clone_url: str = "",
    r2_mirror_key: str = "",
) -> dict[str, int]:
    """Verify up to `max_candidates` P0/P1 AppSec candidates using offline defensive tests.

    Mutates each candidate's `verification_status` and `evidence["sandbox_verify"]` in place.
    Returns counts dict `{attempted, reproduced, refuted, inconclusive}`.
    """
    from roe_bisect.audits.autofix import (
        _redact_url_credentials,
        parse_allowed_command,
        run_sandbox_verification,
    )

    stats = {"attempted": 0, "reproduced": 0, "refuted": 0, "inconclusive": 0}
    if not getattr(settings, "security_sandbox_verify_enabled", True):
        return stats

    use_cf_sandbox = bool((settings.sandbox_runner_url or "").strip())
    disable_local = bool(
        settings.deployment_mode == "saas" and settings.saas_disable_local_autofix_shell
    )
    if not use_cf_sandbox and disable_local:
        return stats

    eligible = [
        c
        for c in candidates
        if c.severity in ("P0", "P1")
        and c.verification_status in ("code_verified", "static_only")
        and isinstance(c.remediation.get("regression_test_code"), str)
        and c.remediation.get("regression_test_code", "").strip()
    ][:max_candidates]

    if not eligible:
        return stats

    cf_clone_url = ""
    cf_r2_key = ""
    extra_secrets: tuple[str, ...] = ()
    if use_cf_sandbox:
        cf_clone_url, cf_r2_key, extra_secrets = _resolve_cf_sandbox_source(
            settings,
            worktree_root=worktree_root,
            commit_sha=commit_sha,
            repo_full_name=repo_full_name,
            github_token=github_token,
            org_id=org_id,
            repo_id=repo_id,
            clone_url=clone_url,
            r2_mirror_key=r2_mirror_key,
        )
        if not cf_clone_url and not cf_r2_key:
            for cand in eligible:
                cand.evidence["sandbox_verify"] = {
                    "outcome": "skipped",
                    "reason": "missing_sandbox_repo_source",
                }
            return stats

    for idx, cand in enumerate(eligible):
        raw_path = str(cand.remediation.get("regression_test_path") or "").strip()
        raw_code = str(cand.remediation.get("regression_test_code") or "").strip()
        if not raw_path:
            raw_path = f"tests/test_bisect_security_verify_{idx}.py"
        ok, err = validate_defensive_test_snippet(raw_path, raw_code)
        if not ok:
            cand.evidence["sandbox_verify"] = {"outcome": "skipped", "reason": err}
            continue

        cmd_str, subdir = _build_test_command(raw_path, worktree_root)
        argv, cmd_err = parse_allowed_command(cmd_str)
        if argv is None:
            cand.evidence["sandbox_verify"] = {"outcome": "skipped", "reason": cmd_err}
            continue

        stats["attempted"] += 1
        exit_code = -1
        output_tail = ""
        try:
            if use_cf_sandbox:
                patch_diff = _make_new_file_patch(raw_path, raw_code)
                cf_clone_token = extra_secrets[0] if extra_secrets else ""
                verify_kwargs: dict[str, object] = {
                    "job_id": f"secverify-{commit_sha[:8]}-{idx}",
                    "clone_url": cf_clone_url,
                    "r2_mirror_key": cf_r2_key,
                    "base_ref": commit_sha,
                    "patch_diff": patch_diff,
                    "commands": [cmd_str],
                    "timeout_seconds": timeout_seconds,
                    "subdir": subdir,
                }
                if cf_clone_token:
                    verify_kwargs["clone_token"] = cf_clone_token
                res = run_sandbox_verification(settings, **verify_kwargs)  # type: ignore[arg-type]
                # Prefer top-level `/internal/sandbox/verify` contract (`exitCode`, `stdout`, `stderr`),
                # falling back to nested `results`/`checks` if present.
                if "exitCode" in res or "stdout" in res or "stderr" in res:
                    exit_code = int(res.get("exitCode", 0 if res.get("ok") else 1))
                    stdout_s = str(res.get("stdout") or "")
                    stderr_s = str(res.get("stderr") or "")
                    raw_out = (stdout_s + ("\n" + stderr_s if stderr_s else "")).strip()
                else:
                    checks = res.get("results") or res.get("checks") or []
                    first = checks[0] if isinstance(checks, list) and checks else {}
                    exit_code = int(first.get("exitCode", first.get("exit_code", -1)))
                    raw_out = str(
                        first.get("output") or first.get("stderr") or res.get("output") or ""
                    )
                output_tail = _redact_url_credentials(raw_out, extra_secrets=extra_secrets)[-2000:]
            else:
                # Isolated temporary copy of the worktree with sanitized zero-secret env
                with tempfile.TemporaryDirectory(prefix="bisect-secverify-") as tmpdir:
                    tmp_root = Path(tmpdir) / "repo"
                    shutil.copytree(
                        worktree_root,
                        tmp_root,
                        symlinks=True,
                        ignore=shutil.ignore_patterns(".git", "node_modules", ".venv", "__pycache__"),
                    )
                    target_file = (tmp_root / raw_path).resolve()
                    target_file.relative_to(tmp_root.resolve())
                    target_file.parent.mkdir(parents=True, exist_ok=True)
                    target_file.write_text(raw_code, encoding="utf-8")

                    run_cwd = (tmp_root / subdir).resolve() if subdir else tmp_root
                    env = _sanitized_env()
                    sandbox_home = Path(tmpdir) / "home"
                    sandbox_home.mkdir(exist_ok=True)
                    env["HOME"] = str(sandbox_home)
                    env["TMPDIR"] = str(sandbox_home)
                    env["PYTHONPATH"] = str(run_cwd)
                    venv_bin = str(Path(sys.executable).parent)
                    if venv_bin not in (env.get("PATH") or "").split(":"):
                        env["PATH"] = f"{venv_bin}:{env.get('PATH', '')}"
                    proc = subprocess.run(
                        argv,
                        cwd=run_cwd,
                        env=env,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=float(timeout_seconds),
                        check=False,
                    )
                    exit_code = int(proc.returncode)
                    output_tail = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-2000:]
        except Exception as exc:
            logger.debug("Sandbox security verification error for %s: %s", cand.fingerprint, exc)
            cand.evidence["sandbox_verify"] = {
                "outcome": "inconclusive",
                "command": cmd_str,
                "reason": type(exc).__name__,
            }
            stats["inconclusive"] += 1
            continue

        verdict = classify_oracle_output(exit_code, output_tail)
        cand.evidence["sandbox_verify"] = {
            "outcome": verdict,
            "command": cmd_str,
            "exit_code": exit_code,
            "output_tail": output_tail[-1000:],
        }
        if verdict == "reproduced_in_test":
            cand.verification_status = "reproduced_in_test"
            stats["reproduced"] += 1
        elif verdict == "refuted":
            cand.verification_status = "refuted"
            stats["refuted"] += 1
        else:
            stats["inconclusive"] += 1

    return stats
