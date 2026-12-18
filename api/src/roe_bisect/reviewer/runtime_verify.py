"""Opt-in worktree verification and SSRF-hardened preview-URL smoke checks."""
from __future__ import annotations

import ipaddress
import logging
import shutil
import socket
import subprocess
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from roe_bisect.reviewer.worktree import _sanitized_env

logger = logging.getLogger(__name__)

PREVIEW_SMOKE_MARKER = "<!-- bisect_preview_smoke -->"
MAX_SMOKE_BODY_BYTES = 65_536
_ERROR_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("Internal Server Error", "Response body contains 'Internal Server Error'"),
    ("Application error: a client-side exception", "Next.js client-side application error page"),
    ("Traceback (most recent call last):", "Unhandled Python traceback exposed in response"),
    ("SyntaxError:", "Unhandled JavaScript/Python SyntaxError in response"),
)


def _safe_worktree_file(root: Path, rel_path: str) -> Path | None:
    cleaned = (rel_path or "").strip().lstrip("/")
    if not cleaned or "\x00" in cleaned or cleaned.startswith(".."):
        return None
    raw = root / cleaned
    if raw.is_symlink():
        return None
    try:
        resolved = raw.resolve()
        resolved.relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    if not resolved.is_file():
        return None
    return resolved


_PY_AST_CHECK_SCRIPT = (
    "import ast, pathlib, sys\n"
    "errs = []\n"
    "for p in sys.argv[1:]:\n"
    "    try:\n"
    "        ast.parse(pathlib.Path(p).read_bytes(), filename=p)\n"
    "    except SyntaxError as e:\n"
    "        errs.append(f'{p}:{e.lineno}: {e.msg}')\n"
    "    except (UnicodeDecodeError, ValueError, OSError) as e:\n"
    "        errs.append(f'{p}: {type(e).__name__}: {e}')\n"
    "if errs:\n"
    "    print('\\n'.join(errs), file=sys.stderr)\n"
    "    sys.exit(1)\n"
)


def run_worktree_verification(
    worktree_root: Path,
    changed_files: Sequence[str],
    *,
    timeout_seconds: float = 45.0,
) -> list[dict[str, Any]]:
    """Run up to 2 fast, read-only, secret-stripped static checks in the PR worktree.

    Never executes binaries from inside the untrusted PR worktree (e.g. `node_modules/.bin`).
    """
    root = worktree_root.resolve()
    env = _sanitized_env()
    results: list[dict[str, Any]] = []

    py_files: list[str] = []
    for rel in changed_files:
        safe = _safe_worktree_file(root, rel)
        if safe is None:
            continue
        rel_str = str(safe.relative_to(root))
        if rel_str.startswith("-"):
            continue
        if rel_str.endswith(".py") and len(py_files) < 30:
            py_files.append(rel_str)

    def _exec(name: str, cmd: list[str], display_cmd: str, cwd: Path) -> dict[str, Any]:
        started = time.monotonic()
        try:
            proc = subprocess.run(
                cmd,
                cwd=cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            elapsed_ms = int((time.monotonic() - started) * 1000)
            combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            return {
                "name": name,
                "command": display_cmd,
                "passed": proc.returncode == 0,
                "returncode": proc.returncode,
                "duration_ms": elapsed_ms,
                "output": combined[:2_000],
            }
        except subprocess.TimeoutExpired:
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

    if py_files:
        python_bin = shutil.which("python3") or "python3"
        results.append(
            _exec(
                "python_syntax_check",
                [python_bin, "-I", "-c", _PY_AST_CHECK_SCRIPT, *py_files],
                f"python3 ast.parse ({len(py_files)} file{'s' if len(py_files) != 1 else ''})",
                root,
            )
        )
        ruff_bin = shutil.which("ruff")
        if ruff_bin and len(results) < 2:
            results.append(
                _exec(
                    "ruff_check",
                    [ruff_bin, "check", "--no-fix", "--quiet", "--", *py_files],
                    f"ruff check ({len(py_files)} file{'s' if len(py_files) != 1 else ''})",
                    root,
                )
            )

    return results[:2]


def format_runtime_verification_block(results: Sequence[dict[str, Any]]) -> str:
    """Format worktree verification outputs into a compact XML block for the PR review prompt."""
    if not results:
        return ""
    lines = ["<runtime_verification>"]
    for item in results:
        status = "PASS" if item.get("passed") else "FAIL"
        lines.append(
            f"- [{status}] {item.get('name')} (`{item.get('command')}`, {item.get('duration_ms', 0)}ms, rc={item.get('returncode')})"
        )
        out = str(item.get("output") or "").strip()
        if out and not item.get("passed"):
            lines.append(f"  ```\n  {out[:1200]}\n  ```")
    lines.append("</runtime_verification>")
    return "\n".join(lines)


def host_matches_allowlist(hostname: str, allowed_hosts: Sequence[str]) -> bool:
    """Match hostname strictly against exact entries or `*.domain.tld` wildcard rules."""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host or "." not in host:
        return False
    for raw in allowed_hosts:
        pat = (raw or "").strip().lower().rstrip(".")
        if not pat or pat == "*":
            continue
        if pat.startswith("*."):
            suffix = pat[2:]
            if "." not in suffix:
                continue
            if host.endswith("." + suffix) and len(host) > len(suffix) + 1:
                return True
        elif host == pat:
            return True
    return False


def _is_public_global_ip(raw_ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def validate_preview_url(
    url: str,
    allowed_hosts: Sequence[str],
    *,
    resolver: Callable[[str, int], Sequence[tuple[Any, ...]]] | None = None,
) -> tuple[bool, str, str | None]:
    """Strictly validate a preview deployment URL against HTTPS, host allowlist, and public-IP SSRF guards."""
    cleaned = (url or "").strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return False, "invalid_url", None
    if not allowed_hosts:
        return False, "allowlist_empty", None

    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        return False, "https_required", None
    if parsed.username or parsed.password:
        return False, "credentials_not_allowed", None
    try:
        port = parsed.port
    except ValueError:
        return False, "invalid_port", None
    if port not in (None, 443):
        return False, "non_443_port_blocked", None

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "missing_hostname", None

    # Never accept raw IP literals in preview URLs.
    try:
        ipaddress.ip_address(host)
        return False, "ip_literal_blocked", None
    except ValueError:
        pass

    if not host_matches_allowlist(host, allowed_hosts):
        return False, f"host_not_allowlisted:{host}", None

    lookup = resolver or (lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM))
    try:
        infos = lookup(host, 443)
    except OSError as exc:
        return False, f"dns_resolution_failed:{exc}", None
    if not infos:
        return False, "dns_empty", None

    resolved_ips: list[str] = []
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else None
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%", 1)[0]
        if not _is_public_global_ip(ip_str):
            return False, f"non_public_ip_blocked:{ip_str}", None
        resolved_ips.append(ip_str)
    if not resolved_ips:
        return False, "dns_empty", None

    ipv4_ips = [ip for ip in resolved_ips if ":" not in ip]
    return True, "ok", (ipv4_ips[0] if ipv4_ips else resolved_ips[0])


def run_preview_smoke_check(
    url: str,
    allowed_hosts: Sequence[str],
    *,
    timeout: float = 10.0,
    max_redirects: int = 3,
    resolver: Callable[[str, int], Sequence[tuple[Any, ...]]] | None = None,
    client_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Fetch a validated HTTPS preview deployment URL and inspect status + unhandled error markers."""
    current_url = (url or "").strip()
    started = time.monotonic()

    def _default_client() -> httpx.Client:
        return httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(max_keepalive_connections=0),
            headers={"User-Agent": "BisectPreviewSmoke/1.0"},
        )

    use_pinned_ip = client_factory is None
    factory = client_factory or _default_client
    hops = 0
    try:
        with factory() as client:
            while True:
                ok, reason, resolved_ip = validate_preview_url(
                    current_url, allowed_hosts, resolver=resolver
                )
                if not ok or not resolved_ip:
                    return {
                        "ok": False,
                        "blocked": True,
                        "url": current_url,
                        "status_code": None,
                        "latency_ms": int((time.monotonic() - started) * 1000),
                        "error": f"Preview URL rejected by SSRF/allowlist policy ({reason}).",
                        "issues": [reason],
                    }

                if use_pinned_ip:
                    # Pin connection to the validated public IP with original SNI & Host header
                    # so DNS-rebinding TOCTOU cannot redirect the live socket to an internal IP.
                    parts = urlsplit(current_url)
                    orig_host = (parts.hostname or "").strip().lower().rstrip(".")
                    ip_netloc = f"[{resolved_ip}]" if ":" in resolved_ip else resolved_ip
                    pinned_url = urlunsplit(
                        ("https", ip_netloc, parts.path or "/", parts.query, "")
                    )
                    stream_ctx = client.stream(
                        "GET",
                        pinned_url,
                        headers={"Host": orig_host},
                        extensions={"sni_hostname": orig_host},
                    )
                else:
                    stream_ctx = client.stream("GET", current_url)

                with stream_ctx as resp:
                    status = int(resp.status_code)
                    if status in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location")
                        if not loc:
                            return {
                                "ok": False,
                                "blocked": False,
                                "url": current_url,
                                "status_code": status,
                                "latency_ms": int((time.monotonic() - started) * 1000),
                                "error": f"Redirect HTTP {status} missing Location header.",
                                "issues": ["missing_redirect_location"],
                            }
                        hops += 1
                        if hops > max_redirects:
                            return {
                                "ok": False,
                                "blocked": False,
                                "url": current_url,
                                "status_code": status,
                                "latency_ms": int((time.monotonic() - started) * 1000),
                                "error": f"Exceeded max redirects ({max_redirects}).",
                                "issues": ["too_many_redirects"],
                            }
                        current_url = urljoin(current_url, loc)
                        continue

                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes():
                        if not chunk:
                            continue
                        remaining = MAX_SMOKE_BODY_BYTES - total
                        if remaining <= 0:
                            break
                        chunks.append(chunk[:remaining])
                        total += len(chunks[-1])
                    body_text = b"".join(chunks).decode("utf-8", errors="replace")
                    elapsed_ms = int((time.monotonic() - started) * 1000)

                    issues: list[str] = []
                    if status >= 400:
                        issues.append(f"HTTP {status} error response")
                    if status == 200 and not body_text.strip():
                        issues.append("Empty 200 OK response body")
                    for marker, desc in _ERROR_SIGNATURES:
                        if marker in body_text:
                            issues.append(desc)

                    return {
                        "ok": len(issues) == 0,
                        "blocked": False,
                        "url": current_url,
                        "status_code": status,
                        "latency_ms": elapsed_ms,
                        "bytes_read": total,
                        "issues": issues,
                        "error": issues[0] if issues else None,
                    }
    except Exception as exc:
        return {
            "ok": False,
            "blocked": False,
            "url": current_url,
            "status_code": None,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "issues": [f"request_failed:{type(exc).__name__}"],
            "error": str(exc)[:240],
        }


def render_preview_smoke_comment(
    result: dict[str, Any], *, head_sha: str, environment: str = "preview"
) -> str:
    """Render a compact sticky PR comment reporting preview-URL smoke check status."""
    status_label = "Passed" if result.get("ok") else "Failed"
    code = result.get("status_code")
    latency = result.get("latency_ms", 0)
    url = str(result.get("url") or "")
    lines = [
        PREVIEW_SMOKE_MARKER,
        f"### Bisect Preview Smoke Check — {status_label}",
        "",
        f"- **Environment:** `{environment}` · **Commit:** `{head_sha[:7]}`",
        f"- **URL:** {url}",
        f"- **HTTP status:** `{code if code is not None else 'n/a'}` · **Latency:** `{latency}ms`",
    ]
    issues = result.get("issues") or []
    if issues:
        lines.append("- **Findings:**")
        for issue in issues[:5]:
            lines.append(f"  - {issue}")
    elif result.get("error"):
        lines.append(f"- **Error:** {result['error']}")
    else:
        lines.append("- Page returned a healthy response with no unhandled error markers.")
    return "\n".join(lines)
