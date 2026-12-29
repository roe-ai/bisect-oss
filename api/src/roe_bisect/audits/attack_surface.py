"""Zero-token full-repo Attack-Surface Cartographer for white-box security auditing.

Extracts trust boundaries across Python (Django/DRF/FastAPI/Qdrant/ClickHouse),
TypeScript/JavaScript (Next.js API routes, proxy rewrites, frontend secrets), and
Infrastructure-as-Code (Terraform, Helm, Kubernetes, ClickHouse XML, Caddy/Nginx).

Produces:
- Structured `AttackSurfaceItem` entries partitioned into 6 OWASP ASVS 5.0 playbooks
- Deterministic per-playbook SHA-256 surface hashes (for low-cost `surface_delta` sweeps)
- High-confidence deterministic `AuditCandidate` findings for unmistakable misconfigurations
"""
from __future__ import annotations

import ast
import hashlib
import math
import re
from pathlib import Path

from roe_bisect.audits import APPSEC_CATEGORIES
from roe_bisect.audits.schemas import (
    AttackSurfaceInventory,
    AttackSurfaceItem,
    AuditCandidate,
    make_audit_fingerprint,
)
from roe_bisect.reviewer.routing import is_non_test_code_path

_MAX_FILE_BYTES = 512_000

_SKIP_SUFFIXES = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".pdf",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".mp4",
        ".webm",
        ".zip",
        ".gz",
        ".tar",
        ".lock",
        ".min.js",
        ".map",
    }
)

_HTTP_ROUTE_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "api_route", "route"})
_OUTBOUND_HTTP_FUNCS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request", "urlopen"})
_SSRF_GUARD_TOKENS = (
    "validate_url",
    "validate_preview_url",
    "validate_webhook",
    "validate_outbound",
    "is_public_ip",
    "is_public_global_ip",
    "is_private",
    "ip_address",
    "ssrf",
    "allowed_hosts",
    "block_private",
    "safe_fetch",
    "safe_url",
    "check_url",
)
_TENANT_SCOPE_TOKENS = (
    "organization_id",
    "organization=",
    "org_id",
    "tenant_id",
    "workspace_id",
    "org_id_filter_clause",
    "_repo_belongs_to_org",
    "belongs_to_org",
    "for_organization",
    "filter_by_org",
    "request.org",
    "user.organization",
)
_ADMIN_CHECK_TOKENS = (
    "require_org_admin",
    "is_org_admin",
    "isadminuser",
    "isorgadmin",
    "is_admin",
    "role == 'admin'",
    'role == "admin"',
    "role in",
    "admin_required",
    "require_admin",
)
_TENANT_MODEL_HINTS = (
    "file",
    "connection",
    "agent",
    "job",
    "run",
    "document",
    "memory",
    "webhook",
    "dataset",
    "worksheet",
    "query",
    "secret",
    "credential",
    "project",
    "report",
    "lens",
)
_SENSITIVE_SERIALIZER_FIELDS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "secret_key",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "private_key",
        "token",
        "credentials",
        "auth_header",
        "bearer_token",
    }
)
_PUBLIC_ROUTE_ALLOWLIST_HINTS = (
    "/health",
    "/healthz",
    "/readyz",
    "/ping",
    "/status",
    "/login",
    "/logout",
    "/callback",
    "/oauth",
    "/webhook",
    "/signup",
    "/register",
    "/forgot-password",
    "/reset-password",
    "/metrics",
    "/openapi",
    "/docs",
)
_AUTH_FLOW_KEYWORDS = (
    "saml",
    "oidc",
    "sso",
    "oauth",
    "verify_oauth2_token",
    "id_token",
    "otp",
    "mfa",
    "reset_code",
    "password_reset",
    "verify_code",
    "session_cookie",
    "is_superuser",
)
_OTP_RATE_LIMIT_TOKENS = (
    "max_attempts",
    "attempt_count",
    "failed_attempts",
    "ratelimit",
    "rate_limit",
    "throttle",
    "lockout",
    "backoff",
    "too_many",
    "429",
    "cooldown",
)
_CLICKHOUSE_DANGER_RE = re.compile(
    r"\b(?:executable|executablePool|url|file|remote|remoteSecure|s3|hdfs|jdbc|odbc|mysql|postgresql|"
    r"merge|loop|joinGet|dictGet|dictHas|hasColumnInTable|system\.query_log|log_queries)\b",
    re.IGNORECASE,
)
_NEXT_API_ROUTE_RE = re.compile(r"(?:^|/)app/api/.+/route\.(?:ts|tsx|js|jsx|mjs)$")
_NEXT_HANDLER_RE = re.compile(
    r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
    r"|export\s+const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*="
)
_NEXT_AUTH_TOKENS = (
    "getserversession",
    "getsession",
    "requireauth",
    "verifytoken",
    "verifysession",
    "getcurrentuser",
    "auth(",
    "authenticate",
    "authorization",
    "checkauth",
    "withauth",
)
_NEXT_REWRITE_RE = re.compile(
    r"source\s*:\s*['\"]([^'\"]+)['\"][\s\S]{0,220}?destination\s*:\s*['\"]([^'\"]+)['\"]",
    re.MULTILINE,
)
_TS_FETCH_RE = re.compile(r"\b(?:fetch|axios\.(?:get|post|put|patch|delete|request))\s*\(\s*([^)'\"\s][^,\)]*)")
_FRONTEND_SECRET_ASSIGN_RE = re.compile(
    r"""(?:NEXT_PUBLIC_[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|AUTH)[A-Z0-9_]*|"""
    r"""(?:API_KEY|AUTH_TOKEN|BEARER_TOKEN|SECRET_KEY|ROE_API_KEY|ORG_API_KEY))\s*[:=]\s*['"]([A-Za-z0-9_\-./+=]{16,})['"]""",
    re.IGNORECASE,
)
_HARDCODED_BEARER_RE = re.compile(
    r"""['"]Authorization['"]\s*:\s*['"]Bearer\s+([A-Za-z0-9_\-.=]{20,})['"]""",
    re.IGNORECASE,
)
_PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "dummy",
    "fake",
    "sample",
    "your_",
    "your-",
    "changeme",
    "replace_me",
    "test_",
    "xxxx",
    "00000000",
    "process.env",
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(value))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder(line: str, secret_val: str = "") -> bool:
    combined = f"{line} {secret_val}".lower()
    if any(tok in combined for tok in _PLACEHOLDER_HINTS):
        return True
    if secret_val and len(set(secret_val)) <= 4:
        return True
    return False


def _line_excerpt(lines: list[str], line_no: int, radius: int = 2) -> str:
    start = max(0, line_no - 1 - radius)
    end = min(len(lines), line_no + radius)
    return "\n".join(f"{i}: {lines[i - 1][:220]}" for i in range(start + 1, end + 1))


def _unparse_safe(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_literal_url(node: ast.AST | None) -> bool:
    """Return True when a URL AST expression is a fixed literal or constant string."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.Name) and node.id.isupper():
        return True
    return False


def _contains_any(text: str, needles: tuple[str, ...]) -> bool:
    low = text.lower()
    return any(n in low for n in needles)


def _scan_python_file(
    rel_path: str,
    text: str,
    items: list[AttackSurfaceItem],
    candidates: list[AuditCandidate],
) -> None:
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return

    lines = text.splitlines()
    low_file = text.lower()
    path_low = rel_path.lower()

    # Track Django urls.py route declarations
    if Path(rel_path).name in ("urls.py", "routes.py", "routing.py"):
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn_name = _unparse_safe(node.func).rsplit(".", 1)[-1]
            if fn_name in ("path", "re_path", "url") and node.args:
                route_str = _const_str(node.args[0])
                if route_str is None:
                    continue
                target_sym = _unparse_safe(node.args[1]) if len(node.args) > 1 else ""
                signals: list[str] = []
                if any(k in route_str.lower() for k in ("udf", "internal", "admin", "sso", "saml", "test-endpoint", "test-credentials", "webhook")):
                    signals.append("high_risk_route_path")
                    pb = (
                        "ssrf_proxy"
                        if any(k in route_str.lower() for k in ("udf", "test-endpoint", "test-credentials", "webhook"))
                        else "auth_sso"
                    )
                    items.append(
                        AttackSurfaceItem(
                            playbook=pb,
                            kind="route",
                            path=rel_path,
                            line=node.lineno,
                            symbol=target_sym or fn_name,
                            summary=f"URL route `{route_str}` -> `{target_sym or 'handler'}`",
                            risk_signals=signals,
                            route_path=route_str,
                            snippet=_line_excerpt(lines, node.lineno, 1),
                        )
                    )

    # Walk top-level classes & functions for DRF/FastAPI routes, serializers, SSRF, IDOR, auth, SQL
    for node in ast.walk(tree):
        # 1. Classes: DRF Views / ViewSets / Serializers
        if isinstance(node, ast.ClassDef):
            bases = [_unparse_safe(b) for b in node.bases]
            bases_low = " ".join(bases).lower()
            cls_src = ast.get_source_segment(text, node) or ""
            cls_low = cls_src.lower()

            # DRF Views / ViewSets
            if any(tok in bases_low for tok in ("apiview", "viewset", "genericapiview", "view")):
                perm_values: list[str] = []
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name) and tgt.id == "permission_classes":
                                perm_values.append(_unparse_safe(stmt.value))
                perm_str = " ".join(perm_values)
                signals = []
                if "AllowAny" in perm_str:
                    signals.append("allow_any_permission")
                if not perm_values and "loginrequired" not in bases_low:
                    signals.append("no_explicit_permission_classes")
                if not _contains_any(cls_low, _TENANT_SCOPE_TOKENS) and any(
                    h in node.name.lower() or h in path_low for h in _TENANT_MODEL_HINTS
                ):
                    signals.append("missing_org_scope_in_view")
                if any(k in node.name.lower() or k in path_low for k in ("sso", "saml", "oidc")):
                    if not _contains_any(cls_low, _ADMIN_CHECK_TOKENS):
                        signals.append("sso_view_missing_admin_check")
                    items.append(
                        AttackSurfaceItem(
                            playbook="auth_sso",
                            kind="auth_flow",
                            path=rel_path,
                            line=node.lineno,
                            symbol=node.name,
                            summary=f"SSO/Auth view `{node.name}` ({perm_str or 'default permissions'})",
                            risk_signals=signals,
                            auth_markers=perm_values,
                            snippet=_line_excerpt(lines, node.lineno, 2),
                        )
                    )
                if signals:
                    pb = "auth_sso" if "allow_any_permission" in signals else "authz_idor"
                    items.append(
                        AttackSurfaceItem(
                            playbook=pb,
                            kind="route",
                            path=rel_path,
                            line=node.lineno,
                            symbol=node.name,
                            summary=f"DRF view `{node.name}` ({', '.join(signals)})",
                            risk_signals=signals,
                            auth_markers=perm_values,
                            snippet=_line_excerpt(lines, node.lineno, 2),
                        )
                    )

            # DRF / Pydantic Serializers exposing credential fields
            if any(tok in bases_low for tok in ("serializer", "basemodel")):
                if any(k in node.name.lower() or k in path_low for k in ("connection", "credential", "secret", "auth", "token", "key")):
                    exposed_fields: list[str] = []
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                            if sub.value.lower() in _SENSITIVE_SERIALIZER_FIELDS:
                                exposed_fields.append(sub.value)
                        elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name):
                            if sub.target.id.lower() in _SENSITIVE_SERIALIZER_FIELDS:
                                exposed_fields.append(sub.target.id)
                    unique_exposed = sorted(set(exposed_fields))
                    if unique_exposed and "write_only" not in cls_low and "exclude" not in cls_low and "redact" not in cls_low and "mask" not in cls_low:
                        items.append(
                            AttackSurfaceItem(
                                playbook="data_exposure",
                                kind="serializer",
                                path=rel_path,
                                line=node.lineno,
                                symbol=node.name,
                                summary=f"Serializer `{node.name}` references sensitive fields {unique_exposed} without write_only/masking",
                                risk_signals=["sensitive_field_serialized"],
                                snippet=_line_excerpt(lines, node.lineno, 2),
                            )
                        )
                        if any(k in unique_exposed for k in ("password", "secret_key", "private_key", "client_secret", "credentials")):
                            fp = make_audit_fingerprint("appsec_serializer_secret", rel_path, node.name, ",".join(unique_exposed))
                            candidates.append(
                                AuditCandidate(
                                    audit_kind="security",
                                    fingerprint=fp,
                                    category="data_exposure",
                                    action_type="patch",
                                    severity="P1",
                                    risk_level="high",
                                    reachability="needs_review",
                                    sensitivity="restricted",
                                    verification_status="static_only",
                                    asvs_id="V14.2.1",
                                    source="attack_surface",
                                    title=f"Serializer `{node.name}` may expose stored credentials ({', '.join(unique_exposed[:3])})",
                                    summary=(
                                        f"`{rel_path}:{node.lineno}` defines `{node.name}` including sensitive field(s) "
                                        f"`{', '.join(unique_exposed)}` without `write_only=True` or masking. "
                                        "Verify read responses never return plaintext connection passwords or keys."
                                    ),
                                    path=rel_path,
                                    start_line=node.lineno,
                                    end_line=getattr(node, "end_lineno", node.lineno),
                                    advisory_ids=["CWE-200", "ASVS-V14.2.1"],
                                    evidence={
                                        "playbook": "data_exposure",
                                        "entry_point": node.name,
                                        "sensitive_fields": unique_exposed,
                                        "prerequisite_privilege": "org_member",
                                    },
                                )
                            )

        # 2. Functions & AsyncFunctions: FastAPI/Flask/Django handlers, SSRF, IDOR, Auth, SQL/Qdrant
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_src = ast.get_source_segment(text, node) or ""
            fn_low = fn_src.lower()
            decs = [_unparse_safe(d) for d in node.decorator_list]
            decs_joined = " ".join(decs)
            decs_low = decs_joined.lower()

            # Extract HTTP route decorator metadata
            http_method = ""
            route_path = ""
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call):
                    d_name = _unparse_safe(dec.func).rsplit(".", 1)[-1].lower()
                    if d_name in _HTTP_ROUTE_METHODS and dec.args:
                        r_val = _const_str(dec.args[0])
                        if r_val and r_val.startswith("/"):
                            http_method = d_name.upper() if d_name != "route" else "ANY"
                            route_path = r_val
                            break

            if route_path:
                auth_markers: list[str] = []
                if "allowany" in decs_low:
                    auth_markers.append("AllowAny")
                for arg in node.args.args + node.args.kwonlyargs:
                    a_src = _unparse_safe(arg.annotation)
                    if any(k in arg.arg.lower() or k in a_src.lower() for k in ("user", "auth", "admin", "session", "token")):
                        auth_markers.append(arg.arg)
                if "require_org_admin" in fn_low or "require_admin" in fn_low or "login_required" in decs_low:
                    auth_markers.append("explicit_auth_call")

                is_public_expected = any(h in route_path.lower() for h in _PUBLIC_ROUTE_ALLOWLIST_HINTS)
                signals = []
                if not auth_markers and not is_public_expected and "request.state.user" not in fn_low and "get_current_user" not in fn_low:
                    signals.append("no_route_auth_marker")
                if "AllowAny" in auth_markers and not is_public_expected:
                    signals.append("allow_any_route")
                if any(k in route_path.lower() for k in ("/udf", "/internal/", "/debug/")):
                    signals.append("internal_or_udf_route")
                if any(k in route_path.lower() for k in ("sso", "saml", "oidc")) and not _contains_any(fn_low, _ADMIN_CHECK_TOKENS):
                    signals.append("sso_route_missing_admin_check")
                if "{" in route_path and not _contains_any(fn_low, _TENANT_SCOPE_TOKENS) and any(
                    h in route_path.lower() or h in node.name.lower() for h in _TENANT_MODEL_HINTS
                ):
                    signals.append("id_param_without_org_scope")

                pb = "authz_idor"
                if any(s in signals for s in ("no_route_auth_marker", "allow_any_route", "sso_route_missing_admin_check")):
                    pb = "auth_sso"
                elif "internal_or_udf_route" in signals:
                    pb = "ssrf_proxy"

                items.append(
                    AttackSurfaceItem(
                        playbook=pb,
                        kind="route",
                        path=rel_path,
                        line=node.lineno,
                        symbol=node.name,
                        summary=f"{http_method} `{route_path}` ({', '.join(signals) if signals else 'route'})",
                        risk_signals=signals,
                        http_method=http_method,
                        route_path=route_path,
                        auth_markers=auth_markers,
                        snippet=_line_excerpt(lines, node.lineno, 2),
                    )
                )

            # Check for email-domain auto-superuser escalation (`is_superuser = True`)
            if "is_superuser" in fn_low:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Assign):
                        for tgt in sub.targets:
                            tgt_s = _unparse_safe(tgt)
                            if tgt_s.endswith("is_superuser") and isinstance(sub.value, ast.Constant) and sub.value.value is True:
                                if any(k in fn_low for k in ("endswith", "email", "@", "domain", "signup", "oauth", "sso")):
                                    items.append(
                                        AttackSurfaceItem(
                                            playbook="auth_sso",
                                            kind="auth_flow",
                                            path=rel_path,
                                            line=sub.lineno,
                                            symbol=node.name,
                                            summary=f"Auto-superuser grant inside `{node.name}` tied to email/domain/signup flow",
                                            risk_signals=["email_domain_auto_superuser"],
                                            snippet=_line_excerpt(lines, sub.lineno, 2),
                                        )
                                    )
                                    fp = make_audit_fingerprint("appsec_auto_superuser", rel_path, node.name)
                                    candidates.append(
                                        AuditCandidate(
                                            audit_kind="security",
                                            fingerprint=fp,
                                            category="auth_sso",
                                            action_type="patch",
                                            severity="P0",
                                            risk_level="high",
                                            reachability="reachable",
                                            sensitivity="restricted",
                                            verification_status="static_only",
                                            asvs_id="V8.2.1",
                                            source="attack_surface",
                                            title=f"Automatic superuser privilege assignment in `{node.name}`",
                                            summary=(
                                                f"`{rel_path}:{sub.lineno}` sets `is_superuser = True` inside an auth/signup/email-domain "
                                                "code path. Never grant superuser privileges automatically based on email domain or sign-up flow."
                                            ),
                                            path=rel_path,
                                            start_line=sub.lineno,
                                            end_line=sub.lineno,
                                            advisory_ids=["CWE-269", "ASVS-V8.2.1"],
                                            evidence={
                                                "playbook": "auth_sso",
                                                "entry_point": node.name,
                                                "prerequisite_privilege": "unauthenticated",
                                            },
                                        )
                                    )

            # Check OTP / password-reset / MFA verification missing attempt/rate limit
            if any(k in node.name.lower() or k in route_path.lower() for k in ("otp", "reset_password", "password_reset", "verify_code", "mfa_email", "email_code")):
                if not _contains_any(fn_low, _OTP_RATE_LIMIT_TOKENS) and not _contains_any(low_file, _OTP_RATE_LIMIT_TOKENS):
                    items.append(
                        AttackSurfaceItem(
                            playbook="auth_sso",
                            kind="auth_flow",
                            path=rel_path,
                            line=node.lineno,
                            symbol=node.name,
                            summary=f"OTP/reset handler `{node.name}` has no visible attempt cap or rate-limit guard",
                            risk_signals=["otp_missing_attempt_limit"],
                            http_method=http_method,
                            route_path=route_path,
                            snippet=_line_excerpt(lines, node.lineno, 2),
                        )
                    )

            # Check OAuth / Google / JWT token verification missing audience check
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Call):
                    continue
                call_str = _unparse_safe(sub.func)
                call_low = call_str.lower()
                call_leaf = call_str.rsplit(".", 1)[-1].lower()

                # Outbound HTTP / SSRF sink
                if call_leaf in _OUTBOUND_HTTP_FUNCS and any(
                    tok in call_low for tok in ("requests.", "httpx.", "urllib.", "aiohttp", "session.", "client.")
                ):
                    url_arg = sub.args[0] if sub.args else None
                    if url_arg is None:
                        for kw in sub.keywords:
                            if kw.arg == "url":
                                url_arg = kw.value
                                break
                    if url_arg is not None and not _is_literal_url(url_arg):
                        has_guard = _contains_any(fn_low, _SSRF_GUARD_TOKENS) or _contains_any(low_file, _SSRF_GUARD_TOKENS)
                        if not has_guard:
                            sig_list = ["unvalidated_outbound_url"]
                            if any(k in f"{path_low} {node.name.lower()} {route_path.lower()}" for k in ("test_endpoint", "test-endpoint", "test_cred", "webhook", "sse", "proxy", "upload", "fetch", "url")):
                                sig_list.append("high_risk_ssrf_feature")
                            items.append(
                                AttackSurfaceItem(
                                    playbook="ssrf_proxy",
                                    kind="ssrf_sink",
                                    path=rel_path,
                                    line=sub.lineno,
                                    symbol=f"{node.name} -> {call_str}",
                                    summary=f"Dynamic outbound HTTP call `{call_str}({_unparse_safe(url_arg)[:60]})` without SSRF/private-IP guard",
                                    risk_signals=sig_list,
                                    http_method=http_method,
                                    route_path=route_path,
                                    snippet=_line_excerpt(lines, sub.lineno, 2),
                                )
                            )

                # OAuth / ID token verification without audience check
                if "verify_oauth2_token" in call_low:
                    has_aud = len(sub.args) >= 3 or any(kw.arg == "audience" for kw in sub.keywords)
                    if not has_aud:
                        items.append(
                            AttackSurfaceItem(
                                playbook="auth_sso",
                                kind="auth_flow",
                                path=rel_path,
                                line=sub.lineno,
                                symbol=node.name,
                                summary=f"`verify_oauth2_token()` in `{node.name}` called without explicit `audience`",
                                risk_signals=["oauth_missing_audience"],
                                snippet=_line_excerpt(lines, sub.lineno, 2),
                            )
                        )
                        fp = make_audit_fingerprint("appsec_oauth_missing_aud", rel_path, str(sub.lineno))
                        candidates.append(
                            AuditCandidate(
                                audit_kind="security",
                                fingerprint=fp,
                                category="auth_sso",
                                action_type="patch",
                                severity="P0",
                                risk_level="high",
                                reachability="reachable",
                                sensitivity="restricted",
                                verification_status="static_only",
                                asvs_id="V10.1.1",
                                source="attack_surface",
                                title=f"OAuth token verification missing `audience` check in `{node.name}`",
                                summary=(
                                    f"`{rel_path}:{sub.lineno}` calls `verify_oauth2_token()` without passing an explicit "
                                    "`audience` (`CLIENT_ID`), allowing tokens issued for unrelated Google apps to authenticate."
                                ),
                                path=rel_path,
                                start_line=sub.lineno,
                                end_line=sub.lineno,
                                advisory_ids=["CWE-287", "ASVS-V10.1.1"],
                                evidence={
                                    "playbook": "auth_sso",
                                    "entry_point": route_path or node.name,
                                    "prerequisite_privilege": "unauthenticated",
                                },
                            )
                        )

                # Unscoped ORM ID lookup (IDOR candidate)
                if call_leaf in ("get", "get_object_or_404") and any(
                    tok in call_low for tok in (".objects.", "session.", "db.", "get_object_or_404")
                ):
                    kw_names = {kw.arg for kw in sub.keywords if kw.arg}
                    if kw_names & {"id", "pk", "uuid", "file_id", "connection_id", "agent_id", "job_id", "run_id"}:
                        if not _contains_any(fn_low, _TENANT_SCOPE_TOKENS) and any(
                            h in call_low or h in path_low or h in node.name.lower() for h in _TENANT_MODEL_HINTS
                        ):
                            items.append(
                                AttackSurfaceItem(
                                    playbook="authz_idor",
                                    kind="tenant_sink",
                                    path=rel_path,
                                    line=sub.lineno,
                                    symbol=f"{node.name} -> {call_str}",
                                    summary=f"Direct object lookup `{call_str}` by ID without visible org/tenant scoping",
                                    risk_signals=["unscoped_object_lookup"],
                                    http_method=http_method,
                                    route_path=route_path,
                                    snippet=_line_excerpt(lines, sub.lineno, 2),
                                )
                            )

                # Vector store (Qdrant) unscoped delete / search
                if call_leaf in ("delete_collection", "delete", "scroll", "search", "query_points") and any(
                    tok in f"{call_low} {low_file}" for tok in ("qdrant", "vector", "agent_memory", "collection_name")
                ):
                    call_src = _unparse_safe(sub).lower()
                    if call_leaf == "delete_collection" or (
                        "collection_name" in call_src and not _contains_any(fn_low, _TENANT_SCOPE_TOKENS)
                    ):
                        items.append(
                            AttackSurfaceItem(
                                playbook="authz_idor",
                                kind="tenant_sink",
                                path=rel_path,
                                line=sub.lineno,
                                symbol=f"{node.name} -> {call_str}",
                                summary=f"Vector-store operation `{call_str}` without visible org/tenant filter",
                                risk_signals=["unscoped_vector_store_op"],
                                http_method=http_method,
                                route_path=route_path,
                                snippet=_line_excerpt(lines, sub.lineno, 2),
                            )
                        )
                        if call_leaf == "delete_collection":
                            fp = make_audit_fingerprint("appsec_qdrant_delete_collection", rel_path, str(sub.lineno))
                            candidates.append(
                                AuditCandidate(
                                    audit_kind="security",
                                    fingerprint=fp,
                                    category="authz_idor",
                                    action_type="patch",
                                    severity="P0",
                                    risk_level="high",
                                    reachability="needs_review",
                                    sensitivity="restricted",
                                    verification_status="static_only",
                                    asvs_id="V8.4.1",
                                    source="attack_surface",
                                    title=f"Global vector-store `delete_collection()` invoked in `{node.name}`",
                                    summary=(
                                        f"`{rel_path}:{sub.lineno}` invokes `{call_str}` on a potentially shared vector "
                                        "collection instead of deleting points filtered by `organization_id`. Confirm tenant isolation."
                                    ),
                                    path=rel_path,
                                    start_line=sub.lineno,
                                    end_line=sub.lineno,
                                    advisory_ids=["CWE-639", "ASVS-V8.4.1"],
                                    evidence={
                                        "playbook": "authz_idor",
                                        "entry_point": route_path or node.name,
                                        "prerequisite_privilege": "org_member",
                                    },
                                )
                            )

                # ClickHouse client connecting as `default` user
                if any(tok in call_low for tok in ("clickhouse", "get_client")) and any(
                    kw.arg in ("user", "username") and _const_str(kw.value) == "default"
                    for kw in sub.keywords
                ):
                    items.append(
                        AttackSurfaceItem(
                            playbook="query_sandbox",
                            kind="tenant_sink",
                            path=rel_path,
                            line=sub.lineno,
                            symbol=f"{node.name} -> {call_str}",
                            summary="ClickHouse client initialized with privileged `default` user instead of tenant-scoped DB user",
                            risk_signals=["clickhouse_default_user"],
                            snippet=_line_excerpt(lines, sub.lineno, 2),
                        )
                    )
                    fp = make_audit_fingerprint("appsec_clickhouse_default_user", rel_path, str(sub.lineno))
                    candidates.append(
                        AuditCandidate(
                            audit_kind="security",
                            fingerprint=fp,
                            category="query_sandbox",
                            action_type="patch",
                            severity="P0",
                            risk_level="high",
                            reachability="needs_review",
                            sensitivity="restricted",
                            verification_status="static_only",
                            asvs_id="V8.4.1",
                            source="attack_surface",
                            title=f"ClickHouse client connects as privileged `default` user ({Path(rel_path).name}:{sub.lineno})",
                            summary=(
                                f"`{rel_path}:{sub.lineno}` connects to ClickHouse using `default` credentials. "
                                "User-facing and agent SQL execution must use a per-tenant least-privilege ClickHouse role."
                            ),
                            path=rel_path,
                            start_line=sub.lineno,
                            end_line=sub.lineno,
                            advisory_ids=["CWE-250", "ASVS-V8.4.1"],
                            evidence={
                                "playbook": "query_sandbox",
                                "entry_point": node.name,
                                "prerequisite_privilege": "org_member",
                            },
                        )
                    )

    # Module-level ClickHouse/SQL parser & validator files for `query_sandbox` playbook
    if "clickhouse" in path_low or ("sql" in path_low and any(k in low_file for k in ("clickhouse", "udf", "query_log", "run_agent"))):
        danger_hits = sorted(set(m.group(0) for m in _CLICKHOUSE_DANGER_RE.finditer(text)))
        if danger_hits or any(k in path_low for k in ("validator", "parser", "udf", "worksheet", "query")):
            items.append(
                AttackSurfaceItem(
                    playbook="query_sandbox",
                    kind="tenant_sink",
                    path=rel_path,
                    line=1,
                    symbol=Path(rel_path).stem,
                    summary=f"SQL/ClickHouse boundary module (`{Path(rel_path).name}`); references: {', '.join(danger_hits[:8]) or 'query execution'}",
                    risk_signals=["sql_query_boundary"],
                    snippet="\n".join(f"{i}: {ln[:200]}" for i, ln in enumerate(lines[:6], start=1)),
                )
            )


def _scan_ts_js_file(
    rel_path: str,
    text: str,
    items: list[AttackSurfaceItem],
    candidates: list[AuditCandidate],
) -> None:
    lines = text.splitlines()
    low = text.lower()
    fname = Path(rel_path).name.lower()

    # 1. Next.js API routes (`app/api/**/route.ts`)
    if _NEXT_API_ROUTE_RE.search(rel_path.replace("\\", "/")):
        has_auth = any(tok in low for tok in _NEXT_AUTH_TOKENS)
        is_public = any(h in rel_path.lower() for h in _PUBLIC_ROUTE_ALLOWLIST_HINTS)
        for m in _NEXT_HANDLER_RE.finditer(text):
            method = m.group(1) or m.group(2) or "ANY"
            line_no = text[: m.start()].count("\n") + 1
            signals: list[str] = []
            if not has_auth and not is_public:
                signals.append("unauthenticated_next_api_route")
            if any(k in low for k in ("readfile", "getobject", "s3", "storage", "download", "bucket")):
                signals.append("private_file_read_handler")
            if signals:
                items.append(
                    AttackSurfaceItem(
                        playbook="auth_sso" if "unauthenticated_next_api_route" in signals else "authz_idor",
                        kind="route",
                        path=rel_path,
                        line=line_no,
                        symbol=f"{method} {rel_path}",
                        summary=f"Next.js API handler `{method}` in `{rel_path}` ({', '.join(signals)})",
                        risk_signals=signals,
                        http_method=method,
                        route_path=rel_path,
                        snippet=_line_excerpt(lines, line_no, 2),
                    )
                )
                if "unauthenticated_next_api_route" in signals and "private_file_read_handler" in signals:
                    fp = make_audit_fingerprint("appsec_unauth_file_route", rel_path, method)
                    candidates.append(
                        AuditCandidate(
                            audit_kind="security",
                            fingerprint=fp,
                            category="auth_sso",
                            action_type="patch",
                            severity="P0",
                            risk_level="high",
                            reachability="reachable",
                            sensitivity="restricted",
                            verification_status="static_only",
                            asvs_id="V8.1.1",
                            source="attack_surface",
                            title=f"Unauthenticated file-serving API route `{method} {Path(rel_path).parent.name}`",
                            summary=(
                                f"`{rel_path}:{line_no}` exports `{method}` interacting with file/object storage "
                                "with no visible session or token authentication check."
                            ),
                            path=rel_path,
                            start_line=line_no,
                            end_line=line_no,
                            advisory_ids=["CWE-306", "ASVS-V8.1.1"],
                            evidence={
                                "playbook": "auth_sso",
                                "entry_point": f"{method} {rel_path}",
                                "prerequisite_privilege": "unauthenticated",
                            },
                        )
                    )

    # 2. Next.js proxy rewrites (`next.config.*`)
    if fname.startswith("next.config."):
        for m in _NEXT_REWRITE_RE.finditer(text):
            src_pat, dst_pat = m.group(1), m.group(2)
            line_no = text[: m.start()].count("\n") + 1
            signals = ["proxy_rewrite"]
            if ":path*" in src_pat or "/bapi/" in src_pat or "/api/" in src_pat:
                signals.append("wildcard_backend_proxy")
            items.append(
                AttackSurfaceItem(
                    playbook="ssrf_proxy",
                    kind="proxy_rewrite",
                    path=rel_path,
                    line=line_no,
                    symbol=f"rewrite {src_pat} -> {dst_pat}",
                    summary=f"Next.js proxy rewrite `{src_pat}` -> `{dst_pat}` (verify internal/UDF backend paths are not exposed)",
                    risk_signals=signals,
                    route_path=src_pat,
                    snippet=_line_excerpt(lines, line_no, 2),
                )
            )

    # 3. Server-side TS/JS dynamic fetch / SSRF sink
    if any(k in rel_path.lower() for k in ("/api/", "server", "proxy", "route.", "action")):
        has_ssrf_guard = _contains_any(low, _SSRF_GUARD_TOKENS)
        if not has_ssrf_guard:
            for m in _TS_FETCH_RE.finditer(text):
                arg_expr = m.group(1).strip()
                if arg_expr.startswith(("/", "`/", "'/", '"/')):
                    continue
                line_no = text[: m.start()].count("\n") + 1
                items.append(
                    AttackSurfaceItem(
                        playbook="ssrf_proxy",
                        kind="ssrf_sink",
                        path=rel_path,
                        line=line_no,
                        symbol=f"fetch({arg_expr[:40]})",
                        summary=f"Dynamic server-side HTTP fetch `{arg_expr[:60]}` without private-IP/allowlist guard",
                        risk_signals=["unvalidated_outbound_url"],
                        snippet=_line_excerpt(lines, line_no, 2),
                    )
                )
                break  # Cap to first per file for inventory compactness

    # 4. Cookie/session trust flaws (e.g. forged cookie fallback)
    if "cookie" in low and any(k in low for k in ("session", "auth", "token")) and (
        "middleware" in fname or "/api/" in rel_path.lower() or "auth" in rel_path.lower()
    ):
        if not any(k in low for k in ("hmac", "verify", "jwtverify", "getserversession", "iron-session", "crypto")):
            items.append(
                AttackSurfaceItem(
                    playbook="auth_sso",
                    kind="auth_flow",
                    path=rel_path,
                    line=1,
                    symbol=Path(rel_path).name,
                    summary=f"Session/cookie auth handler `{rel_path}` without visible cryptographic signature verification",
                    risk_signals=["unverified_cookie_auth"],
                    snippet="\n".join(f"{i}: {ln[:200]}" for i, ln in enumerate(lines[:6], start=1)),
                )
            )

    # 5. Frontend/demo hardcoded API keys & NEXT_PUBLIC_* secrets
    for idx, line in enumerate(lines, start=1):
        m = _FRONTEND_SECRET_ASSIGN_RE.search(line) or _HARDCODED_BEARER_RE.search(line)
        if not m:
            continue
        val = m.group(1)
        if _is_placeholder(line, val) or _shannon_entropy(val) < 3.2:
            continue
        items.append(
            AttackSurfaceItem(
                playbook="data_exposure",
                kind="secret_exposure",
                path=rel_path,
                line=idx,
                symbol="hardcoded_frontend_secret",
                summary=f"Potential hardcoded API key / Bearer token in client/JS file `{rel_path}:{idx}`",
                risk_signals=["frontend_bundle_secret"],
                snippet=f"{idx}: [redacted high-entropy assignment]",
            )
        )
        fp = make_audit_fingerprint("appsec_frontend_secret", rel_path, str(idx))
        candidates.append(
            AuditCandidate(
                audit_kind="security",
                fingerprint=fp,
                category="data_exposure",
                action_type="rotate_secret",
                severity="P0",
                risk_level="high",
                reachability="reachable",
                sensitivity="restricted",
                verification_status="static_only",
                asvs_id="V14.3.1",
                source="attack_surface",
                title=f"Hardcoded API key or Bearer token in `{Path(rel_path).name}:{idx}`",
                summary=(
                    f"`{rel_path}:{idx}` assigns a high-entropy API key or Bearer token in JS/TS source. "
                    "Client-accessible bundles and demo sites must never embed live organization API keys."
                ),
                path=rel_path,
                start_line=idx,
                end_line=idx,
                advisory_ids=["CWE-798", "ASVS-V14.3.1"],
                evidence={
                    "playbook": "data_exposure",
                    "entry_point": f"{rel_path}:{idx}",
                    "prerequisite_privilege": "unauthenticated",
                },
            )
        )


def _scan_iac_and_config_file(
    rel_path: str,
    text: str,
    items: list[AttackSurfaceItem],
    candidates: list[AuditCandidate],
) -> None:
    lines = text.splitlines()
    path_low = rel_path.lower()
    low = text.lower()
    fname = Path(rel_path).name.lower()

    # 1. ClickHouse server/users XML or Helm/YAML config
    if "clickhouse" in path_low or "clickhouse" in low:
        for idx, line in enumerate(lines, start=1):
            ll = line.lower()
            if "user_defined_executable_functions_config" in ll or (
                "<type>executable" in ll or "executable_pool" in ll
            ):
                items.append(
                    AttackSurfaceItem(
                        playbook="query_sandbox",
                        kind="iac_config",
                        path=rel_path,
                        line=idx,
                        symbol="clickhouse_executable_udf",
                        summary=f"ClickHouse config enables executable UDFs at `{rel_path}:{idx}`",
                        risk_signals=["clickhouse_rce_surface"],
                        snippet=_line_excerpt(lines, idx, 1),
                    )
                )
                fp = make_audit_fingerprint("appsec_ch_executable", rel_path, str(idx))
                candidates.append(
                    AuditCandidate(
                        audit_kind="security",
                        fingerprint=fp,
                        category="query_sandbox",
                        action_type="patch",
                        severity="P0",
                        risk_level="high",
                        reachability="reachable",
                        sensitivity="restricted",
                        verification_status="static_only",
                        asvs_id="V13.1.1",
                        source="attack_surface",
                        title=f"ClickHouse executable function config enabled ({Path(rel_path).name}:{idx})",
                        summary=(
                            f"`{rel_path}:{idx}` enables ClickHouse executable user-defined functions or scripts. "
                            "Ensure arbitrary SQL callers cannot trigger server-side code execution."
                        ),
                        path=rel_path,
                        start_line=idx,
                        end_line=idx,
                        advisory_ids=["CWE-94", "ASVS-V13.1.1"],
                        evidence={
                            "playbook": "query_sandbox",
                            "entry_point": f"{rel_path}:{idx}",
                            "prerequisite_privilege": "org_member",
                        },
                    )
                )
            if "<log_queries>0</log_queries>" in ll or re.search(r"log_queries\s*[:=]\s*(?:0|false)", ll):
                items.append(
                    AttackSurfaceItem(
                        playbook="iac_misconfig",
                        kind="iac_config",
                        path=rel_path,
                        line=idx,
                        symbol="clickhouse_query_log_disabled",
                        summary=f"ClickHouse query logging disabled at `{rel_path}:{idx}`",
                        risk_signals=["audit_logging_disabled"],
                        snippet=_line_excerpt(lines, idx, 1),
                    )
                )

    # 2. Terraform / Helm / Values / K8s manifests
    is_iac = (
        Path(rel_path).suffix.lower() in (".tf", ".tfvars", ".hcl")
        or any(k in path_low for k in ("terraform", "helm", "k8s", "kubernetes", "charts/", "values"))
        or fname in ("caddyfile", "nginx.conf")
        or fname.startswith("caddyfile.")
    )
    if not is_iac:
        return

    for idx, line in enumerate(lines, start=1):
        ll = line.lower()
        if re.search(r"(?:allow_public_signup|open_signup|public_registration)\s*[:=]\s*['\"]?true", ll):
            items.append(
                AttackSurfaceItem(
                    playbook="iac_misconfig",
                    kind="iac_config",
                    path=rel_path,
                    line=idx,
                    symbol="open_public_signup",
                    summary=f"Public sign-up enabled in deployment config `{rel_path}:{idx}`",
                    risk_signals=["open_public_signup"],
                    snippet=_line_excerpt(lines, idx, 1),
                )
            )
            fp = make_audit_fingerprint("appsec_open_signup", rel_path, str(idx))
            candidates.append(
                AuditCandidate(
                    audit_kind="security",
                    fingerprint=fp,
                    category="iac_misconfig",
                    action_type="patch",
                    severity="P1",
                    risk_level="high",
                    reachability="reachable",
                    sensitivity="restricted",
                    verification_status="static_only",
                    asvs_id="V6.1.1",
                    source="attack_surface",
                    title=f"Open public sign-up enabled in `{Path(rel_path).name}:{idx}`",
                    summary=(
                        f"`{rel_path}:{idx}` enables public self-registration. Single-tenant and enterprise "
                        "installations should restrict sign-ups to verified company email domains."
                    ),
                    path=rel_path,
                    start_line=idx,
                    end_line=idx,
                    advisory_ids=["CWE-285", "ASVS-V6.1.1"],
                    evidence={
                        "playbook": "iac_misconfig",
                        "entry_point": f"{rel_path}:{idx}",
                        "prerequisite_privilege": "unauthenticated",
                    },
                )
            )
        if "privileged: true" in ll or "allowprivilegeescalation: true" in ll:
            items.append(
                AttackSurfaceItem(
                    playbook="iac_misconfig",
                    kind="iac_config",
                    path=rel_path,
                    line=idx,
                    symbol="privileged_container",
                    summary=f"Privileged container escalation enabled at `{rel_path}:{idx}`",
                    risk_signals=["privileged_container"],
                    snippet=_line_excerpt(lines, idx, 1),
                )
            )
        if ("/agents/udf" in ll or "/bapi/" in ll) and any(k in fname for k in ("caddy", "nginx", "ingress", "values")):
            items.append(
                AttackSurfaceItem(
                    playbook="ssrf_proxy",
                    kind="proxy_rewrite",
                    path=rel_path,
                    line=idx,
                    symbol="proxy_route_config",
                    summary=f"Reverse proxy exposes backend/UDF path at `{rel_path}:{idx}`",
                    risk_signals=["exposed_internal_proxy_path"],
                    snippet=_line_excerpt(lines, idx, 1),
                )
            )


def build_attack_surface_inventory(
    worktree_root: Path,
    tracked_files: list[str],
) -> AttackSurfaceInventory:
    """Scan all non-test tracked files deterministically to build the repository Attack Surface Inventory."""
    items: list[AttackSurfaceItem] = []
    candidates: list[AuditCandidate] = []
    files_scanned = 0

    for rel in sorted(tracked_files):
        if not is_non_test_code_path(rel):
            continue
        p = Path(rel)
        suf = p.suffix.lower()
        if suf in _SKIP_SUFFIXES:
            continue
        full = worktree_root / rel
        if not full.is_file():
            continue
        try:
            if full.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = full.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        files_scanned += 1
        if suf == ".py":
            _scan_python_file(rel, text, items, candidates)
        elif suf in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
            _scan_ts_js_file(rel, text, items, candidates)
        elif suf in (".xml", ".yaml", ".yml", ".tf", ".tfvars", ".hcl", ".conf", ".json") or p.name.lower().startswith(
            ("caddyfile", "nginx", "dockerfile")
        ):
            _scan_iac_and_config_file(rel, text, items, candidates)

    # Deduplicate deterministic candidates by fingerprint
    dedup_cands: dict[str, AuditCandidate] = {}
    for c in candidates:
        dedup_cands[c.fingerprint] = c

    # Compute deterministic per-playbook surface hashes (for low-cost `surface_delta` gating)
    by_playbook: dict[str, list[AttackSurfaceItem]] = {pb: [] for pb in APPSEC_CATEGORIES}
    for it in items:
        by_playbook.setdefault(it.playbook, []).append(it)

    playbook_hashes: dict[str, str] = {}
    overall_hasher = hashlib.sha256()
    for pb in APPSEC_CATEGORIES:
        pb_items = sorted(
            by_playbook.get(pb, []),
            key=lambda x: (x.path, x.line, x.kind, x.symbol),
        )
        h = hashlib.sha256()
        for it in pb_items:
            sig = f"{it.path}|{it.line}|{it.kind}|{it.symbol}|{','.join(sorted(it.risk_signals))}|{it.snippet[:180]}"
            h.update(sig.encode("utf-8"))
            h.update(b"\n")
        digest = h.hexdigest()[:24]
        playbook_hashes[pb] = digest
        overall_hasher.update(f"{pb}:{digest}\n".encode())

    counts = {
        "total_items": len(items),
        "routes": sum(1 for i in items if i.kind == "route"),
        "unauthenticated_routes": sum(
            1
            for i in items
            if any(
                s in i.risk_signals
                for s in ("no_route_auth_marker", "allow_any_route", "allow_any_permission", "unauthenticated_next_api_route")
            )
        ),
        "ssrf_sinks": sum(1 for i in items if i.kind in ("ssrf_sink", "proxy_rewrite")),
        "tenant_sinks": sum(1 for i in items if i.kind == "tenant_sink"),
        "auth_flows": sum(1 for i in items if i.kind == "auth_flow"),
        "data_exposure_sinks": sum(1 for i in items if i.kind in ("serializer", "secret_exposure")),
        "iac_risks": sum(1 for i in items if i.kind == "iac_config"),
        **{f"playbook_{pb}": len(by_playbook.get(pb, [])) for pb in APPSEC_CATEGORIES},
    }

    return AttackSurfaceInventory(
        items=items,
        playbook_hashes=playbook_hashes,
        overall_hash=overall_hasher.hexdigest()[:24],
        counts=counts,
        files_scanned=files_scanned,
        deterministic_candidates=list(dedup_cands.values()),
    )
