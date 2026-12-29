"""Scheduled and on-demand repository Security and CI/CD Test Hygiene audits."""
from __future__ import annotations

AUDIT_KIND_SECURITY = "security"
AUDIT_KIND_CI_TESTS = "ci_tests"
VALID_AUDIT_KINDS = frozenset({AUDIT_KIND_SECURITY, AUDIT_KIND_CI_TESTS})

APPSEC_CATEGORIES: tuple[str, ...] = (
    "authz_idor",
    "auth_sso",
    "ssrf_proxy",
    "query_sandbox",
    "data_exposure",
    "iac_misconfig",
)
APPSEC_CATEGORY_SET = frozenset(APPSEC_CATEGORIES)

VALID_DEEP_AUDIT_MODES = frozenset({"off", "surface_delta", "weekly_full"})
VALID_SENSITIVITIES = frozenset({"standard", "restricted"})
VALID_VERIFICATION_STATUSES = frozenset(
    {"static_only", "code_verified", "reproduced_in_test", "refuted"}
)
