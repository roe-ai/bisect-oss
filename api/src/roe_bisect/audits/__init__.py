"""Scheduled and on-demand repository Security and CI/CD Test Hygiene audits."""
from __future__ import annotations

AUDIT_KIND_SECURITY = "security"
AUDIT_KIND_CI_TESTS = "ci_tests"
VALID_AUDIT_KINDS = frozenset({AUDIT_KIND_SECURITY, AUDIT_KIND_CI_TESTS})
