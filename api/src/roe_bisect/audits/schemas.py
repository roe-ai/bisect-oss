"""Structured schemas for Security and CI/CD Test Hygiene audits."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, Field

AuditKind = Literal["security", "ci_tests"]
AuditSeverity = Literal["P0", "P1", "P2"]
AuditRisk = Literal["low", "medium", "high"]
Reachability = Literal["reachable", "needs_review", "unlikely", "dev_only"]
FindingStatus = Literal["open", "claimed", "in_pr", "resolved", "snoozed", "dismissed"]
FindingSensitivity = Literal["standard", "restricted"]
VerificationStatus = Literal["static_only", "code_verified", "reproduced_in_test", "refuted"]
AppSecPlaybook = Literal[
    "authz_idor",
    "auth_sso",
    "ssrf_proxy",
    "query_sandbox",
    "data_exposure",
    "iac_misconfig",
]
PrivilegeLevel = Literal["unauthenticated", "free_user", "org_member", "org_admin", "internal"]


def make_audit_fingerprint(*parts: str) -> str:
    """Create a deterministic, collision-resistant fingerprint for deduplicating audit findings."""
    normalized = "|".join(str(p or "").strip().lower() for p in parts)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:40]


@dataclass(slots=True)
class AuditCandidate:
    """Normalized finding emitted by deterministic scanners or LLM auditors prior to DB upsert."""

    audit_kind: AuditKind
    fingerprint: str
    category: str
    action_type: str
    severity: AuditSeverity
    risk_level: AuditRisk
    source: str
    title: str
    summary: str
    path: str = ""
    start_line: int | None = None
    end_line: int | None = None
    reachability: Reachability | None = None
    sensitivity: FindingSensitivity = "standard"
    verification_status: VerificationStatus | None = None
    asvs_id: str | None = None
    package_name: str | None = None
    ecosystem: str | None = None
    current_version: str | None = None
    target_version: str | None = None
    bundle_key: str | None = None
    advisory_ids: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class DependencyRecord:
    """Pinned or declared dependency extracted from a lockfile or manifest."""

    ecosystem: str  # PyPI, npm, Go, Docker, GitHub Actions
    name: str
    version: str
    manifest_path: str
    is_direct: bool = False
    is_dev: bool = False
    line: int | None = None


@dataclass(slots=True)
class AttackSurfaceItem:
    """Single deterministic trust-boundary entry point or sensitive sink extracted from code/IaC."""

    playbook: str
    kind: str  # route | proxy_rewrite | ssrf_sink | tenant_sink | auth_flow | serializer | secret_exposure | iac_config
    path: str
    line: int
    symbol: str
    summary: str
    risk_signals: list[str] = field(default_factory=list)
    http_method: str = ""
    route_path: str = ""
    auth_markers: list[str] = field(default_factory=list)
    snippet: str = ""


@dataclass(slots=True)
class AttackSurfaceInventory:
    """Full-repository deterministic trust-boundary map used by Layer 2 playbooks and /security UI."""

    items: list[AttackSurfaceItem] = field(default_factory=list)
    playbook_hashes: dict[str, str] = field(default_factory=dict)
    overall_hash: str = ""
    counts: dict[str, int] = field(default_factory=dict)
    files_scanned: int = 0
    deterministic_candidates: list[AuditCandidate] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        by_playbook: dict[str, list[dict[str, Any]]] = {}
        for item in self.items:
            bucket = by_playbook.setdefault(item.playbook, [])
            if len(bucket) < 35:
                bucket.append(
                    {
                        "kind": item.kind,
                        "path": item.path,
                        "line": item.line,
                        "symbol": item.symbol,
                        "summary": item.summary,
                        "risk_signals": list(item.risk_signals),
                        "http_method": item.http_method,
                        "route_path": item.route_path,
                        "auth_markers": list(item.auth_markers),
                    }
                )
        return {
            "overall_hash": self.overall_hash,
            "files_scanned": self.files_scanned,
            "counts": dict(self.counts),
            "playbook_hashes": dict(self.playbook_hashes),
            "samples_by_playbook": by_playbook,
        }


@dataclass(slots=True)
class SecurityScanBundle:
    """Complete deterministic security scan output for one repository snapshot."""

    candidates: list[AuditCandidate]
    metrics: dict[str, Any]
    verify_commands: list[str]
    dependencies_scanned: int = 0
    attack_surface: AttackSurfaceInventory | None = None


@dataclass(slots=True)
class TestFileMetrics:
    """Deterministic structural & git forensics profile for a single test file."""

    path: str
    language: str
    test_cases: int
    loc: int
    mock_calls: int
    mock_assertions: int
    real_assertions: int
    zero_assertion_tests: int
    private_symbol_refs: list[str]
    skipped_tests: int
    sleep_calls: int
    imported_prod_files: list[str]
    dead_only_prod_files: list[str]
    duplicate_blocks: int
    last_modified_days: int | None
    commits_90d: int
    has_burst_commit: bool
    safety_commit_signals: list[str]
    hotspot_score: float = 0.0
    reasons: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CiTestScanBundle:
    """Complete deterministic CI/CD & test-suite forensics output for one repository snapshot."""

    candidates: list[AuditCandidate]
    hotspots: list[TestFileMetrics]
    metrics: dict[str, Any]
    verify_commands: list[str]


# --- LLM structured output schemas ---
# Keep Gemini structured-output schemas flat and free of array/numeric/string bounds
# (`max_length`, `min_length`, `ge`, `le`, nullable `anyOf` unions) so the constrained
# decoding grammar stays small; caps and normalization are enforced in Python.

TestAuditCategory = Literal[
    "legacy_test",
    "dead_code_test",
    "mock_theater",
    "redundant_test",
    "slow_test",
    "skipped_test",
    "ci_workflow",
    "flaky_ci",
]
TestAuditAction = Literal["remove", "consolidate", "rewrite", "speed_up", "optimize_ci"]


class SecurityTriageItem(BaseModel):
    fingerprint: str = Field(description="Exact fingerprint from the input finding list.")
    keep: bool = Field(
        default=True,
        description="False only for clear false positives (e.g. test fixture or sanitized SAST match).",
    )
    severity: AuditSeverity = Field(description="Adjusted P0/P1/P2 severity after reachability review.")
    risk_level: AuditRisk = Field(default="medium")
    reachability: Reachability = Field(
        description="reachable | needs_review | unlikely | dev_only"
    )
    bundle_key: str = Field(
        default="",
        description="Optional short kebab-case Fix Pack key grouping related upgrades, or empty string.",
    )
    summary_note: str = Field(
        default="",
        description="Concise 1-3 sentence reachability and impact explanation grounded in repo files.",
    )
    call_sites: list[str] = Field(
        default_factory=list,
        description="Up to 8 repo-relative file:line call sites confirming usage/reachability.",
    )
    breaking_change_notes: str = Field(
        default="",
        description="Concrete migration or breaking-change notes for this repo when upgrading.",
    )
    upgrade_commands: list[str] = Field(
        default_factory=list,
        description="Up to 5 exact local shell commands to upgrade or patch.",
    )
    verify_commands: list[str] = Field(
        default_factory=list,
        description="Up to 5 exact local test/build commands to verify the upgrade.",
    )


class SecurityTriagePayload(BaseModel):
    executive_summary: str = Field(
        description="Concise Markdown summary (2-4 sentences) of the repository security posture."
    )
    decisions: list[SecurityTriageItem] = Field(default_factory=list)


class TestAuditRecommendation(BaseModel):
    target_path: str = Field(description="Exact repo-relative path to the test file or CI workflow.")
    start_line: int = Field(default=0, description="1-based start line, or 0 if file-level.")
    end_line: int = Field(default=0, description="1-based end line, or 0 if file-level.")
    category: TestAuditCategory
    action_type: TestAuditAction
    severity: AuditSeverity = Field(default="P2")
    risk_level: AuditRisk = Field(default="low")
    title: str = Field(description="Concise title under 140 characters.")
    summary: str = Field(
        description="Concrete, evidence-backed rationale for why this slows or restricts the repo."
    )
    est_tests_removed: int = Field(default=0)
    est_time_saved_seconds: float = Field(default=0.0)
    dead_prod_symbols: list[str] = Field(default_factory=list)
    kb_doc_refs: list[str] = Field(default_factory=list)
    revert_safety_note: str = Field(
        default="",
        description="Explicit confirmation this test is not guarding a known revert/CVE/security boundary.",
    )
    patch_sketch: str = Field(
        default="",
        description="Concise guidance or diff sketch showing how to remove/consolidate/rewrite/optimize.",
    )
    verify_commands: list[str] = Field(default_factory=list)


class TestAuditDraftPayload(BaseModel):
    executive_summary: str = Field(
        description="Concise Markdown summary (2-4 sentences) of test bloat, fossil tests, and CI bottlenecks."
    )
    recommendations: list[TestAuditRecommendation] = Field(default_factory=list)


class TestVerifierDecision(BaseModel):
    index: int
    keep: bool
    adjusted_risk: Literal["unchanged", "low", "medium", "high"] = Field(
        default="unchanged", description="Adjusted risk level, or 'unchanged' to keep current value."
    )
    adjusted_action: Literal[
        "unchanged", "remove", "consolidate", "rewrite", "speed_up", "optimize_ci"
    ] = Field(
        default="unchanged", description="Adjusted action type, or 'unchanged' to keep current value."
    )
    reason: str = Field(default="")


class TestAuditVerifierPayload(BaseModel):
    decisions: list[TestVerifierDecision] = Field(default_factory=list)


# --- Layer 2 White-Box Pentest / AppSec Hunter & Skeptical Verifier schemas ---
# Flat, union-free schemas for Gemini FST structured decoding compatibility.


class RepoSecuritySpec(BaseModel):
    """IRIS-style inferred security primitives for a repository (auth, scoping, SSRF guards, sinks)."""

    framework_summary: str = Field(
        default="",
        description="1-2 sentences describing the stack (e.g. Django DRF + ClickHouse + Qdrant + Next.js).",
    )
    auth_decorators: list[str] = Field(
        default_factory=list,
        description="Auth/permission decorators, middleware, or dependencies used across endpoints.",
    )
    tenant_scope_helpers: list[str] = Field(
        default_factory=list,
        description="Functions/methods/filters enforcing org or tenant ownership isolation.",
    )
    ssrf_guards: list[str] = Field(
        default_factory=list,
        description="URL validation / private-IP blocking / egress guard helpers.",
    )
    query_sanitizers: list[str] = Field(
        default_factory=list,
        description="SQL/ClickHouse/vector query validators or role-scoping wrappers.",
    )
    sensitive_model_fields: list[str] = Field(
        default_factory=list,
        description="Credential, token, secret, or PII field names that must not leak in read APIs/logs.",
    )
    high_risk_trust_boundaries: list[str] = Field(
        default_factory=list,
        description="Top 3-10 trust boundaries warranting deep auditing (routes, proxies, DB/vector boundaries).",
    )


class PlaybookCandidateItem(BaseModel):
    """Candidate architectural / business-logic security finding discovered by a white-box playbook."""

    title: str = Field(description="Concise outcome-first title under 120 characters.")
    severity: AuditSeverity = Field(default="P1")
    risk_level: AuditRisk = Field(default="high")
    asvs_id: str = Field(
        default="",
        description="OWASP ASVS 5.0 requirement ID (e.g. V8.4.1, V6.3.1, V10.1.1, V1.2.1).",
    )
    cwe_ids: list[str] = Field(
        default_factory=list,
        description="Relevant CWE IDs (e.g. CWE-639, CWE-918, CWE-287).",
    )
    prerequisite_privilege: PrivilegeLevel = Field(default="org_member")
    entry_point: str = Field(
        default="",
        description="HTTP route, proxy path, CLI/worker entrypoint, or IaC resource (e.g. POST /connections/test-endpoint/).",
    )
    path: str = Field(description="Exact repo-relative primary file path verified in worktree.")
    start_line: int = Field(default=1, description="1-based start line in primary file.")
    end_line: int = Field(default=1, description="1-based end line in primary file.")
    call_chain: list[str] = Field(
        default_factory=list,
        description="Ordered file:line trace from entry point to vulnerable sink (up to 8 hops).",
    )
    summary: str = Field(
        description="Concrete 2-5 sentence explanation of the missing control, trust-boundary flaw, and impact.",
    )
    remediation_guidance: str = Field(
        default="",
        description="Minimal, concrete defensive fix grounded in this repository's conventions.",
    )
    regression_test_path: str = Field(
        default="",
        description="Suggested repo-relative test file path for a defensive regression test.",
    )
    regression_test_code: str = Field(
        default="",
        description="Self-contained defensive unit/integration test asserting the invariant (e.g. 403/404 cross-tenant or SSRF rejection).",
    )


class PlaybookHunterPayload(BaseModel):
    """Structured output returned by one OWASP ASVS 5.0 white-box audit playbook."""

    playbook_summary: str = Field(
        default="",
        description="1-2 sentence factual summary of trust boundaries checked by this playbook.",
    )
    findings: list[PlaybookCandidateItem] = Field(default_factory=list)
    injection_detected: bool = Field(default=False)
    injection_evidence: str = Field(default="")


class PentestVerifierDecision(BaseModel):
    """Independent skeptical verification decision for one candidate AppSec finding."""

    index: int
    keep: bool
    adjusted_severity: Literal["unchanged", "P0", "P1", "P2"] = Field(default="unchanged")
    adjusted_asvs_id: str = Field(default="")
    verification_note: str = Field(
        default="",
        description="Concrete code-grounded justification for keeping or dropping this candidate.",
    )
    polished_title: str = Field(default="")
    polished_summary: str = Field(default="")


class PentestVerifierPayload(BaseModel):
    decisions: list[PentestVerifierDecision] = Field(default_factory=list)
    injection_detected: bool = Field(default=False)
