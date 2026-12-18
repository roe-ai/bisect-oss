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
class SecurityScanBundle:
    """Complete deterministic security scan output for one repository snapshot."""

    candidates: list[AuditCandidate]
    metrics: dict[str, Any]
    verify_commands: list[str]
    dependencies_scanned: int = 0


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
