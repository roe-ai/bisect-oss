from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, Field

from roe_bisect.config import ThinkingLevel, ThinkingMode

Severity = Literal["P0", "P1", "P2"]
ImpactLevel = Literal["low", "medium", "high", "critical"]
MergeMethod = Literal["SQUASH", "MERGE", "REBASE"]


class PriorThread(BaseModel):
    path: str
    line: int | None = None
    severity: Severity = "P2"
    title: str
    body: str
    is_resolved: bool = False
    replies: list[dict[str, str]] = Field(default_factory=list)


class StackedPullRequest(BaseModel):
    number: int
    relation: str = Field(description="e.g. parent, child, ancestor, descendant, referenced")
    title: str
    author_login: str = ""
    base_ref: str = ""
    head_ref: str = ""
    head_sha: str | None = None
    body_excerpt: str = ""
    changed_files: list[str] = Field(default_factory=list)
    diff_excerpt: str = ""


class PrecheckWarning(BaseModel):
    code: str
    severity: Severity
    path: str
    line: int | None = None
    title: str
    detail: str


class CandidateFinding(BaseModel):
    path: str = Field(description="Repository-relative file path.")
    start_line: int = Field(ge=1, description="1-based start line in head_sha.")
    end_line: int = Field(ge=1, description="1-based inclusive end line in head_sha.")
    severity: Severity
    is_security: bool = False
    title: str = Field(max_length=180, description="Short imperative or factual title.")
    body: str = Field(description="Concise explanation of the concrete defect and trigger path.")
    verification_note: str = Field(
        description="1-2 sentences citing exact files/lines inspected to verify the defect."
    )
    suggested_fix: str = Field(default="", description="Concrete minimal fix description or snippet.")
    kb_doc_path: str | None = Field(
        default=None, description="Optional roe-kb doc path that informed this finding."
    )
    rule_ref: str | None = Field(
        default=None, description="Optional repo instruction file or custom rule violated."
    )
    line_anchor_valid: bool = True
    in_diff_hunk: bool = True


class AssessedRisk(BaseModel):
    question: str = Field(max_length=240, description="Risk question verified during review.")
    verdict: Literal["safe", "concern", "needs_verification"] = "safe"
    evidence: str = Field(default="", max_length=400, description="Short evidence citation.")


class CodeTourStep(BaseModel):
    title: str = Field(max_length=160, description="Behavior-grouped change heading.")
    severity: Literal["high", "medium", "low"] = "medium"
    summary: str = Field(default="", max_length=400, description="1-2 sentence explanation of this change group.")
    files: list[str] = Field(default_factory=list, max_length=12)


class DraftReviewPayload(BaseModel):
    impact_level: ImpactLevel = "medium"
    summary_bullets: list[str] = Field(default_factory=list, max_length=6)
    mermaid_diagram: str | None = None
    assessed_risks: list[AssessedRisk] = Field(default_factory=list, max_length=6)
    code_tour: list[CodeTourStep] = Field(default_factory=list, max_length=8)
    findings: list[CandidateFinding] = Field(default_factory=list)
    resolved_prior_titles: list[str] = Field(default_factory=list)
    acknowledged_pushback_titles: list[str] = Field(default_factory=list)
    injection_detected: bool = False
    injection_evidence: str | None = None
    recommended_merge_method: MergeMethod | None = None
    merge_method_reason: str | None = None


class VerifiedDecision(BaseModel):
    index: int
    keep: bool
    adjusted_severity: Severity | None = None
    reason: str
    polished_title: str | None = Field(
        default=None,
        description="Optional crisp 3-7 word outcome-first title when keep=true.",
    )
    polished_body: str | None = Field(
        default=None,
        description="Optional 2-4 sentence plain-English impact-first comment body when keep=true.",
    )
    polished_suggested_fix: str | None = Field(
        default=None,
        description="Optional 1-2 sentence fix or single-hunk fenced ```suggestion block when keep=true.",
    )
    updated_verification_note: str | None = None


class VerifierPayload(BaseModel):
    decisions: list[VerifiedDecision] = Field(default_factory=list)
    injection_detected: bool = False
    injection_evidence: str | None = None


class TurnTrace(BaseModel):
    turn: int
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    prompt_tokens: int = 0
    cached_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    cumulative_cost_usd: float = 0.0


class ReviewResult(BaseModel):
    repo_full_name: str
    pr_number: int
    base_sha: str
    head_sha: str
    prev_reviewed_sha: str | None = None
    round_number: int = 1
    backend: str = "gemini-api"
    billing_mode: str = "api_payg"
    fallback_from_backend: str | None = None
    fallback_reason: str | None = None
    conversation_id: str | None = None
    model: str
    thinking_level: ThinkingLevel
    effort_reason: str | None = None
    ablation: str = "A4"
    confidence_score: int = Field(ge=1, le=5)
    impact_level: ImpactLevel = "medium"
    summary_bullets: list[str] = Field(default_factory=list)
    mermaid_diagram: str | None = None
    assessed_risks: list[AssessedRisk] = Field(default_factory=list)
    code_tour: list[CodeTourStep] = Field(default_factory=list)
    findings: list[CandidateFinding] = Field(default_factory=list)
    dropped_findings: list[dict[str, Any]] = Field(default_factory=list)
    precheck_warnings: list[PrecheckWarning] = Field(default_factory=list)
    resolved_prior_titles: list[str] = Field(default_factory=list)
    acknowledged_pushback_titles: list[str] = Field(default_factory=list)
    valid_anchor_rate: float = 1.0
    turns_used: int = 0
    prompt_tokens: int = 0
    cached_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    cache_hit_rate: float = 0.0
    cost_usd: float = 0.0
    cli_weekly_usage_pct: float | None = None
    cli_5h_usage_pct: float | None = None
    cli_usage_method: str | None = None
    cli_quota_before: dict[str, Any] | None = None
    cli_quota_after: dict[str, Any] | None = None
    latency_ms: int = 0
    budget_exhausted: bool = False
    verifier_completed: bool = False
    injection_detected: bool = False
    injection_evidence: str | None = None
    recommended_merge_method: MergeMethod | None = None
    merge_method_reason: str | None = None
    specialist_status: str | None = None
    specialist_error: str | None = None
    kb_docs_loaded: list[str] = Field(default_factory=list)
    rule_files_loaded: list[str] = Field(default_factory=list)
    traces: list[TurnTrace] = Field(default_factory=list)


@dataclass(frozen=True, slots=True)
class AblationConfig:
    name: str
    include_repo_rules: bool = True
    include_custom_rules: bool = True
    include_kb_docs: bool = True
    include_kb_reverts: bool = True
    include_prechecks: bool = True
    run_verifier: bool = True
    run_specialist_pass: bool = False
    thinking_level: ThinkingMode = "medium"
    strictness_level: Literal["low", "medium", "high"] = "medium"
    swarm_mode: Literal["off", "auto", "always"] = "off"


ABLATION_PRESETS: dict[str, AblationConfig] = {
    "A0": AblationConfig(
        name="A0",
        include_repo_rules=False,
        include_custom_rules=False,
        include_kb_docs=False,
        include_kb_reverts=False,
        include_prechecks=False,
        run_verifier=False,
        thinking_level="medium",
    ),
    "A1": AblationConfig(
        name="A1",
        include_repo_rules=True,
        include_custom_rules=True,
        include_kb_docs=False,
        include_kb_reverts=False,
        include_prechecks=False,
        run_verifier=False,
        thinking_level="medium",
    ),
    "A2": AblationConfig(
        name="A2",
        include_repo_rules=True,
        include_custom_rules=True,
        include_kb_docs=True,
        include_kb_reverts=False,
        include_prechecks=False,
        run_verifier=False,
        thinking_level="medium",
    ),
    "A3": AblationConfig(
        name="A3",
        include_repo_rules=True,
        include_custom_rules=True,
        include_kb_docs=True,
        include_kb_reverts=True,
        include_prechecks=True,
        run_verifier=False,
        thinking_level="medium",
    ),
    "A4": AblationConfig(
        name="A4",
        include_repo_rules=True,
        include_custom_rules=True,
        include_kb_docs=True,
        include_kb_reverts=True,
        include_prechecks=True,
        run_verifier=True,
        thinking_level="medium",
    ),
    "A5-auto": AblationConfig(
        name="A5-auto",
        include_repo_rules=True,
        include_custom_rules=True,
        include_kb_docs=True,
        include_kb_reverts=True,
        include_prechecks=True,
        run_verifier=True,
        thinking_level="auto",
    ),
    "A5-high": AblationConfig(
        name="A5-high",
        include_repo_rules=True,
        include_custom_rules=True,
        include_kb_docs=True,
        include_kb_reverts=True,
        include_prechecks=True,
        run_verifier=True,
        thinking_level="high",
    ),
    "A5-xhigh": AblationConfig(
        name="A5-xhigh",
        include_repo_rules=True,
        include_custom_rules=True,
        include_kb_docs=True,
        include_kb_reverts=True,
        include_prechecks=True,
        run_verifier=True,
        thinking_level="xhigh",
    ),
    "A6-multi": AblationConfig(
        name="A6-multi",
        include_repo_rules=True,
        include_custom_rules=True,
        include_kb_docs=True,
        include_kb_reverts=True,
        include_prechecks=True,
        run_verifier=True,
        run_specialist_pass=True,
        thinking_level="auto",
    ),
}
