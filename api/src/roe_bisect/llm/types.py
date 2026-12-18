"""Provider-agnostic types for Bisect's unified multi-provider async LLM engine."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from roe_bisect.config import LlmProviderKind, ThinkingLevel
from roe_bisect.pricing import TokenUsage

FeatureKind = Literal[
    "pr_review",
    "pr_specialist",
    "pr_verifier",
    "thread_reply",
    "reconcile",
    "pr_chat",
    "ci_diagnosis",
    "pr_fix",
    "kb_bootstrap",
    "kb_refresh",
    "kb_taxonomy",
    "kb_reverts",
    "security_audit",
    "test_audit",
    "autofix",
    "slack_qa",
    "eval_judge",
]

__all__ = [
    "AgentLoopResult",
    "AgentLoopTurnTrace",
    "FeatureKind",
    "LlmMessage",
    "LlmProviderKind",
    "LlmResult",
    "LlmToolCall",
    "LlmToolDef",
    "ThinkingLevel",
    "UsageContext",
    "strip_json_fences",
]


@dataclass(frozen=True, slots=True)
class LlmToolDef:
    """Provider-agnostic tool declaration backed by a standard JSON Schema object."""

    name: str
    description: str
    parameters: dict[str, Any] = field(
        default_factory=lambda: {"type": "object", "properties": {}}
    )


@dataclass(frozen=True, slots=True)
class LlmToolCall:
    """Normalized tool call emitted by any LLM provider."""

    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class LlmMessage:
    """Provider-agnostic conversation message supporting multi-turn tool calling."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[LlmToolCall] = field(default_factory=list)
    tool_call_id: str | None = None
    tool_name: str | None = None
    # Opaque provider payload (e.g. Gemini Content with thought_signature or Anthropic thinking blocks)
    # replayed verbatim across turns to preserve provider-specific reasoning state and prefix caches.
    raw_provider_content: Any = None


@dataclass(frozen=True, slots=True)
class UsageContext:
    """Attribution metadata written alongside every `llm_usage_events` row."""

    feature_kind: str
    repo_id: int | None = None
    repo_full_name: str | None = None
    job_ref_id: str | None = None
    key_source: str = "byok"
    idempotency_key: str | None = None


@dataclass(slots=True)
class LlmResult:
    """Normalized single-turn response from any provider."""

    text: str = ""
    parsed: Any = None
    tool_calls: list[LlmToolCall] = field(default_factory=list)
    usage: TokenUsage = field(default_factory=TokenUsage)
    provider: LlmProviderKind = "gemini"
    model: str = ""
    raw_cost_micro_usd: int = 0
    pricing_known: bool = True
    latency_ms: int = 0
    raw_provider_content: Any = None
    stop_reason: str | None = None


@dataclass(slots=True)
class AgentLoopTurnTrace:
    """Telemetry recorded for each turn in `LlmClient.run_agent_loop`."""

    turn: int
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    prompt_tokens: int = 0
    cached_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    cumulative_cost_usd: float = 0.0
    raw_cost_micro_usd: int = 0


@dataclass(slots=True)
class AgentLoopResult:
    """Aggregate outcome of a multi-turn `LlmClient.run_agent_loop` execution."""

    final_text: str = ""
    parsed: Any = None
    usage: TokenUsage = field(default_factory=TokenUsage)
    traces: list[AgentLoopTurnTrace] = field(default_factory=list)
    turns_used: int = 0
    budget_exhausted: bool = False
    total_cost_micro_usd: int = 0
    pricing_known: bool = True
    provider: LlmProviderKind = "gemini"
    model: str = ""


def strip_json_fences(text: str) -> str:
    """Remove surrounding Markdown ```json fences if a model wrapped raw JSON."""
    cleaned = (text or "").strip()
    if cleaned.startswith("```"):
        first_nl = cleaned.find("\n")
        if first_nl != -1:
            cleaned = cleaned[first_nl + 1 :]
        if cleaned.endswith("```"):
            cleaned = cleaned[:-3]
    return cleaned.strip()
