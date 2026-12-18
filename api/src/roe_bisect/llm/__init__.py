"""Unified multi-provider async LLM engine (Gemini, Anthropic Claude, OpenAI) + micro-USD metering."""
from __future__ import annotations

from roe_bisect.llm.client import LlmClient
from roe_bisect.llm.metering import (
    get_metering_session_factory,
    metering_session_scope,
    record_usage_event,
    set_metering_session_factory,
    sum_usage_micro_usd,
    sum_usage_usd,
)
from roe_bisect.llm.types import (
    AgentLoopResult,
    AgentLoopTurnTrace,
    FeatureKind,
    LlmMessage,
    LlmProviderKind,
    LlmResult,
    LlmToolCall,
    LlmToolDef,
    ThinkingLevel,
    UsageContext,
    strip_json_fences,
)
from roe_bisect.llm.worktree_tools import (
    AUTOFIX_TOOL_DEFS,
    READONLY_WORKTREE_TOOL_NAMES,
    build_worktree_readonly_tools,
    make_worktree_readonly_dispatcher,
)

__all__ = [
    "AUTOFIX_TOOL_DEFS",
    "AgentLoopResult",
    "AgentLoopTurnTrace",
    "FeatureKind",
    "LlmClient",
    "LlmMessage",
    "LlmProviderKind",
    "LlmResult",
    "LlmToolCall",
    "LlmToolDef",
    "READONLY_WORKTREE_TOOL_NAMES",
    "ThinkingLevel",
    "UsageContext",
    "build_worktree_readonly_tools",
    "get_metering_session_factory",
    "make_worktree_readonly_dispatcher",
    "metering_session_scope",
    "record_usage_event",
    "set_metering_session_factory",
    "strip_json_fences",
    "sum_usage_micro_usd",
    "sum_usage_usd",
]
