"""Anthropic Claude async provider with prompt caching, extended thinking, and tool use."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Sequence
from typing import Any

import anthropic
from pydantic import BaseModel

from roe_bisect.config import LlmProviderKind, ThinkingLevel
from roe_bisect.llm.http_pool import get_shared_sdk_http_client
from roe_bisect.llm.providers.base import normalize_json_schema_for_openai_strict
from roe_bisect.llm.types import LlmMessage, LlmResult, LlmToolCall, LlmToolDef
from roe_bisect.pricing import TokenUsage, compute_micro_usd

_CLIENT_CACHE_MAX = 32
_client_cache_lock = threading.Lock()
_client_cache: OrderedDict[tuple[int, int, str], anthropic.AsyncAnthropic] = OrderedDict()
_REAL_ANTHROPIC_CLIENT = anthropic.AsyncAnthropic

_STRUCTURED_TOOL_NAME = "__structured_output"

_THINKING_BUDGETS: dict[str, int] = {
    "low": 2048,
    "medium": 8192,
    "high": 16384,
    "xhigh": 32768,
}

_ADAPTIVE_EFFORT_MAP: dict[str, str] = {
    "low": "low",
    "medium": "medium",
    "high": "high",
    "xhigh": "xhigh",
}

_CLAUDE_VERSION_RE = re.compile(
    r"claude-(?:[a-z]+-){1,4}(\d{1,2})(?!\d)(?:[.-](\d{1,2})(?!\d))?"
)


def _uses_anthropic_adaptive_api(model: str) -> bool:
    """Return True for Claude 4.7+ / 5.x models (including Fable/Mythos) that require
    adaptive thinking (`output_config.effort`), native structured outputs
    (`output_config.format`), and reject sampling params (`temperature`) and forced
    `tool_choice`."""
    norm = (model or "").strip().lower().removeprefix("anthropic/")
    if norm.startswith(("claude-fable", "claude-mythos")):
        return True
    match = _CLAUDE_VERSION_RE.search(norm)
    if not match:
        return False
    major = int(match.group(1))
    minor = int(match.group(2)) if match.group(2) is not None else 0
    return (major, minor) >= (4, 7)


def _transform_anthropic_schema(schema_model: type[BaseModel]) -> dict[str, Any]:
    raw_schema = schema_model.model_json_schema()
    transform_fn = getattr(anthropic, "transform_schema", None)
    if callable(transform_fn):
        transformed = transform_fn(raw_schema)
        if isinstance(transformed, dict):
            return transformed
    return normalize_json_schema_for_openai_strict(raw_schema)


def _api_key_fingerprint(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:24]


def get_cached_anthropic_client(api_key: str) -> anthropic.AsyncAnthropic:
    """Return a cached `AsyncAnthropic` sharing the loop's single HTTP/2 client."""
    loop = asyncio.get_running_loop()
    shared_http = get_shared_sdk_http_client(anthropic)
    cache_key = (id(loop), id(shared_http), _api_key_fingerprint(api_key))
    with _client_cache_lock:
        existing = _client_cache.get(cache_key)
        if existing is not None:
            _client_cache.move_to_end(cache_key)
            return existing
        client = anthropic.AsyncAnthropic(
            api_key=api_key,
            http_client=shared_http,
            max_retries=0,
        )
        _client_cache[cache_key] = client
        while len(_client_cache) > _CLIENT_CACHE_MAX:
            _client_cache.popitem(last=False)
        return client


def clear_anthropic_client_cache() -> None:
    """Clear the cached `AsyncAnthropic` instances (primarily for tests)."""
    with _client_cache_lock:
        _client_cache.clear()


def _serialize_anthropic_block(block: Any) -> dict[str, Any] | None:
    """Convert an SDK response content block into a replayable Anthropic request block dict."""
    if isinstance(block, dict):
        return dict(block)
    btype = getattr(block, "type", None)
    if btype == "thinking":
        out: dict[str, Any] = {
            "type": "thinking",
            "thinking": getattr(block, "thinking", "") or "",
        }
        sig = getattr(block, "signature", None)
        if sig is not None:
            out["signature"] = sig
        return out
    if btype == "redacted_thinking":
        return {"type": "redacted_thinking", "data": getattr(block, "data", "")}
    if btype == "text":
        return {"type": "text", "text": getattr(block, "text", "") or ""}
    if btype == "tool_use":
        return {
            "type": "tool_use",
            "id": str(getattr(block, "id", "")),
            "name": str(getattr(block, "name", "")),
            "input": dict(getattr(block, "input", None) or {}),
        }
    if hasattr(block, "model_dump"):
        dumped = block.model_dump(exclude_none=True)
        if isinstance(dumped, dict):
            return dumped
    return None


def _messages_to_anthropic(
    messages: Sequence[LlmMessage],
) -> tuple[list[dict[str, Any]], list[str]]:
    out: list[dict[str, Any]] = []
    extra_system: list[str] = []
    pending_user_blocks: list[dict[str, Any]] = []

    def _flush_user() -> None:
        nonlocal pending_user_blocks
        if pending_user_blocks:
            out.append({"role": "user", "content": pending_user_blocks})
            pending_user_blocks = []

    for msg in messages:
        if msg.role == "system":
            if msg.content:
                extra_system.append(msg.content)
            continue

        if msg.role == "tool":
            pending_user_blocks.append(
                {
                    "type": "tool_result",
                    "tool_use_id": msg.tool_call_id or "tool_call",
                    "content": msg.content,
                }
            )
            continue

        if msg.role == "user":
            if msg.content:
                pending_user_blocks.append({"type": "text", "text": msg.content})
            continue

        if msg.role == "assistant":
            _flush_user()
            if isinstance(msg.raw_provider_content, list) and msg.raw_provider_content:
                blocks = [
                    b
                    for raw in msg.raw_provider_content
                    if (b := _serialize_anthropic_block(raw)) is not None
                ]
                if blocks:
                    out.append({"role": "assistant", "content": blocks})
                    continue
            blocks = []
            if msg.content:
                blocks.append({"type": "text", "text": msg.content})
            for idx, tc in enumerate(msg.tool_calls):
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": tc.id or f"toolu_{idx}",
                        "name": tc.name,
                        "input": dict(tc.arguments),
                    }
                )
            if blocks:
                out.append({"role": "assistant", "content": blocks})

    _flush_user()

    # Add a rolling ephemeral cache breakpoint on the latest user/tool_result turn
    # so multi-turn agent loops cache growing history prefix cleanly (total breakpoints <= 3).
    for msg_dict in reversed(out):
        if msg_dict.get("role") == "user" and isinstance(msg_dict.get("content"), list):
            blocks_list = msg_dict["content"]
            if blocks_list:
                last_block = dict(blocks_list[-1])
                last_block["cache_control"] = {"type": "ephemeral"}
                blocks_list[-1] = last_block
            break

    return out, extra_system


def _normalize_anthropic_usage(raw_usage: Any) -> TokenUsage:
    """Normalize Anthropic usage into inclusive `prompt_tokens` + `cached_tokens` + `cache_write_tokens`.

    Anthropic's `input_tokens` EXCLUDES `cache_read_input_tokens` and
    `cache_creation_input_tokens`, so we sum all three into `prompt_tokens` to
    match Bisect's unified inclusive token contract across all providers.
    """
    usage = TokenUsage()
    if raw_usage is None:
        return usage
    uncached_input = max(0, int(getattr(raw_usage, "input_tokens", 0) or 0))
    cache_read = max(0, int(getattr(raw_usage, "cache_read_input_tokens", 0) or 0))
    cache_write = max(0, int(getattr(raw_usage, "cache_creation_input_tokens", 0) or 0))
    output_tokens = max(0, int(getattr(raw_usage, "output_tokens", 0) or 0))
    total_prompt = uncached_input + cache_read + cache_write
    usage.add(
        prompt_tokens=total_prompt,
        cached_tokens=cache_read,
        cache_write_tokens=cache_write,
        output_tokens=output_tokens,
        thinking_tokens=0,  # Included inside Anthropic's `output_tokens`
    )
    return usage


class AnthropicProvider:
    """Async Anthropic Claude provider powered by `AsyncAnthropic.messages.create`."""

    provider_name: LlmProviderKind = "anthropic"

    async def generate(
        self,
        *,
        model: str,
        api_key: str,
        messages: Sequence[LlmMessage],
        system_instruction: str | None = None,
        tools: Sequence[LlmToolDef] | None = None,
        schema_model: type[BaseModel] | None = None,
        thinking_level: ThinkingLevel | str | None = None,
        temperature: float = 0.0,
        max_output_tokens: int | None = None,
        timeout_s: float = 180.0,
        base_url: str | None = None,
        disable_tool_calls: bool = False,
    ) -> LlmResult:
        del base_url
        started = time.perf_counter()
        if anthropic.AsyncAnthropic is _REAL_ANTHROPIC_CLIENT:
            client = get_cached_anthropic_client(api_key)
        else:
            try:
                client = anthropic.AsyncAnthropic(
                    api_key=api_key,
                    http_client=get_shared_sdk_http_client(anthropic),
                    max_retries=0,
                )
            except TypeError:
                client = anthropic.AsyncAnthropic(api_key=api_key)

        anth_messages, extra_system = _messages_to_anthropic(messages)
        if not anth_messages:
            anth_messages = [{"role": "user", "content": [{"type": "text", "text": "Continue."}]}]

        sys_parts = [p for p in [system_instruction, *extra_system] if p]
        merged_system = "\n\n".join(sys_parts) if sys_parts else None

        adaptive_api = _uses_anthropic_adaptive_api(model)
        wants_structured = bool(
            schema_model is not None and (disable_tool_calls or not tools)
        )
        structured_via_output_format = adaptive_api and wants_structured
        structured_via_tool = (not adaptive_api) and wants_structured
        anth_tools: list[dict[str, Any]] = []
        tool_choice: dict[str, Any] | None = None

        if tools:
            for t in tools:
                if structured_via_tool and t.name == _STRUCTURED_TOOL_NAME:
                    continue
                anth_tools.append(
                    {
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.parameters,
                    }
                )
        if structured_via_tool and schema_model is not None:
            anth_tools.append(
                {
                    "name": _STRUCTURED_TOOL_NAME,
                    "description": (
                        f"Emit the final structured JSON response matching {schema_model.__name__}."
                    ),
                    "input_schema": schema_model.model_json_schema(),
                }
            )
            tool_choice = {"type": "tool", "name": _STRUCTURED_TOOL_NAME}
        elif anth_tools:
            tool_choice = {"type": "none"} if disable_tool_calls else {"type": "auto"}

        if anth_tools:
            anth_tools[-1]["cache_control"] = {"type": "ephemeral"}

        base_max_tokens = max_output_tokens if (max_output_tokens and max_output_tokens > 0) else 8192
        output_config: dict[str, Any] = {}
        thinking_budget: int | None = None
        adaptive_effort: str | None = None

        if adaptive_api:
            if thinking_level:
                norm_level = str(thinking_level).strip().lower()
                adaptive_effort = _ADAPTIVE_EFFORT_MAP.get(norm_level)
                if adaptive_effort:
                    output_config["effort"] = adaptive_effort
            if structured_via_output_format and schema_model is not None:
                output_config["format"] = {
                    "type": "json_schema",
                    "schema": _transform_anthropic_schema(schema_model),
                }
            if adaptive_effort is not None:
                effective_max_tokens = max(
                    base_max_tokens, _THINKING_BUDGETS.get(adaptive_effort, 8192) + 8192
                )
            else:
                effective_max_tokens = base_max_tokens
        else:
            # Extended thinking is incompatible with forced tool_choice={"type": "tool", ...}
            # in the legacy Anthropic Messages API; enable it for free-form and multi-turn tool calls.
            if thinking_level and not structured_via_tool:
                norm_level = str(thinking_level).strip().lower()
                thinking_budget = _THINKING_BUDGETS.get(norm_level)
            if thinking_budget is not None:
                effective_max_tokens = max(base_max_tokens, thinking_budget + 8192)
            else:
                effective_max_tokens = base_max_tokens

        kwargs: dict[str, Any] = {
            "model": model,
            "messages": anth_messages,
            "max_tokens": effective_max_tokens,
            "timeout": timeout_s,
        }
        if merged_system:
            kwargs["system"] = [
                {
                    "type": "text",
                    "text": merged_system,
                    "cache_control": {"type": "ephemeral"},
                }
            ]
        if anth_tools:
            kwargs["tools"] = anth_tools
        if tool_choice is not None:
            kwargs["tool_choice"] = tool_choice

        if adaptive_api:
            # Claude 4.7+ / 5.x models use adaptive thinking + output_config and reject
            # manual budget_tokens and sampling params (temperature / top_p / top_k).
            kwargs["thinking"] = {"type": "adaptive"}
            if output_config:
                kwargs["output_config"] = output_config
        elif thinking_budget is not None:
            kwargs["thinking"] = {"type": "enabled", "budget_tokens": thinking_budget}
            # Anthropic API requires temperature to be omitted (defaults to 1) when thinking is enabled.
        else:
            kwargs["temperature"] = temperature

        resp = await asyncio.wait_for(
            client.messages.create(**kwargs),
            timeout=timeout_s,
        )
        latency_ms = int((time.perf_counter() - started) * 1000)

        usage = _normalize_anthropic_usage(getattr(resp, "usage", None))
        raw_cost_micro_usd, pricing_known = compute_micro_usd(model, usage)

        content_blocks = list(getattr(resp, "content", None) or [])
        text_parts: list[str] = []
        tool_calls: list[LlmToolCall] = []
        structured_payload_json: str | None = None

        for idx, block in enumerate(content_blocks):
            btype = getattr(block, "type", None) or (
                block.get("type") if isinstance(block, dict) else None
            )
            if btype == "text":
                txt = (
                    block.get("text", "")
                    if isinstance(block, dict)
                    else getattr(block, "text", "")
                )
                if txt:
                    text_parts.append(str(txt))
            elif btype == "tool_use":
                name = str(
                    block.get("name", "")
                    if isinstance(block, dict)
                    else getattr(block, "name", "")
                )
                call_id = str(
                    block.get("id", f"toolu_{idx}")
                    if isinstance(block, dict)
                    else getattr(block, "id", f"toolu_{idx}")
                )
                raw_input = (
                    block.get("input", {})
                    if isinstance(block, dict)
                    else getattr(block, "input", {})
                )
                args_dict = dict(raw_input) if isinstance(raw_input, dict) else {}
                if structured_via_tool and name == _STRUCTURED_TOOL_NAME:
                    structured_payload_json = json.dumps(args_dict)
                else:
                    tool_calls.append(LlmToolCall(id=call_id, name=name, arguments=args_dict))

        final_text = (
            structured_payload_json
            if structured_payload_json is not None
            else "\n".join(text_parts)
        )
        serialized_raw = [
            b for raw in content_blocks if (b := _serialize_anthropic_block(raw)) is not None
        ]

        return LlmResult(
            text=final_text,
            tool_calls=tool_calls,
            usage=usage,
            provider="anthropic",
            model=model,
            raw_cost_micro_usd=raw_cost_micro_usd,
            pricing_known=pricing_known,
            latency_ms=latency_ms,
            raw_provider_content=serialized_raw or None,
            stop_reason=str(getattr(resp, "stop_reason", "") or "") or None,
        )
