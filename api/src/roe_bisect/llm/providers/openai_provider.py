"""OpenAI / ChatGPT async provider with strict JSON schemas, reasoning_effort, and tool calling."""
from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time
from collections import OrderedDict
from collections.abc import Sequence
from typing import Any

import openai
from pydantic import BaseModel

from roe_bisect.config import LlmProviderKind, ThinkingLevel
from roe_bisect.llm.http_pool import get_shared_sdk_http_client
from roe_bisect.llm.providers.base import normalize_json_schema_for_openai_strict
from roe_bisect.llm.types import LlmMessage, LlmResult, LlmToolCall, LlmToolDef
from roe_bisect.pricing import TokenUsage, compute_micro_usd

_CLIENT_CACHE_MAX = 32
_client_cache_lock = threading.Lock()
_client_cache: OrderedDict[tuple[int, int, str, str], openai.AsyncOpenAI] = OrderedDict()
_REAL_OPENAI_CLIENT = openai.AsyncOpenAI

_REASONING_EFFORT_MAP: dict[str, str] = {
    "low": "low",
    "medium": "medium",
    "high": "high",
    "xhigh": "high",
}


def _api_key_fingerprint(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:24]


def _is_reasoning_model(model: str) -> bool:
    norm = (model or "").strip().lower().removeprefix("openai/")
    return norm.startswith(("o1", "o3", "o4", "gpt-5", "gpt-6"))


def _requires_none_effort_for_chat_tools(model: str) -> bool:
    """`gpt-6-luna` requires `reasoning_effort='none'` for tool calling on Chat Completions."""
    norm = (model or "").strip().lower().removeprefix("openai/")
    return norm == "gpt-6-luna" or norm.startswith(("gpt-6-luna-", "gpt-6-luna:"))


def get_cached_openai_client(api_key: str, *, base_url: str | None = None) -> openai.AsyncOpenAI:
    """Return a cached `AsyncOpenAI` sharing the loop's single HTTP/2 client."""
    loop = asyncio.get_running_loop()
    shared_http = get_shared_sdk_http_client(openai)
    norm_base = (base_url or "").strip()
    cache_key = (id(loop), id(shared_http), _api_key_fingerprint(api_key), norm_base)
    with _client_cache_lock:
        existing = _client_cache.get(cache_key)
        if existing is not None:
            _client_cache.move_to_end(cache_key)
            return existing
        kwargs: dict[str, Any] = {
            "api_key": api_key,
            "http_client": shared_http,
            "max_retries": 0,
        }
        if norm_base:
            kwargs["base_url"] = norm_base
        client = openai.AsyncOpenAI(**kwargs)
        _client_cache[cache_key] = client
        while len(_client_cache) > _CLIENT_CACHE_MAX:
            _client_cache.popitem(last=False)
        return client


def clear_openai_client_cache() -> None:
    """Clear the cached `AsyncOpenAI` instances (primarily for tests)."""
    with _client_cache_lock:
        _client_cache.clear()


def _messages_to_openai(
    messages: Sequence[LlmMessage],
    system_instruction: str | None,
    *,
    allow_tool_messages: bool = True,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if system_instruction:
        out.append({"role": "system", "content": system_instruction})

    for msg in messages:
        if msg.role == "system":
            if msg.content:
                out.append({"role": "system", "content": msg.content})
        elif msg.role == "user":
            out.append({"role": "user", "content": msg.content})
        elif msg.role == "tool":
            if allow_tool_messages:
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": msg.tool_call_id or "call_0",
                        "content": msg.content,
                    }
                )
            else:
                label = msg.tool_name or "tool"
                out.append({"role": "user", "content": f"[tool_result:{label}]\n{msg.content}"})
        elif msg.role == "assistant":
            if allow_tool_messages:
                entry: dict[str, Any] = {"role": "assistant"}
                entry["content"] = msg.content if msg.content else (None if msg.tool_calls else "")
                if msg.tool_calls:
                    entry["tool_calls"] = [
                        {
                            "id": tc.id or f"call_{idx}",
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": json.dumps(tc.arguments),
                            },
                        }
                        for idx, tc in enumerate(msg.tool_calls)
                    ]
                out.append(entry)
            else:
                parts: list[str] = []
                if msg.content:
                    parts.append(msg.content)
                for tc in msg.tool_calls:
                    parts.append(f"[tool_call:{tc.name}({json.dumps(tc.arguments)})]")
                out.append({"role": "assistant", "content": "\n".join(parts)})
    return out


def _extract_openai_usage(raw_usage: Any) -> TokenUsage:
    """Extract normalized `TokenUsage` from OpenAI `CompletionUsage`.

    OpenAI `prompt_tokens` already includes `prompt_tokens_details.cached_tokens`.
    OpenAI `completion_tokens` already includes `completion_tokens_details.reasoning_tokens`,
    so we split `output_tokens = completion_tokens - reasoning_tokens` and
    `thinking_tokens = reasoning_tokens` to avoid double-billing.
    """
    usage = TokenUsage()
    if raw_usage is None:
        return usage
    prompt_tokens = max(0, int(getattr(raw_usage, "prompt_tokens", 0) or 0))
    prompt_details = getattr(raw_usage, "prompt_tokens_details", None)
    cached_tokens = max(
        0,
        int(
            (
                prompt_details.get("cached_tokens", 0)
                if isinstance(prompt_details, dict)
                else getattr(prompt_details, "cached_tokens", 0)
            )
            or 0
        ),
    )
    completion_tokens = max(0, int(getattr(raw_usage, "completion_tokens", 0) or 0))
    comp_details = getattr(raw_usage, "completion_tokens_details", None)
    reasoning_tokens = max(
        0,
        int(
            (
                comp_details.get("reasoning_tokens", 0)
                if isinstance(comp_details, dict)
                else getattr(comp_details, "reasoning_tokens", 0)
            )
            or 0
        ),
    )
    non_reasoning_output = max(0, completion_tokens - reasoning_tokens)
    usage.add(
        prompt_tokens=prompt_tokens,
        cached_tokens=cached_tokens,
        output_tokens=non_reasoning_output,
        thinking_tokens=reasoning_tokens,
    )
    return usage


def _parse_tool_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


class OpenAiProvider:
    """Async OpenAI / ChatGPT provider powered by `AsyncOpenAI.chat.completions.create`."""

    provider_name: LlmProviderKind = "openai"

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
        started = time.perf_counter()
        if openai.AsyncOpenAI is _REAL_OPENAI_CLIENT:
            client = get_cached_openai_client(api_key, base_url=base_url)
        else:
            norm_base = (base_url or "").strip()
            init_kwargs: dict[str, Any] = {
                "api_key": api_key,
                "http_client": get_shared_sdk_http_client(openai),
                "max_retries": 0,
            }
            if norm_base:
                init_kwargs["base_url"] = norm_base
            try:
                client = openai.AsyncOpenAI(**init_kwargs)
            except TypeError:
                client = (
                    openai.AsyncOpenAI(api_key=api_key, base_url=norm_base)
                    if norm_base
                    else openai.AsyncOpenAI(api_key=api_key)
                )

        oai_messages = _messages_to_openai(
            messages, system_instruction, allow_tool_messages=bool(tools)
        )
        reasoning_model = _is_reasoning_model(model)

        kwargs: dict[str, Any] = {
            "model": model,
            "messages": oai_messages,
            "timeout": timeout_s,
        }
        if not reasoning_model:
            kwargs["temperature"] = temperature
        elif tools and _requires_none_effort_for_chat_tools(model):
            kwargs["reasoning_effort"] = "none"
        elif thinking_level:
            effort = _REASONING_EFFORT_MAP.get(str(thinking_level).strip().lower())
            if effort:
                kwargs["reasoning_effort"] = effort

        if max_output_tokens is not None and max_output_tokens > 0:
            kwargs["max_completion_tokens"] = max_output_tokens

        if tools:
            kwargs["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    },
                }
                for t in tools
            ]
            kwargs["tool_choice"] = "none" if disable_tool_calls else "auto"
        if schema_model is not None and (disable_tool_calls or not tools):
            strict_schema = normalize_json_schema_for_openai_strict(
                schema_model.model_json_schema()
            )
            kwargs["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": schema_model.__name__,
                    "strict": True,
                    "schema": strict_schema,
                },
            }

        resp = await asyncio.wait_for(
            client.chat.completions.create(**kwargs),
            timeout=timeout_s,
        )
        latency_ms = int((time.perf_counter() - started) * 1000)

        usage = _extract_openai_usage(getattr(resp, "usage", None))
        raw_cost_micro_usd, pricing_known = compute_micro_usd(model, usage)

        choices = list(getattr(resp, "choices", None) or [])
        choice = choices[0] if choices else None
        msg_obj = getattr(choice, "message", None) if choice is not None else None
        text = str(getattr(msg_obj, "content", None) or "") if msg_obj is not None else ""
        stop_reason = (
            str(getattr(choice, "finish_reason", "") or "") or None
            if choice is not None
            else None
        )

        raw_tcs = list(getattr(msg_obj, "tool_calls", None) or []) if msg_obj is not None else []
        tool_calls: list[LlmToolCall] = []
        for idx, tc in enumerate(raw_tcs):
            fn = getattr(tc, "function", None)
            if fn is None and isinstance(tc, dict):
                fn = tc.get("function")
            tc_id = str(
                tc.get("id", f"call_{idx}")
                if isinstance(tc, dict)
                else getattr(tc, "id", f"call_{idx}")
            )
            fn_name = str(
                fn.get("name", "")
                if isinstance(fn, dict)
                else getattr(fn, "name", "")
            )
            fn_args_raw = (
                fn.get("arguments", "{}")
                if isinstance(fn, dict)
                else getattr(fn, "arguments", "{}")
            )
            tool_calls.append(
                LlmToolCall(
                    id=tc_id,
                    name=fn_name,
                    arguments=_parse_tool_args(fn_args_raw),
                )
            )

        return LlmResult(
            text=text,
            tool_calls=tool_calls,
            usage=usage,
            provider="openai",
            model=model,
            raw_cost_micro_usd=raw_cost_micro_usd,
            pricing_known=pricing_known,
            latency_ms=latency_ms,
            raw_provider_content=None,
            stop_reason=stop_reason,
        )
