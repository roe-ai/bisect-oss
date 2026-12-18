"""Google Gemini async provider using shared HTTP/2 pool and LRU-cached `genai.Client`."""
from __future__ import annotations

import asyncio
import hashlib
import threading
import time
from collections import OrderedDict
from collections.abc import Sequence
from typing import Any

from google import genai
from google.genai import types
from pydantic import BaseModel

from roe_bisect.config import LlmProviderKind, ThinkingLevel
from roe_bisect.llm.http_pool import get_shared_httpx_client
from roe_bisect.llm.types import LlmMessage, LlmResult, LlmToolCall, LlmToolDef
from roe_bisect.pricing import TokenUsage, compute_micro_usd

_CLIENT_CACHE_MAX = 32
_client_cache_lock = threading.Lock()
_client_cache: OrderedDict[tuple[int, int, str], genai.Client] = OrderedDict()
_REAL_GENAI_CLIENT = genai.Client

_GEMINI_25_THINKING_BUDGETS: dict[str, int] = {
    "low": 2048,
    "medium": 8192,
    "high": 16384,
    "xhigh": 24576,
}


def _api_key_fingerprint(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:24]


def get_cached_gemini_client(api_key: str) -> genai.Client:
    """Return a cached `genai.Client` sharing the loop's single HTTP/2 `httpx.AsyncClient`."""
    loop = asyncio.get_running_loop()
    shared_http = get_shared_httpx_client()
    cache_key = (id(loop), id(shared_http), _api_key_fingerprint(api_key))
    with _client_cache_lock:
        existing = _client_cache.get(cache_key)
        if existing is not None:
            _client_cache.move_to_end(cache_key)
            return existing
        client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(
                httpx_async_client=shared_http,
                timeout=300_000,
            ),
        )
        _client_cache[cache_key] = client
        while len(_client_cache) > _CLIENT_CACHE_MAX:
            _client_cache.popitem(last=False)
        return client


def clear_gemini_client_cache() -> None:
    """Clear the cached `genai.Client` instances (primarily for tests)."""
    with _client_cache_lock:
        _client_cache.clear()


def _build_thinking_config(model: str, level: ThinkingLevel | str | None) -> types.ThinkingConfig | None:
    if not level:
        return None
    norm_level = str(level).strip().lower()
    if not norm_level:
        return None
    norm_model = (model or "").strip().lower().removeprefix("models/")
    if norm_model.startswith("gemini-2.5"):
        budget = _GEMINI_25_THINKING_BUDGETS.get(norm_level, 8192)
        return types.ThinkingConfig(thinking_budget=budget)
    return types.ThinkingConfig(thinking_level=norm_level.upper())  # type: ignore[arg-type]


def _build_gemini_tools(tools: Sequence[LlmToolDef]) -> list[types.Tool]:
    decls = [
        types.FunctionDeclaration(
            name=t.name,
            description=t.description,
            parameters_json_schema=t.parameters,
        )
        for t in tools
    ]
    return [types.Tool(function_declarations=decls)]


def _messages_to_gemini_contents(
    messages: Sequence[LlmMessage],
) -> tuple[list[types.Content], list[str]]:
    contents: list[types.Content] = []
    extra_system: list[str] = []
    pending_user_parts: list[types.Part] = []

    def _flush_user() -> None:
        nonlocal pending_user_parts
        if pending_user_parts:
            contents.append(types.Content(role="user", parts=pending_user_parts))
            pending_user_parts = []

    for msg in messages:
        if msg.role == "system":
            if msg.content:
                extra_system.append(msg.content)
            continue

        if msg.role == "user":
            if msg.content:
                pending_user_parts.append(types.Part.from_text(text=msg.content))
            continue

        if msg.role == "tool":
            pending_user_parts.append(
                types.Part.from_function_response(
                    name=msg.tool_name or "tool",
                    response={"result": msg.content},
                )
            )
            continue

        if msg.role == "assistant":
            _flush_user()
            if isinstance(msg.raw_provider_content, types.Content):
                contents.append(msg.raw_provider_content)
                continue
            parts: list[types.Part] = []
            if msg.content:
                parts.append(types.Part.from_text(text=msg.content))
            for tc in msg.tool_calls:
                parts.append(
                    types.Part.from_function_call(name=tc.name, args=dict(tc.arguments))
                )
            if parts:
                contents.append(types.Content(role="model", parts=parts))

    _flush_user()
    return contents, extra_system


def _extract_gemini_usage(response: Any) -> TokenUsage:
    usage = TokenUsage()
    meta = getattr(response, "usage_metadata", None)
    if meta is None:
        return usage
    usage.add(
        prompt_tokens=int(getattr(meta, "prompt_token_count", 0) or 0),
        cached_tokens=int(getattr(meta, "cached_content_token_count", 0) or 0),
        output_tokens=int(getattr(meta, "candidates_token_count", 0) or 0),
        thinking_tokens=int(getattr(meta, "thoughts_token_count", 0) or 0),
    )
    return usage


def _extract_gemini_text(response: Any, has_fn_calls: bool) -> str:
    if not has_fn_calls:
        try:
            return str(getattr(response, "text", None) or "")
        except Exception:
            pass
    candidates = getattr(response, "candidates", None) or []
    if not candidates:
        return ""
    content = getattr(candidates[0], "content", None)
    parts = getattr(content, "parts", None) or []
    chunks = [
        str(getattr(p, "text", ""))
        for p in parts
        if getattr(p, "text", None) and not getattr(p, "thought", False)
    ]
    return "".join(chunks)


class GeminiProvider:
    """Async Google Gemini provider powered by `client.aio.models.generate_content`."""

    provider_name: LlmProviderKind = "gemini"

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
        del base_url  # Gemini uses default Google endpoint
        started = time.perf_counter()
        contents, extra_system = _messages_to_gemini_contents(messages)
        sys_parts = [p for p in [system_instruction, *extra_system] if p]
        merged_system = "\n\n".join(sys_parts) if sys_parts else None

        # Single plain user prompt can be passed directly as `str` (cleaner & matches google-genai fast path).
        non_sys = [m for m in messages if m.role != "system"]
        if (
            len(non_sys) == 1
            and non_sys[0].role == "user"
            and not non_sys[0].tool_calls
            and non_sys[0].raw_provider_content is None
        ):
            contents_arg: Any = non_sys[0].content
        else:
            contents_arg = contents

        config_kwargs: dict[str, Any] = {"temperature": temperature}
        if merged_system:
            config_kwargs["system_instruction"] = merged_system
        if tools and not disable_tool_calls:
            config_kwargs["tools"] = _build_gemini_tools(tools)
        elif schema_model is not None:
            config_kwargs["response_mime_type"] = "application/json"
            config_kwargs["response_schema"] = schema_model
        elif tools and disable_tool_calls:
            config_kwargs["tools"] = _build_gemini_tools(tools)
            config_kwargs["tool_config"] = types.ToolConfig(
                function_calling_config=types.FunctionCallingConfig(
                    mode=types.FunctionCallingConfigMode.NONE
                )
            )
        thinking_cfg = _build_thinking_config(model, thinking_level)
        if thinking_cfg is not None:
            config_kwargs["thinking_config"] = thinking_cfg
        if max_output_tokens is not None and max_output_tokens > 0:
            config_kwargs["max_output_tokens"] = max_output_tokens

        config = types.GenerateContentConfig(**config_kwargs)
        if genai.Client is _REAL_GENAI_CLIENT:
            client = get_cached_gemini_client(api_key)
            resp = await asyncio.wait_for(
                client.aio.models.generate_content(
                    model=model,
                    contents=contents_arg,
                    config=config,
                ),
                timeout=timeout_s,
            )
        else:
            # Support test doubles monkeypatching `google.genai.Client` with sync or minimal constructors.
            try:
                client = genai.Client(
                    api_key=api_key,
                    http_options=types.HttpOptions(
                        httpx_async_client=get_shared_httpx_client(),
                        timeout=300_000,
                    ),
                )
            except TypeError:
                client = genai.Client(api_key=api_key)
            aio_models = getattr(getattr(client, "aio", None), "models", None)
            if aio_models is not None and hasattr(aio_models, "generate_content"):
                resp = await asyncio.wait_for(
                    aio_models.generate_content(
                        model=model,
                        contents=contents_arg,
                        config=config,
                    ),
                    timeout=timeout_s,
                )
            else:
                maybe_resp = client.models.generate_content(
                    model=model,
                    contents=contents_arg,
                    config=config,
                )
                if asyncio.iscoroutine(maybe_resp):
                    resp = await asyncio.wait_for(maybe_resp, timeout=timeout_s)
                else:
                    resp = maybe_resp
        latency_ms = int((time.perf_counter() - started) * 1000)

        usage = _extract_gemini_usage(resp)
        raw_cost_micro_usd, pricing_known = compute_micro_usd(model, usage)

        raw_fn_calls = list(getattr(resp, "function_calls", None) or [])
        tool_calls = [
            LlmToolCall(
                id=str(getattr(fc, "id", None) or f"gemini_tc_{idx}"),
                name=str(getattr(fc, "name", None) or ""),
                arguments=dict(getattr(fc, "args", None) or {}),
            )
            for idx, fc in enumerate(raw_fn_calls)
        ]

        candidates = list(getattr(resp, "candidates", None) or [])
        raw_content = candidates[0].content if candidates and candidates[0].content else None
        stop_reason = (
            str(getattr(candidates[0], "finish_reason", "")) if candidates else None
        )
        text = _extract_gemini_text(resp, has_fn_calls=bool(tool_calls))

        return LlmResult(
            text=text,
            tool_calls=tool_calls,
            usage=usage,
            provider="gemini",
            model=model,
            raw_cost_micro_usd=raw_cost_micro_usd,
            pricing_known=pricing_known,
            latency_ms=latency_ms,
            raw_provider_content=raw_content,
            stop_reason=stop_reason,
        )
