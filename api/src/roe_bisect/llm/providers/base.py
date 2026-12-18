"""Provider protocol, strict JSON schema normalizer, and retry classification helpers."""
from __future__ import annotations

import copy
from collections.abc import Sequence
from typing import Any, Protocol

import httpx
from pydantic import BaseModel

from roe_bisect.config import LlmProviderKind, ThinkingLevel
from roe_bisect.llm.types import LlmMessage, LlmResult, LlmToolDef

RETRYABLE_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504, 529})


class LlmProvider(Protocol):
    """Common async adapter interface implemented by Gemini, Anthropic, and OpenAI providers."""

    provider_name: LlmProviderKind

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
    ) -> LlmResult: ...


def normalize_json_schema_for_openai_strict(raw_schema: dict[str, Any]) -> dict[str, Any]:
    """Transform a Pydantic JSON Schema into OpenAI `strict: true` compatible JSON Schema.

    OpenAI strict mode requires:
    - Every object schema sets `additionalProperties: false` and lists every key of `properties`
      in `required`.
    - Nodes containing `$ref` cannot carry sibling keywords like `description` or `default`.
    """
    schema = copy.deepcopy(raw_schema)

    def _visit(node: Any) -> Any:
        if isinstance(node, list):
            return [_visit(item) for item in node]
        if not isinstance(node, dict):
            return node

        if "$ref" in node:
            return {"$ref": node["$ref"]}

        out: dict[str, Any] = {}
        for key, value in node.items():
            if key == "default" and value is None:
                continue
            if key in ("$defs", "definitions") and isinstance(value, dict):
                out[key] = {k: _visit(v) for k, v in value.items()}
            elif key == "properties" and isinstance(value, dict):
                out[key] = {k: _visit(v) for k, v in value.items()}
            elif key in ("items", "additionalProperties") and isinstance(value, dict):
                out[key] = _visit(value)
            elif key in ("anyOf", "oneOf", "allOf") and isinstance(value, list):
                out[key] = [_visit(v) for v in value]
            else:
                out[key] = value

        node_type = out.get("type")
        is_object = node_type == "object" or (
            isinstance(node_type, list) and "object" in node_type
        )
        if is_object or "properties" in out:
            props = out.get("properties")
            if isinstance(props, dict):
                out["required"] = list(props.keys())
                out["additionalProperties"] = False
            else:
                # OpenAI strict mode forbids open dict objects (including typed dict[str, T]
                # whose additionalProperties is a schema dict) unless additionalProperties is false.
                out["properties"] = {}
                out["required"] = []
                out["additionalProperties"] = False
        return out

    result = _visit(schema)
    assert isinstance(result, dict)
    return result


def classify_retryable_error(exc: Exception) -> tuple[bool, float | None]:
    """Return `(is_retryable, retry_after_seconds)` for provider/network exceptions."""
    if isinstance(exc, (TimeoutError, ConnectionError, httpx.TimeoutException, httpx.NetworkError)):
        return True, None

    exc_name = type(exc).__name__.lower()
    if any(tok in exc_name for tok in ("ratelimit", "timeout", "connection", "overloaded")):
        retry_after = _extract_retry_after(exc)
        return True, retry_after

    status_code = _extract_status_code(exc)
    if status_code in RETRYABLE_HTTP_STATUSES:
        return True, _extract_retry_after(exc)

    msg = str(exc).lower()
    if any(
        needle in msg
        for needle in (
            "429",
            "rate limit",
            "resource_exhausted",
            "too many requests",
            "503",
            "502",
            "504",
            "529",
            "overloaded",
            "temporarily unavailable",
            "service unavailable",
            "internal server error",
            "connection reset",
        )
    ):
        return True, _extract_retry_after(exc)

    return False, None


def _extract_status_code(exc: Exception) -> int | None:
    for attr in ("status_code", "code", "status"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    resp = getattr(exc, "response", None)
    if resp is not None:
        code = getattr(resp, "status_code", None)
        if isinstance(code, int):
            return code
    return None


def _extract_retry_after(exc: Exception) -> float | None:
    resp = getattr(exc, "response", None)
    headers = getattr(resp, "headers", None) if resp is not None else None
    if headers is None:
        return None
    raw = headers.get("retry-after") or headers.get("Retry-After")
    if not raw:
        return None
    try:
        secs = float(raw)
        if secs > 0:
            return min(secs, 30.0)
    except (TypeError, ValueError):
        return None
    return None
