"""Unified multi-provider async LLM client with retry/backoff, metering, and agent loops."""
from __future__ import annotations

import asyncio
import inspect
import json
import logging
import random
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, TypeVar

from pydantic import BaseModel

from roe_bisect.config import (
    DEFAULT_REVIEW_MODEL_BY_PROVIDER,
    VALID_LLM_PROVIDERS,
    LlmProviderKind,
    Settings,
    ThinkingLevel,
    infer_provider_for_model,
)
from roe_bisect.llm.http_pool import run_coro_sync
from roe_bisect.llm.metering import SessionFactory, record_usage_event
from roe_bisect.llm.providers.anthropic_provider import AnthropicProvider
from roe_bisect.llm.providers.base import LlmProvider, classify_retryable_error
from roe_bisect.llm.providers.gemini import GeminiProvider
from roe_bisect.llm.providers.openai_provider import OpenAiProvider
from roe_bisect.llm.types import (
    AgentLoopResult,
    AgentLoopTurnTrace,
    LlmMessage,
    LlmResult,
    LlmToolCall,
    LlmToolDef,
    UsageContext,
    strip_json_fences,
)
from roe_bisect.pricing import TokenUsage, estimate_cost_usd

logger = logging.getLogger(__name__)

ModelT = TypeVar("ModelT", bound=BaseModel)
ToolDispatcher = Callable[[str, dict[str, Any]], str | Awaitable[str]]

_PROVIDER_ENV_VAR: dict[LlmProviderKind, str] = {
    "gemini": "GEMINI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
}


def _default_providers() -> dict[LlmProviderKind, LlmProvider]:
    return {
        "gemini": GeminiProvider(),
        "anthropic": AnthropicProvider(),
        "openai": OpenAiProvider(),
    }


def _scoped_idempotency_key(usage_ctx: UsageContext | None, suffix: str) -> str | None:
    """Derive a per-call idempotency key from `usage_ctx.idempotency_key` without collisions."""
    base = usage_ctx.idempotency_key if usage_ctx is not None else None
    if not base:
        return None
    max_base = max(1, 160 - len(suffix) - 1)
    return f"{base[:max_base]}:{suffix}"


async def _invoke_tool_call(
    dispatch_fn: ToolDispatcher,
    call: LlmToolCall,
    *,
    offload_sync: bool = True,
) -> str:
    try:
        if inspect.iscoroutinefunction(dispatch_fn):
            out = await dispatch_fn(call.name, dict(call.arguments))
        elif offload_sync:
            out = await asyncio.to_thread(dispatch_fn, call.name, dict(call.arguments))
        else:
            out = dispatch_fn(call.name, dict(call.arguments))
        if inspect.isawaitable(out):
            out = await out
        return str(out)
    except Exception as exc:
        return f"ERROR executing {call.name}: {exc}"


class LlmClient:
    """Provider-agnostic async LLM execution engine with automatic micro-USD metering."""

    def __init__(
        self,
        settings: Settings,
        *,
        api_key_overrides: Mapping[str, str] | None = None,
        session_factory: SessionFactory | None = None,
        providers: Mapping[LlmProviderKind, LlmProvider] | None = None,
        max_retries: int = 3,
        retry_base_delay_s: float = 0.5,
        retry_max_delay_s: float = 15.0,
        default_timeout_s: float = 180.0,
    ) -> None:
        self.settings = settings
        self._api_key_overrides: dict[str, str] = {
            str(k).strip().lower(): str(v).strip()
            for k, v in (api_key_overrides or {}).items()
            if v and str(v).strip()
        }
        self._session_factory = session_factory
        self._providers: dict[LlmProviderKind, LlmProvider] = dict(
            providers if providers is not None else _default_providers()
        )
        self.max_retries = max(0, int(max_retries))
        self.retry_base_delay_s = max(0.0, float(retry_base_delay_s))
        self.retry_max_delay_s = max(self.retry_base_delay_s, float(retry_max_delay_s))
        self.default_timeout_s = max(1.0, float(default_timeout_s))

    def resolve_provider(
        self, model: str, provider: LlmProviderKind | None = None
    ) -> LlmProviderKind:
        if provider is not None:
            return provider
        return infer_provider_for_model(model, default=self.settings.llm_provider)

    def resolve_api_key(self, provider: LlmProviderKind) -> str:
        override = self._api_key_overrides.get(provider)
        if override:
            return override
        key = self.settings.resolve_api_key_for_provider(provider)
        if key:
            return key
        env_name = _PROVIDER_ENV_VAR.get(provider, "GEMINI_API_KEY")
        raise RuntimeError(f"{env_name} is required to call provider={provider!r}.")

    def has_api_key_for_model(
        self, model: str | None = None, provider: LlmProviderKind | None = None
    ) -> bool:
        target_model = model or self.settings.review_model
        eff_provider = self.resolve_provider(target_model, provider)
        if self._api_key_overrides.get(eff_provider):
            return True
        return self.settings.resolve_api_key_for_provider(eff_provider) is not None

    def resolve_preferred_model(
        self, preferred: str | None, *, fallback: str | None = None
    ) -> str:
        """Return `preferred` when its provider has an API key configured, else `fallback`,
        else the default review model for any configured provider."""
        fb = (fallback or self.settings.review_model).strip()
        cand = (preferred or "").strip()
        if cand and self.has_api_key_for_model(cand):
            return cand
        if fb and self.has_api_key_for_model(fb):
            return fb
        seen: set[LlmProviderKind] = set()
        for prov in (self.settings.llm_provider, *VALID_LLM_PROVIDERS):
            if prov in seen:
                continue
            seen.add(prov)
            default_model = DEFAULT_REVIEW_MODEL_BY_PROVIDER.get(prov)
            if default_model and self.has_api_key_for_model(default_model, provider=prov):
                return default_model
        return fb

    def _resolve_repair_model(
        self,
        repair_model: str | None,
        *,
        fallback_model: str,
        fallback_provider: LlmProviderKind | None = None,
    ) -> tuple[str, LlmProviderKind | None]:
        """Select a JSON-repair model only if its provider has an API key; else reuse active model."""
        for cand in (repair_model, self.settings.fast_model):
            cleaned = (cand or "").strip()
            if not cleaned:
                continue
            if cleaned == fallback_model:
                return fallback_model, fallback_provider
            if self.has_api_key_for_model(cleaned):
                return cleaned, None
        return fallback_model, fallback_provider

    async def _generate_with_retry(
        self,
        *,
        model: str,
        provider: LlmProviderKind | None,
        messages: Sequence[LlmMessage],
        system_instruction: str | None = None,
        tools: Sequence[LlmToolDef] | None = None,
        schema_model: type[BaseModel] | None = None,
        thinking_level: ThinkingLevel | str | None = None,
        temperature: float = 0.0,
        max_output_tokens: int | None = None,
        timeout_s: float | None = None,
        usage_ctx: UsageContext | None = None,
        idempotency_key: str | None = None,
        disable_tool_calls: bool = False,
    ) -> LlmResult:
        eff_provider = self.resolve_provider(model, provider)
        adapter = self._providers.get(eff_provider)
        if adapter is None:
            raise ValueError(f"Unsupported LLM provider: {eff_provider!r}")
        api_key = self.resolve_api_key(eff_provider)
        eff_timeout = timeout_s if timeout_s is not None else self.default_timeout_s
        base_url = self.settings.openai_base_url if eff_provider == "openai" else None

        last_exc: Exception | None = None
        started = time.perf_counter()

        for attempt in range(self.max_retries + 1):
            try:
                result = await adapter.generate(
                    model=model,
                    api_key=api_key,
                    messages=messages,
                    system_instruction=system_instruction,
                    tools=tools,
                    schema_model=schema_model,
                    thinking_level=thinking_level,
                    temperature=temperature,
                    max_output_tokens=max_output_tokens,
                    timeout_s=eff_timeout,
                    base_url=base_url,
                    disable_tool_calls=disable_tool_calls,
                )
                await asyncio.to_thread(
                    record_usage_event,
                    self._session_factory,
                    usage_ctx=usage_ctx,
                    provider=result.provider,
                    model=result.model or model,
                    usage=result.usage,
                    status="ok",
                    latency_ms=result.latency_ms,
                    idempotency_key=idempotency_key,
                )
                return result
            except Exception as exc:
                last_exc = exc
                retryable, retry_after = classify_retryable_error(exc)
                if retryable and attempt < self.max_retries:
                    if retry_after is not None:
                        delay = min(self.retry_max_delay_s, retry_after)
                    else:
                        base = min(
                            self.retry_max_delay_s,
                            self.retry_base_delay_s * (2**attempt),
                        )
                        delay = base * random.uniform(0.75, 1.25)
                    logger.warning(
                        "LLM %s/%s transient error on attempt %d/%d (%s); retrying in %.2fs",
                        eff_provider,
                        model,
                        attempt + 1,
                        self.max_retries + 1,
                        str(exc)[:200],
                        delay,
                    )
                    if delay > 0:
                        await asyncio.sleep(delay)
                    continue

                total_ms = int((time.perf_counter() - started) * 1000)
                status = "timeout" if isinstance(exc, TimeoutError) else "failed"
                await asyncio.to_thread(
                    record_usage_event,
                    self._session_factory,
                    usage_ctx=usage_ctx,
                    provider=eff_provider,
                    model=model,
                    usage=TokenUsage(),
                    status=status,
                    latency_ms=total_ms,
                    idempotency_key=idempotency_key,
                )
                raise

        assert last_exc is not None
        raise last_exc

    async def complete_structured(
        self,
        prompt: str,
        schema: type[ModelT],
        *,
        model: str | None = None,
        provider: LlmProviderKind | None = None,
        thinking_level: ThinkingLevel | str | None = None,
        system_instruction: str | None = None,
        temperature: float = 0.0,
        max_output_tokens: int | None = None,
        timeout_s: float | None = None,
        usage_ctx: UsageContext | None = None,
        allow_repair: bool = False,
        repair_model: str | None = None,
    ) -> tuple[ModelT, LlmResult]:
        """Execute a single-shot structured JSON completion and log usage to `llm_usage_events`."""
        target_model = model or self.settings.review_model
        result = await self._generate_with_retry(
            model=target_model,
            provider=provider,
            messages=[LlmMessage(role="user", content=prompt)],
            system_instruction=system_instruction,
            schema_model=schema,
            thinking_level=thinking_level,
            temperature=temperature,
            max_output_tokens=max_output_tokens,
            timeout_s=timeout_s,
            usage_ctx=usage_ctx,
        )
        cleaned = strip_json_fences(result.text)
        try:
            parsed = schema.model_validate_json(cleaned or "{}")
            result.parsed = parsed
            return parsed, result
        except Exception:
            if not allow_repair:
                raise
            rep_model, rep_provider = self._resolve_repair_model(
                repair_model, fallback_model=target_model, fallback_provider=provider
            )
            repair_res = await self._generate_with_retry(
                model=rep_model,
                provider=rep_provider,
                messages=[
                    LlmMessage(
                        role="user",
                        content=(
                            f"Convert the following text into valid JSON strictly matching the "
                            f"{schema.__name__} schema. Do not invent new content.\n\n"
                            + (result.text or "")[:40_000]
                        ),
                    )
                ],
                schema_model=schema,
                thinking_level=None,
                temperature=0.0,
                timeout_s=min(90.0, timeout_s or self.default_timeout_s),
                usage_ctx=usage_ctx,
                idempotency_key=_scoped_idempotency_key(usage_ctx, "repair"),
            )
            result.usage.merge(repair_res.usage)
            result.raw_cost_micro_usd += repair_res.raw_cost_micro_usd
            result.pricing_known = result.pricing_known and repair_res.pricing_known
            result.latency_ms += repair_res.latency_ms
            parsed = schema.model_validate_json(strip_json_fences(repair_res.text) or "{}")
            result.parsed = parsed
            return parsed, result

    def complete_structured_sync(
        self,
        prompt: str,
        schema: type[ModelT],
        *,
        model: str | None = None,
        provider: LlmProviderKind | None = None,
        thinking_level: ThinkingLevel | str | None = None,
        system_instruction: str | None = None,
        temperature: float = 0.0,
        max_output_tokens: int | None = None,
        timeout_s: float | None = None,
        usage_ctx: UsageContext | None = None,
        allow_repair: bool = False,
        repair_model: str | None = None,
    ) -> tuple[ModelT, LlmResult]:
        """Synchronous wrapper around `complete_structured` sharing the persistent async pool."""
        return run_coro_sync(
            self.complete_structured(
                prompt,
                schema,
                model=model,
                provider=provider,
                thinking_level=thinking_level,
                system_instruction=system_instruction,
                temperature=temperature,
                max_output_tokens=max_output_tokens,
                timeout_s=timeout_s,
                usage_ctx=usage_ctx,
                allow_repair=allow_repair,
                repair_model=repair_model,
            )
        )

    async def run_agent_loop(
        self,
        system_instruction: str,
        initial_prompt: str,
        tools: Sequence[LlmToolDef],
        dispatch_fn: ToolDispatcher,
        *,
        schema: type[ModelT] | None = None,
        model: str | None = None,
        provider: LlmProviderKind | None = None,
        thinking_level: ThinkingLevel | str | None = "medium",
        temperature: float = 0.0,
        max_turns: int = 12,
        max_cost_usd: float | None = None,
        timeout_s: float | None = None,
        usage_ctx: UsageContext | None = None,
        on_progress: Callable[[str], None] | None = None,
        progress_prefix: str = "turn",
        parallel_tools: bool = True,
        dedup_tools: set[str] | frozenset[str] | None = None,
        dedup_all_tools: bool = False,
        synthesize_on_budget: bool = True,
        stop_message: str | None = None,
        last_turn_hint: str | None = None,
        repair_model: str | None = None,
        allow_json_repair: bool = True,
        cost_estimator: Callable[[str, TokenUsage], float] | None = None,
        usage_accumulator: TokenUsage | None = None,
        cost_micro_accumulator: list[int] | None = None,
    ) -> AgentLoopResult:
        """Prefix-cache-preserving multi-turn tool loop with parallel execution, dedup, and metering."""
        active_model = model or self.settings.review_model
        eff_provider = self.resolve_provider(active_model, provider)
        eff_max_cost = (
            max_cost_usd
            if max_cost_usd is not None
            else self.settings.max_cost_usd_per_run
        )

        # Strictly append-only history maximizes provider prompt-cache hit rates.
        messages: list[LlmMessage] = [LlmMessage(role="user", content=initial_prompt)]
        usage = usage_accumulator if usage_accumulator is not None else TokenUsage()
        traces: list[AgentLoopTurnTrace] = []
        final_text = ""
        budget_exhausted = False
        turns_used = 0
        total_cost_micro_usd = 0
        all_pricing_known = True

        def _record_turn_cost(turn_res: LlmResult) -> None:
            nonlocal total_cost_micro_usd, all_pricing_known
            usage.merge(turn_res.usage)
            total_cost_micro_usd += turn_res.raw_cost_micro_usd
            if cost_micro_accumulator is not None:
                cost_micro_accumulator.append(turn_res.raw_cost_micro_usd)
            all_pricing_known = all_pricing_known and turn_res.pricing_known

        seen_tool_calls: dict[str, int] = {}
        read_file_spans: dict[str, list[tuple[int, int, int]]] = {}
        pending_budget_calls: list[LlmToolCall] = []

        for turn in range(1, max(1, max_turns) + 1):
            turns_used = turn
            if on_progress is not None:
                try:
                    if inspect.iscoroutinefunction(on_progress):
                        await on_progress(f"{progress_prefix} {turn}")
                    else:
                        await asyncio.to_thread(on_progress, f"{progress_prefix} {turn}")
                except Exception as exc:
                    logger.debug("LlmClient on_progress failed: %s", exc)

            res = await self._generate_with_retry(
                model=active_model,
                provider=eff_provider,
                messages=messages,
                system_instruction=system_instruction or None,
                tools=tools,
                schema_model=None,
                thinking_level=thinking_level,
                temperature=temperature,
                timeout_s=timeout_s,
                usage_ctx=usage_ctx,
                idempotency_key=_scoped_idempotency_key(usage_ctx, f"turn{turn}"),
            )
            _record_turn_cost(res)

            if cost_estimator is not None:
                cum_cost = float(cost_estimator(active_model, usage))
            elif all_pricing_known:
                cum_cost = round(total_cost_micro_usd / 1_000_000.0, 6)
            else:
                cum_cost = estimate_cost_usd(active_model, usage)

            if res.text or res.tool_calls or res.raw_provider_content is not None:
                messages.append(
                    LlmMessage(
                        role="assistant",
                        content=res.text,
                        tool_calls=list(res.tool_calls),
                        raw_provider_content=res.raw_provider_content,
                    )
                )

            traces.append(
                AgentLoopTurnTrace(
                    turn=turn,
                    tool_calls=[
                        {"name": tc.name, "args": dict(tc.arguments)}
                        for tc in res.tool_calls
                    ],
                    prompt_tokens=res.usage.prompt_tokens,
                    cached_tokens=res.usage.cached_tokens,
                    output_tokens=res.usage.output_tokens,
                    thinking_tokens=res.usage.thinking_tokens,
                    cumulative_cost_usd=cum_cost,
                    raw_cost_micro_usd=res.raw_cost_micro_usd,
                )
            )

            if not res.tool_calls:
                final_text = res.text or ""
                break

            if (eff_max_cost > 0 and cum_cost >= eff_max_cost) or turn == max_turns:
                budget_exhausted = True
                pending_budget_calls = list(res.tool_calls)
                logger.warning(
                    "LlmClient agent loop hit budget/turn cap (%s/%s turn=%d/%d cost=$%.3f)",
                    eff_provider,
                    active_model,
                    turn,
                    max_turns,
                    cum_cost,
                )
                break

            # Partition calls into duplicate-suppressed vs. calls to execute.
            results_by_idx: dict[int, str] = {}
            to_execute: list[
                tuple[int, LlmToolCall, str, tuple[str, int, int] | None, bool]
            ] = []
            batch_seen_keys: set[str] = set()

            for idx, tc in enumerate(res.tool_calls):
                should_dedup = dedup_all_tools or (
                    dedup_tools is not None and tc.name in dedup_tools
                )
                call_key = json.dumps([tc.name, tc.arguments], sort_keys=True, default=str)
                covered_span: tuple[int, int, int] | None = None
                rf_key: tuple[str, int, int] | None = None

                if should_dedup and tc.name == "read_file" and tc.arguments.get("path"):
                    try:
                        rf_path = str(tc.arguments["path"]).lstrip("/")
                        rf_start = max(1, int(tc.arguments.get("start_line", 1)))
                        rf_end = max(
                            rf_start,
                            min(int(tc.arguments.get("end_line", 250)), rf_start + 399),
                        )
                        rf_key = (rf_path, rf_start, rf_end)
                        for ps, pe, pt in read_file_spans.get(rf_path, ()):
                            if ps <= rf_start and rf_end <= pe:
                                covered_span = (ps, pe, pt)
                                break
                    except (TypeError, ValueError):
                        rf_key = None

                if should_dedup and call_key in seen_tool_calls:
                    results_by_idx[idx] = (
                        f"(duplicate call: exact same {tc.name} result was already returned on turn "
                        f"{seen_tool_calls[call_key]}; reuse that output instead of re-reading)"
                    )
                elif should_dedup and call_key in batch_seen_keys:
                    results_by_idx[idx] = (
                        f"(duplicate call: identical {tc.name} request already batched in this turn; "
                        "reuse that output)"
                    )
                elif should_dedup and covered_span is not None and rf_key is not None:
                    ps, pe, pt = covered_span
                    results_by_idx[idx] = (
                        f"(already read: {rf_key[0]} lines {rf_key[1]}-{rf_key[2]} were already included "
                        f"in lines {ps}-{pe} returned on turn {pt}; reuse that output instead of re-reading)"
                    )
                else:
                    if should_dedup:
                        batch_seen_keys.add(call_key)
                    to_execute.append((idx, tc, call_key, rf_key, should_dedup))

            if parallel_tools and len(to_execute) > 1:
                executed_outputs = await asyncio.gather(
                    *(
                        _invoke_tool_call(dispatch_fn, tc, offload_sync=True)
                        for _, tc, _, _, _ in to_execute
                    )
                )
            else:
                executed_outputs = []
                for _, tc, _, _, _ in to_execute:
                    executed_outputs.append(
                        await _invoke_tool_call(dispatch_fn, tc, offload_sync=True)
                    )

            for (idx, _tc, call_key, rf_key, should_dedup), out_str in zip(
                to_execute, executed_outputs, strict=True
            ):
                results_by_idx[idx] = out_str
                if should_dedup:
                    seen_tool_calls[call_key] = turn
                    if rf_key is not None and not out_str.startswith("ERROR:"):
                        read_file_spans.setdefault(rf_key[0], []).append(
                            (rf_key[1], rf_key[2], turn)
                        )

            for idx, tc in enumerate(res.tool_calls):
                messages.append(
                    LlmMessage(
                        role="tool",
                        tool_call_id=tc.id,
                        tool_name=tc.name,
                        content=results_by_idx[idx],
                    )
                )

            if max_turns >= 2 and turn == max_turns - 1:
                schema_hint = schema.__name__ if schema is not None else "JSON"
                note = last_turn_hint or (
                    "Note: 1 turn remaining. Do not request more tools in your next response; "
                    f"output ONLY your final verified {schema_hint} JSON."
                )
                messages.append(LlmMessage(role="user", content=note))

        if synthesize_on_budget and (budget_exhausted or not final_text.strip()):
            schema_label = schema.__name__ if schema is not None else "JSON"
            stop_msg = stop_message or (
                "Tool budget reached. Do not invoke any more tools. "
                f"Synthesize your verified findings so far into ONLY the exact {schema_label} JSON."
            )
            if pending_budget_calls:
                for tc in pending_budget_calls:
                    messages.append(
                        LlmMessage(
                            role="tool",
                            tool_call_id=tc.id,
                            tool_name=tc.name,
                            content=stop_msg,
                        )
                    )
            else:
                messages.append(LlmMessage(role="user", content=stop_msg))

            # First synthesis turn reuses the identical tool config to hit the warm prefix cache.
            synth = await self._generate_with_retry(
                model=active_model,
                provider=eff_provider,
                messages=messages,
                system_instruction=system_instruction or None,
                tools=tools,
                schema_model=None,
                thinking_level=thinking_level,
                temperature=temperature,
                timeout_s=timeout_s,
                usage_ctx=usage_ctx,
                idempotency_key=_scoped_idempotency_key(usage_ctx, "synth"),
            )
            _record_turn_cost(synth)
            final_text = synth.text or ""

            if not final_text.strip() or synth.tool_calls:
                # Fallback structured turn keeps session tools declared for provider history
                # validity while disabling tool execution / forcing final synthesis output.
                if synth.text and not synth.tool_calls:
                    messages.append(
                        LlmMessage(
                            role="assistant",
                            content=synth.text,
                            raw_provider_content=synth.raw_provider_content,
                        )
                    )
                elif synth.tool_calls:
                    # Append assistant tool call + refusal tool results to preserve valid turn ordering.
                    messages.append(
                        LlmMessage(
                            role="assistant",
                            content=synth.text,
                            tool_calls=list(synth.tool_calls),
                            raw_provider_content=synth.raw_provider_content,
                        )
                    )
                    for tc in synth.tool_calls:
                        messages.append(
                            LlmMessage(
                                role="tool",
                                tool_call_id=tc.id,
                                tool_name=tc.name,
                                content="Tools are disabled. Output final JSON only.",
                            )
                        )

                fallback = await self._generate_with_retry(
                    model=active_model,
                    provider=eff_provider,
                    messages=messages,
                    system_instruction=system_instruction or None,
                    tools=tools,
                    schema_model=schema,
                    thinking_level="low" if thinking_level else None,
                    temperature=0.0,
                    timeout_s=timeout_s,
                    usage_ctx=usage_ctx,
                    idempotency_key=_scoped_idempotency_key(usage_ctx, "fallback"),
                    disable_tool_calls=True,
                )
                _record_turn_cost(fallback)
                final_text = fallback.text or "{}"

        parsed_obj: Any = None
        if schema is not None and (synthesize_on_budget or not budget_exhausted):
            cleaned = strip_json_fences(final_text)
            try:
                parsed_obj = schema.model_validate_json(cleaned or "{}")
            except Exception:
                if not allow_json_repair:
                    raise
                rep_model, rep_provider = self._resolve_repair_model(
                    repair_model, fallback_model=active_model, fallback_provider=eff_provider
                )
                rep_res = await self._generate_with_retry(
                    model=rep_model,
                    provider=rep_provider,
                    messages=[
                        LlmMessage(
                            role="user",
                            content=(
                                f"Convert the following text into valid JSON matching the "
                                f"{schema.__name__} schema. Do not invent new findings.\n\n"
                                + final_text[:40_000]
                            ),
                        )
                    ],
                    schema_model=schema,
                    thinking_level=None,
                    temperature=0.0,
                    timeout_s=min(90.0, timeout_s or self.default_timeout_s),
                    usage_ctx=usage_ctx,
                    idempotency_key=_scoped_idempotency_key(usage_ctx, "repair"),
                )
                _record_turn_cost(rep_res)
                parsed_obj = schema.model_validate_json(strip_json_fences(rep_res.text) or "{}")

        return AgentLoopResult(
            final_text=final_text,
            parsed=parsed_obj,
            usage=usage,
            traces=traces,
            turns_used=turns_used,
            budget_exhausted=budget_exhausted,
            total_cost_micro_usd=total_cost_micro_usd,
            pricing_known=all_pricing_known,
            provider=eff_provider,
            model=active_model,
        )

    def run_agent_loop_sync(
        self,
        system_instruction: str,
        initial_prompt: str,
        tools: Sequence[LlmToolDef],
        dispatch_fn: ToolDispatcher,
        *,
        schema: type[ModelT] | None = None,
        model: str | None = None,
        provider: LlmProviderKind | None = None,
        thinking_level: ThinkingLevel | str | None = "medium",
        temperature: float = 0.0,
        max_turns: int = 12,
        max_cost_usd: float | None = None,
        timeout_s: float | None = None,
        usage_ctx: UsageContext | None = None,
        on_progress: Callable[[str], None] | None = None,
        progress_prefix: str = "turn",
        parallel_tools: bool = True,
        dedup_tools: set[str] | frozenset[str] | None = None,
        dedup_all_tools: bool = False,
        synthesize_on_budget: bool = True,
        stop_message: str | None = None,
        last_turn_hint: str | None = None,
        repair_model: str | None = None,
        allow_json_repair: bool = True,
        cost_estimator: Callable[[str, TokenUsage], float] | None = None,
        usage_accumulator: TokenUsage | None = None,
        cost_micro_accumulator: list[int] | None = None,
    ) -> AgentLoopResult:
        """Synchronous wrapper around `run_agent_loop` sharing the persistent async pool."""
        return run_coro_sync(
            self.run_agent_loop(
                system_instruction,
                initial_prompt,
                tools,
                dispatch_fn,
                schema=schema,
                model=model,
                provider=provider,
                thinking_level=thinking_level,
                temperature=temperature,
                max_turns=max_turns,
                max_cost_usd=max_cost_usd,
                timeout_s=timeout_s,
                usage_ctx=usage_ctx,
                on_progress=on_progress,
                progress_prefix=progress_prefix,
                parallel_tools=parallel_tools,
                dedup_tools=dedup_tools,
                dedup_all_tools=dedup_all_tools,
                synthesize_on_budget=synthesize_on_budget,
                stop_message=stop_message,
                last_turn_hint=last_turn_hint,
                repair_model=repair_model,
                allow_json_repair=allow_json_repair,
                cost_estimator=cost_estimator,
                usage_accumulator=usage_accumulator,
                cost_micro_accumulator=cost_micro_accumulator,
            )
        )
