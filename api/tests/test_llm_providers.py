"""Comprehensive tests for multi-provider async LLM engine, micro-USD metering, and 0023 migration."""
from __future__ import annotations

import asyncio
import json
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anthropic
import openai
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from alembic import command
from roe_bisect.audits.llm_auditor import audit_ci_and_tests, triage_security_findings
from roe_bisect.audits.schemas import (
    AuditCandidate,
    CiTestScanBundle,
    SecurityScanBundle,
)
from roe_bisect.audits.schemas import (
    TestFileMetrics as HotspotMetrics,
)
from roe_bisect.config import (
    Settings,
    get_settings,
    infer_provider_for_model,
    resolve_api_key_for_provider,
)
from roe_bisect.evals.judge import NeonEvalJudge
from roe_bisect.kb import pipeline as kb_pipeline
from roe_bisect.llm import (
    LlmClient,
    LlmMessage,
    LlmResult,
    LlmToolCall,
    LlmToolDef,
    UsageContext,
    metering_session_scope,
    record_usage_event,
    sum_usage_micro_usd,
    sum_usage_usd,
)
from roe_bisect.llm.providers.anthropic_provider import AnthropicProvider
from roe_bisect.llm.providers.base import normalize_json_schema_for_openai_strict
from roe_bisect.llm.providers.gemini import (
    GeminiProvider,
    clear_gemini_client_cache,
    get_cached_gemini_client,
)
from roe_bisect.llm.providers.openai_provider import OpenAiProvider
from roe_bisect.models import Base, LlmUsageEvent, Repo
from roe_bisect.pricing import (
    RATE_TABLE_VERSION,
    TokenUsage,
    compute_cost_breakdown,
    compute_micro_usd,
    estimate_cost_usd,
    lookup_rates_exact,
)
from roe_bisect.reviewer.agent import NeonReviewer
from roe_bisect.reviewer.factory import create_reviewer
from roe_bisect.reviewer.pr_chat import answer_pr_question
from roe_bisect.reviewer.pr_remediation import diagnose_ci_failure
from roe_bisect.reviewer.schemas import AblationConfig, DraftReviewPayload
from roe_bisect.reviewer.worktree import WorktreeSandbox
from roe_bisect.slack_bot import synthesize_slack_reply


def _make_session_factory() -> tuple[Any, sessionmaker]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


class _SimpleOutput(BaseModel):
    answer: str
    score: int = 1


class _NestedItem(BaseModel):
    label: str
    note: str | None = None


class _ComplexSchema(BaseModel):
    items: list[_NestedItem] = Field(default_factory=list)
    summary: str = ""


def _init_tiny_git_repo(root: Path) -> tuple[str, str]:
    root.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
    (root / "app.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=root, check=True)
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()

    (root / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hello {name}'\n\ndef div(a: int, b: int) -> float:\n    return a / b\n",
        encoding="utf-8",
    )
    (root / "utils.py").write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "head"], cwd=root, check=True)
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    return base_sha, head_sha


# ---------------------------------------------------------------------------
# 1. Config & Provider Inference
# ---------------------------------------------------------------------------


def test_infer_provider_and_resolve_api_keys() -> None:
    assert infer_provider_for_model("claude-opus-4-6") == "anthropic"
    assert infer_provider_for_model("claude-sonnet-4-6") == "anthropic"
    assert infer_provider_for_model("claude-haiku-4-5") == "anthropic"
    assert infer_provider_for_model("anthropic/claude-sonnet-4-5") == "anthropic"

    assert infer_provider_for_model("gpt-5.4") == "openai"
    assert infer_provider_for_model("gpt-5-mini") == "openai"
    assert infer_provider_for_model("gpt-4.1") == "openai"
    assert infer_provider_for_model("o1-preview") == "openai"
    assert infer_provider_for_model("o3") == "openai"
    assert infer_provider_for_model("o4-mini") == "openai"
    assert infer_provider_for_model("chatgpt-4o-latest") == "openai"
    assert infer_provider_for_model("openai/gpt-5") == "openai"

    assert infer_provider_for_model("gemini-4-neon") == "gemini"
    assert infer_provider_for_model("models/gemini-2.5-pro") == "gemini"
    assert infer_provider_for_model("custom-local-model") == "gemini"
    assert infer_provider_for_model("custom-local-model", default="openai") == "openai"

    cfg = Settings(
        _env_file=None,
        llm_provider="anthropic",
        gemini_api_key="gem-key",
        anthropic_api_key="anth-key",
        openai_api_key="oai-key",
        openai_base_url="https://proxy.example.com/v1",
        worker_concurrency=32,
        internal_dispatch_secret="top-secret",
    )
    assert cfg.resolve_api_key_for_provider("gemini") == "gem-key"
    assert cfg.resolve_api_key_for_provider("anthropic") == "anth-key"
    assert cfg.resolve_api_key_for_provider("openai") == "oai-key"
    assert resolve_api_key_for_provider("anthropic", cfg) == "anth-key"
    assert cfg.resolve_api_key_for_model("claude-sonnet-4-6") == "anth-key"
    assert cfg.resolve_api_key_for_model("gpt-5.4") == "oai-key"
    assert cfg.configured_providers == {"gemini": True, "anthropic": True, "openai": True}
    assert cfg.worker_concurrency == 32
    assert cfg.internal_dispatch_secret == "top-secret"
    assert cfg.openai_base_url == "https://proxy.example.com/v1"


# ---------------------------------------------------------------------------
# 2. Multi-Provider Pricing & Exact Micro-USD Arithmetic
# ---------------------------------------------------------------------------


def test_pricing_micro_usd_all_providers_and_unknown_model() -> None:
    # Gemini 4 Neon: 100k uncached ($3/1M = 300k micro) + 900k cached ($0.15/1M = 135k) + 20k out/think ($15/1M = 300k) = 735_000
    gem_usage = TokenUsage(
        prompt_tokens=1_000_000,
        cached_tokens=900_000,
        output_tokens=10_000,
        thinking_tokens=10_000,
    )
    micro, known = compute_micro_usd("gemini-4-neon", gem_usage)
    assert known is True
    assert micro == 735_000
    assert estimate_cost_usd("gemini-4-neon", gem_usage) == 0.735

    # Gemini 2.5 Pro & Flash
    pro_micro, pro_known = compute_micro_usd(
        "gemini-2.5-pro", TokenUsage(prompt_tokens=1_000_000, output_tokens=100_000)
    )
    assert pro_known is True
    assert pro_micro == 2_250_000  # $1.25 + $1.00 = $2.25

    flash_micro, flash_known = compute_micro_usd(
        "gemini-2.5-flash", TokenUsage(prompt_tokens=1_000_000, output_tokens=100_000)
    )
    assert flash_known is True
    assert flash_micro == 550_000  # $0.30 + $0.25 = $0.55

    # Anthropic Claude Sonnet 4.6 with cache read + cache write
    # 100k uncached @ $3 = 300_000; 500k cache read @ $0.30 = 150_000; 200k cache write @ $3.75 = 750_000; 50k out @ $15 = 750_000
    claude_usage = TokenUsage(
        prompt_tokens=800_000,
        cached_tokens=500_000,
        cache_write_tokens=200_000,
        output_tokens=50_000,
    )
    c_micro, c_known = compute_micro_usd("claude-sonnet-4-6-20260201", claude_usage)
    assert c_known is True
    assert c_micro == 1_950_000
    assert round(compute_cost_breakdown("claude-sonnet-4-6", claude_usage).total_usd, 6) == 1.95

    # OpenAI longest-prefix disambiguation: gpt-5-mini-2026-08-01 MUST NOT match gpt-5!
    assert lookup_rates_exact("gpt-5-mini-2026-08-01") == lookup_rates_exact("gpt-5-mini")
    assert lookup_rates_exact("gpt-4.1-mini-2026") == lookup_rates_exact("gpt-4.1-mini")
    oai_usage = TokenUsage(prompt_tokens=1_000_000, cached_tokens=500_000, output_tokens=100_000)
    oai_micro, oai_known = compute_micro_usd("gpt-5-mini-2026-08-01", oai_usage)
    assert oai_known is True
    # 500k * 0.25 + 500k * 0.025 + 100k * 2.00 = 125_000 + 12_500 + 200_000 = 337_500
    assert oai_micro == 337_500

    # Anthropic Claude 5.x (Opus 5.5, Sonnet 5.5, Fable 5.2, Haiku 5.5)
    # Opus 5.5: 100k uncached @ $4 = 400_000; 500k cache read @ $0.20 = 100_000; 200k cache write @ $5 = 1_000_000; 50k out @ $20 = 1_000_000 -> 2_500_000
    opus55_micro, opus55_known = compute_micro_usd("claude-opus-5-5", claude_usage)
    assert opus55_known is True
    assert opus55_micro == 2_500_000
    # Sonnet 5.5: 100k @ $2 + 500k @ $0.10 + 200k @ $2.50 + 50k @ $10 = 200k + 50k + 500k + 500k = 1_250_000
    sonnet55_micro, sonnet55_known = compute_micro_usd("claude-sonnet-5-5", claude_usage)
    assert sonnet55_known is True
    assert sonnet55_micro == 1_250_000
    # Fable 5.2: 100k @ $8 + 500k @ $0.20 + 200k @ $10 + 50k @ $40 = 800k + 100k + 2_000k + 2_000k = 4_900_000
    fable52_micro, fable52_known = compute_micro_usd("claude-fable-5-2", claude_usage)
    assert fable52_known is True
    assert fable52_micro == 4_900_000
    # Haiku 5.5: 100k @ $0.10 + 500k @ $0.01 + 200k @ $0.125 + 50k @ $0.50 = 10k + 5k + 25k + 25k = 65_000
    haiku55_micro, haiku55_known = compute_micro_usd("claude-haiku-5-5", claude_usage)
    assert haiku55_known is True
    assert haiku55_micro == 65_000

    # OpenAI GPT-6 family (Astra, Sol, Terra, Luna)
    # 500k uncached + 500k cached + 100k output
    # gpt-6.3-astra: 500k * $8 + 500k * $0.40 + 100k * $40 = 4_000k + 200k + 4_000k = 8_200_000
    astra_micro, astra_known = compute_micro_usd("gpt-6.3-astra", oai_usage)
    assert astra_known is True
    assert astra_micro == 8_200_000
    # gpt-6.2-sol: 500k * $2 + 500k * $0.10 + 100k * $10 = 1_000k + 50k + 1_000k = 2_050_000
    sol_micro, sol_known = compute_micro_usd("gpt-6.2-sol", oai_usage)
    assert sol_known is True
    assert sol_micro == 2_050_000
    # gpt-6.1-terra: 500k * $1 + 500k * $0.05 + 100k * $5 = 500k + 25k + 500k = 1_025_000
    terra_micro, terra_known = compute_micro_usd("gpt-6.1-terra", oai_usage)
    assert terra_known is True
    assert terra_micro == 1_025_000
    # gpt-6-luna: 500k * $0.10 + 500k * $0.01 + 100k * $0.50 = 50k + 5k + 50k = 105_000
    luna_micro, luna_known = compute_micro_usd("gpt-6-luna", oai_usage)
    assert luna_known is True
    assert luna_micro == 105_000

    # Unknown custom model MUST return (0, False) instead of silently billing Neon rates!
    unk_micro, unk_known = compute_micro_usd("custom-selfhosted-llama-70b", gem_usage)
    assert unk_known is False
    assert unk_micro == 0


# ---------------------------------------------------------------------------
# 3. Gemini Provider (Shared Pool + LRU Client Cache + Async + Tools)
# ---------------------------------------------------------------------------


def test_gemini_client_lru_cache_shares_single_http_pool() -> None:
    clear_gemini_client_cache()

    async def _check() -> None:
        c1 = get_cached_gemini_client("key-alpha")
        c2 = get_cached_gemini_client("key-alpha")
        c3 = get_cached_gemini_client("key-beta")
        assert c1 is c2
        assert c1 is not c3
        # All cached clients share the exact same underlying httpx.AsyncClient pool.
        assert c1._api_client._async_httpx_client is c3._api_client._async_httpx_client

    asyncio.run(_check())
    clear_gemini_client_cache()


def test_gemini_provider_async_structured_and_thinking_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    class _FakeAioModels:
        async def generate_content(self, *, model: str, contents: Any, config: Any) -> Any:
            captured.append({"model": model, "contents": contents, "config": config})
            return SimpleNamespace(
                text='{"answer":"ok-gemini","score":5}',
                candidates=[SimpleNamespace(content=None, finish_reason="STOP")],
                function_calls=[],
                usage_metadata=SimpleNamespace(
                    prompt_token_count=1000,
                    cached_content_token_count=600,
                    candidates_token_count=80,
                    thoughts_token_count=40,
                ),
            )

    class _FakeGenaiClient:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.aio = SimpleNamespace(models=_FakeAioModels())

    monkeypatch.setattr("roe_bisect.llm.providers.gemini.genai.Client", _FakeGenaiClient)

    provider = GeminiProvider()
    res = asyncio.run(
        provider.generate(
            model="gemini-2.5-pro",
            api_key="test-gem",
            messages=[LlmMessage(role="user", content="check this")],
            system_instruction="be precise",
            schema_model=_SimpleOutput,
            thinking_level="medium",
        )
    )
    assert res.provider == "gemini"
    assert res.usage.prompt_tokens == 1000
    assert res.usage.cached_tokens == 600
    assert res.usage.output_tokens == 80
    assert res.usage.thinking_tokens == 40
    assert res.pricing_known is True
    assert captured[0]["config"].thinking_config.thinking_budget == 8192
    assert captured[0]["config"].response_mime_type == "application/json"


# ---------------------------------------------------------------------------
# 4. Anthropic Claude Provider (Prompt Caching + Extended Thinking + Usage Norm)
# ---------------------------------------------------------------------------


def test_anthropic_provider_structured_caching_thinking_and_usage_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    class _FakeMessages:
        async def create(self, **kwargs: Any) -> Any:
            calls.append(kwargs)
            if kwargs.get("tool_choice") == {"type": "tool", "name": "__structured_output"}:
                return SimpleNamespace(
                    content=[
                        SimpleNamespace(
                            type="tool_use",
                            id="toolu_struct",
                            name="__structured_output",
                            input={"answer": "claude-structured", "score": 5},
                        )
                    ],
                    stop_reason="tool_use",
                    usage=SimpleNamespace(
                        input_tokens=1000,
                        cache_read_input_tokens=4000,
                        cache_creation_input_tokens=500,
                        output_tokens=200,
                    ),
                )
            return SimpleNamespace(
                content=[
                    SimpleNamespace(type="thinking", thinking="checking file", signature="sig-1"),
                    SimpleNamespace(
                        type="tool_use",
                        id="toolu_read_1",
                        name="read_file",
                        input={"path": "app.py"},
                    ),
                ],
                stop_reason="tool_use",
                usage=SimpleNamespace(
                    input_tokens=500,
                    cache_read_input_tokens=2000,
                    cache_creation_input_tokens=0,
                    output_tokens=150,
                ),
            )

    class _FakeAsyncAnthropic:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.messages = _FakeMessages()

    monkeypatch.setattr(anthropic, "AsyncAnthropic", _FakeAsyncAnthropic)

    prov = AnthropicProvider()

    # 1) Structured JSON via forced tool-use + prompt caching + normalized inclusive usage
    res_struct = asyncio.run(
        prov.generate(
            model="claude-sonnet-4-6",
            api_key="test-anth",
            messages=[LlmMessage(role="user", content="Return answer")],
            system_instruction="System rules",
            schema_model=_SimpleOutput,
            thinking_level="low",
        )
    )
    assert json.loads(res_struct.text) == {"answer": "claude-structured", "score": 5}
    assert res_struct.tool_calls == []
    # Normalized inclusive prompt_tokens = 1000 + 4000 + 500 = 5500!
    assert res_struct.usage.prompt_tokens == 5500
    assert res_struct.usage.cached_tokens == 4000
    assert res_struct.usage.cache_write_tokens == 500
    assert res_struct.usage.uncached_prompt_tokens == 1000
    assert res_struct.usage.output_tokens == 200
    assert res_struct.usage.thinking_tokens == 0
    # Verify prompt cache breakpoints on system, tool def, and rolling user turn
    req0 = calls[0]
    assert req0["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert req0["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    assert req0["messages"][-1]["content"][-1]["cache_control"] == {"type": "ephemeral"}
    assert "thinking" not in req0  # Must NOT send thinking with forced tool_choice!

    # 2) Tool-calling mode with extended thinking enabled
    res_tools = asyncio.run(
        prov.generate(
            model="claude-opus-4-6",
            api_key="test-anth",
            messages=[LlmMessage(role="user", content="Read app.py")],
            system_instruction="System rules",
            tools=[LlmToolDef(name="read_file", description="Read", parameters={"type": "object", "properties": {"path": {"type": "string"}}})],
            thinking_level="high",
        )
    )
    assert len(res_tools.tool_calls) == 1
    assert res_tools.tool_calls[0].id == "toolu_read_1"
    assert res_tools.tool_calls[0].name == "read_file"
    assert res_tools.raw_provider_content is not None
    assert res_tools.raw_provider_content[0]["type"] == "thinking"
    assert res_tools.raw_provider_content[0]["signature"] == "sig-1"
    req1 = calls[1]
    assert req1["thinking"] == {"type": "enabled", "budget_tokens": 16384}
    assert "temperature" not in req1  # Anthropic forbids temperature with thinking enabled
    assert req1["max_tokens"] > 16384


def test_anthropic_provider_claude_5_adaptive_thinking_and_native_structured_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    class _FakeMessages:
        async def create(self, **kwargs: Any) -> Any:
            calls.append(kwargs)
            if kwargs.get("output_config", {}).get("format"):
                return SimpleNamespace(
                    content=[
                        SimpleNamespace(type="thinking", thinking="verifying json", signature="sig-5"),
                        SimpleNamespace(
                            type="text",
                            text='{"answer":"claude-5-structured","score":5}',
                        ),
                    ],
                    stop_reason="end_turn",
                    usage=SimpleNamespace(
                        input_tokens=800,
                        cache_read_input_tokens=3200,
                        cache_creation_input_tokens=0,
                        output_tokens=180,
                    ),
                )
            return SimpleNamespace(
                content=[
                    SimpleNamespace(type="thinking", thinking="inspecting repo", signature="sig-6"),
                    SimpleNamespace(
                        type="tool_use",
                        id="toolu_5_1",
                        name="read_file",
                        input={"path": "api.py"},
                    ),
                ],
                stop_reason="tool_use",
                usage=SimpleNamespace(
                    input_tokens=400,
                    cache_read_input_tokens=1600,
                    cache_creation_input_tokens=0,
                    output_tokens=120,
                ),
            )

    class _FakeAsyncAnthropic:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.messages = _FakeMessages()

    monkeypatch.setattr(anthropic, "AsyncAnthropic", _FakeAsyncAnthropic)
    prov = AnthropicProvider()

    # 1) Structured JSON on Claude Opus 5.5 uses native output_config.format + adaptive thinking (NO forced tool_choice, NO temperature)
    res_struct = asyncio.run(
        prov.generate(
            model="claude-opus-5-5",
            api_key="test-anth",
            messages=[LlmMessage(role="user", content="Return structured answer")],
            system_instruction="System rules",
            schema_model=_SimpleOutput,
            thinking_level="xhigh",
            temperature=0.0,
        )
    )
    assert json.loads(res_struct.text) == {"answer": "claude-5-structured", "score": 5}
    assert res_struct.pricing_known is True
    assert res_struct.raw_cost_micro_usd > 0
    req0 = calls[0]
    assert req0["thinking"] == {"type": "adaptive"}
    assert req0["output_config"]["effort"] == "xhigh"
    assert req0["output_config"]["format"]["type"] == "json_schema"
    assert req0["output_config"]["format"]["schema"]["additionalProperties"] is False
    assert "temperature" not in req0
    assert "tools" not in req0
    assert "tool_choice" not in req0
    assert req0["max_tokens"] > 32768

    # 2) Multi-turn tool call on Claude Sonnet 5.5 uses adaptive thinking + effort without budget_tokens
    res_tools = asyncio.run(
        prov.generate(
            model="claude-sonnet-5-5",
            api_key="test-anth",
            messages=[LlmMessage(role="user", content="Inspect api.py")],
            tools=[LlmToolDef(name="read_file", description="Read", parameters={"type": "object", "properties": {"path": {"type": "string"}}})],
            thinking_level="medium",
        )
    )
    assert len(res_tools.tool_calls) == 1
    req1 = calls[1]
    assert req1["thinking"] == {"type": "adaptive"}
    assert req1["output_config"] == {"effort": "medium"}
    assert req1["tool_choice"] == {"type": "auto"}
    assert "temperature" not in req1

    # 3) Budget-exhausted fallback with disable_tool_calls=True keeps tools + tool_choice=none + native json_schema
    res_fb = asyncio.run(
        prov.generate(
            model="claude-fable-5-2",
            api_key="test-anth",
            messages=[LlmMessage(role="user", content="Synthesize final answer")],
            tools=[LlmToolDef(name="read_file", description="Read", parameters={"type": "object", "properties": {"path": {"type": "string"}}})],
            schema_model=_SimpleOutput,
            disable_tool_calls=True,
            thinking_level="high",
        )
    )
    assert json.loads(res_fb.text) == {"answer": "claude-5-structured", "score": 5}
    req2 = calls[2]
    assert [t["name"] for t in req2["tools"]] == ["read_file"]
    assert req2["tool_choice"] == {"type": "none"}
    assert req2["thinking"] == {"type": "adaptive"}
    assert req2["output_config"]["effort"] == "high"
    assert req2["output_config"]["format"]["type"] == "json_schema"
    assert "temperature" not in req2

    # 4) Fast model claude-haiku-5-5 without thinking_level still omits temperature and uses adaptive thinking
    asyncio.run(
        prov.generate(
            model="claude-haiku-5-5",
            api_key="test-anth",
            messages=[LlmMessage(role="user", content="Classify")],
            schema_model=_SimpleOutput,
            thinking_level=None,
        )
    )
    req3 = calls[3]
    assert req3["thinking"] == {"type": "adaptive"}
    assert "effort" not in req3["output_config"]
    assert req3["output_config"]["format"]["type"] == "json_schema"
    assert "temperature" not in req3

    # 5) Legacy Claude 4.0 dated snapshots (e.g. claude-opus-4-20250514) MUST NOT be mistaken for 4.7+ adaptive API
    asyncio.run(
        prov.generate(
            model="claude-opus-4-20250514",
            api_key="test-anth",
            messages=[LlmMessage(role="user", content="Legacy snapshot")],
            thinking_level="low",
        )
    )
    req4 = calls[4]
    assert req4["thinking"] == {"type": "enabled", "budget_tokens": 2048}
    assert "output_config" not in req4


# ---------------------------------------------------------------------------
# 5. OpenAI Provider (Strict JSON Schema + Reasoning Effort + Cached Tokens + Base URL)
# ---------------------------------------------------------------------------


def test_openai_provider_strict_schema_reasoning_effort_base_url_and_usage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    init_args: list[dict[str, Any]] = []
    create_calls: list[dict[str, Any]] = []

    class _FakeCompletions:
        async def create(self, **kwargs: Any) -> Any:
            create_calls.append(kwargs)
            if kwargs.get("tools"):
                return SimpleNamespace(
                    choices=[
                        SimpleNamespace(
                            finish_reason="tool_calls",
                            message=SimpleNamespace(
                                content=None,
                                tool_calls=[
                                    SimpleNamespace(
                                        id="call_abc",
                                        function=SimpleNamespace(
                                            name="read_file",
                                            arguments='{"path": "app.py"}',
                                        ),
                                    )
                                ],
                            ),
                        )
                    ],
                    usage=SimpleNamespace(
                        prompt_tokens=2000,
                        prompt_tokens_details=SimpleNamespace(cached_tokens=1500),
                        completion_tokens=500,
                        completion_tokens_details=SimpleNamespace(reasoning_tokens=300),
                    ),
                )
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        finish_reason="stop",
                        message=SimpleNamespace(
                            content='{"items":[{"label":"x","note":null}],"summary":"done"}',
                            tool_calls=None,
                        ),
                    )
                ],
                usage=SimpleNamespace(
                    prompt_tokens=1000,
                    prompt_tokens_details=SimpleNamespace(cached_tokens=800),
                    completion_tokens=400,
                    completion_tokens_details=SimpleNamespace(reasoning_tokens=250),
                ),
            )

    class _FakeAsyncOpenAI:
        def __init__(self, **kwargs: Any) -> None:
            init_args.append(kwargs)
            self.chat = SimpleNamespace(completions=_FakeCompletions())

    monkeypatch.setattr(openai, "AsyncOpenAI", _FakeAsyncOpenAI)

    # Verify strict JSON schema normalizer on DraftReviewPayload too
    strict_draft = normalize_json_schema_for_openai_strict(DraftReviewPayload.model_json_schema())
    assert strict_draft["additionalProperties"] is False
    assert set(strict_draft["required"]) == set(strict_draft["properties"].keys())

    prov = OpenAiProvider()
    res = asyncio.run(
        prov.generate(
            model="gpt-5.4",
            api_key="test-oai",
            base_url="https://custom.openai.local/v1",
            messages=[LlmMessage(role="user", content="Analyze")],
            system_instruction="Be thorough",
            schema_model=_ComplexSchema,
            thinking_level="high",
        )
    )
    assert init_args[0]["base_url"] == "https://custom.openai.local/v1"
    assert create_calls[0]["reasoning_effort"] == "high"
    assert "temperature" not in create_calls[0]  # Omitted for reasoning models
    assert create_calls[0]["response_format"]["json_schema"]["strict"] is True
    assert res.usage.prompt_tokens == 1000
    assert res.usage.cached_tokens == 800
    # Split reasoning tokens out of completion_tokens so output + thinking == 400 (no double billing!)
    assert res.usage.output_tokens == 150
    assert res.usage.thinking_tokens == 250

    # Tool-calling turn on non-reasoning gpt-4.1 includes temperature
    res2 = asyncio.run(
        prov.generate(
            model="gpt-4.1",
            api_key="test-oai",
            messages=[LlmMessage(role="user", content="Inspect")],
            tools=[LlmToolDef(name="read_file", description="Read", parameters={"type": "object", "properties": {"path": {"type": "string"}}})],
            temperature=0.1,
        )
    )
    assert create_calls[1]["temperature"] == 0.1
    assert "reasoning_effort" not in create_calls[1]
    assert len(res2.tool_calls) == 1
    assert res2.tool_calls[0].id == "call_abc"
    assert res2.tool_calls[0].arguments == {"path": "app.py"}

    # GPT-6 models are treated as reasoning models (omit temperature, send reasoning_effort)
    res_astra = asyncio.run(
        prov.generate(
            model="gpt-6.3-astra",
            api_key="test-oai",
            messages=[LlmMessage(role="user", content="Deep review")],
            schema_model=_ComplexSchema,
            thinking_level="high",
            temperature=0.0,
        )
    )
    assert res_astra.pricing_known is True
    assert res_astra.raw_cost_micro_usd > 0
    assert create_calls[2]["reasoning_effort"] == "high"
    assert "temperature" not in create_calls[2]

    # gpt-6-luna with Chat Completions tools sets reasoning_effort="none" and omits temperature
    res_luna_tools = asyncio.run(
        prov.generate(
            model="gpt-6-luna",
            api_key="test-oai",
            messages=[LlmMessage(role="user", content="Quick lookup")],
            tools=[LlmToolDef(name="read_file", description="Read", parameters={"type": "object", "properties": {"path": {"type": "string"}}})],
            thinking_level="low",
        )
    )
    assert res_luna_tools.pricing_known is True
    assert create_calls[3]["reasoning_effort"] == "none"
    assert "temperature" not in create_calls[3]


# ---------------------------------------------------------------------------
# 6. LlmClient: Retry 429/5xx, Parallel Tools, Dedup, Budget Cap, Metering
# ---------------------------------------------------------------------------


class _TransientError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


def test_llm_client_retries_429_and_records_usage_on_success_and_failure() -> None:
    _engine, sf = _make_session_factory()
    attempts = 0

    class _FlakyProvider:
        provider_name = "anthropic"

        async def generate(self, **kwargs: Any) -> LlmResult:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise _TransientError(429, "rate limit exceeded")
            if attempts == 2:
                raise _TransientError(503, "service unavailable")
            usage = TokenUsage(prompt_tokens=1000, cached_tokens=200, output_tokens=100)
            micro, known = compute_micro_usd(kwargs["model"], usage)
            return LlmResult(
                text='{"answer":"recovered","score":4}',
                usage=usage,
                provider="anthropic",
                model=kwargs["model"],
                raw_cost_micro_usd=micro,
                pricing_known=known,
                latency_ms=42,
            )

    class _AlwaysFailProvider:
        provider_name = "openai"

        async def generate(self, **kwargs: Any) -> LlmResult:
            raise _TransientError(500, "internal server error")

    settings = Settings(_env_file=None, anthropic_api_key="k1", openai_api_key="k2")
    client = LlmClient(
        settings,
        session_factory=sf,
        providers={"anthropic": _FlakyProvider(), "openai": _AlwaysFailProvider()},  # type: ignore[dict-item]
        max_retries=2,
        retry_base_delay_s=0.001,
        retry_max_delay_s=0.005,
    )

    parsed, res = client.complete_structured_sync(
        "hello",
        _SimpleOutput,
        model="claude-sonnet-4-6",
        usage_ctx=UsageContext(feature_kind="pr_chat", job_ref_id="demo#1"),
    )
    assert attempts == 3
    assert parsed.answer == "recovered"
    assert res.raw_cost_micro_usd > 0

    # Failure after retries exhausted MUST also write a status='failed' row!
    with pytest.raises(_TransientError):
        client.complete_structured_sync(
            "fail me",
            _SimpleOutput,
            model="gpt-5.4",
            usage_ctx=UsageContext(feature_kind="slack_qa", job_ref_id="slack-1"),
        )

    with sf() as db:
        rows = list(db.scalars(select(LlmUsageEvent).order_by(LlmUsageEvent.id.asc())).all())
        assert len(rows) == 2
        assert rows[0].provider == "anthropic"
        assert rows[0].feature_kind == "pr_chat"
        assert rows[0].status == "ok"
        assert rows[0].raw_cost_micro_usd == res.raw_cost_micro_usd
        assert rows[0].pricing_known is True
        assert rows[0].rate_table_version == RATE_TABLE_VERSION

        assert rows[1].provider == "openai"
        assert rows[1].feature_kind == "slack_qa"
        assert rows[1].status == "failed"
        assert rows[1].raw_cost_micro_usd == 0

        # Idempotency key deduplication
        ev1 = record_usage_event(
            sf,
            usage_ctx=UsageContext(feature_kind="reconcile"),
            provider="gemini",
            model="gemini-4-neon",
            usage=TokenUsage(prompt_tokens=100_000, output_tokens=10_000),
            idempotency_key="idem-unique-1",
        )
        ev2 = record_usage_event(
            sf,
            usage_ctx=UsageContext(feature_kind="reconcile"),
            provider="gemini",
            model="gemini-4-neon",
            usage=TokenUsage(prompt_tokens=100_000, output_tokens=10_000),
            idempotency_key="idem-unique-1",
        )
        assert ev1 is not None
        assert ev2 is None

        since = datetime.now(UTC) - timedelta(hours=1)
        total_micro = sum_usage_micro_usd(db, since)
        assert total_micro == res.raw_cost_micro_usd + 450_000
        assert sum_usage_usd(db, since) == round(total_micro / 1_000_000.0, 6)


def test_agent_loop_parallel_tools_dedup_and_warm_cache_synthesis() -> None:
    _engine, sf = _make_session_factory()
    turn_idx = 0
    seen_tool_messages: list[list[LlmMessage]] = []

    class _ScriptedProvider:
        provider_name = "gemini"

        async def generate(self, **kwargs: Any) -> LlmResult:
            nonlocal turn_idx
            turn_idx += 1
            msgs = list(kwargs["messages"])
            seen_tool_messages.append(msgs)
            usage = TokenUsage(prompt_tokens=1000, cached_tokens=500, output_tokens=100)
            micro, known = compute_micro_usd(kwargs["model"], usage)
            if turn_idx == 1:
                # Emit 3 parallel read_file calls!
                return LlmResult(
                    tool_calls=[
                        LlmToolCall(id="t1", name="read_file", arguments={"path": "a.py", "start_line": 1, "end_line": 100}),
                        LlmToolCall(id="t2", name="read_file", arguments={"path": "b.py", "start_line": 1, "end_line": 100}),
                        LlmToolCall(id="t3", name="read_file", arguments={"path": "c.py", "start_line": 1, "end_line": 100}),
                    ],
                    usage=usage,
                    provider="gemini",
                    model=kwargs["model"],
                    raw_cost_micro_usd=micro,
                    pricing_known=known,
                )
            if turn_idx == 2:
                # Re-request exact duplicate of a.py AND sub-range of b.py (lines 10-40 covered by 1-100)!
                return LlmResult(
                    tool_calls=[
                        LlmToolCall(id="t4", name="read_file", arguments={"path": "a.py", "start_line": 1, "end_line": 100}),
                        LlmToolCall(id="t5", name="read_file", arguments={"path": "b.py", "start_line": 10, "end_line": 40}),
                    ],
                    usage=usage,
                    provider="gemini",
                    model=kwargs["model"],
                    raw_cost_micro_usd=micro,
                    pricing_known=known,
                )
            # Final warm-cache synthesis turn (after max_turns=2 budget hit)
            return LlmResult(
                text='{"answer":"synthesized","score":5}',
                usage=usage,
                provider="gemini",
                model=kwargs["model"],
                raw_cost_micro_usd=micro,
                pricing_known=known,
            )

    dispatch_log: list[str] = []

    def _slow_dispatch(name: str, args: dict[str, Any]) -> str:
        time.sleep(0.08)
        dispatch_log.append(f"{name}:{args['path']}")
        return f"contents of {args['path']}"

    settings = Settings(_env_file=None, gemini_api_key="gem-k")
    client = LlmClient(settings, session_factory=sf, providers={"gemini": _ScriptedProvider()})  # type: ignore[dict-item]

    t0 = time.perf_counter()
    res = client.run_agent_loop_sync(
        system_instruction="sys",
        initial_prompt="start",
        tools=[LlmToolDef(name="read_file", description="Read")],
        dispatch_fn=_slow_dispatch,
        schema=_SimpleOutput,
        model="gemini-4-neon",
        max_turns=2,
        parallel_tools=True,
        dedup_all_tools=True,
        synthesize_on_budget=True,
        usage_ctx=UsageContext(feature_kind="pr_review"),
    )
    elapsed = time.perf_counter() - t0

    # 3 tools each sleeping 0.08s executed concurrently via asyncio.gather (< 0.22s vs 0.24s+ serial)
    assert elapsed < 0.22
    assert len(dispatch_log) == 3  # Turn 2 hit max_turns -> warm-cache synthesis without extra dispatch
    assert res.budget_exhausted is True
    assert isinstance(res.parsed, _SimpleOutput)
    assert res.parsed.answer == "synthesized"

    # Also test duplicate suppression directly across 3 turns (max_turns=4)
    turn_idx = 0
    dispatch_log.clear()
    res2 = client.run_agent_loop_sync(
        system_instruction="sys",
        initial_prompt="start",
        tools=[LlmToolDef(name="read_file", description="Read")],
        dispatch_fn=_slow_dispatch,
        schema=_SimpleOutput,
        model="gemini-4-neon",
        max_turns=4,
        parallel_tools=True,
        dedup_all_tools=True,
        usage_ctx=UsageContext(feature_kind="pr_review"),
    )
    # Turn 1 ran 3 reads; turn 2's 2 duplicate/sub-span reads MUST be suppressed -> still only 3 dispatches!
    assert len(dispatch_log) == 3
    assert res2.budget_exhausted is False
    # Verify turn 3 received duplicate-suppression notices
    t3_tool_msgs = [m for m in seen_tool_messages[-1] if m.role == "tool"]
    assert any("duplicate call" in m.content for m in t3_tool_msgs)
    assert any("already read" in m.content for m in t3_tool_msgs)


# ---------------------------------------------------------------------------
# 7. Feature Parity & End-to-End Integration (NeonReviewer, KB, Audits, Chat, Slack, Judge)
# ---------------------------------------------------------------------------


def test_factory_routes_all_providers_and_preserves_agy() -> None:

    s_claude = Settings(
        _env_file=None,
        backend="gemini-api",
        llm_provider="anthropic",
        review_model="claude-sonnet-4-6",
        anthropic_api_key="anth-key",
    )
    assert isinstance(create_reviewer(s_claude), NeonReviewer)

    s_oai = Settings(
        _env_file=None,
        backend="gemini-api",
        llm_provider="openai",
        review_model="gpt-5.4",
        openai_api_key="oai-key",
    )
    assert isinstance(create_reviewer(s_oai, backend="openai"), NeonReviewer)


def test_neon_reviewer_specialist_failure_preserves_spend_and_works_with_claude(
    tmp_path: Path,
) -> None:
    _engine, sf = _make_session_factory()
    base_sha, head_sha = _init_tiny_git_repo(tmp_path / "repo")
    sandbox = WorktreeSandbox(tmp_path / "repo", base_sha=base_sha, head_sha=head_sha)

    spec_calls = 0

    class _FakeClaudeProvider:
        provider_name = "anthropic"

        async def generate(self, **kwargs: Any) -> LlmResult:
            nonlocal spec_calls
            sys_inst = str(kwargs.get("system_instruction") or "")
            usage = TokenUsage(prompt_tokens=2000, cached_tokens=500, output_tokens=150)
            micro, known = compute_micro_usd(kwargs["model"], usage)
            if "Security & Failure-Mode Specialist" in sys_inst:
                spec_calls += 1
                if spec_calls == 1:
                    # Complete turn 1 with a tool call (spending real tokens!)
                    return LlmResult(
                        tool_calls=[LlmToolCall(id="s1", name="read_file", arguments={"path": "app.py"})],
                        usage=usage,
                        provider="anthropic",
                        model=kwargs["model"],
                        raw_cost_micro_usd=micro,
                        pricing_known=known,
                    )
                # Crash on turn 2 — turn 1 spend MUST STILL be metered & preserved!
                raise RuntimeError("specialist crashed on turn 2")

            if "skeptical code-review verifier" in sys_inst:
                return LlmResult(
                    text='{"decisions":[{"index":0,"keep":true,"reason":"confirmed"}],"injection_detected":false}',
                    usage=usage,
                    provider="anthropic",
                    model=kwargs["model"],
                    raw_cost_micro_usd=micro,
                    pricing_known=known,
                )

            # Primary investigator emits 1 verified finding on app.py line 5
            draft_json = json.dumps(
                {
                    "impact_level": "medium",
                    "summary_bullets": ["Added division helper without zero guard."],
                    "findings": [
                        {
                            "path": "app.py",
                            "start_line": 4,
                            "end_line": 5,
                            "severity": "P1",
                            "is_security": False,
                            "title": "Division by zero in div",
                            "body": "div() divides by b without guarding b == 0.",
                            "verification_note": "Read app.py:4-5",
                            "suggested_fix": "Check b == 0 before dividing.",
                        }
                    ],
                }
            )
            return LlmResult(
                text=draft_json,
                usage=usage,
                provider="anthropic",
                model=kwargs["model"],
                raw_cost_micro_usd=micro,
                pricing_known=known,
            )

    settings = Settings(
        _env_file=None,
        backend="gemini-api",
        llm_provider="anthropic",
        review_model="claude-sonnet-4-6",
        fast_model="claude-haiku-4-5",
        anthropic_api_key="anth-secret",
        enable_semgrep=False,
    )
    llm = LlmClient(settings, session_factory=sf, providers={"anthropic": _FakeClaudeProvider()})  # type: ignore[dict-item]
    reviewer = NeonReviewer(settings, llm_client=llm)

    res = reviewer.review(
        sandbox,
        repo_full_name="roe-ai/demo",
        pr_number=99,
        pr_title="Add div helper",
        ablation=AblationConfig(
            name="A1",
            include_prechecks=False,
            include_kb_docs=False,
            run_verifier=True,
            swarm_mode="always",
            run_specialist_pass=True,
        ),
    )
    assert len(res.findings) == 1
    assert res.findings[0].title == "Division by zero in div"
    # Primary (2000) + Specialist turn 1 (2000) + Verifier (2000) = 6000 prompt tokens (ZERO specialist spend leak!)
    assert res.prompt_tokens == 6000
    assert res.cost_usd > 0

    with sf() as db:
        events = list(db.scalars(select(LlmUsageEvent).order_by(LlmUsageEvent.id.asc())).all())
        kinds = [e.feature_kind for e in events]
        assert "pr_review" in kinds
        assert "pr_specialist" in kinds
        assert "pr_verifier" in kinds
        # Specialist has BOTH the completed turn 1 (`ok`, tokens>0) AND the failed turn 2 (`failed`)!
        spec_events = [e for e in events if e.feature_kind == "pr_specialist"]
        assert any(e.status == "ok" and e.prompt_tokens == 2000 for e in spec_events)
        assert any(e.status == "failed" for e in spec_events)


def test_kb_security_and_test_audits_use_bounded_worktree_tool_loops_in_api_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _engine, sf = _make_session_factory()
    wt = tmp_path / "wt"
    _base, head_sha = _init_tiny_git_repo(wt)

    tool_calls_observed: list[tuple[str, str]] = []
    call_counter: dict[str, int] = {}

    class _ToolUsingOpenAi:
        provider_name = "openai"

        async def generate(self, **kwargs: Any) -> LlmResult:
            tools = kwargs.get("tools") or []
            sys_inst = str(kwargs.get("system_instruction") or "")
            prompt_text = " ".join(m.content for m in kwargs["messages"] if m.role == "user")
            usage = TokenUsage(prompt_tokens=800, cached_tokens=200, output_tokens=100)
            micro, known = compute_micro_usd(kwargs["model"], usage)

            if "SynthesizedDoc" in sys_inst:
                key = "kb"
            elif "SecurityTriagePayload" in sys_inst:
                key = "sec"
            elif "TestAuditDraftPayload" in sys_inst:
                key = "test_draft"
            else:
                key = "test_ver"

            call_counter[key] = call_counter.get(key, 0) + 1
            if tools and call_counter[key] == 1:
                tool_calls_observed.append((key, "read_file"))
                return LlmResult(
                    tool_calls=[LlmToolCall(id=f"{key}_1", name="read_file", arguments={"path": "app.py"})],
                    usage=usage,
                    provider="openai",
                    model=kwargs["model"],
                    raw_cost_micro_usd=micro,
                    pricing_known=known,
                )

            if key == "kb":
                payload = {
                    "title": "App Core",
                    "markdown": (
                        "# App Core\n\n## Overview\n\n"
                        "Core greeting and math utilities.\n\n"
                        "## Key files\n\n- `app.py`\n"
                    ),
                }
            elif key == "sec":
                payload = {
                    "executive_summary": "Verified reachability via tool read.",
                    "decisions": [
                        {
                            "fingerprint": "fp-sec-1",
                            "keep": True,
                            "severity": "P1",
                            "risk_level": "medium",
                            "reachability": "reachable",
                            "bundle_key": "core-sec",
                            "summary_note": "Confirmed in app.py",
                            "call_sites": ["app.py:4"],
                            "breaking_change_notes": "",
                            "upgrade_commands": [],
                            "verify_commands": [],
                        }
                    ],
                }
            elif key == "test_draft":
                payload = {
                    "executive_summary": "Verified test hotspots via tool inspection.",
                    "recommendations": [
                        {
                            "target_path": "tests/test_app.py",
                            "category": "mock_theater",
                            "action_type": "rewrite",
                            "severity": "P2",
                            "risk_level": "low",
                            "title": "Rewrite mock-only greet test",
                            "summary": "Assert real return value.",
                            "start_line": 1,
                            "end_line": 5,
                            "est_tests_removed": 0,
                            "est_time_saved_seconds": 1.0,
                            "dead_prod_symbols": [],
                            "kb_doc_refs": [],
                            "revert_safety_note": "No revert dossier match.",
                            "patch_sketch": "assert greet('a') == 'hello a'",
                            "verify_commands": ["pytest -q"],
                        }
                    ],
                }
            else:
                assert "Candidate recommendations" in prompt_text
                payload = {
                    "decisions": [
                        {
                            "index": 0,
                            "keep": True,
                            "adjusted_risk": "unchanged",
                            "adjusted_action": "unchanged",
                            "reason": "Safe rewrite.",
                        }
                    ]
                }

            return LlmResult(
                text=json.dumps(payload),
                usage=usage,
                provider="openai",
                model=kwargs["model"],
                raw_cost_micro_usd=micro,
                pricing_known=known,
            )

    monkeypatch.setattr(
        "roe_bisect.llm.client._default_providers",
        lambda: {"openai": _ToolUsingOpenAi()},
    )

    settings = Settings(
        _env_file=None,
        backend="gemini-api",
        llm_provider="openai",
        review_model="gpt-5.4",
        fast_model="gpt-5-mini",
        openai_api_key="oai-key",
    )

    with metering_session_scope(sf):
        # 1) KB domain synthesis uses worktree tool loop in API mode
        md, _ = kb_pipeline._synthesize_domain_doc(
            settings,
            backend="gemini-api",
            repo_full_name="roe-ai/demo",
            commit_sha=head_sha,
            root=wt,
            domain=kb_pipeline.DomainSpec(
                slug="app-core", title="App Core", summary="Core", category="backend", globs=["*.py"]
            ),
            matched_files=["app.py"],
            existing_markdown=None,
            diff_excerpt=None,
            usage=TokenUsage(),
            rel_path="docs/backend/app-core.md",
            feature_kind="kb_bootstrap",
        )
        assert "# App Core" in md

        # 2) Security triage uses worktree tool loop in API mode
        sec_cand = AuditCandidate(
            audit_kind="security",
            fingerprint="fp-sec-1",
            category="sast",
            action_type="patch",
            severity="P1",
            risk_level="medium",
            source="semgrep",
            title="Potential issue",
            summary="Check app.py",
            path="app.py",
            start_line=4,
            end_line=5,
        )
        sec_bundle = SecurityScanBundle(
            candidates=[sec_cand],
            metrics={},
            verify_commands=["pytest -q"],
            dependencies_scanned=5,
        )
        enriched, sec_summary, _u, _c, _m = triage_security_findings(
            settings,
            repo_full_name="roe-ai/demo",
            commit_sha=head_sha,
            worktree_root=wt,
            bundle=sec_bundle,
            untriaged_fingerprints={"fp-sec-1"},
            dismissed_titles=[],
        )
        assert enriched[0].reachability == "reachable"
        assert "Verified reachability" in sec_summary

        # 3) CI/Test audit uses worktree tool loop for draft + single-shot for verifier
        ci_bundle = CiTestScanBundle(
            hotspots=[
                HotspotMetrics(
                    path="tests/test_app.py",
                    language="python",
                    test_cases=4,
                    loc=40,
                    mock_calls=6,
                    mock_assertions=3,
                    real_assertions=0,
                    zero_assertion_tests=1,
                    private_symbol_refs=[],
                    skipped_tests=0,
                    sleep_calls=0,
                    imported_prod_files=["app.py"],
                    dead_only_prod_files=[],
                    duplicate_blocks=0,
                    last_modified_days=10,
                    commits_90d=2,
                    has_burst_commit=False,
                    safety_commit_signals=[],
                    hotspot_score=80.0,
                )
            ],
            candidates=[],
            metrics={"test_files": 1, "test_cases": 4, "test_to_code_ratio": 1.0},
            verify_commands=["pytest -q"],
        )
        ci_cands, ci_summary, _u2, _c2, _m2 = audit_ci_and_tests(
            settings,
            repo_full_name="roe-ai/demo",
            commit_sha=head_sha,
            worktree_root=wt,
            bundle=ci_bundle,
            dismissed_titles=[],
        )
        assert len(ci_cands) == 1
        assert "Verified test hotspots" in ci_summary

        # 4) Verify previously-leaking features (pr_chat, ci_diagnosis, slack_qa, eval_judge) also meter!
        class _SingleShotOpenAi:
            provider_name = "openai"

            async def generate(self, **kwargs: Any) -> LlmResult:
                schema = kwargs.get("schema_model")
                name = schema.__name__ if schema else ""
                usage = TokenUsage(prompt_tokens=300, output_tokens=50)
                micro, known = compute_micro_usd(kwargs["model"], usage)
                if name == "PrChatReplyPayload":
                    txt = '{"answer":"Grounded answer","cited_files":["app.py"],"injection_detected":false}'
                elif name == "CiDiagnosisPayload":
                    txt = '{"classification":"regression","root_cause_summary":"Broke unit test","failing_files":["app.py"],"failing_tests":["test_div"],"suggested_fix":"Guard zero"}'
                elif name == "SlackAnswerPayload":
                    txt = '{"answer":"PR #12 looks clean."}'
                else:
                    txt = '{"matches":[],"candidate_vs_baseline":"tie","summary":"Parity"}'
                return LlmResult(
                    text=txt,
                    usage=usage,
                    provider="openai",
                    model=kwargs["model"],
                    raw_cost_micro_usd=micro,
                    pricing_known=known,
                )

        monkeypatch.setattr(
            "roe_bisect.llm.client._default_providers",
            lambda: {"openai": _SingleShotOpenAi()},
        )
        chat_reply, _, _, _ = answer_pr_question(
            settings,
            repo_full_name="roe-ai/demo",
            pr_number=12,
            pr_title="Fix div",
            head_sha=head_sha,
            summary_markdown="Summary",
            findings=[],
            ci_failures=[],
            file_patches=[],
            history=[],
            question="Does this handle zero?",
            asker_login="alice",
        )
        assert chat_reply.answer == "Grounded answer"

        ci_diag, _, _, _ = diagnose_ci_failure(
            settings,
            repo_full_name="roe-ai/demo",
            pr_number=12,
            pr_title="Fix div",
            workflow_name="CI",
            head_sha=head_sha,
            changed_files=["app.py"],
            failed_jobs=[{"name": "pytest", "excerpt": "ZeroDivisionError in app.py"}],
            matched_flakes=[],
        )
        assert ci_diag.classification == "regression"

        slack_ans = synthesize_slack_reply(
            settings,
            question="How is #12 looking?",
            kb_passages=[],
            pr_contexts=[{"repo": "roe-ai/demo", "pr_number": 12, "score": 5, "status": "completed", "open_findings": []}],
        )
        assert "PR #12" in slack_ans

        judge = NeonEvalJudge(settings.model_copy(update={"judge_model": "gpt-5.4"}))
        verdict, j_cost = judge.score(
            bucket="bug",
            pr_title="Fix div",
            ground_truth=[],
            candidate_findings=[],
            baseline_findings=[],
        )
        assert verdict.summary == "Parity"
        assert j_cost > 0

    assert ("kb", "read_file") in tool_calls_observed
    assert ("sec", "read_file") in tool_calls_observed
    assert ("test_draft", "read_file") in tool_calls_observed

    with sf() as db:
        kinds = set(db.scalars(select(LlmUsageEvent.feature_kind)).all())
        assert {
            "kb_bootstrap",
            "security_audit",
            "test_audit",
            "pr_chat",
            "ci_diagnosis",
            "slack_qa",
            "eval_judge",
        }.issubset(kinds)


# ---------------------------------------------------------------------------
# 8. Alembic Migration 0023 Verification
# ---------------------------------------------------------------------------


def test_alembic_0023_llm_usage_events_migration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    api_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "migration_test.db"
    sqlite_url = f"sqlite:///{db_file}"
    monkeypatch.setenv("DATABASE_URL", sqlite_url)
    get_settings.cache_clear()
    try:
        cfg = Config(str(api_dir / "alembic.ini"))
        cfg.set_main_option("script_location", str(api_dir / "alembic"))
        cfg.set_main_option("sqlalchemy.url", sqlite_url)

        script = ScriptDirectory.from_config(cfg)
        heads = script.get_heads()
        assert len(heads) == 1
        rev = script.get_revision("0023_llm_usage_events")
        assert rev is not None
        assert rev.down_revision == "0022_api_default_backend"
        lineage = {r.revision for r in script.walk_revisions("base", heads[0])}
        assert "0023_llm_usage_events" in lineage

        # Seed pre-0023 schema (repos table) and stamp 0022, then exercise 0023 upgrade/downgrade/upgrade.
        seed_eng = create_engine(sqlite_url)
        pre_0023_tables = [
            tbl for name, tbl in Base.metadata.tables.items() if name != "llm_usage_events"
        ]
        Base.metadata.create_all(seed_eng, tables=pre_0023_tables)
        seed_eng.dispose()
        command.stamp(cfg, "0022_api_default_backend")

        command.upgrade(cfg, "0023_llm_usage_events")
        eng = create_engine(sqlite_url)
        insp = inspect(eng)
        assert "llm_usage_events" in insp.get_table_names()
        cols = {c["name"] for c in insp.get_columns("llm_usage_events")}
        expected_cols = {
            "id",
            "repo_id",
            "feature_kind",
            "job_ref_id",
            "provider",
            "model",
            "key_source",
            "prompt_tokens",
            "cached_tokens",
            "output_tokens",
            "thinking_tokens",
            "raw_cost_micro_usd",
            "pricing_known",
            "rate_table_version",
            "status",
            "latency_ms",
            "idempotency_key",
            "created_at",
        }
        assert expected_cols.issubset(cols)
        eng.dispose()

        # Verify clean downgrade to 0022 and re-upgrade to 0023
        command.downgrade(cfg, "0022_api_default_backend")
        eng2 = create_engine(sqlite_url)
        assert "llm_usage_events" not in inspect(eng2).get_table_names()
        eng2.dispose()

        command.upgrade(cfg, "0023_llm_usage_events")
        eng3 = create_engine(sqlite_url)
        # Also confirm Repo FK + insert works cleanly after migration (0023 table schema)
        with eng3.begin() as conn:
            conn.execute(
                Repo.__table__.insert().values(full_name="roe-ai/demo", name="demo")
            )
            repo_id = conn.execute(select(Repo.id).where(Repo.full_name == "roe-ai/demo")).scalar_one()
            conn.execute(
                LlmUsageEvent.__table__.insert().values(
                    repo_id=repo_id,
                    feature_kind="pr_review",
                    provider="anthropic",
                    model="claude-sonnet-4-6",
                    prompt_tokens=100,
                    output_tokens=20,
                    raw_cost_micro_usd=600,
                    pricing_known=True,
                )
            )
            ev_count = conn.execute(
                select(LlmUsageEvent.id).where(LlmUsageEvent.repo_id == repo_id)
            ).all()
            assert len(ev_count) == 1
        eng3.dispose()
    finally:
        get_settings.cache_clear()
