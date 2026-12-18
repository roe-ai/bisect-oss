from __future__ import annotations

from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

RATE_TABLE_VERSION = "2026-12"


@dataclass(frozen=True, slots=True)
class ModelRatesPerMillion:
    """Standard API rates in USD per 1M tokens across supported LLM providers.

    - Gemini 4 / 2.5 models use implicit context caching (discount off input rates,
      zero storage fee). Output and thinking/reasoning tokens share the output rate.
    - Anthropic Claude models use ephemeral prompt caching (0.1x cache read,
      1.25x 5-minute cache write).
    - OpenAI models use automatic prompt caching (`cached_input_usd` discount).
    """

    input_usd: float
    cached_input_usd: float
    output_usd: float
    cache_write_usd: float | None = None


MODEL_RATES: dict[str, ModelRatesPerMillion] = {
    # Google Gemini
    "gemini-4-neon": ModelRatesPerMillion(input_usd=3.00, cached_input_usd=0.15, output_usd=15.00),
    "gemini-4-hydrogen": ModelRatesPerMillion(
        input_usd=1.50, cached_input_usd=0.075, output_usd=7.50
    ),
    "gemini-4-carbon": ModelRatesPerMillion(
        input_usd=4.00, cached_input_usd=0.20, output_usd=20.00
    ),
    "gemini-4-argon": ModelRatesPerMillion(
        input_usd=4.00, cached_input_usd=0.20, output_usd=20.00
    ),
    "gemini-2.5-pro": ModelRatesPerMillion(
        input_usd=1.25, cached_input_usd=0.125, output_usd=10.00
    ),
    "gemini-2.5-flash": ModelRatesPerMillion(
        input_usd=0.30, cached_input_usd=0.03, output_usd=2.50
    ),
    # Anthropic Claude (5.x current + 4.x legacy)
    "claude-fable-5-2": ModelRatesPerMillion(
        input_usd=8.00, cached_input_usd=0.20, output_usd=40.00, cache_write_usd=10.00
    ),
    "claude-mythos-5-2": ModelRatesPerMillion(
        input_usd=8.00, cached_input_usd=0.20, output_usd=40.00, cache_write_usd=10.00
    ),
    "claude-opus-5-5": ModelRatesPerMillion(
        input_usd=4.00, cached_input_usd=0.20, output_usd=20.00, cache_write_usd=5.00
    ),
    "claude-sonnet-5-5": ModelRatesPerMillion(
        input_usd=2.00, cached_input_usd=0.10, output_usd=10.00, cache_write_usd=2.50
    ),
    "claude-haiku-5-5": ModelRatesPerMillion(
        input_usd=0.10, cached_input_usd=0.01, output_usd=0.50, cache_write_usd=0.125
    ),
    "claude-opus-4-6": ModelRatesPerMillion(
        input_usd=5.00, cached_input_usd=0.50, output_usd=25.00, cache_write_usd=6.25
    ),
    "claude-sonnet-4-6": ModelRatesPerMillion(
        input_usd=3.00, cached_input_usd=0.30, output_usd=15.00, cache_write_usd=3.75
    ),
    "claude-sonnet-4-5": ModelRatesPerMillion(
        input_usd=3.00, cached_input_usd=0.30, output_usd=15.00, cache_write_usd=3.75
    ),
    "claude-haiku-4-5": ModelRatesPerMillion(
        input_usd=1.00, cached_input_usd=0.10, output_usd=5.00, cache_write_usd=1.25
    ),
    # OpenAI / ChatGPT (GPT-6 current + GPT-5/o-series/4.1 legacy)
    "gpt-6.3-astra": ModelRatesPerMillion(input_usd=8.00, cached_input_usd=0.40, output_usd=40.00),
    "gpt-6.2-astra": ModelRatesPerMillion(input_usd=8.00, cached_input_usd=0.40, output_usd=40.00),
    "gpt-6.2-sol": ModelRatesPerMillion(input_usd=2.00, cached_input_usd=0.10, output_usd=10.00),
    "gpt-6.1-sol": ModelRatesPerMillion(input_usd=2.00, cached_input_usd=0.10, output_usd=10.00),
    "gpt-6.1-terra": ModelRatesPerMillion(input_usd=1.00, cached_input_usd=0.05, output_usd=5.00),
    "gpt-6-luna": ModelRatesPerMillion(input_usd=0.10, cached_input_usd=0.01, output_usd=0.50),
    "gpt-5.4": ModelRatesPerMillion(input_usd=2.50, cached_input_usd=0.25, output_usd=15.00),
    "gpt-5.2": ModelRatesPerMillion(input_usd=1.75, cached_input_usd=0.175, output_usd=14.00),
    "gpt-5": ModelRatesPerMillion(input_usd=1.25, cached_input_usd=0.125, output_usd=10.00),
    "gpt-5-mini": ModelRatesPerMillion(input_usd=0.25, cached_input_usd=0.025, output_usd=2.00),
    "o3": ModelRatesPerMillion(input_usd=2.00, cached_input_usd=0.50, output_usd=8.00),
    "o4-mini": ModelRatesPerMillion(input_usd=1.10, cached_input_usd=0.275, output_usd=4.40),
    "gpt-4.1": ModelRatesPerMillion(input_usd=2.00, cached_input_usd=0.50, output_usd=8.00),
    "gpt-4.1-mini": ModelRatesPerMillion(input_usd=0.40, cached_input_usd=0.10, output_usd=1.60),
}

DEFAULT_RATES = MODEL_RATES["gemini-4-neon"]

# Longest-prefix-first ordering prevents e.g. `gpt-5-mini` from matching `gpt-5`.
_ORDERED_RATE_PREFIXES: tuple[tuple[str, ModelRatesPerMillion], ...] = tuple(
    sorted(MODEL_RATES.items(), key=lambda kv: len(kv[0]), reverse=True)
)


@dataclass(slots=True)
class TokenUsage:
    """Cumulative token accounting across one or more LLM API calls.

    `prompt_tokens` is always normalized to the *inclusive* total input token count
    (uncached input + `cached_tokens` + `cache_write_tokens`) across all providers
    (Gemini, Anthropic Claude, and OpenAI).
    `output_tokens` excludes separately reported `thinking_tokens`.
    """

    prompt_tokens: int = 0
    cached_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    cache_write_tokens: int = 0

    def add(
        self,
        *,
        prompt_tokens: int = 0,
        cached_tokens: int = 0,
        output_tokens: int = 0,
        thinking_tokens: int = 0,
        cache_write_tokens: int = 0,
    ) -> None:
        self.prompt_tokens += max(0, int(prompt_tokens or 0))
        self.cached_tokens += max(0, int(cached_tokens or 0))
        self.output_tokens += max(0, int(output_tokens or 0))
        self.thinking_tokens += max(0, int(thinking_tokens or 0))
        self.cache_write_tokens += max(0, int(cache_write_tokens or 0))

    def merge(self, other: TokenUsage) -> None:
        self.add(
            prompt_tokens=other.prompt_tokens,
            cached_tokens=other.cached_tokens,
            output_tokens=other.output_tokens,
            thinking_tokens=other.thinking_tokens,
            cache_write_tokens=other.cache_write_tokens,
        )

    @property
    def uncached_prompt_tokens(self) -> int:
        return max(0, self.prompt_tokens - self.cached_tokens - self.cache_write_tokens)

    @property
    def cache_hit_rate(self) -> float:
        if self.prompt_tokens <= 0:
            return 0.0
        return min(1.0, self.cached_tokens / self.prompt_tokens)


def _normalize_model_key(model: str) -> str:
    cleaned = (model or "").strip().lower()
    for prefix in ("models/", "google/", "anthropic/", "openai/"):
        if cleaned.startswith(prefix):
            cleaned = cleaned.removeprefix(prefix)
            break
    return cleaned


def lookup_rates_exact(model: str) -> ModelRatesPerMillion | None:
    """Resolve pricing rates for `model`, returning `None` for unknown/custom models."""
    normalized = _normalize_model_key(model)
    if not normalized:
        return None
    if normalized in MODEL_RATES:
        return MODEL_RATES[normalized]
    for prefix, rates in _ORDERED_RATE_PREFIXES:
        if normalized == prefix or normalized.startswith((f"{prefix}-", f"{prefix}.", f"{prefix}:")):
            return rates
    return None


def lookup_rates(model: str) -> ModelRatesPerMillion:
    """Resolve pricing rates for `model` with legacy fallback to `DEFAULT_RATES`."""
    found = lookup_rates_exact(model)
    return found if found is not None else DEFAULT_RATES


@dataclass(frozen=True, slots=True)
class CostBreakdown:
    """USD cost decomposed by billing category plus prompt-cache savings."""

    uncached_input_usd: float
    cached_input_usd: float
    output_usd: float
    thinking_usd: float
    total_usd: float
    cache_savings_usd: float

    def to_dict(self, digits: int = 6) -> dict[str, float]:
        return {
            "uncached_input_usd": round(self.uncached_input_usd, digits),
            "cached_input_usd": round(self.cached_input_usd, digits),
            "output_usd": round(self.output_usd, digits),
            "thinking_usd": round(self.thinking_usd, digits),
            "total_usd": round(self.total_usd, digits),
            "cache_savings_usd": round(self.cache_savings_usd, digits),
        }


def compute_micro_usd(model: str, usage: TokenUsage) -> tuple[int, bool]:
    """Return `(raw_cost_micro_usd, pricing_known)` using exact integer micro-USD arithmetic.

    1 USD = 1,000,000 micro-USD. Unknown models return `(0, False)` instead of silently
    billing `gemini-4-neon` rates.
    """
    rates = lookup_rates_exact(model)
    if rates is None:
        return 0, False

    uncached = Decimal(usage.uncached_prompt_tokens)
    cached = Decimal(usage.cached_tokens)
    cache_write = Decimal(usage.cache_write_tokens)
    output = Decimal(usage.output_tokens)
    thinking = Decimal(usage.thinking_tokens)

    in_rate = Decimal(str(rates.input_usd))
    cached_rate = Decimal(str(rates.cached_input_usd))
    write_rate = Decimal(
        str(rates.cache_write_usd if rates.cache_write_usd is not None else rates.input_usd)
    )
    out_rate = Decimal(str(rates.output_usd))

    # Since rates are USD per 1,000,000 tokens, tokens * rate_usd_per_1m == micro-USD directly.
    raw_micro = (
        uncached * in_rate
        + cached * cached_rate
        + cache_write * write_rate
        + (output + thinking) * out_rate
    )
    rounded = int(raw_micro.quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    return max(0, rounded), True


def compute_cost_breakdown(model: str, usage: TokenUsage) -> CostBreakdown:
    rates = lookup_rates(model)
    uncached = usage.uncached_prompt_tokens
    effective_cached = min(usage.cached_tokens, usage.prompt_tokens)
    write_rate = rates.cache_write_usd if rates.cache_write_usd is not None else rates.input_usd
    uncached_usd = (
        uncached * rates.input_usd + usage.cache_write_tokens * write_rate
    ) / 1_000_000.0
    cached_usd = (usage.cached_tokens * rates.cached_input_usd) / 1_000_000.0
    output_usd = (usage.output_tokens * rates.output_usd) / 1_000_000.0
    thinking_usd = (usage.thinking_tokens * rates.output_usd) / 1_000_000.0
    savings_usd = (
        effective_cached * max(0.0, rates.input_usd - rates.cached_input_usd)
    ) / 1_000_000.0
    return CostBreakdown(
        uncached_input_usd=uncached_usd,
        cached_input_usd=cached_usd,
        output_usd=output_usd,
        thinking_usd=thinking_usd,
        total_usd=uncached_usd + cached_usd + output_usd + thinking_usd,
        cache_savings_usd=savings_usd,
    )


def estimate_cost_usd(model: str, usage: TokenUsage) -> float:
    return round(compute_cost_breakdown(model, usage).total_usd, 6)


def all_model_rates_dict() -> dict[str, dict[str, float]]:
    return {
        name: {
            "input_usd": r.input_usd,
            "cached_input_usd": r.cached_input_usd,
            "output_usd": r.output_usd,
        }
        for name, r in MODEL_RATES.items()
    }
