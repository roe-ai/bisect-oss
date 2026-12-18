from roe_bisect.config import Settings, check_trigger_authorized
from roe_bisect.pricing import (
    TokenUsage,
    all_model_rates_dict,
    compute_cost_breakdown,
    estimate_cost_usd,
)


def test_neon_implicit_cache_cost() -> None:
    u = TokenUsage()
    # 1M total prompt (900k cached @ $0.15, 100k uncached @ $3.00), 10k out + 10k thinking @ $15.00
    u.add(prompt_tokens=1_000_000, cached_tokens=900_000, output_tokens=10_000, thinking_tokens=10_000)
    assert u.uncached_prompt_tokens == 100_000
    assert u.cache_hit_rate == 0.9
    assert estimate_cost_usd("gemini-4-neon", u) == 0.735


def test_hydrogen_prefixed_model_lookup() -> None:
    u = TokenUsage(prompt_tokens=200_000, cached_tokens=0, output_tokens=20_000, thinking_tokens=0)
    assert estimate_cost_usd("gemini-4-hydrogen-medium", u) == 0.45


def test_cost_breakdown_and_cache_clamp() -> None:
    u = TokenUsage(prompt_tokens=1_000_000, cached_tokens=900_000, output_tokens=10_000, thinking_tokens=10_000)
    bd = compute_cost_breakdown("gemini-4-neon", u)
    assert round(bd.uncached_input_usd, 6) == 0.3
    assert round(bd.cached_input_usd, 6) == 0.135
    assert round(bd.output_usd, 6) == 0.15
    assert round(bd.thinking_usd, 6) == 0.15
    assert round(bd.total_usd, 6) == estimate_cost_usd("gemini-4-neon", u) == 0.735
    # 900k cached saved ($3.00 - $0.15) / 1M = $2.565
    assert round(bd.cache_savings_usd, 6) == 2.565

    clamped = TokenUsage(prompt_tokens=100_000, cached_tokens=150_000, output_tokens=0, thinking_tokens=0)
    bd_clamped = compute_cost_breakdown("gemini-4-neon", clamped)
    assert bd_clamped.uncached_input_usd == 0.0
    assert round(bd_clamped.cache_savings_usd, 6) == 0.285

    rates = all_model_rates_dict()
    assert "gemini-4-neon" in rates
    assert set(rates["gemini-4-neon"].keys()) == {"input_usd", "cached_input_usd", "output_usd"}


def test_personal_auth_scope_enforces_single_user() -> None:
    s_empty = Settings(BISECT_BACKEND="agy", BISECT_AUTH_SCOPE="personal", BISECT_ALLOWED_TRIGGERS="")
    ok, _ = check_trigger_authorized(triggered_by="example-dev", pr_author=None, settings=s_empty)
    assert not ok

    s_multi = Settings(
        BISECT_BACKEND="agy", BISECT_AUTH_SCOPE="personal", BISECT_ALLOWED_TRIGGERS="alice,bob"
    )
    ok, _ = check_trigger_authorized(triggered_by="alice", pr_author=None, settings=s_multi)
    assert not ok

    s_one = Settings(
        BISECT_BACKEND="agy", BISECT_AUTH_SCOPE="personal", BISECT_ALLOWED_TRIGGERS="@example-dev"
    )
    assert check_trigger_authorized(triggered_by="example-dev", pr_author=None, settings=s_one)[0]
    assert not check_trigger_authorized(triggered_by="teammate", pr_author="teammate", settings=s_one)[0]

    s_org = Settings(BISECT_BACKEND="agy", BISECT_AUTH_SCOPE="org", BISECT_ALLOWED_TRIGGERS="")
    assert check_trigger_authorized(triggered_by="teammate", pr_author=None, settings=s_org)[0]
