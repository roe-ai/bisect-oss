from __future__ import annotations

import pytest

from roe_bisect.reviewer.worktree import SENSITIVE_ENV_KEYS, _sanitized_env


def test_sanitized_env_strips_cf_saas_api_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BISECT_CF_SAAS_API_TOKEN", "cf_saas_synthetic_secret_token_12345")
    monkeypatch.setenv("BISECT_CF_SAAS_ZONE_ID", "zone_synthetic_12345")

    assert "BISECT_CF_SAAS_API_TOKEN" in SENSITIVE_ENV_KEYS

    env = _sanitized_env()
    assert "BISECT_CF_SAAS_API_TOKEN" not in env
