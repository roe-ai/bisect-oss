"""Cross-module integration tests for Phase 1 glue (provider overrides, ledger budget caps, metering scope, analytics provider labels)."""
from __future__ import annotations

import time
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.backend_settings import (
    REVIEWER_MODEL_SETTINGS_KEY,
    effective_settings,
    save_model_overrides,
)
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.llm.metering import get_metering_session_factory, record_usage_event
from roe_bisect.llm.types import UsageContext
from roe_bisect.models import (
    AppSetting,
    Base,
    BotReviewRun,
    LlmUsageEvent,
    PullRequest,
    Repo,
    ReviewJob,
)
from roe_bisect.pricing import TokenUsage
from roe_bisect.reviewer.pr_chat import PrChatReplyPayload
from roe_bisect.server import app as app_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import SESSION_COOKIE, clear_org_role_cache, sign_payload
from roe_bisect.worker import check_org_spend_budget, process_review_job

SECRET = "phase1-integration-secret-2026"


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "github_org": "acme",
        "require_auth": True,
        "session_secret": SECRET,
        "github_oauth_client_id": "cid_p1",
        "github_oauth_client_secret": "csec_p1",
        "public_url": "https://bisect.example.com",
        "cors_origins": "https://bisect.example.com",
        "cookie_secure": False,
        "enable_agy": False,
        "backend": "gemini-api",
        "gemini_api_key": "fake-gemini-key",
        "anthropic_api_key": "fake-anthropic-key",
        "openai_api_key": "",
    }
    base.update(overrides)
    return Settings(_env_file=None, **base)


def _make_client(settings: Settings) -> tuple[TestClient, sessionmaker[Session]]:
    clear_org_role_cache()
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = create_app(settings_override=settings)

    def override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    return TestClient(app), factory


def _cookie(login: str, role: str = "admin", org: str = "acme") -> dict[str, str]:
    payload = {
        "login": login,
        "role": role,
        "org": org,
        "exp": int(time.time()) + 3600,
    }
    return {"Cookie": f"{SESSION_COOKIE}={sign_payload(payload, SECRET)}"}


def test_effective_settings_respects_saved_provider_override_and_preserves_across_model_updates() -> None:
    settings = _settings()
    client, factory = _make_client(settings)
    admin_hdr = _cookie("alice", "admin")

    res = client.put(
        "/api/settings/reviewer",
        json={
            "provider": "anthropic",
            "review_model": "claude-sonnet-4-6",
            "fast_model": "claude-haiku-4-5",
        },
        headers=admin_hdr,
    )
    assert res.status_code == 200
    assert res.json()["provider"] == "anthropic"
    assert res.json()["configured_providers"] == {
        "gemini": True,
        "anthropic": True,
        "openai": False,
    }

    health = client.get("/healthz").json()
    assert health["provider"] == "anthropic"
    assert health["review_model"] == "claude-sonnet-4-6"
    assert health["fast_model"] == "claude-haiku-4-5"

    with factory() as db:
        eff = effective_settings(db, settings)
        assert eff.llm_provider == "anthropic"
        assert eff.review_model == "claude-sonnet-4-6"
        assert eff.fast_model == "claude-haiku-4-5"

        # Calling save_model_overrides directly preserves the persisted provider override.
        save_model_overrides(db, fast_model="claude-sonnet-4-6", actor="alice")
        db.commit()
        eff2 = effective_settings(db, settings)
        assert eff2.llm_provider == "anthropic"
        assert eff2.review_model == "claude-sonnet-4-6"
        assert eff2.fast_model == "claude-sonnet-4-6"

        # Tampered DB provider falls back cleanly to deployment default without crashing.
        row = db.get(AppSetting, REVIEWER_MODEL_SETTINGS_KEY)
        assert row is not None
        row.value_json = {**dict(row.value_json), "provider": "invalid-provider"}
        db.commit()
        eff3 = effective_settings(db, settings)
        assert eff3.llm_provider == settings.llm_provider

    reset = client.delete("/api/settings/reviewer", headers=admin_hdr)
    assert reset.status_code == 200
    with factory() as db:
        eff_reset = effective_settings(db, settings)
        assert eff_reset.llm_provider == "gemini"
        assert eff_reset.review_model == settings.review_model
        assert eff_reset.fast_model == settings.fast_model


def test_check_org_spend_budget_covers_llm_usage_events_without_double_counting() -> None:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    now = datetime.now(UTC)

    with factory() as db:
        repo = Repo(full_name="acme/core", name="core", default_branch="main")
        db.add(repo)
        db.flush()

        # $4 in BotReviewRun + matching $4 in llm_usage_events must NOT double-count to $8.
        db.add(
            BotReviewRun(
                source="bisect",
                external_id="review-4usd",
                repo_id=repo.id,
                pr_number=1,
                pr_author_login="alice",
                backend="gemini-api",
                model="claude-sonnet-4-6",
                status="completed",
                cost_usd=4.0,
                started_at=now,
                completed_at=now,
            )
        )
        db.add(
            LlmUsageEvent(
                repo_id=repo.id,
                feature_kind="pr_review",
                provider="anthropic",
                model="claude-sonnet-4-6",
                raw_cost_micro_usd=4_000_000,
                created_at=now,
            )
        )
        db.commit()

        cfg = _settings(daily_budget_usd=6.0, monthly_budget_usd=100.0)
        ok, reason = check_org_spend_budget(db, cfg)
        assert ok is True
        assert reason is None

        # Additional non-PR-review spend ($3 KB bootstrap) pushes ledger total to $7 >= $6 cap.
        db.add(
            LlmUsageEvent(
                repo_id=repo.id,
                feature_kind="kb_bootstrap",
                provider="openai",
                model="gpt-5.4",
                raw_cost_micro_usd=3_000_000,
                created_at=now,
            )
        )
        db.commit()

        ok2, reason2 = check_org_spend_budget(db, cfg)
        assert ok2 is False
        assert reason2 is not None and "Daily budget cap reached" in reason2


def test_worker_and_chat_bind_metering_session_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _settings()
    client, factory = _make_client(settings)

    with factory() as db:
        repo = Repo(full_name="acme/app", name="app", default_branch="main")
        db.add(repo)
        db.flush()
        now = datetime.now(UTC)
        pr = PullRequest(
            github_id=901,
            repo_id=repo.id,
            number=7,
            title="Metering check",
            author_login="alice",
            state="OPEN",
            head_sha="d" * 40,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(pr)
        db.flush()
        run = BotReviewRun(
            source="bisect",
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=7,
            pr_author_login="alice",
            head_sha="d" * 40,
            status="completed",
            summary_markdown="Summary.",
        )
        job = ReviewJob(
            repo_id=repo.id,
            pr_number=7,
            head_sha="d" * 40,
            trigger_type="teach_rule",
            status="running",
        )
        db.add_all([run, job])
        db.commit()
        run_id = run.id
        job_id = job.id

    # 1. Worker process_review_job binds metering_session_scope(session_factory).
    observed_worker_factory: list[Any] = []

    def _fake_teach(sf: Any, _cfg: Settings, _jid: int, **_kw: Any) -> str:
        observed_worker_factory.append(get_metering_session_factory())
        record_usage_event(
            usage_ctx=UsageContext(feature_kind="teach_rule", repo_full_name="acme/app"),
            provider="anthropic",
            model="claude-haiku-4-5",
            usage=TokenUsage(prompt_tokens=100, output_tokens=50),
        )
        return "completed"

    monkeypatch.setattr("roe_bisect.worker._process_teach_rule_job", _fake_teach)
    assert process_review_job(factory, settings, job_id) == "completed"
    assert observed_worker_factory == [factory]

    # 2. PR chat endpoint binds metering_session_scope so chat LLM calls persist to llm_usage_events.
    @contextmanager
    def _empty_gh(*_a: Any, **_k: Any) -> Generator[Any, None, None]:
        class _G:
            def list_pull_request_files(self, *_args: Any) -> list[dict[str, Any]]:
                return []

        yield _G()

    def _fake_chat(*_a: Any, **_k: Any) -> tuple[PrChatReplyPayload, TokenUsage, float, str]:
        assert get_metering_session_factory() is not None
        record_usage_event(
            usage_ctx=UsageContext(feature_kind="pr_chat", repo_full_name="acme/app"),
            provider="openai",
            model="gpt-5-mini",
            usage=TokenUsage(prompt_tokens=200, output_tokens=80),
        )
        return (
            PrChatReplyPayload(answer="Metered answer.", cited_files=[]),
            TokenUsage(prompt_tokens=200, output_tokens=80),
            0.001,
            "gpt-5-mini",
        )

    monkeypatch.setattr(app_mod, "create_github_client", _empty_gh)
    monkeypatch.setattr(app_mod, "answer_pr_question", _fake_chat)

    resp = client.post(
        f"/api/pulls/{run_id}/chat",
        json={"question": "Is metering active?", "history": []},
        headers=_cookie("alice", "member"),
    )
    assert resp.status_code == 200

    with factory() as db:
        events = db.scalars(select(LlmUsageEvent).order_by(LlmUsageEvent.id.asc())).all()
        assert [(e.feature_kind, e.provider, e.model) for e in events] == [
            ("teach_rule", "anthropic", "claude-haiku-4-5"),
            ("pr_chat", "openai", "gpt-5-mini"),
        ]


def test_usage_analytics_by_model_includes_provider_field() -> None:
    settings = _settings()
    client, factory = _make_client(settings)
    now = datetime.now(UTC)

    with factory() as db:
        repo = Repo(full_name="acme/multi", name="multi", default_branch="main")
        db.add(repo)
        db.flush()
        for idx, model_name in enumerate(
            ("gemini-4-neon", "claude-sonnet-4-6", "gpt-5.4", "custom-local-llm"), start=1
        ):
            db.add(
                BotReviewRun(
                    source="bisect",
                    external_id=f"multi-{idx}",
                    repo_id=repo.id,
                    pr_number=idx,
                    pr_author_login="alice",
                    backend="gemini-api",
                    model=model_name,
                    status="completed",
                    cost_usd=0.25,
                    started_at=now,
                    completed_at=now,
                )
            )
        db.commit()

    resp = client.get("/api/analytics/usage", headers=_cookie("alice", "admin"))
    assert resp.status_code == 200
    by_model = {row["model"]: row["provider"] for row in resp.json()["by_model"]}
    assert by_model == {
        "gemini-4-neon": "gemini",
        "claude-sonnet-4-6": "anthropic",
        "gpt-5.4": "openai",
        "custom-local-llm": "other",
    }
