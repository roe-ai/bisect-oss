from __future__ import annotations

import base64
import stat
import subprocess
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect import db as db_mod
from roe_bisect import scheduler as scheduler_mod
from roe_bisect.audits.autofix import AutofixWorktreeEditor
from roe_bisect.backend_settings import (
    REVIEWER_MODEL_SETTINGS_KEY,
    effective_settings,
    load_model_overrides,
    resolve_backend,
    save_backend_override,
    save_model_overrides,
    validate_model_name,
)
from roe_bisect.config import (
    Settings,
    default_excluded_authors_for_org,
    default_org_rules_for_repo,
)
from roe_bisect.db import get_db
from roe_bisect.models import (
    AdminAuditLog,
    AppSetting,
    Base,
    BotReviewRun,
    KbSnapshot,
    PullRequest,
    Repo,
)
from roe_bisect.pricing import TokenUsage
from roe_bisect.reviewer.auto_merge import (
    AutoMergeInput,
    dismiss_stale_bisect_approvals,
    evaluate_auto_merge,
    get_bisect_bot_logins,
    is_bisect_auto_approval,
)
from roe_bisect.reviewer.pr_chat import PrChatReplyPayload
from roe_bisect.reviewer.pr_remediation import stage_and_commit_pr_fix
from roe_bisect.reviewer.prechecks import run_prechecks
from roe_bisect.reviewer.worktree import (
    _UNTRUSTED_GIT_CONFIG_ARGS,
    SENSITIVE_ENV_KEYS,
    MirrorManager,
    _git_fetch_args,
    _sanitized_env,
    git_network_env,
)
from roe_bisect.server import app as app_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import SESSION_COOKIE, clear_org_role_cache, sign_payload

SECRET = "p0-hardening-test-secret-2026"


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "github_org": "acme",
        "require_auth": True,
        "session_secret": SECRET,
        "github_oauth_client_id": "cid_123",
        "github_oauth_client_secret": "csec_456",
        "public_url": "https://bisect.example.com",
        "cors_origins": "https://bisect.example.com",
        "cookie_secure": False,
        "gemini_api_key": "fake-gemini-key",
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
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=True)
    app = create_app(settings_override=settings)

    def override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    return TestClient(app), factory


def _cookie(login: str, role: str = "member", org: str = "acme") -> dict[str, str]:
    payload = {
        "login": login,
        "role": role,
        "org": org,
        "exp": int(time.time()) + 3600,
    }
    return {"Cookie": f"{SESSION_COOKIE}={sign_payload(payload, SECRET)}"}


def test_config_api_only_defaults_and_agy_gating(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "BISECT_BACKEND",
        "BISECT_ENABLE_AGY",
        "BISECT_DEPLOYMENT_MODE",
        "BISECT_DB_POOL_SIZE",
        "BISECT_DB_MAX_OVERFLOW",
        "BISECT_EXCLUDED_AUTHORS",
        "GITHUB_ORG",
    ):
        monkeypatch.delenv(key, raising=False)

    s_default = Settings(_env_file=None)
    assert s_default.backend == "gemini-api"
    assert s_default.enable_agy is False
    assert s_default.agy_enabled is False
    assert s_default.deployment_mode == "self_hosted"
    assert s_default.db_pool_size == 5
    assert s_default.db_max_overflow == 5

    # Explicit BISECT_BACKEND=agy still activates agy_enabled automatically.
    s_agy_backend = Settings(_env_file=None, BISECT_BACKEND="agy")
    assert s_agy_backend.backend == "agy"
    assert s_agy_backend.agy_enabled is True

    # Explicit BISECT_ENABLE_AGY=true enables agy while keeping default gemini-api backend.
    s_agy_flag = Settings(_env_file=None, BISECT_ENABLE_AGY=True, BISECT_DEPLOYMENT_MODE="saas")
    assert s_agy_flag.backend == "gemini-api"
    assert s_agy_flag.agy_enabled is True
    assert s_agy_flag.deployment_mode == "saas"


def test_excluded_authors_and_org_rules_gated_by_org() -> None:
    ext = default_excluded_authors_for_org("acme", "release-please[bot], custom-bot[bot]")
    assert "dependabot[bot]" in ext
    assert "release-please[bot]" in ext
    assert "custom-bot[bot]" in ext
    assert "roeai-release-bot[bot]" not in ext
    assert "roeai-terraform-release-bot[bot]" not in ext

    roe = default_excluded_authors_for_org("roe-ai")
    assert "roeai-release-bot[bot]" in roe
    assert "roeai-terraform-release-bot[bot]" in roe

    assert default_org_rules_for_repo("roe-ai/roe-main", github_org="roe-ai")
    assert default_org_rules_for_repo("roe-ai/roe-main", github_org="acme") == []
    assert default_org_rules_for_repo("acme/roe-main", github_org="acme") == []


def test_agy_disabled_gates_endpoints_and_exposes_contract(monkeypatch: pytest.MonkeyPatch) -> None:
    def _must_not_call(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("agy helpers must not be invoked when agy_enabled=False")

    monkeypatch.setattr(app_mod, "get_agy_auth_status", _must_not_call)
    monkeypatch.setattr(app_mod, "get_agy_usage", _must_not_call)
    monkeypatch.setattr(app_mod, "credential_file_status", _must_not_call)

    settings = _settings(enable_agy=False, backend="gemini-api", deployment_mode="saas")
    client, factory = _make_client(settings)
    admin_hdr = _cookie("alice", "admin")

    # /healthz contract
    health = client.get("/healthz")
    assert health.status_code == 200
    h = health.json()
    assert h["status"] == "ok"
    assert h["agy_enabled"] is False
    assert h["deployment_mode"] == "saas"
    assert h["backend"] == "gemini-api"
    assert h["fast_model"] == settings.fast_model
    assert h["review_model"] == settings.review_model

    # /api/auth/me contract (both unauthenticated and authenticated)
    me_unauth = client.get("/api/auth/me").json()
    assert me_unauth["authenticated"] is False
    assert me_unauth["agy_enabled"] is False
    assert me_unauth["deployment_mode"] == "saas"

    me_auth = client.get("/api/auth/me", headers=admin_hdr).json()
    assert me_auth["authenticated"] is True
    assert me_auth["agy_enabled"] is False
    assert me_auth["deployment_mode"] == "saas"

    # GET /api/settings/reviewer returns clean API-only payload without calling agy
    rev = client.get("/api/settings/reviewer", headers=admin_hdr)
    assert rev.status_code == 200
    body = rev.json()
    assert body["agy_enabled"] is False
    assert body["provider"] == "gemini"
    assert body["review_model"] == settings.review_model
    assert body["fast_model"] == settings.fast_model
    # In SaaS mode, host env LLM keys never leak; BYOK org_secrets are required.
    assert body["api_key_configured"] is False
    assert body["daily_budget_usd"] == settings.daily_budget_usd
    assert body["monthly_budget_usd"] == settings.monthly_budget_usd
    assert body["max_cost_usd_per_run"] == settings.max_cost_usd_per_run
    assert body["agy"] is None
    assert body["credential"] is None

    # PUT /api/settings/reviewer rejects backend="agy" with HTTP 400 when disabled
    bad_switch = client.put(
        "/api/settings/reviewer", json={"backend": "agy"}, headers=admin_hdr
    )
    assert bad_switch.status_code == 400

    # All 5 /api/settings/reviewer/agy/* routes return 404 when disabled
    assert (
        client.put(
            "/api/settings/reviewer/agy/credential",
            json={"credential": '{"token":"x"}'},
            headers=admin_hdr,
        ).status_code
        == 404
    )
    assert client.get("/api/settings/reviewer/agy/login", headers=admin_hdr).status_code == 404
    assert client.post("/api/settings/reviewer/agy/login/start", headers=admin_hdr).status_code == 404
    assert (
        client.post(
            "/api/settings/reviewer/agy/login/complete", json={"code": "abc"}, headers=admin_hdr
        ).status_code
        == 404
    )
    assert (
        client.post("/api/settings/reviewer/agy/login/cancel", headers=admin_hdr).status_code
        == 404
    )

    # Even if a stale DB override had backend="agy", resolve_backend stays on gemini-api.
    with factory() as session:
        save_backend_override(session, "agy", "legacy-admin")
        session.commit()
        assert resolve_backend(session, settings) == "gemini-api"

    # ?include_agy_quota=true must not invoke agy or invalidate analytics_cache when agy_enabled=False.
    epoch_before = client.app.state.analytics_cache.epoch  # type: ignore[attr-defined]
    usage_resp = client.get("/api/analytics/usage?include_agy_quota=true", headers=admin_hdr)
    assert usage_resp.status_code == 200
    assert client.app.state.analytics_cache.epoch == epoch_before  # type: ignore[attr-defined]
    assert usage_resp.headers.get("cache-control") != "no-store"


def test_reviewer_model_overrides_persist_validate_and_apply() -> None:
    settings = _settings(enable_agy=False, backend="gemini-api")
    client, factory = _make_client(settings)
    admin_hdr = _cookie("alice", "admin")
    member_hdr = _cookie("bob", "member")

    # Member cannot mutate models
    assert (
        client.put(
            "/api/settings/reviewer",
            json={"review_model": "gemini-2.5-pro"},
            headers=member_hdr,
        ).status_code
        == 403
    )

    # Validation rejects empty / invalid chars / oversized strings / leading flags / traversal
    for bad_model in (
        "",
        "   ",
        "gemini 2.5 pro",
        "model;rm -rf",
        "a" * 65,
        "--sandbox=false",
        "-flag",
        "foo/../bar",
        "foo//bar",
    ):
        res = client.put(
            "/api/settings/reviewer",
            json={"review_model": bad_model},
            headers=admin_hdr,
        )
        assert res.status_code == 422, f"Expected 422 for {bad_model!r}, got {res.status_code}"

    # Empty patch rejected with 400
    assert client.put("/api/settings/reviewer", json={}, headers=admin_hdr).status_code == 400

    # Admin updates review_model and fast_model (first save when AppSetting row does not yet exist)
    updated = client.put(
        "/api/settings/reviewer",
        json={"review_model": "models/gemini-2.5-pro:v1", "fast_model": "gemini-2.5-flash_01"},
        headers=admin_hdr,
    )
    assert updated.status_code == 200
    data = updated.json()
    assert data["review_model"] == "models/gemini-2.5-pro:v1"
    assert data["fast_model"] == "gemini-2.5-flash_01"

    # Audit log on first save must record the updated models (not stale defaults under autoflush=False).
    with factory() as session:
        first_logs = session.scalars(
            select(AdminAuditLog)
            .where(AdminAuditLog.action == "reviewer.models_updated")
            .order_by(AdminAuditLog.id.asc())
        ).all()
        assert len(first_logs) == 1
        assert first_logs[0].before_json == {
            "review_model": settings.review_model,
            "fast_model": settings.fast_model,
        }
        assert first_logs[0].after_json == {
            "review_model": "models/gemini-2.5-pro:v1",
            "fast_model": "gemini-2.5-flash_01",
        }

    # Partial update preserves review_model
    partial = client.put(
        "/api/settings/reviewer",
        json={"fast_model": "gemini-4-hydrogen"},
        headers=admin_hdr,
    )
    assert partial.status_code == 200
    assert partial.json()["review_model"] == "models/gemini-2.5-pro:v1"
    assert partial.json()["fast_model"] == "gemini-4-hydrogen"

    # Reflected in /healthz, app_settings table, and effective_settings()
    h = client.get("/healthz").json()
    assert h["review_model"] == "models/gemini-2.5-pro:v1"
    assert h["fast_model"] == "gemini-4-hydrogen"

    with factory() as session:
        row = session.get(AppSetting, REVIEWER_MODEL_SETTINGS_KEY)
        assert row is not None
        assert row.value_json["review_model"] == "models/gemini-2.5-pro:v1"
        eff = effective_settings(session, settings)
        assert eff.review_model == "models/gemini-2.5-pro:v1"
        assert eff.fast_model == "gemini-4-hydrogen"

    # DELETE resets overrides back to deployment defaults
    reset = client.delete("/api/settings/reviewer", headers=admin_hdr)
    assert reset.status_code == 200
    assert reset.json()["review_model"] == settings.review_model
    assert reset.json()["fast_model"] == settings.fast_model

    with factory() as session:
        reset_logs = session.scalars(
            select(AdminAuditLog).where(AdminAuditLog.action == "reviewer.models_reset")
        ).all()
        assert len(reset_logs) == 1
        assert reset_logs[0].before_json == {
            "review_model": "models/gemini-2.5-pro:v1",
            "fast_model": "gemini-4-hydrogen",
        }
        assert reset_logs[0].after_json == {
            "review_model": settings.review_model,
            "fast_model": settings.fast_model,
        }


def test_model_name_validation_bounds_and_security() -> None:
    settings = _settings(enable_agy=False, backend="gemini-api")
    client, factory = _make_client(settings)
    admin_hdr = _cookie("alice", "admin")

    model_64 = "m" + "a" * 63
    model_65 = "m" + "a" * 64
    assert len(model_64) == 64
    assert len(model_65) == 65

    # validate_model_name: 64-char model passes; 65-char, leading '-', and '..' / '//' fail
    assert validate_model_name(model_64) == model_64
    assert validate_model_name(f"  {model_64}  ") == model_64

    rejected_models = (
        model_65,
        "--sandbox=false",
        "-gemini-2.5-pro",
        "foo/../bar",
        "foo//bar",
        "../bar",
        "/abs/model",
    )
    for bad in rejected_models:
        with pytest.raises(ValueError):
            validate_model_name(bad)

    # PUT /api/settings/reviewer: 64-char model passes for both review_model and fast_model
    ok_resp = client.put(
        "/api/settings/reviewer",
        json={"review_model": model_64, "fast_model": model_64},
        headers=admin_hdr,
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["review_model"] == model_64
    assert ok_resp.json()["fast_model"] == model_64

    with factory() as session:
        loaded = load_model_overrides(session)
        assert loaded is not None
        assert loaded["review_model"] == model_64
        assert loaded["fast_model"] == model_64

    # PUT /api/settings/reviewer: rejected models fail with HTTP 422 on both fields
    for field in ("review_model", "fast_model"):
        for bad in rejected_models:
            resp = client.put(
                "/api/settings/reviewer",
                json={field: bad},
                headers=admin_hdr,
            )
            assert resp.status_code == 422, f"Expected 422 for {field}={bad!r}, got {resp.status_code}"

    # load_model_overrides: rejects tampered/legacy DB values for length, leading '-', '..', '//'
    for bad in (model_65, "--sandbox=false", "-flag", "foo/../bar", "foo//bar"):
        with factory() as session:
            row = session.get(AppSetting, REVIEWER_MODEL_SETTINGS_KEY)
            assert row is not None
            row.value_json = {"review_model": bad, "fast_model": bad}
            session.commit()
            assert load_model_overrides(session) is None, f"Expected None for {bad!r}"
            eff = effective_settings(session, settings)
            assert eff.review_model == settings.review_model
            assert eff.fast_model == settings.fast_model

    # Partial DB tampering drops only the invalid field and keeps the valid one
    with factory() as session:
        row = session.get(AppSetting, REVIEWER_MODEL_SETTINGS_KEY)
        assert row is not None
        row.value_json = {"review_model": "foo/../bar", "fast_model": model_64}
        session.commit()
        loaded = load_model_overrides(session)
        assert loaded is not None
        assert loaded["review_model"] is None
        assert loaded["fast_model"] == model_64
        eff = effective_settings(session, settings)
        assert eff.review_model == settings.review_model
        assert eff.fast_model == model_64


def test_db_engine_thread_safe_singleton_and_pool_config(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    barrier = threading.Barrier(6)

    class _FakeEngine:
        pass

    fake_engine = _FakeEngine()

    def _fake_create_engine(url: str, **kwargs: Any) -> Any:
        time.sleep(0.02)
        calls.append((url, kwargs))
        return fake_engine

    monkeypatch.setattr(db_mod, "_engine", None)
    monkeypatch.setattr(db_mod, "_session_factory", None)
    monkeypatch.setattr(db_mod, "create_engine", _fake_create_engine)
    monkeypatch.setattr(
        db_mod,
        "get_settings",
        lambda: Settings(
            _env_file=None,
            database_url="postgresql+psycopg://u:p@localhost:5432/bisect",
            db_pool_size=3,
            db_max_overflow=4,
        ),
    )

    results: list[Any] = []
    factories: list[Any] = []
    errors: list[Exception] = []

    def _worker() -> None:
        try:
            barrier.wait()
            results.append(db_mod.get_engine())
            factories.append(db_mod.get_session_factory())
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert not errors
    assert len(calls) == 1
    assert calls[0][1]["pool_pre_ping"] is True
    assert calls[0][1]["pool_size"] == 3
    assert calls[0][1]["max_overflow"] == 4
    assert all(e is fake_engine for e in results)
    assert len({id(f) for f in factories}) == 1


def test_worktree_sensitive_env_keys_and_git_askpass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    required_keys = {
        "GITHUB_APP_PRIVATE_KEY_PATH",
        "GITHUB_APP_PRIVATE_KEY",
        "BISECT_ENCRYPTION_KEYS",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
    }
    assert required_keys.issubset(SENSITIVE_ENV_KEYS)

    for key in required_keys:
        monkeypatch.setenv(key, f"secret-{key}")

    env = _sanitized_env()
    for key in required_keys:
        assert key not in env
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"

    token = "ghs_secret_token_987654321"
    encoded = base64.b64encode(f"x-access-token:{token}".encode()).decode("ascii")
    args = _git_fetch_args(token)
    joined = " ".join(args)
    assert token not in joined
    assert encoded not in joined
    assert "extraheader" not in joined
    assert "core.hooksPath=/dev/null" in args
    assert "core.symlinks=false" in args
    assert "submodule.recurse=false" in args

    askpass_path: Path | None = None
    with git_network_env(token) as net_env:
        assert "GIT_ASKPASS" in net_env
        assert net_env["GIT_TERMINAL_PROMPT"] == "0"
        assert net_env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert net_env["GIT_CONFIG_GLOBAL"] == "/dev/null"
        askpass_path = Path(net_env["GIT_ASKPASS"])
        assert askpass_path.is_file()
        assert stat.S_IMODE(askpass_path.stat().st_mode) == 0o700
        assert stat.S_IMODE(askpass_path.parent.stat().st_mode) == 0o700

        # Valid GitHub username prompts
        for prompt in (
            "Username for 'https://github.com': ",
            "Username for 'https://github.com/acme/demo.git': ",
        ):
            user_out = subprocess.run(
                [str(askpass_path), prompt],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            assert user_out == "x-access-token", f"Expected username for {prompt!r}"

        # Valid GitHub password prompts
        for prompt in (
            "Password for 'https://x-access-token@github.com': ",
            "Password for 'https://x-access-token@github.com/acme/demo.git': ",
            "Password for 'https://github.com': ",
            "Password for 'https://github.com/acme/demo.git': ",
        ):
            pass_out = subprocess.run(
                [str(askpass_path), prompt],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            assert pass_out == token, f"Expected token for {prompt!r}"

        # Lookalike / spoofed domains must NEVER receive credentials
        for bad_prompt in (
            "Username for 'https://github.com.evil.com': ",
            "Username for 'https://evil.com/https://github.com': ",
            "Password for 'https://x-access-token@github.com.evil.com': ",
            "Password for 'https://x-access-token@github.com.evil.com/acme/demo.git': ",
            "Password for 'https://github.com.evil.com': ",
            "Password for 'https://evil.com/https://github.com': ",
            "Password for 'https://evil.com/https://x-access-token@github.com': ",
            "Password for 'https://github.com@evil.com': ",
            "Password for 'https://evil.example.com': ",
        ):
            leaked = subprocess.run(
                [str(askpass_path), bad_prompt],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            assert leaked == "", f"Credential leaked for spoofed prompt {bad_prompt!r}: {leaked!r}"

    assert askpass_path is not None
    assert not askpass_path.exists()
    assert not askpass_path.parent.exists()

    # Verify MirrorManager.ensure_commits passes GIT_ASKPASS via env, never token in argv.
    captured: list[tuple[list[str], dict[str, str], bool]] = []

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        run_env = kwargs.get("env") or {}
        askpass_val = run_env.get("GIT_ASKPASS")
        captured.append((list(cmd), dict(run_env), bool(askpass_val and Path(askpass_val).is_file())))
        if "clone" in cmd:
            Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "cat-file" in cmd:
            return subprocess.CompletedProcess(cmd, 1, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    mgr = MirrorManager(tmp_path / "mirrors", tmp_path / "worktrees", github_token=token)
    mgr.ensure_commits("acme/demo", ["a" * 40])
    clone_and_fetch = [c for c in captured if "clone" in c[0] or "fetch" in c[0]]
    assert len(clone_and_fetch) == 2
    for cmd, run_env, existed_during_call in clone_and_fetch:
        assert token not in " ".join(cmd)
        assert encoded not in " ".join(cmd)
        assert existed_during_call is True
        assert not Path(run_env["GIT_ASKPASS"]).exists()
    config_calls = [
        c[0] for c in captured if "config" in c[0] and "core.symlinks" in c[0] and "false" in c[0]
    ]
    assert len(config_calls) == 1


def test_tracked_symlinks_not_dirty_or_corrupted_across_worktrees_and_learnings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tracked symlinks (120000) must not show as dirty (`T`) or become mode 100644 on commit."""
    seed = tmp_path / "seed"
    seed.mkdir()
    git_env = _sanitized_env()

    def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=git_env,
            capture_output=True,
            text=True,
            check=True,
        )

    _git(seed, "init", "-q", "-b", "main")
    _git(seed, "config", "user.name", "Tester")
    _git(seed, "config", "user.email", "tester@example.com")
    (seed / "target.txt").write_text("hello\n", encoding="utf-8")
    (seed / "link.txt").symlink_to("target.txt")
    (seed / "demo" / "learnings").mkdir(parents=True)
    (seed / "demo" / "learnings" / "conventions.md").write_text("# Initial\n", encoding="utf-8")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-q", "-m", "init with tracked symlink")
    head_sha = _git(seed, "rev-parse", "HEAD").stdout.strip()

    bare_origin = tmp_path / "origin.git"
    subprocess.run(
        ["git", "clone", "--bare", str(seed), str(bare_origin)],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )

    # 1. Local source repo path: must NOT mutate local_source_repo's core.symlinks config,
    #    yet AutofixWorktreeEditor and stage_and_commit_pr_fix must keep link.txt clean & mode 120000.
    local_src = tmp_path / "local_src"
    subprocess.run(
        ["git", "clone", str(bare_origin), str(local_src)],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )
    _git(local_src, "config", "core.symlinks", "true")
    mgr = MirrorManager(tmp_path / "mirrors", tmp_path / "worktrees")

    with mgr.writable_worktree(
        "acme/sym",
        start_ref=head_sha,
        branch_name="bisect/autofix/symlink-test-1",
        local_source_repo=local_src,
    ) as wt:
        assert not (wt / "link.txt").is_symlink()
        assert (wt / "link.txt").read_text(encoding="utf-8") == "target.txt"

        editor = AutofixWorktreeEditor(wt, allow_workflows=False)
        assert editor.git_changed_files() == []
        assert "(no output)" in editor.run_command("git status --porcelain")

        # Editing another file and staging with _UNTRUSTED_GIT_CONFIG_ARGS + stage_and_commit_pr_fix
        # must leave the tracked symlink untouched at mode 120000.
        (wt / "target.txt").write_text("hello updated\n", encoding="utf-8")
        assert editor.git_changed_files() == ["target.txt"]
        ok, changed, err = stage_and_commit_pr_fix(wt, commit_message="fix: update target")
        assert ok is True, err
        assert changed == ["target.txt"]
        ls_tree = _git(wt, *_UNTRUSTED_GIT_CONFIG_ARGS, "ls-tree", "HEAD", "link.txt").stdout.strip()
        assert ls_tree.startswith("120000 "), f"Symlink mode corrupted: {ls_tree!r}"

    # local_source_repo config must remain untouched!
    assert _git(local_src, "config", "--get", "core.symlinks").stdout.strip() == "true"

    # 2. Managed bare mirror path: ensure_commits persists core.symlinks=false on the bare mirror,
    #    so even plain `git status --porcelain` inside a worktree reports clean!
    mirror_dir = mgr._mirror_path("acme/sym")
    subprocess.run(
        ["git", "clone", "--bare", str(bare_origin), str(mirror_dir)],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    )
    with mgr.writable_pr_worktree("acme/sym", start_ref=head_sha, pr_number=12) as wt:
        mirror_cfg = subprocess.run(
            ["git", "--git-dir", str(mirror_dir), "config", "--get", "core.symlinks"],
            env=git_env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        assert mirror_cfg == "false"

        plain_status = _git(wt, "status", "--porcelain").stdout.strip()
        assert plain_status == "", f"Plain git status reported dirty symlink: {plain_status!r}"
        (wt / "target.txt").write_text("pr fix\n", encoding="utf-8")
        _git(wt, *_UNTRUSTED_GIT_CONFIG_ARGS, "add", "-A")
        diff_cached = _git(wt, *_UNTRUSTED_GIT_CONFIG_ARGS, "diff", "--cached", "--raw").stdout
        assert "link.txt" not in diff_cached
        assert "target.txt" in diff_cached

    # 3. _open_learnings_pr: unchanged file on a repo containing a tracked symlink must NOT look dirty,
    #    and a real update must preserve mode 120000 on link.txt.
    real_run = subprocess.run

    def _redirect_kb_clone(cmd: list[str], *args: Any, **kwargs: Any) -> Any:
        rewritten = [str(bare_origin) if tok == "https://github.com/acme/kb.git" else tok for tok in cmd]
        return real_run(rewritten, *args, **kwargs)

    monkeypatch.setattr(scheduler_mod.subprocess, "run", _redirect_kb_clone)

    class _FakeKbGh:
        token = None

        def __init__(self) -> None:
            self.prs: list[dict[str, Any]] = []

        def rest_get(self, _path: str) -> dict[str, Any]:
            return {"default_branch": "main"}

        def create_pull_request(
            self, owner: str, name: str, *, title: str, body: str, head: str, base: str
        ) -> dict[str, Any]:
            pr = {"owner": owner, "name": name, "title": title, "head": head, "base": base, "html_url": "https://example.test/pr/1"}
            self.prs.append(pr)
            return pr

    unchanged_src = tmp_path / "unchanged.md"
    unchanged_src.write_text("# Initial\n", encoding="utf-8")
    fake_gh = _FakeKbGh()
    res_none = scheduler_mod._open_learnings_pr(
        fake_gh,  # type: ignore[arg-type]
        "acme/kb",
        "2026-W50",
        [("demo/learnings/conventions.md", unchanged_src)],
    )
    assert res_none is None
    assert fake_gh.prs == []

    updated_src = tmp_path / "updated.md"
    updated_src.write_text("# Updated learnings\n", encoding="utf-8")
    res_url = scheduler_mod._open_learnings_pr(
        fake_gh,  # type: ignore[arg-type]
        "acme/kb",
        "2026-W50",
        [("demo/learnings/conventions.md", updated_src)],
    )
    assert res_url == "https://example.test/pr/1"
    pushed_link_mode = subprocess.run(
        ["git", "--git-dir", str(bare_origin), "ls-tree", "refs/heads/bisect/learnings-2026-w50", "link.txt"],
        env=git_env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert pushed_link_mode.startswith("120000 "), f"Learnings PR corrupted symlink: {pushed_link_mode!r}"


def test_prechecks_gate_roe_specific_artifacts_to_roe_ai(tmp_path: Path) -> None:
    (tmp_path / "roe-llm").mkdir()
    (tmp_path / "roe-llm" / "pyproject.toml").write_text(
        '[project]\nname = "roe-llm"\nversion = "1.2.10"\n', encoding="utf-8"
    )
    (tmp_path / "roe-common" / "src" / "roe_common").mkdir(parents=True)
    (tmp_path / "roe-common" / "dist").mkdir(parents=True)
    (tmp_path / "roe-common" / "src" / "roe_common" / "_schema_export.py").write_text("# x\n")
    (tmp_path / "roe-common" / "dist" / "roe-common-openapi.yml").write_text("openapi: 3.0.0\n")

    changed = ["roe-llm/pyproject.toml", "roe-common/src/roe_common/_schema_export.py"]
    assert run_prechecks(tmp_path, changed, repo_full_name="acme/platform") == []
    assert run_prechecks(tmp_path, changed, repo_full_name=None) == []

    roe_warnings = run_prechecks(tmp_path, changed, repo_full_name="roe-ai/roe-main")
    assert {w.code for w in roe_warnings} == {
        "roe_common_openapi_unpaired",
        "roe_llm_patch_overflow",
    }


def test_auto_merge_dynamic_bot_logins_from_settings() -> None:
    custom_settings = _settings(bot_handle="acme-code-bot, @bisect")
    logins = get_bisect_bot_logins(custom_settings)
    assert "acme-code-bot[bot]" in logins
    assert "bisect[bot]" in logins
    assert "roe-bisect[bot]" in logins

    inp = AutoMergeInput(
        repo_auto_merge_enabled=True,
        shadow_mode=False,
        run_status="completed",
        verifier_completed=True,
        budget_exhausted=False,
        injection_detected=False,
        reviewed_head_sha="a" * 40,
        live_head_sha="a" * 40,
        confidence_score=5,
        open_finding_count=0,
        unresolved_bot_threads=0,
        pr_state="open",
        is_draft=False,
        is_fork=False,
        author_authorized=True,
        pr_author_login="acme-code-bot[bot]",
        bot_logins=logins,
    )
    decision = evaluate_auto_merge(inp)
    assert decision.eligible is False
    assert "bisect_autofix_requires_human_merge" in decision.reasons

    bot_rev = {"id": 10, "state": "APPROVED", "commit_id": "old", "user": {"login": "acme-code-bot[bot]"}}
    human_rev = {"id": 11, "state": "APPROVED", "commit_id": "old", "user": {"login": "alice"}}
    assert is_bisect_auto_approval(bot_rev, bot_logins=logins) is True
    assert is_bisect_auto_approval(human_rev, bot_logins=logins) is False

    class _FakeGh:
        def __init__(self) -> None:
            self.dismissed: list[int] = []

        def list_pr_reviews(self, *_a: Any) -> list[dict[str, Any]]:
            return [bot_rev, human_rev]

        def dismiss_pull_request_review(self, _o: str, _n: str, _p: int, rev_id: int, **_k: Any) -> None:
            self.dismissed.append(rev_id)

    gh = _FakeGh()
    dismissed = dismiss_stale_bisect_approvals(
        gh, "acme", "demo", 1, "new", reason="stale", bot_logins=logins
    )
    assert dismissed == [10]
    assert gh.dismissed == [10]


def test_pr_chat_uses_request_state_user(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = _settings(enable_agy=False, backend="gemini-api")
    client, factory = _make_client(settings)

    with factory() as db:
        repo = Repo(full_name="acme/app", name="app", default_branch="main")
        db.add(repo)
        db.flush()
        now = datetime.now(UTC)
        pr = PullRequest(
            github_id=777,
            repo_id=repo.id,
            number=42,
            title="Harden auth",
            author_login="alice",
            state="OPEN",
            head_sha="a" * 40,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(pr)
        db.flush()
        run = BotReviewRun(
            source="bisect",
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=42,
            pr_author_login="alice",
            head_sha="a" * 40,
            status="completed",
            summary_markdown="Looks clean.",
        )
        db.add(run)
        db.commit()
        run_id = run.id
        # Verify ORM default for BotReviewRun.backend is now gemini-api.
        assert run.backend == "gemini-api"

    @contextmanager
    def _empty_gh(*_a: Any, **_k: Any) -> Generator[Any, None, None]:
        class _G:
            def list_pull_request_files(self, *_args: Any) -> list[dict[str, Any]]:
                return []

        yield _G()

    seen_asker: dict[str, str] = {}

    def _fake_answer(*_args: Any, **kwargs: Any) -> tuple[PrChatReplyPayload, TokenUsage, float, str]:
        seen_asker["login"] = str(kwargs.get("asker_login") or "")
        return (
            PrChatReplyPayload(answer="Answered.", cited_files=[]),
            TokenUsage(prompt_tokens=10, output_tokens=5),
            0.0001,
            "gemini-4-hydrogen",
        )

    monkeypatch.setattr(app_mod, "create_github_client", _empty_gh)
    monkeypatch.setattr(app_mod, "answer_pr_question", _fake_answer)

    resp = client.post(
        f"/api/pulls/{run_id}/chat",
        json={"question": "Any auth edge cases?", "history": []},
        headers=_cookie("alice", "member"),
    )
    assert resp.status_code == 200
    assert seen_asker["login"] == "alice"


def test_bot_review_run_backend_column_default_is_gemini_api() -> None:
    engine = create_engine("sqlite+pysqlite:///:memory:", poolclass=StaticPool)
    Base.metadata.create_all(engine)
    cols = {c["name"]: c for c in inspect(engine).get_columns("bot_review_runs")}
    assert "backend" in cols
    assert BotReviewRun.__table__.c.backend.default.arg == "gemini-api"


def test_alembic_0022_chains_cleanly_off_0021() -> None:
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    api_dir = Path(__file__).resolve().parents[1]
    cfg = Config(str(api_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(api_dir / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert len(heads) == 1
    rev = script.get_revision("0022_api_default_backend")
    assert rev is not None
    assert rev.down_revision == "0021_finding_reconciliation"
    lineage = {r.revision for r in script.walk_revisions("base", heads[0])}
    assert "0022_api_default_backend" in lineage




def test_kb_analytics_and_repo_settings_reflect_review_model_override() -> None:
    settings = _settings(
        enable_agy=False,
        backend="gemini-api",
        review_model="gemini-4-neon",
        fast_model="gemini-4-hydrogen",
    )
    client, factory = _make_client(settings)
    admin_hdr = _cookie("alice", "admin")

    with factory() as db:
        repo = Repo(full_name="acme/platform", name="platform", default_branch="main", kb_enabled=True)
        db.add(repo)
        db.flush()
        db.add(
            KbSnapshot(
                repo_id=repo.id,
                version_id="v1",
                commit_sha="b" * 40,
                is_current=True,
                manifest_json={"tier": "standard", "domains": ["api"]},
                prompt_tokens=1_000_000,
                cached_tokens=0,
                output_tokens=0,
                thinking_tokens=0,
                cost_usd=3.0,
                created_at=datetime.now(UTC),
            )
        )
        db.commit()

    # Initial requests use default review_model ("gemini-4-neon" -> $3.00 / 1M uncached input).
    usage_before = client.get("/api/analytics/usage", headers=admin_hdr)
    assert usage_before.status_code == 200
    ub = usage_before.json()
    assert ub["kb"]["schedule"]["model"] == "gemini-4-neon"
    assert ub["kb"]["totals"]["uncached_input_cost_usd"] == pytest.approx(3.0)

    cache = client.app.state.analytics_cache  # type: ignore[attr-defined]
    keys_before = list(cache._entries.keys())
    assert len(keys_before) == 1
    assert "gemini-4-neon" in keys_before[0]

    export_before = client.get("/api/analytics/export?dataset=kb&fmt=json", headers=admin_hdr)
    assert export_before.status_code == 200
    assert export_before.json()["items"][0]["model"] == "gemini-4-neon"
    assert export_before.json()["items"][0]["uncached_input_cost_usd"] == pytest.approx(3.0)

    repos_before = client.get("/api/settings/repos", headers=admin_hdr)
    assert repos_before.status_code == 200
    rb = repos_before.json()
    assert rb["kb_spend_summary"]["review_model"] == "gemini-4-neon"
    assert rb["items"][0]["kb_cost_estimate"]["review_model"] == "gemini-4-neon"

    # Override review_model to "gemini-4-hydrogen" ($1.50 / 1M uncached input).
    override = client.put(
        "/api/settings/reviewer",
        json={"review_model": "gemini-4-hydrogen"},
        headers=admin_hdr,
    )
    assert override.status_code == 200
    assert override.json()["review_model"] == "gemini-4-hydrogen"

    # analytics_usage reflects the override immediately and caches under the overridden model.
    usage_after = client.get("/api/analytics/usage", headers=admin_hdr)
    assert usage_after.status_code == 200
    ua = usage_after.json()
    assert ua["kb"]["schedule"]["model"] == "gemini-4-hydrogen"
    assert ua["kb"]["totals"]["uncached_input_cost_usd"] == pytest.approx(1.5)

    keys_after = list(cache._entries.keys())
    assert len(keys_after) == 1
    assert "gemini-4-hydrogen" in keys_after[0]
    epoch_before_db_override = cache.epoch

    # Even without cache invalidation (e.g. an override written by another replica),
    # ckey includes eff_review_model so analytics_usage misses the stale cache entry.
    with factory() as db:
        save_model_overrides(db, review_model="gemini-4-carbon", actor="replica-admin")
        db.commit()

    usage_carbon = client.get("/api/analytics/usage", headers=admin_hdr)
    assert usage_carbon.status_code == 200
    uc = usage_carbon.json()
    assert uc["kb"]["schedule"]["model"] == "gemini-4-carbon"
    assert uc["kb"]["totals"]["uncached_input_cost_usd"] == pytest.approx(4.0)
    assert cache.epoch == epoch_before_db_override
    keys_carbon = list(cache._entries.keys())
    assert len(keys_carbon) == 2
    assert any("gemini-4-hydrogen" in k for k in keys_carbon)
    assert any("gemini-4-carbon" in k for k in keys_carbon)

    export_after = client.get("/api/analytics/export?dataset=kb&fmt=json", headers=admin_hdr)
    assert export_after.status_code == 200
    assert export_after.json()["items"][0]["model"] == "gemini-4-carbon"
    assert export_after.json()["items"][0]["uncached_input_cost_usd"] == pytest.approx(4.0)

    repos_after = client.get("/api/settings/repos", headers=admin_hdr)
    assert repos_after.status_code == 200
    ra = repos_after.json()
    assert ra["kb_spend_summary"]["review_model"] == "gemini-4-carbon"
    assert ra["items"][0]["kb_cost_estimate"]["review_model"] == "gemini-4-carbon"

    # Resetting overrides restores deployment default immediately.
    reset = client.delete("/api/settings/reviewer", headers=admin_hdr)
    assert reset.status_code == 200
    usage_reset = client.get("/api/analytics/usage", headers=admin_hdr)
    assert usage_reset.status_code == 200
    assert usage_reset.json()["kb"]["schedule"]["model"] == "gemini-4-neon"
    assert usage_reset.json()["kb"]["totals"]["uncached_input_cost_usd"] == pytest.approx(3.0)
