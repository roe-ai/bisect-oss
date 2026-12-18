"""Regression tests for Phase 1 skeptical audit P1 and P2 fixes."""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anthropic
import openai
import pytest
from fastapi.testclient import TestClient
from google import genai
from pydantic import BaseModel, ValidationError
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import roe_bisect.llm.client as llm_client_mod
import roe_bisect.llm.http_pool as http_pool_mod
import roe_bisect.reviewer.pr_chat as pr_chat_mod
import roe_bisect.reviewer.pr_remediation as pr_remediation_mod
import roe_bisect.reviewer.workspace as workspace_mod
import roe_bisect.scheduler as scheduler_mod
import roe_bisect.server.app as app_mod
import roe_bisect.slack_bot as slack_bot_mod
import roe_bisect.worker as worker_mod
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.llm.client import LlmClient
from roe_bisect.llm.metering import record_usage_event
from roe_bisect.llm.providers.anthropic_provider import (
    AnthropicProvider,
    clear_anthropic_client_cache,
    get_cached_anthropic_client,
)
from roe_bisect.llm.providers.base import normalize_json_schema_for_openai_strict
from roe_bisect.llm.providers.gemini import (
    GeminiProvider,
    clear_gemini_client_cache,
    get_cached_gemini_client,
)
from roe_bisect.llm.providers.openai_provider import (
    OpenAiProvider,
    clear_openai_client_cache,
    get_cached_openai_client,
)
from roe_bisect.llm.types import LlmMessage, LlmResult, LlmToolCall, LlmToolDef, UsageContext
from roe_bisect.models import Base, KbRefreshJob, LlmUsageEvent, Repo, RepoAuditRun, ReviewJob
from roe_bisect.pricing import TokenUsage
from roe_bisect.reviewer.workspace import (
    AsyncMirrorManager,
    BareMirrorWorkspace,
    FetchSingleflight,
    LocalWorktreeWorkspace,
    _normalize_repo_path,
)
from roe_bisect.reviewer.worktree import SENSITIVE_ENV_KEYS, WorktreeSandbox, _sanitized_env
from roe_bisect.scheduler import process_audit_run_by_id
from roe_bisect.server.app import create_app


def _make_session_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def _settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "database_url": "sqlite://",
        "backend": "gemini-api",
        "llm_provider": "gemini",
        "gemini_api_key": None,
        "anthropic_api_key": "",
        "openai_api_key": "",
        "openai_base_url": "",
        "internal_dispatch_secret": "",
        "require_auth": False,
        "github_oauth_client_id": None,
        "github_oauth_client_secret": None,
        "enable_agy": False,
    }
    defaults.update(overrides)
    return Settings(_env_file=None, **defaults)


def _make_client(settings: Settings) -> tuple[TestClient, sessionmaker[Session]]:
    factory = _make_session_factory()
    app = create_app(settings)

    def _override_db():
        with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), factory


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_two_commit_repo(tmp_path: Path) -> tuple[Path, Path, str, str]:
    work = tmp_path / "work"
    work.mkdir()
    _git(work, "init", "-b", "main")
    _git(work, "config", "user.email", "dev@example.com")
    _git(work, "config", "user.name", "Dev")
    (work / "src").mkdir()
    (work / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "initial")
    base_sha = _git(work, "rev-parse", "HEAD")

    (work / "src" / "a.py").write_text("x = 2\n", encoding="utf-8")
    (work / "src" / "a.py 2").write_text("spaced = True\n", encoding="utf-8")
    (work / "src" / "z.py").write_text("z = 99\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "second")
    head_sha = _git(work, "rev-parse", "HEAD")

    bare = tmp_path / "mirror.git"
    _git(tmp_path, "clone", "--bare", str(work), str(bare))
    return work, bare, base_sha, head_sha


class _SmallSchema(BaseModel):
    answer: str
    score: int


# ---------------------------------------------------------------------------
# P1 #1: Git argument injection in BareMirrorWorkspace & LocalWorktreeWorkspace
# ---------------------------------------------------------------------------


def test_workspace_rejects_git_flag_injection_in_shas(tmp_path: Path) -> None:
    work, bare, base_sha, head_sha = _init_two_commit_repo(tmp_path)
    pwned = tmp_path / "pwned_gitlog"
    malicious = f"--output={pwned}"

    with pytest.raises(ValueError, match="Invalid head_sha"):
        BareMirrorWorkspace(bare, base_sha=base_sha, head_sha=malicious)
    with pytest.raises(ValueError, match="Invalid base_sha"):
        BareMirrorWorkspace(bare, base_sha=malicious, head_sha=head_sha)
    with pytest.raises(ValueError, match="Invalid head_sha"):
        BareMirrorWorkspace(bare, base_sha=base_sha, head_sha=f"{head_sha}\n")
    assert not pwned.exists()

    with pytest.raises(ValueError, match="Invalid head_sha"):
        LocalWorktreeWorkspace(WorktreeSandbox(work, base_sha=base_sha, head_sha=malicious))
    with pytest.raises(ValueError, match="Invalid base_sha"):
        LocalWorktreeWorkspace(WorktreeSandbox(work, base_sha=malicious, head_sha=head_sha))

    async def _check_since_sha() -> None:
        bare_ws = BareMirrorWorkspace(bare, base_sha=base_sha, head_sha=head_sha)
        local_ws = LocalWorktreeWorkspace(
            WorktreeSandbox(work, base_sha=base_sha, head_sha=head_sha)
        )
        for ws in (bare_ws, local_ws):
            for bad_since in (malicious, "HEAD", "", f"{base_sha}\n"):
                with pytest.raises(ValueError, match="Invalid since_sha"):
                    await ws.list_changed_files(since_sha=bad_since)
                with pytest.raises(ValueError, match="Invalid since_sha"):
                    await ws.diff_stat(since_sha=bad_since)
                with pytest.raises(ValueError, match="Invalid since_sha"):
                    await ws.diff_code_churn(["src/a.py"], since_sha=bad_since)
                with pytest.raises(ValueError, match="Invalid since_sha"):
                    await ws.get_diff(since_sha=bad_since)
                with pytest.raises(ValueError, match="Invalid since_sha"):
                    await ws.diff_added_lines(since_sha=bad_since)
        await bare_ws.aclose()
        await local_ws.aclose()

    asyncio.run(_check_since_sha())
    assert not pwned.exists()


# ---------------------------------------------------------------------------
# P1 #7: Newline injection in _normalize_repo_path & OID-based _batch_read_blobs
# ---------------------------------------------------------------------------


def test_normalize_repo_path_rejects_newlines_and_batch_read_uses_oids(tmp_path: Path) -> None:
    _work, bare, base_sha, head_sha = _init_two_commit_repo(tmp_path)

    for bad in ("src/a\nb.py", "src/a\rb.py", "src/a.py\n", "\nsrc/a.py", "src/a.py\r\n"):
        with pytest.raises(ValueError, match="Invalid path"):
            _normalize_repo_path(bad)

    async def _run() -> None:
        async with BareMirrorWorkspace(bare, base_sha=base_sha, head_sha=head_sha) as ws:
            seen_batch_stdin: list[bytes] = []
            orig_git_raw = ws._git_raw

            async def _spy_git_raw(*args: str, **kwargs: Any) -> tuple[int, bytes, bytes]:
                if args[:2] == ("cat-file", "--batch") and kwargs.get("stdin_bytes"):
                    seen_batch_stdin.append(kwargs["stdin_bytes"])
                return await orig_git_raw(*args, **kwargs)

            ws._git_raw = _spy_git_raw  # type: ignore[method-assign]
            blobs = await ws._batch_read_blobs(
                ["src/a.py", "src/a.py 2", "src/line1\nline2.py", "src/z.py"]
            )
            assert set(blobs.keys()) == {"src/a.py", "src/a.py 2", "src/z.py"}
            assert blobs["src/a.py"] == b"x = 2\n"
            assert blobs["src/a.py 2"] == b"spaced = True\n"
            assert blobs["src/z.py"] == b"z = 99\n"

            assert len(seen_batch_stdin) == 1
            lines = seen_batch_stdin[0].decode("utf-8").splitlines()
            assert len(lines) == 3
            # Every stdin line sent to git cat-file --batch MUST be a pure hex OID, not "<sha>:<path>"
            for line in lines:
                assert ":" not in line
                assert len(line) in (40, 64)
                int(line, 16)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# P1 #2: POST /internal/jobs/run refuses already-running jobs
# ---------------------------------------------------------------------------


def test_internal_jobs_run_refuses_already_running_jobs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "internal-race-secret"
    client, factory = _make_client(_settings(internal_dispatch_secret=secret))
    with factory() as db:
        repo = Repo(full_name="acme/race", name="race")
        db.add(repo)
        db.flush()
        rjob = ReviewJob(
            repo_id=repo.id,
            pr_number=1,
            head_sha="b" * 40,
            status="running",
        )
        kjob = KbRefreshJob(repo_id=repo.id, mode="incremental", status="running")
        arun = RepoAuditRun(
            repo_id=repo.id, audit_kind="security", status="running"
        )
        db.add_all([rjob, kjob, arun])
        db.commit()
        rjob_id, kjob_id, arun_id = rjob.id, kjob.id, arun.id

    executed: list[tuple[str, int]] = []
    monkeypatch.setattr(
        app_mod, "process_review_job", lambda _sf, _cfg, jid: executed.append(("review", jid)) or "completed"
    )
    monkeypatch.setattr(
        app_mod,
        "process_kb_refresh_job",
        lambda _sf, _cfg, jid: executed.append(("kb_refresh", jid)) or {"status": "completed"},
    )
    monkeypatch.setattr(
        app_mod,
        "process_audit_run_by_id",
        lambda _sf, _cfg, rid: executed.append(("audit", rid)) or {"status": "completed"},
    )

    hdr = {"X-Bisect-Internal-Secret": secret}
    for job_type, jid in (("review", rjob_id), ("kb_refresh", kjob_id), ("audit", arun_id)):
        resp = client.post(
            "/internal/jobs/run",
            json={"job_type": job_type, "job_id": jid},
            headers=hdr,
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "already_claimed"
        assert body["job_type"] == job_type
        assert body["job_id"] == jid

    assert executed == []


# ---------------------------------------------------------------------------
# P1 #3: Heartbeat & reclaim run on dedicated control-plane pool without starvation
# ---------------------------------------------------------------------------


def test_async_worker_heartbeat_and_reclaim_not_starved_when_job_pool_saturated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    factory = _make_session_factory()
    concurrency = 16
    with factory() as db:
        repo = Repo(full_name="acme/pool", name="pool")
        db.add(repo)
        db.flush()
        for idx in range(concurrency):
            db.add(
                ReviewJob(
                    repo_id=repo.id,
                    pr_number=idx + 1,
                    head_sha=f"{idx:040x}",
                    status="queued",
                )
            )
        db.commit()

    all_started = threading.Event()
    release_jobs = threading.Event()
    started_count = 0
    started_lock = threading.Lock()
    job_thread_names: set[str] = set()
    ctrl_thread_names: set[str] = set()
    heartbeat_seen = threading.Event()
    reclaim_seen = threading.Event()
    stop_event = threading.Event()

    def _blocking_job(_sf: Any, _cfg: Settings, _jid: int) -> str:
        nonlocal started_count
        job_thread_names.add(threading.current_thread().name)
        with started_lock:
            started_count += 1
            if started_count == concurrency:
                all_started.set()
        release_jobs.wait(timeout=5.0)
        return "completed"

    orig_hb = worker_mod.refresh_running_job_heartbeats
    orig_reclaim = worker_mod.reclaim_stale_jobs

    def _spy_hb(session: Session, snapshot: dict[int, int]) -> int:
        ctrl_thread_names.add(threading.current_thread().name)
        if all_started.is_set() and len(snapshot) == concurrency:
            heartbeat_seen.set()
            if reclaim_seen.is_set():
                release_jobs.set()
                stop_event.set()
        return orig_hb(session, snapshot)

    def _spy_reclaim(session: Session, **kwargs: Any) -> int:
        ctrl_thread_names.add(threading.current_thread().name)
        if all_started.is_set():
            reclaim_seen.set()
            if heartbeat_seen.is_set():
                release_jobs.set()
                stop_event.set()
        return orig_reclaim(session, **kwargs)

    monkeypatch.setattr(worker_mod, "refresh_running_job_heartbeats", _spy_hb)
    monkeypatch.setattr(worker_mod, "reclaim_stale_jobs", _spy_reclaim)

    settings = _settings(worker_concurrency=concurrency, autofix_enabled=False)

    async def _run() -> None:
        await asyncio.wait_for(
            worker_mod.run_async_worker_loop(
                settings,
                session_factory=factory,
                max_concurrency=concurrency,
                stop_event=stop_event,
                job_processor=_blocking_job,
                reclaim_interval_seconds=0.05,
                heartbeat_interval_seconds=0.05,
                poll_seconds=0.05,
            ),
            timeout=6.0,
        )

    asyncio.run(_run())
    assert all_started.is_set()
    assert heartbeat_seen.is_set()
    assert reclaim_seen.is_set()
    assert all(name.startswith("bisect-job") for name in job_thread_names)
    assert all(name.startswith("bisect-ctrl") for name in ctrl_thread_names)


# ---------------------------------------------------------------------------
# P1 #4: Budget-exhausted fallback keeps tools declared on Anthropic & OpenAI
# ---------------------------------------------------------------------------


def test_budget_exhausted_fallback_keeps_tools_on_anthropic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_calls: list[dict[str, Any]] = []

    class _FakeAnthropicClient:
        def __init__(self, **kwargs: Any) -> None:
            self.messages = SimpleNamespace(create=self._create)

        async def _create(self, **kwargs: Any) -> Any:
            captured_calls.append(dict(kwargs))
            idx = len(captured_calls)
            usage = SimpleNamespace(
                input_tokens=100,
                cache_read_input_tokens=0,
                cache_creation_input_tokens=0,
                output_tokens=20,
            )
            if idx in (1, 2):
                # Turn 1 hits max_turns=1 budget; Turn 2 (synth) stubbornly tries another tool call!
                return SimpleNamespace(
                    content=[
                        SimpleNamespace(
                            type="tool_use",
                            id=f"toolu_{idx}",
                            name="read_file",
                            input={"path": "a.py"},
                        )
                    ],
                    usage=usage,
                    stop_reason="tool_use",
                )
            # Turn 3 (fallback): return __structured_output when schema is set, or plain text when None
            if kwargs.get("tool_choice", {}).get("name") == "__structured_output":
                return SimpleNamespace(
                    content=[
                        SimpleNamespace(
                            type="tool_use",
                            id="toolu_struct",
                            name="__structured_output",
                            input={"answer": "ok-anth", "score": 5},
                        )
                    ],
                    usage=usage,
                    stop_reason="tool_use",
                )
            return SimpleNamespace(
                content=[SimpleNamespace(type="text", text="plain-anth-summary")],
                usage=usage,
                stop_reason="end_turn",
            )

    monkeypatch.setattr(anthropic, "AsyncAnthropic", _FakeAnthropicClient)
    settings = _settings(llm_provider="anthropic", anthropic_api_key="sk-ant-test")
    client = LlmClient(settings, providers={"anthropic": AnthropicProvider()})
    tools = [
        LlmToolDef(
            name="read_file",
            description="Read a file",
            parameters={"type": "object", "properties": {"path": {"type": "string"}}},
        )
    ]

    # Case A: schema_model IS set
    res_schema = client.run_agent_loop_sync(
        "sys",
        "review",
        tools,
        lambda _n, _a: "contents",
        schema=_SmallSchema,
        model="claude-sonnet-4-6",
        max_turns=1,
        synthesize_on_budget=True,
    )
    assert res_schema.parsed == _SmallSchema(answer="ok-anth", score=5)
    assert len(captured_calls) == 3
    fb_call = captured_calls[2]
    fb_tool_names = [t["name"] for t in fb_call["tools"]]
    assert "read_file" in fb_tool_names
    assert "__structured_output" in fb_tool_names
    assert fb_call["tool_choice"] == {"type": "tool", "name": "__structured_output"}
    assert "thinking" not in fb_call

    # Case B: schema_model is None (e.g. autofix)
    captured_calls.clear()
    res_plain = client.run_agent_loop_sync(
        "sys",
        "fix",
        tools,
        lambda _n, _a: "contents",
        schema=None,
        model="claude-sonnet-4-6",
        max_turns=1,
        synthesize_on_budget=True,
    )
    assert res_plain.final_text == "plain-anth-summary"
    assert len(captured_calls) == 3
    fb_plain = captured_calls[2]
    assert [t["name"] for t in fb_plain["tools"]] == ["read_file"]
    assert fb_plain["tool_choice"] == {"type": "none"}


def test_budget_exhausted_fallback_keeps_tools_on_openai_and_sanitizes_when_omitted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_calls: list[dict[str, Any]] = []

    class _FakeOpenAiClient:
        def __init__(self, **kwargs: Any) -> None:
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

        async def _create(self, **kwargs: Any) -> Any:
            captured_calls.append(dict(kwargs))
            idx = len(captured_calls)
            usage = SimpleNamespace(
                prompt_tokens=100,
                completion_tokens=20,
                prompt_tokens_details=None,
                completion_tokens_details=None,
            )
            if idx in (1, 2):
                tc = SimpleNamespace(
                    id=f"call_{idx}",
                    function=SimpleNamespace(name="read_file", arguments='{"path":"a.py"}'),
                )
                return SimpleNamespace(
                    choices=[
                        SimpleNamespace(
                            message=SimpleNamespace(content=None, tool_calls=[tc]),
                            finish_reason="tool_calls",
                        )
                    ],
                    usage=usage,
                )
            content = (
                '{"answer":"ok-oai","score":5}'
                if "response_format" in kwargs
                else "plain-oai-summary"
            )
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content=content, tool_calls=[]),
                        finish_reason="stop",
                    )
                ],
                usage=usage,
            )

    monkeypatch.setattr(openai, "AsyncOpenAI", _FakeOpenAiClient)
    settings = _settings(llm_provider="openai", openai_api_key="sk-oai-test")
    client = LlmClient(settings, providers={"openai": OpenAiProvider()})
    tools = [
        LlmToolDef(
            name="read_file",
            description="Read a file",
            parameters={"type": "object", "properties": {"path": {"type": "string"}}},
        )
    ]

    # Case A: schema_model set -> tools declared + tool_choice="none" + response_format
    res_schema = client.run_agent_loop_sync(
        "sys",
        "review",
        tools,
        lambda _n, _a: "contents",
        schema=_SmallSchema,
        model="gpt-5.4",
        max_turns=1,
        synthesize_on_budget=True,
    )
    assert res_schema.parsed == _SmallSchema(answer="ok-oai", score=5)
    assert len(captured_calls) == 3
    fb_call = captured_calls[2]
    assert [t["function"]["name"] for t in fb_call["tools"]] == ["read_file"]
    assert fb_call["tool_choice"] == "none"
    assert fb_call["response_format"]["type"] == "json_schema"

    # Case B: schema_model None -> tools declared + tool_choice="none"
    captured_calls.clear()
    res_plain = client.run_agent_loop_sync(
        "sys",
        "fix",
        tools,
        lambda _n, _a: "contents",
        schema=None,
        model="gpt-5.4",
        max_turns=1,
        synthesize_on_budget=True,
    )
    assert res_plain.final_text == "plain-oai-summary"
    assert len(captured_calls) == 3
    fb_plain = captured_calls[2]
    assert [t["function"]["name"] for t in fb_plain["tools"]] == ["read_file"]
    assert fb_plain["tool_choice"] == "none"
    assert "response_format" not in fb_plain

    # Case C: direct provider call with tools=None + tool history sanitizes tool messages to text
    captured_calls.clear()
    history_with_tools = [
        LlmMessage(role="user", content="check"),
        LlmMessage(
            role="assistant",
            content="",
            tool_calls=[LlmToolCall(id="c1", name="read_file", arguments={"path": "a.py"})],
        ),
        LlmMessage(role="tool", tool_call_id="c1", tool_name="read_file", content="hello"),
    ]
    provider = OpenAiProvider()

    class _SimpleDirectOpenAi:
        def __init__(self, **kwargs: Any) -> None:
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

        async def _create(self, **kwargs: Any) -> Any:
            captured_calls.append(dict(kwargs))
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content="sanitized-ok", tool_calls=[]),
                        finish_reason="stop",
                    )
                ],
                usage=SimpleNamespace(
                    prompt_tokens=10,
                    completion_tokens=5,
                    prompt_tokens_details=None,
                    completion_tokens_details=None,
                ),
            )

    monkeypatch.setattr(openai, "AsyncOpenAI", _SimpleDirectOpenAi)
    direct = asyncio.run(
        provider.generate(
            model="gpt-5.4",
            api_key="sk-oai-test",
            messages=history_with_tools,
            tools=None,
        )
    )
    assert direct.text == "sanitized-ok"
    sent_msgs = captured_calls[0]["messages"]
    assert all(m["role"] != "tool" for m in sent_msgs)
    assert all("tool_calls" not in m for m in sent_msgs)


def test_gemini_disable_tool_calls_fallback_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_configs: list[Any] = []

    class _FakeGenAiClient:
        def __init__(self, **kwargs: Any) -> None:
            self.aio = SimpleNamespace(models=SimpleNamespace(generate_content=self._gen))

        async def _gen(self, *, model: str, contents: Any, config: Any) -> Any:
            captured_configs.append(config)
            return SimpleNamespace(
                text='{"answer":"gem","score":5}',
                function_calls=[],
                candidates=[],
                usage_metadata=None,
            )

    monkeypatch.setattr(genai, "Client", _FakeGenAiClient)
    provider = GeminiProvider()
    tools = [
        LlmToolDef(
            name="read_file",
            description="Read a file",
            parameters={"type": "object", "properties": {"path": {"type": "string"}}},
        )
    ]

    asyncio.run(
        provider.generate(
            model="gemini-4-neon",
            api_key="g-test",
            messages=[LlmMessage(role="user", content="hi")],
            tools=tools,
            schema_model=_SmallSchema,
            disable_tool_calls=True,
        )
    )
    assert captured_configs[0].response_schema is _SmallSchema
    assert captured_configs[0].tools is None

    asyncio.run(
        provider.generate(
            model="gemini-4-neon",
            api_key="g-test",
            messages=[LlmMessage(role="user", content="hi")],
            tools=tools,
            schema_model=None,
            disable_tool_calls=True,
        )
    )
    assert captured_configs[1].tools is not None
    assert captured_configs[1].tool_config is not None
    assert captured_configs[1].tool_config.function_calling_config.mode.value == "NONE"


# ---------------------------------------------------------------------------
# P1 #5: Single sync tool, sequential tools, on_progress & record_usage_event don't block loop
# ---------------------------------------------------------------------------


def test_single_sync_tool_and_usage_recording_do_not_block_event_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    turn = 0
    order: list[str] = []

    class _TwoTurnProvider:
        provider_name = "gemini"

        async def generate(self, **kwargs: Any) -> LlmResult:
            nonlocal turn
            turn += 1
            if turn == 1:
                return LlmResult(
                    tool_calls=[
                        LlmToolCall(id="t1", name="slow_tool", arguments={"n": 1}),
                    ],
                    usage=TokenUsage(prompt_tokens=10, output_tokens=5),
                    provider="gemini",
                    model=kwargs["model"],
                )
            if turn == 2:
                return LlmResult(
                    tool_calls=[
                        LlmToolCall(id="t2", name="slow_tool", arguments={"n": 2}),
                        LlmToolCall(id="t3", name="slow_tool", arguments={"n": 3}),
                    ],
                    usage=TokenUsage(prompt_tokens=10, output_tokens=5),
                    provider="gemini",
                    model=kwargs["model"],
                )
            return LlmResult(
                text='{"answer":"nonblocking","score":5}',
                usage=TokenUsage(prompt_tokens=10, output_tokens=5),
                provider="gemini",
                model=kwargs["model"],
            )

    def _slow_usage(*args: Any, **kwargs: Any) -> None:
        time.sleep(0.06)

    monkeypatch.setattr(llm_client_mod, "record_usage_event", _slow_usage)

    def _slow_tool(_name: str, args: dict[str, Any]) -> str:
        n = args["n"]
        order.append(f"start-{n}")
        time.sleep(0.12)
        order.append(f"end-{n}")
        return f"done-{n}"

    def _slow_progress(_msg: str) -> None:
        time.sleep(0.05)

    settings = _settings(gemini_api_key="g-key")
    client = LlmClient(settings, providers={"gemini": _TwoTurnProvider()})  # type: ignore[dict-item]
    tools = [
        LlmToolDef(
            name="slow_tool",
            description="Slow sync tool",
            parameters={"type": "object", "properties": {"n": {"type": "integer"}}},
        )
    ]

    async def _run() -> int:
        ticks = 0
        stop = False

        async def _ticker() -> None:
            nonlocal ticks
            while not stop:
                await asyncio.sleep(0.015)
                ticks += 1

        ticker_task = asyncio.create_task(_ticker())
        try:
            res = await client.run_agent_loop(
                "sys",
                "go",
                tools,
                _slow_tool,
                schema=_SmallSchema,
                model="gemini-4-neon",
                parallel_tools=False,
                on_progress=_slow_progress,
            )
            assert res.parsed == _SmallSchema(answer="nonblocking", score=5)
        finally:
            stop = True
            await ticker_task
        return ticks

    ticks = asyncio.run(_run())
    # Total sync work is ~0.69s (3 * 0.12s tools + 3 * 0.06s metering + 3 * 0.05s progress);
    # with an unblocked event loop, a 15ms ticker should fire dozens of times!
    assert ticks >= 15
    # Sequential order preserved when parallel_tools=False
    assert order == ["start-1", "end-1", "start-2", "end-2", "start-3", "end-3"]


# ---------------------------------------------------------------------------
# P1 #6: JSON repair & fast_model fallback without GEMINI_API_KEY
# ---------------------------------------------------------------------------


def test_repair_and_fast_model_fallback_without_gemini_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_models: list[str] = []

    class _AnthropicRepairProvider:
        provider_name = "anthropic"

        async def generate(self, **kwargs: Any) -> LlmResult:
            seen_models.append(kwargs["model"])
            if len(seen_models) in (1, 3):
                return LlmResult(
                    text="not valid json at all",
                    usage=TokenUsage(prompt_tokens=10, output_tokens=5),
                    provider="anthropic",
                    model=kwargs["model"],
                )
            return LlmResult(
                text='{"answer":"repaired","score":5}',
                usage=TokenUsage(prompt_tokens=10, output_tokens=5),
                provider="anthropic",
                model=kwargs["model"],
            )

    settings = _settings(
        llm_provider="anthropic",
        review_model="claude-sonnet-4-6",
        fast_model="gemini-4-hydrogen",
        anthropic_api_key="sk-ant-only",
        gemini_api_key=None,
    )
    client = LlmClient(
        settings,
        providers={"anthropic": _AnthropicRepairProvider()},  # type: ignore[dict-item]
    )

    # 1. complete_structured_sync repair falls back to claude-sonnet-4-6 instead of crashing on gemini
    parsed, _ = client.complete_structured_sync(
        "test",
        _SmallSchema,
        model="claude-sonnet-4-6",
        allow_repair=True,
    )
    assert parsed == _SmallSchema(answer="repaired", score=5)
    assert seen_models == ["claude-sonnet-4-6", "claude-sonnet-4-6"]

    # 2. run_agent_loop_sync repair ignores unkeyed repair_model="gemini-4-hydrogen"
    loop_res = client.run_agent_loop_sync(
        "sys",
        "go",
        [],
        lambda _n, _a: "",
        schema=_SmallSchema,
        model="claude-sonnet-4-6",
        repair_model="gemini-4-hydrogen",
        allow_json_repair=True,
    )
    assert loop_res.parsed == _SmallSchema(answer="repaired", score=5)
    assert seen_models == [
        "claude-sonnet-4-6",
        "claude-sonnet-4-6",
        "claude-sonnet-4-6",
        "claude-sonnet-4-6",
    ]

    # 3. slack_bot, pr_remediation, and pr_chat fall back to review_model when fast_model has no key
    captured_feature_models: list[tuple[str, str]] = []

    def _fake_complete_sync(
        self: LlmClient, prompt: str, schema: type[BaseModel], *, model: str | None = None, **kw: Any
    ) -> tuple[Any, LlmResult]:
        captured_feature_models.append((schema.__name__, str(model)))
        if schema.__name__ == "SlackAnswerPayload":
            obj = schema(answer="slack-ok")
        elif schema.__name__ == "PrChatReplyPayload":
            obj = schema(answer="chat-ok")
        else:
            obj = schema(
                classification="regression",
                root_cause_summary="test failure",
                failing_files=[],
                failing_tests=[],
                suggested_fix="fix it",
            )
        return obj, LlmResult(
            text="{}",
            usage=TokenUsage(prompt_tokens=10, output_tokens=5),
            provider="anthropic",
            model=str(model),
        )

    monkeypatch.setattr(LlmClient, "complete_structured_sync", _fake_complete_sync)

    slack_ans = slack_bot_mod.synthesize_slack_reply(
        settings,
        question="How does auth work?",
        kb_passages=[{"repo": "acme/demo", "path": "docs/auth.md", "excerpt": "JWT auth"}],
        pr_contexts=[],
    )
    assert slack_ans == "slack-ok"

    diag, _u, _c, diag_model = pr_remediation_mod.diagnose_ci_failure(
        settings,
        repo_full_name="acme/demo",
        pr_number=7,
        pr_title="Fix bug",
        workflow_name="CI",
        head_sha="a" * 40,
        changed_files=["src/a.py"],
        failed_jobs=[{"name": "pytest", "excerpt": "FAILED test_foo.py::test_bar"}],
        matched_flakes=[],
    )
    assert diag.classification == "regression"
    assert diag_model == "claude-sonnet-4-6"

    chat_res, _u2, _c2, chat_model = pr_chat_mod.answer_pr_question(
        settings,
        repo_full_name="acme/demo",
        pr_number=7,
        pr_title="Fix bug",
        head_sha="a" * 40,
        summary_markdown="Summary",
        findings=[],
        ci_failures=[],
        file_patches=[],
        history=[],
        question="What changed?",
        asker_login="dev",
    )
    assert chat_res.answer == "chat-ok"
    assert chat_model == "claude-sonnet-4-6"
    assert captured_feature_models == [
        ("SlackAnswerPayload", "claude-sonnet-4-6"),
        ("CiDiagnosisPayload", "claude-sonnet-4-6"),
        ("PrChatReplyPayload", "claude-sonnet-4-6"),
    ]


# ---------------------------------------------------------------------------
# P2 #1: Provider LRU caches key on id(shared_http) so closed clients aren't reused
# ---------------------------------------------------------------------------


def test_provider_client_caches_refresh_after_shared_http_closed() -> None:
    clear_gemini_client_cache()
    clear_anthropic_client_cache()
    clear_openai_client_cache()

    async def _run() -> None:
        g1 = get_cached_gemini_client("k-gem")
        a1 = get_cached_anthropic_client("k-ant")
        o1 = get_cached_openai_client("k-oai")

        # Close all shared httpx pools bound to this loop
        http1 = http_pool_mod.get_shared_httpx_client()
        await http1.aclose()
        http2 = http_pool_mod.get_shared_httpx2_client()
        if not http2.is_closed:
            await http2.aclose()

        g2 = get_cached_gemini_client("k-gem")
        a2 = get_cached_anthropic_client("k-ant")
        o2 = get_cached_openai_client("k-oai")

        assert g2 is not g1
        assert a2 is not a1
        assert o2 is not o1

        # Clean up newly created shared clients
        await http_pool_mod.get_shared_httpx_client().aclose()
        h2_new = http_pool_mod.get_shared_httpx2_client()
        if not h2_new.is_closed:
            await h2_new.aclose()

    asyncio.run(_run())
    clear_gemini_client_cache()
    clear_anthropic_client_cache()
    clear_openai_client_cache()


# ---------------------------------------------------------------------------
# P2 #2: Per-call idempotency_key suffixes prevent multi-turn / repair collisions
# ---------------------------------------------------------------------------


def test_idempotency_key_suffixed_across_turns_synth_fallback_and_repair() -> None:
    sf = _make_session_factory()
    call_idx = 0

    class _ScriptedAllStages:
        provider_name = "gemini"

        async def generate(self, **kwargs: Any) -> LlmResult:
            nonlocal call_idx
            call_idx += 1
            usage = TokenUsage(prompt_tokens=100, output_tokens=20)
            if call_idx == 1:
                return LlmResult(
                    tool_calls=[LlmToolCall(id="c1", name="echo", arguments={"x": "1"})],
                    usage=usage,
                    provider="gemini",
                    model=kwargs["model"],
                )
            if call_idx == 2:
                return LlmResult(
                    tool_calls=[LlmToolCall(id="c2", name="echo", arguments={"x": "2"})],
                    usage=usage,
                    provider="gemini",
                    model=kwargs["model"],
                )
            if call_idx == 3:
                # Synth still tries a tool call -> triggers fallback
                return LlmResult(
                    tool_calls=[LlmToolCall(id="c3", name="echo", arguments={"x": "3"})],
                    usage=usage,
                    provider="gemini",
                    model=kwargs["model"],
                )
            if call_idx == 4:
                # Fallback returns malformed JSON -> triggers repair
                return LlmResult(
                    text="broken json",
                    usage=usage,
                    provider="gemini",
                    model=kwargs["model"],
                )
            return LlmResult(
                text='{"answer":"fixed","score":5}',
                usage=usage,
                provider="gemini",
                model=kwargs["model"],
            )

    settings = _settings(gemini_api_key="g-key")
    client = LlmClient(
        settings,
        session_factory=sf,
        providers={"gemini": _ScriptedAllStages()},  # type: ignore[dict-item]
    )
    tools = [
        LlmToolDef(
            name="echo",
            description="Echo",
            parameters={"type": "object", "properties": {"x": {"type": "string"}}},
        )
    ]
    res = client.run_agent_loop_sync(
        "sys",
        "go",
        tools,
        lambda _n, a: json.dumps(a),
        schema=_SmallSchema,
        model="gemini-4-neon",
        max_turns=2,
        synthesize_on_budget=True,
        allow_json_repair=True,
        usage_ctx=UsageContext(feature_kind="pr_review", idempotency_key="job-42"),
    )
    assert res.parsed == _SmallSchema(answer="fixed", score=5)

    # Also test complete_structured_sync + repair key suffixing
    cs_calls = 0

    class _CsRepairProvider:
        provider_name = "gemini"

        async def generate(self, **kwargs: Any) -> LlmResult:
            nonlocal cs_calls
            cs_calls += 1
            return LlmResult(
                text="bad" if cs_calls == 1 else '{"answer":"cs-ok","score":4}',
                usage=TokenUsage(prompt_tokens=50, output_tokens=10),
                provider="gemini",
                model=kwargs["model"],
            )

    cs_client = LlmClient(
        settings,
        session_factory=sf,
        providers={"gemini": _CsRepairProvider()},  # type: ignore[dict-item]
    )
    parsed, _ = cs_client.complete_structured_sync(
        "prompt",
        _SmallSchema,
        model="gemini-4-neon",
        allow_repair=True,
        usage_ctx=UsageContext(feature_kind="pr_verifier", idempotency_key="cs-7"),
    )
    assert parsed == _SmallSchema(answer="cs-ok", score=4)

    with sf() as db:
        keys = list(
            db.scalars(select(LlmUsageEvent.idempotency_key).order_by(LlmUsageEvent.id.asc())).all()
        )
    assert keys == [
        "job-42:turn1",
        "job-42:turn2",
        "job-42:synth",
        "job-42:fallback",
        "job-42:repair",
        "cs-7",
        "cs-7:repair",
    ]


# ---------------------------------------------------------------------------
# P2 #3: normalize_json_schema_for_openai_strict handles dict[str, T] & strips default: null
# ---------------------------------------------------------------------------


def test_openai_strict_schema_closes_typed_dicts_and_strips_null_defaults() -> None:
    class _SchemaWithDictAndNullDefaults(BaseModel):
        labels: dict[str, str]
        counts: dict[str, int] | None = None
        note: str | None = None

    strict = normalize_json_schema_for_openai_strict(
        _SchemaWithDictAndNullDefaults.model_json_schema()
    )

    def _walk(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                _walk(item)
            return
        if not isinstance(node, dict):
            return
        assert not ("default" in node and node["default"] is None)
        if node.get("type") == "object" or "properties" in node:
            assert node.get("additionalProperties") is False
            assert isinstance(node.get("properties"), dict)
            assert node.get("required") == list(node["properties"].keys())
        for val in node.values():
            _walk(val)

    _walk(strict)
    assert strict["properties"]["labels"] == {
        "title": "Labels",
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": False,
    }


# ---------------------------------------------------------------------------
# P2 #4: OPENAI_BASE_URL scheme & host validation
# ---------------------------------------------------------------------------


def test_openai_base_url_validation() -> None:
    assert _settings(openai_base_url="").openai_base_url == ""
    assert _settings(openai_base_url="   ").openai_base_url == ""
    assert (
        _settings(openai_base_url="https://api.openai.com/v1").openai_base_url
        == "https://api.openai.com/v1"
    )
    assert (
        _settings(openai_base_url="http://localhost:8080/v1").openai_base_url
        == "http://localhost:8080/v1"
    )

    for bad in (
        "file:///etc/passwd",
        "ftp://example.com/v1",
        "https://",
        "https://:8080/v1",
        "not-a-url",
    ):
        with pytest.raises(ValidationError):
            _settings(openai_base_url=bad)


# ---------------------------------------------------------------------------
# P2 #5: fallback_to_api_available reflects multi-provider API failover readiness
# ---------------------------------------------------------------------------


def test_fallback_to_api_available_checks_any_configured_provider_key() -> None:
    # No API keys configured at all -> failover unavailable
    s_no_keys = _settings(
        backend="agy",
        enable_agy=True,
        agy_fallback_to_api=True,
        llm_provider="anthropic",
        review_model="claude-sonnet-4-6",
        gemini_api_key=None,
        anthropic_api_key="",
        openai_api_key="",
    )
    c0, _ = _make_client(s_no_keys)
    r0 = c0.get("/api/settings/reviewer")
    assert r0.status_code == 200
    assert r0.json()["fallback_to_api_available"] is False

    # Any configured provider key (Gemini, Anthropic, or OpenAI) enables multi-provider failover
    s_gemini_only = _settings(
        backend="agy",
        enable_agy=True,
        agy_fallback_to_api=True,
        llm_provider="anthropic",
        review_model="claude-sonnet-4-6",
        gemini_api_key="gem-only-key",
        anthropic_api_key="",
    )
    c1, _ = _make_client(s_gemini_only)
    r1 = c1.get("/api/settings/reviewer")
    assert r1.status_code == 200
    assert r1.json()["fallback_to_api_available"] is True

    s_anthropic_only = _settings(
        backend="agy",
        enable_agy=True,
        agy_fallback_to_api=True,
        llm_provider="gemini",
        review_model="gemini-4-neon",
        gemini_api_key=None,
        anthropic_api_key="sk-ant-valid",
    )
    c2, _ = _make_client(s_anthropic_only)
    r2 = c2.get("/api/settings/reviewer")
    assert r2.status_code == 200
    assert r2.json()["fallback_to_api_available"] is True


def test_concurrent_sqlite_record_usage_event_writes_do_not_drop_rows() -> None:
    sf = _make_session_factory()
    with sf() as db:
        db.add(Repo(full_name="acme/concurrent-meter", name="concurrent-meter"))
        db.commit()

    async def _burst() -> list[Any]:
        return await asyncio.gather(
            *(
                asyncio.to_thread(
                    record_usage_event,
                    sf,
                    usage_ctx=UsageContext(
                        feature_kind="pr_review",
                        repo_full_name="acme/concurrent-meter",
                        idempotency_key=f"burst-{i}",
                    ),
                    provider="anthropic",
                    model="claude-sonnet-4-6",
                    usage=TokenUsage(prompt_tokens=100, output_tokens=20),
                )
                for i in range(24)
            )
        )

    events = asyncio.run(_burst())
    assert all(ev is not None for ev in events)
    with sf() as db:
        count = len(list(db.scalars(select(LlmUsageEvent.id)).all()))
    assert count == 24


# ---------------------------------------------------------------------------
# PR #64 review #1: BISECT_INTERNAL_DISPATCH_SECRET & BISECT_SETUP_TOKEN stripped
# ---------------------------------------------------------------------------


def test_internal_dispatch_secret_and_setup_token_in_sensitive_env_and_strip_for_agy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in ("BISECT_INTERNAL_DISPATCH_SECRET", "BISECT_SETUP_TOKEN"):
        assert key in SENSITIVE_ENV_KEYS
        monkeypatch.setenv(key, f"super-secret-{key}")

    sanitized = _sanitized_env()
    assert "BISECT_INTERNAL_DISPATCH_SECRET" not in sanitized
    assert "BISECT_SETUP_TOKEN" not in sanitized



# ---------------------------------------------------------------------------
# PR #64 review #2: AsyncMirrorManager atomic temp-clone + cross-process flock
# ---------------------------------------------------------------------------


def test_async_mirror_manager_atomic_clone_flock_and_failed_clone_preserves_existing_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    work, _bare, base_sha, head_sha = _init_two_commit_repo(tmp_path)
    mirrors_dir = tmp_path / "mirrors"
    worktrees_dir = tmp_path / "worktrees"
    mgr = AsyncMirrorManager(
        mirrors_dir,
        worktrees_dir,
        singleflight=FetchSingleflight(),
    )

    # 1. Atomic temp-clone into sibling `.{slug}.tmp-{hex}` -> os.replace into `git_dir`
    orig_run_subprocess = workspace_mod._run_subprocess
    recorded_cmds: list[list[str]] = []

    async def _local_clone_run_subprocess(
        cmd: Any, **kwargs: Any
    ) -> tuple[int, bytes, bytes]:
        rewritten = [
            str(work) if arg == "https://github.com/acme/atomic.git" else arg
            for arg in cmd
        ]
        recorded_cmds.append(list(rewritten))
        return await orig_run_subprocess(rewritten, **kwargs)

    monkeypatch.setattr(workspace_mod, "_run_subprocess", _local_clone_run_subprocess)

    async def _run_atomic_clone() -> Path:
        git_dir = await mgr.ensure_commits("acme/atomic", [base_sha, head_sha])
        async with mgr.open_worktree_workspace(
            "acme/atomic", base_sha=base_sha, head_sha=head_sha
        ) as ws:
            assert ws.head_sha == head_sha
            changed = await ws.list_changed_files()
            assert "src/a.py" in changed
        return git_dir

    cloned_dir = asyncio.run(_run_atomic_clone())
    assert cloned_dir == (mirrors_dir / "acme__atomic.git").resolve()
    assert (cloned_dir / "HEAD").is_file()
    assert (mirrors_dir / "acme__atomic.lock").is_file()
    assert not list(mirrors_dir.glob(".acme__atomic.tmp-*"))
    assert _git(cloned_dir, "config", "--get", "core.symlinks") == "false"

    clone_cmds = [c for c in recorded_cmds if "clone" in c]
    assert len(clone_cmds) == 1
    clone_target = Path(clone_cmds[0][-1])
    assert clone_target.parent == mirrors_dir.resolve()
    assert clone_target.name.startswith(".acme__atomic.tmp-")
    assert clone_target != cloned_dir

    cfg_cmds = [c for c in recorded_cmds if "core.symlinks" in c and "config" in c]
    assert len(cfg_cmds) == 1
    assert str(clone_target) in cfg_cmds[0]

    # 2. Cross-process fcntl.flock serialization without blocking the asyncio event loop
    lock_path = mirrors_dir / "acme__locked.lock"
    holder_script = (
        "import fcntl, sys\n"
        f"f = open({str(lock_path)!r}, 'a+')\n"
        "fcntl.flock(f.fileno(), fcntl.LOCK_EX)\n"
        "print('LOCKED', flush=True)\n"
        "sys.stdin.readline()\n"
        "fcntl.flock(f.fileno(), fcntl.LOCK_UN)\n"
        "f.close()\n"
        "print('RELEASED', flush=True)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", holder_script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None and proc.stdin is not None
        assert proc.stdout.readline().strip() == "LOCKED"

        async def _verify_cross_process_lock() -> None:
            acquired = asyncio.Event()
            loop_ticks = 0

            async def _wait_for_lock() -> None:
                async with mgr._repo_lock("acme/locked"):
                    acquired.set()

            task = asyncio.create_task(_wait_for_lock())
            # Event loop must stay responsive while flock is blocked off-loop in a worker thread
            for _ in range(4):
                await asyncio.sleep(0.02)
                loop_ticks += 1
            assert loop_ticks == 4
            assert not acquired.is_set()

            proc.stdin.write("go\n")
            proc.stdin.flush()
            assert proc.stdout.readline().strip() == "RELEASED"

            await asyncio.wait_for(task, timeout=5.0)
            assert acquired.is_set()

        asyncio.run(_verify_cross_process_lock())
    finally:
        proc.wait(timeout=5)

    # 3. Failed clone NEVER deletes an existing `git_dir` (and cleans up temp clone dir)
    existing_dir = mirrors_dir / "acme__fail-safe.git"
    sentinel = existing_dir / "sentinel.txt"

    async def _failing_clone_subprocess(
        cmd: Any, **kwargs: Any
    ) -> tuple[int, bytes, bytes]:
        if "clone" in cmd:
            tmp_target = Path(cmd[-1])
            tmp_target.mkdir(parents=True, exist_ok=True)
            (tmp_target / "partial").write_text("junk", encoding="utf-8")
            # Simulate another worker materializing `git_dir` concurrently
            existing_dir.mkdir(parents=True, exist_ok=True)
            sentinel.write_text("keep-me", encoding="utf-8")
            return 128, b"", b"simulated clone failure"
        return 0, b"", b""

    monkeypatch.setattr(workspace_mod, "_run_subprocess", _failing_clone_subprocess)
    with pytest.raises(RuntimeError, match="git clone --bare failed"):
        asyncio.run(mgr.ensure_commits("acme/fail-safe", [head_sha]))

    assert existing_dir.is_dir()
    assert sentinel.read_text(encoding="utf-8") == "keep-me"
    assert not list(mirrors_dir.glob(".acme__fail-safe.tmp-*"))

    # 4. Clone succeeding after `git_dir` appeared discards temp dir cleanly without clobbering
    winner_dir = mirrors_dir / "acme__race-win.git"
    winner_sentinel = winner_dir / "sentinel.txt"

    async def _racy_succeeding_clone(
        cmd: Any, **kwargs: Any
    ) -> tuple[int, bytes, bytes]:
        if "clone" in cmd:
            tmp_target = Path(cmd[-1])
            tmp_target.mkdir(parents=True, exist_ok=True)
            (tmp_target / "from_loser").write_text("discard", encoding="utf-8")
            winner_dir.mkdir(parents=True, exist_ok=True)
            winner_sentinel.write_text("winner-kept", encoding="utf-8")
            return 0, b"", b""
        return 0, b"", b""

    monkeypatch.setattr(workspace_mod, "_run_subprocess", _racy_succeeding_clone)
    res_dir = asyncio.run(mgr.ensure_commits("acme/race-win", []))
    assert res_dir == winner_dir.resolve()
    assert winner_sentinel.read_text(encoding="utf-8") == "winner-kept"
    assert not (winner_dir / "from_loser").exists()
    assert not list(mirrors_dir.glob(".acme__race-win.tmp-*"))


# ---------------------------------------------------------------------------
# PR #64 review #3: process_audit_run_by_id marks RepoAuditRun failed on error
# ---------------------------------------------------------------------------


def test_process_audit_run_by_id_marks_failed_when_github_client_or_runner_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sf = _make_session_factory()
    with sf() as db:
        repo = Repo(full_name="acme/audit-err", name="audit-err")
        db.add(repo)
        db.flush()
        run1 = RepoAuditRun(
            repo_id=repo.id,
            audit_kind="security",
            trigger_type="manual",
            requested_by="alice",
            status="queued",
        )
        run2 = RepoAuditRun(
            repo_id=repo.id,
            audit_kind="ci_tests",
            trigger_type="manual",
            requested_by="alice",
            status="running",
        )
        db.add_all([run1, run2])
        db.commit()
        run1_id = run1.id
        run2_id = run2.id

    def _boom_gh(_settings: Settings) -> Any:
        raise RuntimeError("GitHub App private key missing")

    monkeypatch.setattr(scheduler_mod, "create_github_client", _boom_gh)
    res1 = process_audit_run_by_id(sf, _settings(), run1_id)
    assert res1["status"] == "failed"
    assert "GitHub App private key missing" in res1["error"]

    with sf() as db:
        row1 = db.get(RepoAuditRun, run1_id)
        assert row1 is not None
        assert row1.status == "failed"
        assert "GitHub App private key missing" in (row1.error_message or "")
        assert row1.completed_at is not None

    # Also verify unhandled exceptions escaping run_repo_audit fail the row and close owned gh client
    closed = {"flag": False}

    class _FakeGh:
        token = "tok"

        def close(self) -> None:
            closed["flag"] = True

    def _boom_audit(*args: Any, **kwargs: Any) -> Any:
        raise ValueError("unexpected pre-try crash")

    monkeypatch.setattr(scheduler_mod, "create_github_client", lambda _s: _FakeGh())
    monkeypatch.setattr(scheduler_mod, "run_repo_audit", _boom_audit)
    res2 = process_audit_run_by_id(sf, _settings(), run2_id)
    assert res2["status"] == "failed"
    assert "unexpected pre-try crash" in res2["error"]
    assert closed["flag"] is True

    with sf() as db:
        row2 = db.get(RepoAuditRun, run2_id)
        assert row2 is not None
        assert row2.status == "failed"
        assert "unexpected pre-try crash" in (row2.error_message or "")
        assert row2.completed_at is not None
