"""Regression tests for single-repo GitHub App token scoping, Slack bot
multi-tenant isolation, Mermaid internal secret forwarding, subprocess env
sanitization, sandbox clone token separation, and forwarded host validation.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.requests import Request

from roe_bisect import pr_context as pr_context_mod
from roe_bisect import serve_all as serve_all_mod
from roe_bisect.async_github import AsyncGitHubAppAuth, create_async_github_client
from roe_bisect.audits.autofix import (
    AutofixWorktreeEditor,
    run_sandbox_verification,
    split_clone_url_credentials,
)
from roe_bisect.audits.sandbox_verify import _resolve_cf_sandbox_source
from roe_bisect.config import Settings
from roe_bisect.custom_domain_service import normalize_host_header
from roe_bisect.db import get_db
from roe_bisect.github_app import (
    GitHubAppAuth,
    clear_github_app_auth_cache,
    create_github_client,
    normalize_token_repositories,
    resolve_runtime_github_token,
)
from roe_bisect.kb import quality
from roe_bisect.models import (
    Base,
    BotFinding,
    BotReviewRun,
    KbDoc,
    KbSnapshot,
    Organization,
    PullRequest,
    Repo,
)
from roe_bisect.reviewer.worktree import (
    SAFE_SUBPROCESS_ENV_KEYS,
    SENSITIVE_ENV_KEYS,
    _sanitized_env,
)
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import (
    is_allowed_origin,
    is_trusted_proxy_request,
    resolve_trusted_request_host,
)
from roe_bisect.server.webhooks import handle_github_webhook
from roe_bisect.slack_bot import (
    _gather_slack_context,
    handle_slack_app_mention,
    resolve_slack_event_binding,
)
from roe_bisect.worker import _open_worker_github_client

try:
    from roe_bisect.reviewer.agy_cli import STRIP_FOR_AGY
except ImportError:
    STRIP_FOR_AGY = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[2]


def _gen_test_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _make_session_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _make_starlette_request(
    *,
    method: str = "POST",
    path: str = "/api/settings/repos/1",
    scheme: str = "https",
    client_host: str = "127.0.0.1",
    headers: dict[str, str] | None = None,
) -> Request:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": scheme,
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": (client_host, 12345),
        "server": ("bisect.internal", 8000),
    }
    return Request(scope)


# ===========================================================================
# Single-repository GitHub App installation token scoping
# ===========================================================================


def test_single_repo_token_sync_scoping_cache_isolation_and_401_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pem = _gen_test_rsa_pem()
    auth = GitHubAppAuth(app_id="12345", private_key_pem=pem, org="roe-ai", installation_id=9001)
    mint_requests: list[dict[str, Any]] = []
    counter = {"n": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/app/installations/9001/access_tokens":
            counter["n"] += 1
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            mint_requests.append({"body": body})
            repos = (body or {}).get("repositories")
            suffix = "-".join(repos) if repos else "unscoped"
            return httpx.Response(
                201,
                json={
                    "token": f"ghs_{suffix}_{counter['n']}",
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                },
            )
        raise AssertionError(f"Unexpected path: {request.url}")

    with httpx.Client(transport=httpx.MockTransport(_handler)) as http:
        tok_a1 = auth.get_installation_token(repositories=["roe-ai/repo-a"], client=http)
        tok_a2 = auth.get_installation_token(repositories=["repo-a"], client=http)
        tok_b = auth.get_installation_token(repositories=["repo-b"], client=http)
        tok_all = auth.get_installation_token(client=http)
        tok_a_refreshed = auth.get_installation_token(
            repositories=["repo-a"], client=http, force_refresh=True
        )

    assert tok_a1 == tok_a2
    assert tok_a1 != tok_b
    assert tok_a1 != tok_all
    assert tok_b != tok_all
    assert tok_a_refreshed != tok_a1
    assert tok_a_refreshed.startswith("ghs_repo-a_")
    assert [r["body"] for r in mint_requests] == [
        {"repositories": ["repo-a"]},
        {"repositories": ["repo-b"]},
        None,
        {"repositories": ["repo-a"]},
    ]

    # Verify create_github_client 401 refresh preserves the single-repo scope.
    clear_github_app_auth_cache()
    settings = Settings(
        _env_file=None,
        github_org="roe-ai",
        github_app_id="12345",
        github_app_private_key_pem=pem,
        github_app_installation_id=9001,
    )
    refresh_calls: list[tuple[int | None, tuple[str, ...] | None, bool]] = []

    def _fake_get_tok(
        self: GitHubAppAuth,
        *,
        installation_id: int | None = None,
        repositories: Any = None,
        client: httpx.Client | None = None,
        force_refresh: bool = False,
    ) -> str:
        norm = normalize_token_repositories(repositories)
        refresh_calls.append((installation_id, norm, force_refresh))
        return "ghs_refreshed_repo_a" if force_refresh else "ghs_expired_repo_a"

    monkeypatch.setattr(GitHubAppAuth, "get_installation_token", _fake_get_tok)

    gh = create_github_client(settings, installation_id=9001, repositories=["roe-ai/repo-a"])
    api_attempts: list[str] = []

    def _api_handler(request: httpx.Request) -> httpx.Response:
        auth_hdr = request.headers.get("Authorization", "")
        api_attempts.append(auth_hdr)
        if len(api_attempts) == 1:
            return httpx.Response(401, json={"message": "Bad credentials"})
        return httpx.Response(200, json={"number": 7})

    gh._client = httpx.Client(transport=httpx.MockTransport(_api_handler))
    try:
        pr = gh.get_pull_request("roe-ai", "repo-a", 7)
    finally:
        gh.close()
        clear_github_app_auth_cache()

    assert pr == {"number": 7}
    assert api_attempts == ["Bearer ghs_expired_repo_a", "Bearer ghs_refreshed_repo_a"]
    assert refresh_calls == [
        (9001, ("repo-a",), False),
        (9001, ("repo-a",), True),
    ]


def test_single_repo_token_async_scoping_and_401_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pem = _gen_test_rsa_pem()

    async def _run() -> None:
        mint_bodies: list[Any] = []
        api_auths: list[str] = []
        counter = {"n": 0}

        def _handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/app/installations/7777/access_tokens":
                counter["n"] += 1
                body = json.loads(request.content.decode("utf-8")) if request.content else None
                mint_bodies.append(body)
                repos = (body or {}).get("repositories")
                suffix = "-".join(repos) if repos else "unscoped"
                return httpx.Response(
                    201,
                    json={
                        "token": f"ghs_async_{suffix}_{counter['n']}",
                        "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                    },
                )
            if request.url.path == "/repos/roe-ai/bisect/pulls/99":
                auth_hdr = request.headers.get("Authorization", "")
                api_auths.append(auth_hdr)
                if len(api_auths) == 1:
                    return httpx.Response(401, json={"message": "Bad credentials"})
                return httpx.Response(200, json={"number": 99})
            raise AssertionError(f"Unexpected path: {request.url}")

        async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as http:
            auth = AsyncGitHubAppAuth(
                app_id="12345",
                private_key_pem=pem,
                org="roe-ai",
                installation_id=7777,
                http_client=http,
            )
            t_a1 = await auth.get_installation_token(repositories=["roe-ai/bisect"])
            t_a2 = await auth.get_installation_token(repositories=["bisect"])
            t_b = await auth.get_installation_token(repositories=["roe-main"])
            t_all = await auth.get_installation_token()
            assert t_a1 == t_a2
            assert t_a1 != t_b
            assert t_a1 != t_all

            monkeypatch.setattr(
                "roe_bisect.async_github.get_async_github_app_auth", lambda *_a, **_kw: auth
            )
            settings = Settings(
                _env_file=None,
                github_org="roe-ai",
                github_app_id="12345",
                github_app_private_key_pem=pem,
                github_app_installation_id=7777,
            )
            client = create_async_github_client(
                settings,
                installation_id=7777,
                repositories=["roe-ai/bisect"],
                http_client=http,
            )
            pr = await client.rest_get("repos/roe-ai/bisect/pulls/99")
            assert pr == {"number": 99}

        assert len(api_auths) == 2
        assert api_auths[0] != api_auths[1]
        assert mint_bodies == [
            {"repositories": ["bisect"]},
            {"repositories": ["roe-main"]},
            None,
            {"repositories": ["bisect"]},
        ]

    asyncio.run(_run())


def test_single_repo_token_worker_runtime_and_webhook_scoping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pem = _gen_test_rsa_pem()
    settings = Settings(
        _env_file=None,
        deployment_mode="saas",
        github_org="roe-ai",
        github_app_id="12345",
        github_app_private_key_pem=pem,
        github_app_installation_id=5050,
    )
    sf = _make_session_factory()
    with sf() as db:
        org = Organization(
            github_account_id=1001,
            github_login="roe-ai",
            account_type="Organization",
            installation_id=5050,
            installation_status="active",
        )
        db.add(org)
        db.commit()

    seen_worker_kwargs: dict[str, Any] = {}
    monkeypatch.setattr(
        "roe_bisect.worker.create_github_client",
        lambda _s, **kw: seen_worker_kwargs.update(kw) or object(),
    )
    _open_worker_github_client(sf, settings, installation_id=5050, repositories=["bisect"])
    assert seen_worker_kwargs["repositories"] == ["bisect"]
    assert seen_worker_kwargs["installation_id"] == 5050

    seen_runtime: list[Any] = []
    monkeypatch.setattr(
        GitHubAppAuth,
        "get_installation_token",
        lambda self, **kw: seen_runtime.append(kw) or "ghs_single_repo",
    )
    clear_github_app_auth_cache()
    try:
        tok = resolve_runtime_github_token(settings, installation_id=5050, repositories=["bisect"])
        assert tok == "ghs_single_repo"
        assert seen_runtime == [{"installation_id": 5050, "repositories": ["bisect"]}]
    finally:
        clear_github_app_auth_cache()

    # Webhook handler threads single-repo scope on PR webhooks.
    webhook_gh_calls: list[dict[str, Any]] = []

    class _FakeGh:
        def create_check_run(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"id": 1}

        def close(self) -> None:
            return None

    def _capture_wh_gh(_s: Settings, **kw: Any) -> _FakeGh:
        webhook_gh_calls.append(kw)
        return _FakeGh()

    monkeypatch.setattr("roe_bisect.server.webhooks.create_github_client", _capture_wh_gh)
    with sf() as db:
        repo = Repo(
            org_id=1,
            github_id=4242,
            full_name="roe-ai/bisect",
            name="bisect",
            default_branch="main",
            reviews_enabled=True,
            trigger_mode="push",
        )
        db.add(repo)
        db.commit()
        handle_github_webhook(
            db,
            settings,
            "pull_request",
            {
                "action": "opened",
                "installation": {"id": 5050},
                "repository": {
                    "id": 4242,
                    "name": "bisect",
                    "full_name": "roe-ai/bisect",
                    "default_branch": "main",
                    "owner": {"login": "roe-ai", "id": 1001, "type": "Organization"},
                },
                "pull_request": {
                    "number": 10,
                    "id": 910,
                    "node_id": "PR_kwDO10",
                    "state": "open",
                    "draft": False,
                    "title": "Scoped token test",
                    "user": {"login": "alice", "type": "User"},
                    "base": {"ref": "main", "sha": "a" * 40},
                    "head": {
                        "ref": "feat/scope",
                        "sha": "b" * 40,
                        "repo": {"full_name": "roe-ai/bisect"},
                    },
                    "created_at": datetime.now(UTC).isoformat(),
                    "updated_at": datetime.now(UTC).isoformat(),
                },
            },
        )
    assert webhook_gh_calls
    assert webhook_gh_calls[0]["repositories"] == ["bisect"]


# ===========================================================================
# Slack bot cross-tenant org_id isolation & agy guard
# ===========================================================================


def test_slack_bot_enforces_strict_org_isolation_and_agy_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sf = _make_session_factory()
    with sf() as db:
        org_a = Organization(
            github_account_id=101,
            github_login="acme-alpha",
            account_type="Organization",
            installation_id=1001,
            installation_status="active",
            slack_team_id="T_ALPHA",
        )
        org_b = Organization(
            github_account_id=202,
            github_login="beta-corp",
            account_type="Organization",
            installation_id=2002,
            installation_status="active",
            slack_team_id="T_BETA",
        )
        db.add_all([org_a, org_b])
        db.flush()

        repo_a = Repo(
            org_id=org_a.id,
            github_id=11,
            full_name="acme-alpha/payments",
            name="payments",
            default_branch="main",
        )
        repo_b = Repo(
            org_id=org_b.id,
            github_id=22,
            full_name="beta-corp/secrets-vault",
            name="secrets-vault",
            default_branch="main",
        )
        db.add_all([repo_a, repo_b])
        db.flush()

        snap_a = KbSnapshot(
            repo_id=repo_a.id, version_id="v1", commit_sha="a" * 40, is_current=True
        )
        snap_b = KbSnapshot(
            repo_id=repo_b.id, version_id="v1", commit_sha="b" * 40, is_current=True
        )
        db.add_all([snap_a, snap_b])
        db.flush()

        db.add_all(
            [
                KbDoc(
                    snapshot_id=snap_a.id,
                    repo_id=repo_a.id,
                    path="docs/billing.md",
                    title="Alpha Billing",
                    content="Alpha billing ledger architecture and webhook retries.",
                ),
                KbDoc(
                    snapshot_id=snap_b.id,
                    repo_id=repo_b.id,
                    path="docs/vault.md",
                    title="Beta Vault",
                    content="Beta confidential masterkey rotation protocol.",
                ),
            ]
        )

        run_a = BotReviewRun(
            repo_id=repo_a.id,
            pr_number=42,
            source="bisect",
            head_sha="a" * 40,
            confidence_score=4,
            status="completed",
            summary_markdown="Alpha PR 42 summary",
            started_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
        )
        run_b = BotReviewRun(
            repo_id=repo_b.id,
            pr_number=42,
            source="bisect",
            head_sha="b" * 40,
            confidence_score=2,
            status="completed",
            summary_markdown="Beta PR 42 summary",
            started_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
        )
        db.add_all([run_a, run_b])
        db.flush()
        db.add_all(
            [
                BotFinding(
                    run_id=run_a.id,
                    repo_id=repo_a.id,
                    pr_number=42,
                    source="bisect",
                    fingerprint="fp-alpha-42",
                    path="alpha/pay.py",
                    start_line=12,
                    severity="P1",
                    title="Alpha idempotency bug",
                    body="Missing key",
                    status="open",
                    created_at_github=datetime.now(UTC),
                ),
                BotFinding(
                    run_id=run_b.id,
                    repo_id=repo_b.id,
                    pr_number=42,
                    source="bisect",
                    fingerprint="fp-beta-42",
                    path="beta/vault.py",
                    start_line=99,
                    severity="P0",
                    title="Beta secret exposure",
                    body="Leaks secret",
                    status="open",
                    created_at_github=datetime.now(UTC),
                ),
            ]
        )
        db.commit()
        org_a_id = org_a.id
        org_b_id = org_b.id

    signing_secret = "slack-saas-signing-secret"
    saas_settings = Settings(
        _env_file=None,
        deployment_mode="saas",
        require_auth=False,
        github_org="roe-ai",
        enable_agy=True,
        backend="agy",
        agy_allowed_org_ids=str(org_b_id),  # Only org_b allowed to run agy; org_a is NOT!
        gemini_api_key=None,
        slack_signing_secret=signing_secret,
        slack_bot_token="xoxb-global-token",
    )

    def _sign(body_bytes: bytes, ts: int) -> dict[str, str]:
        sig = "v0=" + hmac.new(
            signing_secret.encode("utf-8"),
            f"v0:{ts}:{body_bytes.decode('utf-8')}".encode(),
            hashlib.sha256,
        ).hexdigest()
        return {
            "Content-Type": "application/json",
            "X-Slack-Request-Timestamp": str(ts),
            "X-Slack-Signature": sig,
        }

    app = create_app(saas_settings)

    def _override_db():
        db = sf()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)
    now_ts = int(time.time())

    # 1. SaaS webhook without team_id or BISECT_SLACK_ORG_ID fails closed (403).
    unbound_body = json.dumps(
        {
            "type": "event_callback",
            "event": {"type": "app_mention", "channel": "C1", "ts": "1.1", "text": "<@U1> vault"},
        }
    ).encode("utf-8")
    assert (
        client.post(
            "/webhooks/slack/events", content=unbound_body, headers=_sign(unbound_body, now_ts)
        ).status_code
        == 403
    )

    # 2. Unknown team_id fails closed (403).
    unknown_body = json.dumps(
        {
            "type": "event_callback",
            "team_id": "T_EVIL",
            "event": {"type": "app_mention", "channel": "C1", "ts": "1.2", "text": "<@U1> vault"},
        }
    ).encode("utf-8")
    assert (
        client.post(
            "/webhooks/slack/events", content=unknown_body, headers=_sign(unknown_body, now_ts)
        ).status_code
        == 403
    )

    # 3. Querying Slack context for org_a NEVER leaks org_b KB docs or PR findings.
    with sf() as db:
        kb_a, pr_a = _gather_slack_context(
            db,
            "confidential masterkey rotation beta-corp/secrets-vault#42 #42",
            org_id=org_a_id,
            settings=saas_settings,
        )
        assert kb_a == []
        assert len(pr_a) == 1
        assert pr_a[0]["repo"] == "acme-alpha/payments"
        assert all("Beta" not in line for line in pr_a[0]["open_findings"])

        # Missing org_id in strict multi-org mode fails closed to empty context.
        kb_none, pr_none = _gather_slack_context(
            db, "billing vault #42", org_id=None, settings=saas_settings
        )
        assert kb_none == [] and pr_none == []

    # 4. handle_slack_app_mention for org_a respects org_id isolation AND refuses agy execution
    #    because org_a is NOT in BISECT_AGY_ALLOWED_ORG_IDS.
    agy_called = False

    def _fail_if_agy(*_a: Any, **_kw: Any) -> Any:
        nonlocal agy_called
        agy_called = True
        raise AssertionError("run_agy_structured must NOT run for non-allowlisted org_a")

    monkeypatch.setattr("roe_bisect.slack_bot.run_agy_structured", _fail_if_agy)
    posted: list[dict[str, Any]] = []
    reply = handle_slack_app_mention(
        sf,
        saas_settings,
        channel="C1",
        thread_ts="123.45",
        text="<@U1> billing ledger and masterkey #42",
        team_id="T_ALPHA",
        post_fn=lambda token, **kw: posted.append({"token": token, **kw}) or True,
    )
    assert agy_called is False
    assert "docs/billing.md" in reply
    assert "acme-alpha/payments" in reply
    assert "docs/vault.md" not in reply
    assert "beta-corp" not in reply
    assert "Beta secret exposure" not in reply
    assert len(posted) == 1

    # 5. BISECT_SLACK_ORG_ID binds explicitly and rejects conflicting team_id (403).
    pinned_settings = saas_settings.model_copy(update={"slack_org_id": org_a_id})
    pinned_app = create_app(pinned_settings)
    pinned_app.dependency_overrides[get_db] = _override_db
    pinned_client = TestClient(pinned_app)
    mismatch_body = json.dumps(
        {
            "type": "event_callback",
            "team_id": "T_BETA",
            "event": {"type": "app_mention", "channel": "C1", "ts": "1.3", "text": "<@U1> vault"},
        }
    ).encode("utf-8")
    assert (
        pinned_client.post(
            "/webhooks/slack/events", content=mismatch_body, headers=_sign(mismatch_body, now_ts)
        ).status_code
        == 403
    )

    # 5. Unbound handle_slack_app_mention in SaaS mode refuses cleanly and never posts.
    posted.clear()
    refused = handle_slack_app_mention(
        sf,
        saas_settings,
        channel="C1",
        thread_ts="123.99",
        text="<@U1> billing #42",
        post_fn=lambda token, **kw: posted.append({"token": token, **kw}) or True,
    )
    assert "not bound" in refused.lower()
    assert posted == []


# ===========================================================================
# /internal/validate-mermaid secret forwarding & proxy rules
# ===========================================================================


def test_mermaid_internal_http_caller_forwards_secret_and_proxy_blocks_internal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("roe_bisect.kb.quality.shutil.which", lambda _name: None)
    monkeypatch.setenv("BISECT_MERMAID_VALIDATOR_URL", "http://web:3000/internal/validate-mermaid")
    monkeypatch.setenv("BISECT_INTERNAL_DISPATCH_SECRET", "mermaid-shared-secret-123")

    seen: dict[str, Any] = {}

    class _OkResp:
        status_code = 200

        def json(self) -> dict[str, Any]:
            return {"results": [{"ok": True}]}

    def _fake_post(url: str, **kwargs: Any) -> _OkResp:
        seen["url"] = url
        seen["kwargs"] = kwargs
        return _OkResp()

    monkeypatch.setattr(quality.httpx, "post", _fake_post)
    results, parser = quality.validate_mermaid_code_batch(["flowchart LR\n  A --> B"])
    assert parser == "mermaid-http"
    assert results == [(True, None)]
    assert seen["kwargs"]["headers"] == {"X-Bisect-Internal-Secret": "mermaid-shared-secret-123"}

    # Reverse-proxy Caddyfiles must explicitly return 404 for /internal/*.
    for caddy_rel in (
        "deploy/Caddyfile.byovm",
    ):
        text = (REPO_ROOT / caddy_rel).read_text(encoding="utf-8")
        assert "handle /internal/*" in text
        assert "respond 404" in text


# ===========================================================================
# BISECT_CF_SAAS_API_TOKEN stripped & allowlist _sanitized_env
# ===========================================================================


def test_subprocess_env_sanitized_is_strict_allowlist_and_strips_cf_saas_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in (
        "BISECT_CF_SAAS_API_TOKEN",
        "BISECT_CF_SAAS_ZONE_ID",
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_API_KEY",
        "CF_API_TOKEN",
        "CF_API_KEY",
    ):
        assert key in SENSITIVE_ENV_KEYS
        if STRIP_FOR_AGY is not None:
            assert key in STRIP_FOR_AGY
        monkeypatch.setenv(key, f"secret-{key}")

    # Arbitrary unknown secret keys MUST also be excluded by the allowlist.
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-super-secret")
    monkeypatch.setenv("NEW_UNLISTED_THIRD_PARTY_SECRET", "never-leak-me")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setenv("CI", "true")

    cleaned = _sanitized_env()
    assert "BISECT_CF_SAAS_API_TOKEN" not in cleaned
    assert "CLOUDFLARE_API_TOKEN" not in cleaned
    assert "CF_API_TOKEN" not in cleaned
    assert "AWS_SECRET_ACCESS_KEY" not in cleaned
    assert "NEW_UNLISTED_THIRD_PARTY_SECRET" not in cleaned
    assert cleaned["PATH"] == "/usr/bin:/bin"
    assert cleaned["CI"] == "true"
    assert cleaned["GIT_TERMINAL_PROMPT"] == "0"
    assert cleaned["GIT_CONFIG_NOSYSTEM"] == "1"
    assert cleaned["GIT_CONFIG_GLOBAL"] == "/dev/null"
    for key in cleaned:
        assert key in SAFE_SUBPROCESS_ENV_KEYS or key.startswith("GIT_")


# ===========================================================================
# Never embed GitHub token in cloneUrl sent to Sandbox
# ===========================================================================


def test_sandbox_clone_token_sent_separately_with_clean_clone_url(
    tmp_path: Path,
) -> None:
    clean, tok = split_clone_url_credentials(
        "https://x-access-token:ghs_legacy_secret@github.com/acme/private.git"
    )
    assert clean == "https://github.com/acme/private.git"
    assert tok == "ghs_legacy_secret"

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo_dir, check=True)
    (repo_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo_dir, check=True)

    captured_bodies: list[dict[str, Any]] = []

    def _sb_handler(request: httpx.Request) -> httpx.Response:
        captured_bodies.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True, "exitCode": 0, "stdout": "ok", "stderr": ""})

    saas_settings = Settings(
        _env_file=None,
        deployment_mode="saas",
        saas_disable_local_autofix_shell=True,
        sandbox_runner_url="https://sandbox.bisect.example.com",
        internal_dispatch_secret="internal-sec-xyz",
    )
    sb_client = httpx.Client(transport=httpx.MockTransport(_sb_handler))
    editor = AutofixWorktreeEditor(
        repo_dir,
        allow_workflows=False,
        settings=saas_settings,
        repo_full_name="acme/private-mono",
        github_token="ghs_ephemeral_token_789",
        sandbox_client=sb_client,
    )
    try:
        out = editor.run_command("pytest -q")
        assert "EXIT_CODE: 0" in out
    finally:
        editor.cleanup()
        sb_client.close()

    assert len(captured_bodies) == 1
    assert captured_bodies[0]["cloneUrl"] == "https://github.com/acme/private-mono.git"
    assert "ghs_ephemeral_token_789" not in captured_bodies[0]["cloneUrl"]
    assert captured_bodies[0]["cloneToken"] == "ghs_ephemeral_token_789"

    # Legacy embedded URL passed directly to run_sandbox_verification is stripped automatically.
    captured_bodies.clear()
    sb_client2 = httpx.Client(transport=httpx.MockTransport(_sb_handler))
    try:
        run_sandbox_verification(
            saas_settings,
            job_id="legacy-strip",
            clone_url="https://x-access-token:ghs_strip_me@github.com/acme/repo.git",
            base_ref="main",
            patch_diff="",
            commands=["pytest -q"],
            client=sb_client2,
        )
    finally:
        sb_client2.close()
    assert captured_bodies[0]["cloneUrl"] == "https://github.com/acme/repo.git"
    assert captured_bodies[0]["cloneToken"] == "ghs_strip_me"

    # sandbox_verify._resolve_cf_sandbox_source also returns clean cloneUrl (no embedded creds).
    cf_url, cf_r2, cf_secrets = _resolve_cf_sandbox_source(
        saas_settings,
        worktree_root=repo_dir,
        commit_sha="HEAD",
        repo_full_name="acme/private-mono",
        github_token="ghs_secverify_tok",
    )
    assert cf_url == "https://github.com/acme/private-mono.git"
    assert cf_r2 == ""
    assert cf_secrets == ("ghs_secverify_tok",)


# ===========================================================================
# X-Forwarded-Host proxy trust & verified domain validation
# ===========================================================================


def test_forwarded_host_rejects_spoofed_first_entry_and_untrusted_peers() -> None:
    # normalize_host_header rejects comma-separated values unless trusted_hops is explicitly given.
    assert normalize_host_header("evil.attacker.com, bisect.acme.com") == ""
    assert (
        normalize_host_header("evil.attacker.com, bisect.acme.com", trusted_hops=1)
        == "bisect.acme.com"
    )

    sf = _make_session_factory()
    with sf() as db:
        db.add_all(
            [
                Organization(
                    github_account_id=1,
                    github_login="acme",
                    account_type="Organization",
                    custom_domain="bisect.acme.com",
                    custom_domain_status="active",
                ),
                Organization(
                    github_account_id=2,
                    github_login="pending-co",
                    account_type="Organization",
                    custom_domain="bisect.pending.com",
                    custom_domain_status="pending",
                ),
            ]
        )
        db.commit()

    saas_settings = Settings(
        _env_file=None,
        deployment_mode="saas",
        public_url="https://saas.bisect.example.com",
        cors_origins="https://saas.bisect.example.com",
        require_auth=True,
        cookie_secure=True,
        session_secret="s" * 32,
        encryption_keys=Fernet.generate_key().decode("ascii"),
    )

    with sf() as db:
        # 1. Canonical Origin passes without relying on X-Forwarded-Host.
        req_canon = _make_starlette_request(
            client_host="203.0.113.99",
            headers={"Origin": "https://saas.bisect.example.com", "Host": "saas.bisect.example.com"},
        )
        assert is_allowed_origin(req_canon, saas_settings, db=db) is True

        # 2. Spoofed X-Forwarded-Host (single or prepended leftmost) cannot bypass CSRF!
        req_spoof_single = _make_starlette_request(
            client_host="127.0.0.1",
            headers={
                "Origin": "https://evil.attacker.com",
                "X-Forwarded-Host": "evil.attacker.com",
                "X-Forwarded-Proto": "https",
            },
        )
        assert is_allowed_origin(req_spoof_single, saas_settings, db=db) is False

        req_spoof_prepend = _make_starlette_request(
            client_host="127.0.0.1",
            headers={
                "Origin": "https://evil.attacker.com",
                "X-Forwarded-Host": "evil.attacker.com, bisect.acme.com",
                "X-Forwarded-Proto": "https",
            },
        )
        assert is_allowed_origin(req_spoof_prepend, saas_settings, db=db) is False
        assert resolve_trusted_request_host(req_spoof_prepend, saas_settings) == "bisect.acme.com"

        # 3. Verified active custom domain from trusted proxy CIDR is allowed.
        req_valid_custom = _make_starlette_request(
            client_host="10.0.0.5",
            headers={
                "Origin": "https://bisect.acme.com",
                "X-Forwarded-Host": "evil.attacker.com, bisect.acme.com",
                "X-Forwarded-Proto": "http, https",
            },
        )
        assert is_trusted_proxy_request(req_valid_custom, saas_settings) is True
        assert is_allowed_origin(req_valid_custom, saas_settings, db=db) is True

        # 4. Untrusted public peer IP spoofing X-Forwarded-Host of an active custom domain is REJECTED.
        req_untrusted_peer = _make_starlette_request(
            client_host="203.0.113.5",
            headers={
                "Origin": "https://bisect.acme.com",
                "Host": "saas.bisect.example.com",
                "X-Forwarded-Host": "bisect.acme.com",
                "X-Forwarded-Proto": "https",
            },
        )
        assert is_trusted_proxy_request(req_untrusted_peer, saas_settings) is False
        assert resolve_trusted_request_host(req_untrusted_peer, saas_settings) == "saas.bisect.example.com"
        assert is_allowed_origin(req_untrusted_peer, saas_settings, db=db) is False

        # 5. Unverified (pending) custom domain is REJECTED even from a trusted proxy.
        req_pending_custom = _make_starlette_request(
            client_host="127.0.0.1",
            headers={
                "Origin": "https://bisect.pending.com",
                "X-Forwarded-Host": "bisect.pending.com",
                "X-Forwarded-Proto": "https",
            },
        )
        assert is_allowed_origin(req_pending_custom, saas_settings, db=db) is False

        # 5b. Non-default port mismatch on verified custom domain is REJECTED.
        req_port_mismatch = _make_starlette_request(
            client_host="10.0.0.5",
            headers={
                "Origin": "https://bisect.acme.com",
                "X-Forwarded-Host": "bisect.acme.com:8443",
                "X-Forwarded-Proto": "https",
            },
        )
        assert is_allowed_origin(req_port_mismatch, saas_settings, db=db) is False

        # 6. Direct Host spoofing without DB-verified custom domain is REJECTED in self_hosted too.
        self_hosted = Settings(
            _env_file=None,
            deployment_mode="self_hosted",
            public_url="https://bisect.internal.example",
            cors_origins="https://bisect.internal.example",
        )
        req_self_host_spoof = _make_starlette_request(
            client_host="127.0.0.1",
            headers={
                "Origin": "https://evil.example",
                "X-Forwarded-Host": "evil.example",
                "X-Forwarded-Proto": "https",
            },
        )
        assert is_allowed_origin(req_self_host_spoof, self_hosted, db=db) is False


# ===========================================================================
# Round-2 Bisect Review hardening regressions (run #4190 findings)
# ===========================================================================


def test_slack_bot_single_org_self_hosted_fallback_enforces_team_and_uninstall_checks() -> None:
    sf = _make_session_factory()
    settings = Settings(
        _env_file=None,
        deployment_mode="self_hosted",
        slack_signing_secret="solo-signing-secret",
    )

    # 1. Single uninstalled org must be rejected in fallback (even without team_id or for url_verification).
    with sf() as db:
        org = Organization(
            github_account_id=901,
            github_login="solo-org",
            account_type="Organization",
            installation_id=9010,
            installation_status="uninstalled",
            slack_team_id=None,
        )
        db.add(org)
        db.commit()
        org_id = org.id

        assert resolve_slack_event_binding(db, settings, team_id=None) == (
            None,
            None,
            "slack_org_uninstalled",
        )
        assert resolve_slack_event_binding(db, settings, team_id="T_ANY") == (
            None,
            None,
            "slack_org_uninstalled",
        )
        assert resolve_slack_event_binding(
            db, settings, team_id=None, allow_url_verification_fallback=True
        ) == (None, None, "slack_org_uninstalled")

    # 2. Active single org with configured slack_team_id rejects foreign/missing workspaces.
    with sf() as db:
        org = db.get(Organization, org_id)
        assert org is not None
        org.installation_status = "active"
        org.slack_team_id = "T_SOLO"
        db.commit()

        assert resolve_slack_event_binding(db, settings, team_id="T_SOLO") == (
            org_id,
            "solo-signing-secret",
            None,
        )
        assert resolve_slack_event_binding(db, settings, team_id="T_FOREIGN") == (
            None,
            None,
            "slack_team_mismatch",
        )
        assert resolve_slack_event_binding(db, settings, team_id=None) == (
            None,
            None,
            "slack_team_mismatch",
        )
        assert resolve_slack_event_binding(
            db, settings, team_id="T_FOREIGN", allow_url_verification_fallback=True
        ) == (None, None, "slack_team_mismatch")
        # url_verification without team_id is still permitted for signature validation.
        assert resolve_slack_event_binding(
            db, settings, team_id=None, allow_url_verification_fallback=True
        ) == (org_id, "solo-signing-secret", None)

    # 3. Active single org without slack_team_id retains legacy single-org fallback.
    with sf() as db:
        org = db.get(Organization, org_id)
        assert org is not None
        org.slack_team_id = None
        db.commit()
        assert resolve_slack_event_binding(db, settings, team_id=None) == (
            org_id,
            "solo-signing-secret",
            None,
        )


def test_forwarded_host_malformed_origin_or_host_port_returns_false_and_403() -> None:
    sf = _make_session_factory()
    with sf() as db:
        db.add(
            Organization(
                github_account_id=501,
                github_login="acme-ports",
                account_type="Organization",
                custom_domain="bisect.acme.com",
                custom_domain_status="active",
            )
        )
        db.commit()

    saas_settings = Settings(
        _env_file=None,
        deployment_mode="saas",
        public_url="https://saas.bisect.example.com",
        cors_origins="https://saas.bisect.example.com",
        require_auth=True,
        cookie_secure=True,
        session_secret="s" * 32,
        encryption_keys=Fernet.generate_key().decode("ascii"),
    )

    # Reject userinfo/path/whitespace parser confusion in Host / X-Forwarded-Host headers.
    assert normalize_host_header("bisect.acme.com:443@evil.com") == ""
    assert normalize_host_header("bisect.acme.com/path") == ""
    assert normalize_host_header("bisect.acme.com\\evil") == ""
    assert normalize_host_header("bisect.acme.com evil") == ""

    malformed_cases = [
        {"Origin": "https://bisect.acme.com:abc", "X-Forwarded-Host": "bisect.acme.com", "X-Forwarded-Proto": "https"},
        {"Origin": "https://bisect.acme.com:99999", "X-Forwarded-Host": "bisect.acme.com", "X-Forwarded-Proto": "https"},
        {"Origin": "https://[invalid", "X-Forwarded-Host": "bisect.acme.com", "X-Forwarded-Proto": "https"},
        {"Origin": "https://bisect.acme.com:443@evil.com", "X-Forwarded-Host": "bisect.acme.com", "X-Forwarded-Proto": "https"},
        {"Origin": "https://bisect.acme.com", "X-Forwarded-Host": "bisect.acme.com:443@evil.com", "X-Forwarded-Proto": "https"},
        {"Origin": "https://bisect.acme.com", "X-Forwarded-Host": "bisect.acme.com:abc", "X-Forwarded-Proto": "https"},
        {"Origin": "https://bisect.acme.com", "X-Forwarded-Host": "bisect.acme.com:99999", "X-Forwarded-Proto": "https"},
        {"Origin": "https://bisect.acme.com", "X-Forwarded-Host": "bisect.acme.com:0", "X-Forwarded-Proto": "https"},
    ]
    with sf() as db:
        for hdrs in malformed_cases:
            req = _make_starlette_request(client_host="10.0.0.5", headers=hdrs)
            assert is_allowed_origin(req, saas_settings, db=db) is False

    # End-to-end HTTP middleware returns 403 (never 500) on malformed Origin/Host ports.
    app = create_app(saas_settings)

    def _override_db():
        with sf() as sess:
            yield sess

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app, raise_server_exceptions=False)
    for hdrs in (
        {"Origin": "https://bisect.acme.com:abc", "Host": "bisect.acme.com"},
        {"Origin": "https://bisect.acme.com:99999", "Host": "bisect.acme.com"},
        {"Origin": "https://bisect.acme.com:443@evil.com", "Host": "bisect.acme.com"},
        {
            "Origin": "https://bisect.acme.com",
            "X-Forwarded-Host": "bisect.acme.com:443@evil.com",
            "X-Forwarded-Proto": "https",
        },
        {
            "Origin": "https://bisect.acme.com",
            "X-Forwarded-Host": "bisect.acme.com:abc",
            "X-Forwarded-Proto": "https",
        },
        {
            "Origin": "https://bisect.acme.com",
            "X-Forwarded-Host": "bisect.acme.com:99999",
            "X-Forwarded-Proto": "https",
        },
    ):
        resp = client.post("/api/settings/repos/1/sync-gate", headers=hdrs)
        assert resp.status_code == 403, f"Expected 403 for {hdrs}, got {resp.status_code}"


def test_single_repo_token_live_pr_context_falls_back_per_repo_on_422_and_large_batches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sf = _make_session_factory()
    with sf() as db:
        org = Organization(
            github_account_id=701,
            github_login="batch-org",
            account_type="Organization",
            installation_id=7010,
            installation_status="active",
        )
        db.add(org)
        db.flush()
        repo_stale = Repo(
            org_id=org.id,
            github_id=7101,
            full_name="batch-org/repo-deleted",
            name="repo-deleted",
            default_branch="main",
        )
        repo_good = Repo(
            org_id=org.id,
            github_id=7102,
            full_name="batch-org/repo-healthy",
            name="repo-healthy",
            default_branch="main",
        )
        db.add_all([repo_stale, repo_good])
        db.flush()
        pr_stale = PullRequest(
            repo_id=repo_stale.id,
            number=1,
            github_id=8001,
            node_id="PR_NODE_STALE_422",
            title="Stale PR",
            author_login="alice",
            state="OPEN",
            base_ref="main",
            head_ref="feat/stale",
            head_sha="a" * 40,
            created_at_github=datetime.now(UTC),
            updated_at_github=datetime.now(UTC),
        )
        pr_good = PullRequest(
            repo_id=repo_good.id,
            number=2,
            github_id=8002,
            node_id="PR_NODE_GOOD_422",
            title="Healthy PR",
            author_login="bob",
            state="OPEN",
            base_ref="main",
            head_ref="feat/good",
            head_sha="b" * 40,
            created_at_github=datetime.now(UTC),
            updated_at_github=datetime.now(UTC),
        )
        db.add_all([pr_stale, pr_good])
        db.commit()
        org_id = org.id

    settings = Settings(
        _env_file=None,
        github_org="batch-org",
        github_token="ghp_test",
    )
    requested_scopes: list[list[str] | None] = []

    class _FakeLiveGh:
        def __init__(self, scope: list[str] | None) -> None:
            self.scope = scope

        def graphql(self, _query: str, variables: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            nodes = []
            for nid in variables.get("ids") or []:
                if nid == "PR_NODE_GOOD_422":
                    nodes.append(
                        {
                            "id": "PR_NODE_GOOD_422",
                            "state": "OPEN",
                            "isDraft": False,
                            "headRefOid": "b" * 40,
                            "mergeable": "MERGEABLE",
                            "mergeStateStatus": "CLEAN",
                            "reviewDecision": "APPROVED",
                        }
                    )
            return {"nodes": nodes}

        def close(self) -> None:
            return None

    def _fake_create_gh(_s: Settings, **kwargs: Any) -> _FakeLiveGh:
        repos = kwargs.get("repositories")
        requested_scopes.append(list(repos) if repos is not None else None)
        if repos and "repo-deleted" in repos:
            req = httpx.Request("POST", "https://api.github.com/app/installations/7010/access_tokens")
            resp = httpx.Response(422, request=req, json={"message": "Unprocessable Entity"})
            raise httpx.HTTPStatusError("422", request=req, response=resp)
        return _FakeLiveGh(repos)

    monkeypatch.setattr(pr_context_mod, "create_github_client", _fake_create_gh)
    for nid in ("PR_NODE_STALE_422", "PR_NODE_GOOD_422"):
        pr_context_mod._LIVE_PR_CACHE.pop(nid, None)

    try:
        with sf() as db:
            prs = list(db.query(PullRequest).order_by(PullRequest.id.asc()).all())
            updated = pr_context_mod.refresh_open_prs_live_context(
                db, settings, prs, org_id=org_id
            )
            assert updated == 1
            refreshed_good = db.query(PullRequest).filter_by(node_id="PR_NODE_GOOD_422").one()
            assert refreshed_good.mergeable == "MERGEABLE"
            assert refreshed_good.merge_state_status == "CLEAN"
            assert refreshed_good.review_decision == "APPROVED"

        assert requested_scopes == [
            ["repo-deleted", "repo-healthy"],
            ["repo-deleted"],
            ["repo-healthy"],
        ]

        # When repo count exceeds _MAX_BATCH_TOKEN_REPOS, skip batched token and scope per-repo directly.
        requested_scopes.clear()
        for nid in ("PR_NODE_STALE_422", "PR_NODE_GOOD_422"):
            pr_context_mod._LIVE_PR_CACHE.pop(nid, None)
        monkeypatch.setattr(pr_context_mod, "_MAX_BATCH_TOKEN_REPOS", 1)
        with sf() as db:
            for pr in db.query(PullRequest).all():
                pr.github_context_synced_at = None
            db.commit()
            prs = list(db.query(PullRequest).order_by(PullRequest.id.asc()).all())
            updated2 = pr_context_mod.refresh_open_prs_live_context(
                db, settings, prs, org_id=org_id
            )
            assert updated2 == 1
        assert requested_scopes == [["repo-deleted"], ["repo-healthy"]]
    finally:
        for nid in ("PR_NODE_STALE_422", "PR_NODE_GOOD_422"):
            pr_context_mod._LIVE_PR_CACHE.pop(nid, None)


def test_single_repo_token_bulk_gate_sync_isolates_per_repo_422_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sf = _make_session_factory()
    with sf() as db:
        repo_stale = Repo(
            full_name="roe-ai/deleted-repo",
            name="deleted-repo",
            reviews_enabled=True,
            trigger_mode="push",
            auto_approve_on_5=False,
            auto_merge_enabled=False,
        )
        repo_good = Repo(
            full_name="roe-ai/healthy-repo",
            name="healthy-repo",
            reviews_enabled=True,
            trigger_mode="push",
            auto_approve_on_5=False,
            auto_merge_enabled=False,
        )
        db.add_all([repo_stale, repo_good])
        db.commit()
        stale_id = repo_stale.id
        good_id = repo_good.id

    seen_repo_scopes: list[list[str] | None] = []

    class _FakeGateGh:
        def __enter__(self) -> _FakeGateGh:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def set_request_policy(self, **_kw: Any) -> None:
            return None

        def list_repository_rulesets(
            self, _owner: str, _repo: str, *, includes_parents: bool = False
        ) -> list[dict[str, Any]]:
            return []

        def create_repository_ruleset(
            self, _owner: str, _repo: str, payload: dict[str, Any]
        ) -> dict[str, Any]:
            return {"id": 901, **payload}

    def _fake_create_gh(_s: Settings, **kwargs: Any) -> _FakeGateGh:
        repos = kwargs.get("repositories")
        seen_repo_scopes.append(list(repos) if repos is not None else None)
        if repos == ["deleted-repo"]:
            req = httpx.Request("POST", "https://api.github.com/app/installations/1/access_tokens")
            resp = httpx.Response(422, request=req, json={"message": "Repository not found"})
            raise httpx.HTTPStatusError("422", request=req, response=resp)
        return _FakeGateGh()

    monkeypatch.setattr("roe_bisect.server.app.create_github_client", _fake_create_gh)
    settings = Settings(
        _env_file=None, require_auth=False, github_token="ghp_test", github_app_id="777"
    )
    app = create_app(settings_override=settings)

    def _override_db():
        with sf() as sess:
            yield sess

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    resp = client.patch(
        "/api/settings/repos/bulk",
        json={"repo_ids": [stale_id, good_id], "patch": {"auto_approve_on_5": True}},
    )
    assert resp.status_code == 200
    assert seen_repo_scopes == [["deleted-repo"], ["healthy-repo"]]

    with sf() as db:
        stale_row = db.get(Repo, stale_id)
        good_row = db.get(Repo, good_id)
        assert stale_row is not None and good_row is not None
        assert stale_row.github_ruleset_id is None
        assert stale_row.github_gate_sync_error is not None
        assert good_row.github_ruleset_id == 901
        assert good_row.github_gate_sync_error is None


def test_forwarded_host_uvicorn_entrypoints_disable_proxy_headers_middleware(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import inspect

    from typer.testing import CliRunner

    import roe_bisect.cli as cli_mod

    sig = inspect.signature(serve_all_mod.run_serve_all)
    assert sig.parameters["proxy_headers"].default is False
    assert sig.parameters["forwarded_allow_ips"].default != "*"

    captured_run: dict[str, Any] = {}
    monkeypatch.setattr(cli_mod.uvicorn, "run", lambda *a, **kw: captured_run.update(kw))
    result = CliRunner().invoke(cli_mod.app, ["serve", "--host", "127.0.0.1", "--port", "8123"])
    assert result.exit_code == 0, result.output
    assert captured_run.get("proxy_headers") is False

    for rel in (
        "docker-compose.yml",
        "api/Dockerfile",
        "cloud/src/container.ts",
    ):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "--proxy-headers" not in text, f"{rel} must not enable --proxy-headers"
        assert "--forwarded-allow-ips" not in text, f"{rel} must not pass --forwarded-allow-ips"
        assert "--no-proxy-headers" in text, f"{rel} must pass --no-proxy-headers to uvicorn"
