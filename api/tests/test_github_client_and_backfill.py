from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from roe_bisect.async_github import AsyncGitHubClient
from roe_bisect.backfill.github_org import backfill_github_org
from roe_bisect.github_app import GitHubAppAuth
from roe_bisect.github_client import GitHubClient, is_nested_forbidden_graphql_error
from roe_bisect.models import Base, PullRequest, Repo


def _make_sqlite_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    return factory()


def test_github_client_refreshes_token_once_on_401_even_with_zero_retries() -> None:
    seen_auth: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        seen_auth.append(auth)
        if auth == "Bearer expired-tok":
            return httpx.Response(401, json={"message": "Bad credentials"})
        return httpx.Response(200, json={"ok": True})

    refresh_calls = 0

    def refresh() -> str:
        nonlocal refresh_calls
        refresh_calls += 1
        return "fresh-tok"

    gh = GitHubClient(token="expired-tok", max_retries=0, token_refresher=refresh)
    gh._client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        data = gh.rest_get("repos/acme/demo")
    finally:
        gh.close()

    assert data == {"ok": True}
    assert refresh_calls == 1
    assert gh.token == "fresh-tok"
    assert seen_auth == ["Bearer expired-tok", "Bearer fresh-tok"]


def test_github_client_does_not_loop_if_401_persists_after_refresh() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "Bad credentials"})

    refresh_calls = 0

    def refresh() -> str:
        nonlocal refresh_calls
        refresh_calls += 1
        return "still-bad"

    gh = GitHubClient(token="expired-tok", max_retries=2, token_refresher=refresh)
    gh._client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            gh.rest_get("repos/acme/demo")
        assert exc_info.value.response.status_code == 401
    finally:
        gh.close()

    assert refresh_calls == 1


def test_async_github_client_refreshes_token_once_on_401() -> None:
    seen_auth: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        seen_auth.append(auth)
        if auth == "Bearer stale-async":
            return httpx.Response(401, json={"message": "Bad credentials"})
        return httpx.Response(200, json={"ok": True})

    refresh_calls = 0

    async def provider() -> str:
        return "stale-async"

    async def refresher() -> str:
        nonlocal refresh_calls
        refresh_calls += 1
        return "fresh-async"

    async def _run() -> Any:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            gh = AsyncGitHubClient(
                token_provider=provider,
                token_refresher=refresher,
                http_client=http_client,
                max_retries=0,
            )
            return await gh.rest_get("repos/acme/demo")

    data = asyncio.run(_run())

    assert data == {"ok": True}
    assert refresh_calls == 1
    assert seen_auth == ["Bearer stale-async", "Bearer fresh-async"]


def test_github_app_auth_force_refresh_bypasses_cached_token(monkeypatch: pytest.MonkeyPatch) -> None:
    minted = ["tok-1", "tok-2"]

    def handler(request: httpx.Request) -> httpx.Response:
        tok = minted.pop(0)
        return httpx.Response(
            201,
            json={
                "token": tok,
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            },
        )

    auth = GitHubAppAuth(app_id="123", private_key_pem="unused", org="acme", installation_id=42)
    monkeypatch.setattr(auth, "build_app_jwt", lambda now=None: "fake-jwt")
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        first = auth.get_installation_token(client=client)
        cached = auth.get_installation_token(client=client)
        refreshed = auth.get_installation_token(client=client, force_refresh=True)

    assert first == "tok-1"
    assert cached == "tok-1"
    assert refreshed == "tok-2"


def test_graphql_allow_partial_forbidden_ignores_nested_rollup_errors_only() -> None:
    nested_err = {
        "type": "FORBIDDEN",
        "path": [
            "repository",
            "pullRequests",
            "nodes",
            0,
            "commits",
            "nodes",
            0,
            "commit",
            "statusCheckRollup",
            "contexts",
            "nodes",
            0,
        ],
        "message": "Resource not accessible by integration",
    }
    assert is_nested_forbidden_graphql_error(nested_err) is True
    assert is_nested_forbidden_graphql_error({"type": "FORBIDDEN", "path": ["repository"], "message": "Resource not accessible by integration"}) is False
    assert is_nested_forbidden_graphql_error({"type": "INTERNAL", "path": ["a", "b"], "message": "boom"}) is False

    payloads: list[dict[str, Any]] = [
        # 1. Partial nested FORBIDDEN with populated data -> allowed when allow_partial_forbidden=True
        {
            "data": {"repository": {"pullRequests": {"nodes": [{"number": 1}]}}},
            "errors": [nested_err],
        },
        # 2. Same response with allow_partial_forbidden=False -> raises
        {
            "data": {"repository": {"pullRequests": {"nodes": [{"number": 1}]}}},
            "errors": [nested_err],
        },
        # 3. Top-level FORBIDDEN with repository=None -> MUST raise even with allow_partial_forbidden=True
        {
            "data": {"repository": None},
            "errors": [{"type": "FORBIDDEN", "path": ["repository"], "message": "Resource not accessible by integration"}],
        },
        # 4. Mixed FORBIDDEN + non-FORBIDDEN error -> MUST raise
        {
            "data": {"repository": {"pullRequests": {"nodes": []}}},
            "errors": [nested_err, {"type": "RATE_LIMITED", "path": ["repository", "pullRequests"], "message": "API rate limit exceeded"}],
        },
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payloads.pop(0))

    gh = GitHubClient(token="tok", max_retries=0)
    gh._client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        data = gh.graphql("query {}", {}, allow_partial_forbidden=True)
        assert data["repository"]["pullRequests"]["nodes"] == [{"number": 1}]

        with pytest.raises(RuntimeError, match="Resource not accessible by integration"):
            gh.graphql("query {}", {}, allow_partial_forbidden=False)

        with pytest.raises(RuntimeError, match="Resource not accessible by integration"):
            gh.graphql("query {}", {}, allow_partial_forbidden=True)

        with pytest.raises(RuntimeError, match="API rate limit exceeded"):
            gh.graphql("query {}", {}, allow_partial_forbidden=True)
    finally:
        gh.close()


def test_backfill_github_org_tolerates_partial_forbidden_and_continues_past_repo_error() -> None:
    session = _make_sqlite_session()
    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/members"):
            return httpx.Response(200, json=[])
        if request.url.path.endswith("/teams"):
            return httpx.Response(200, json=[])
        if request.url.path.endswith("/repos"):
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 101,
                        "full_name": "acme/broken-repo",
                        "name": "broken-repo",
                        "default_branch": "main",
                        "private": True,
                        "archived": False,
                        "fork": False,
                        "pushed_at": now_iso,
                    },
                    {
                        "id": 102,
                        "full_name": "acme/website",
                        "name": "website",
                        "default_branch": "main",
                        "private": True,
                        "archived": False,
                        "fork": False,
                        "pushed_at": now_iso,
                    },
                ],
            )
        if request.url.path == "/graphql":
            body = httpx.Response(200, content=request.content).json()
            repo_name = body["variables"]["name"]
            if repo_name == "broken-repo":
                return httpx.Response(
                    200,
                    json={
                        "data": {"repository": None},
                        "errors": [{"type": "NOT_FOUND", "path": ["repository"], "message": "Could not resolve"}],
                    },
                )
            return httpx.Response(
                200,
                json={
                    "data": {
                        "repository": {
                            "pullRequests": {
                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                                "nodes": [
                                    {
                                        "databaseId": 5001,
                                        "id": "PR_kwDO_test",
                                        "number": 7,
                                        "title": "Update hero copy",
                                        "body": "",
                                        "state": "OPEN",
                                        "isDraft": False,
                                        "isCrossRepository": False,
                                        "mergeable": "MERGEABLE",
                                        "mergeStateStatus": "CLEAN",
                                        "reviewDecision": None,
                                        "url": "https://github.com/acme/website/pull/7",
                                        "baseRefName": "main",
                                        "headRefName": "feat/copy",
                                        "baseRefOid": "a" * 40,
                                        "headRefOid": "b" * 40,
                                        "mergeCommit": None,
                                        "additions": 3,
                                        "deletions": 1,
                                        "changedFiles": 1,
                                        "commits": {
                                            "totalCount": 1,
                                            "nodes": [
                                                {
                                                    "commit": {
                                                        "oid": "b" * 40,
                                                        "statusCheckRollup": {
                                                            "state": "SUCCESS",
                                                            "contexts": {"nodes": [None]},
                                                        },
                                                    }
                                                }
                                            ],
                                        },
                                        "reviewRequests": {"nodes": []},
                                        "createdAt": now_iso,
                                        "updatedAt": now_iso,
                                        "mergedAt": None,
                                        "closedAt": None,
                                        "author": {"__typename": "User", "login": "alice", "avatarUrl": None},
                                        "labels": {"nodes": []},
                                        "reviews": {"nodes": []},
                                    }
                                ],
                            }
                        }
                    },
                    "errors": [
                        {
                            "type": "FORBIDDEN",
                            "path": [
                                "repository",
                                "pullRequests",
                                "nodes",
                                0,
                                "commits",
                                "nodes",
                                0,
                                "commit",
                                "statusCheckRollup",
                                "contexts",
                                "nodes",
                                0,
                            ],
                            "message": "Resource not accessible by integration",
                        }
                    ],
                },
            )
        return httpx.Response(404)

    gh = GitHubClient(token="tok", max_retries=0)
    gh._client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        summary = backfill_github_org(session, gh, org="acme", days=2)
    finally:
        gh.close()

    assert summary.repos_synced == 2
    assert summary.repo_errors == 1
    assert summary.prs_synced == 1
    repos = session.scalars(select(Repo).order_by(Repo.full_name)).all()
    assert [r.full_name for r in repos] == ["acme/broken-repo", "acme/website"]
    prs = session.scalars(select(PullRequest)).all()
    assert len(prs) == 1
    assert prs[0].number == 7
    assert prs[0].checks_state == "SUCCESS"
