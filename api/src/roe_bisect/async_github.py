"""Async GitHub REST + GraphQL client with shared HTTP/2 pool, async rate-limit backoff, and App token cache."""
from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import logging
import time
import weakref
from collections.abc import Awaitable, Callable, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import jwt
from sqlalchemy.orm import Session

from roe_bisect.config import Settings
from roe_bisect.github_app import has_configured_github_app, normalize_token_repositories
from roe_bisect.github_client import (
    is_nested_forbidden_graphql_error,
    resolve_github_token,
)
from roe_bisect.org_service import get_platform_github_app_credentials

logger = logging.getLogger(__name__)

REST_BASE = "https://api.github.com"
GRAPHQL_URL = "https://api.github.com/graphql"
REFRESH_SKEW_SECONDS = 300
_MAX_CACHED_TOKENS = 256

_HTTP2_AVAILABLE = importlib.util.find_spec("h2") is not None

_shared_clients: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = (
    weakref.WeakKeyDictionary()
)


def _build_async_http_client(*, timeout: float = 60.0) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        http2=_HTTP2_AVAILABLE,
        timeout=httpx.Timeout(timeout),
        limits=httpx.Limits(max_connections=128, max_keepalive_connections=32),
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "bisect/0.1.0",
        },
    )


def get_shared_github_http_client(*, timeout: float = 60.0) -> httpx.AsyncClient:
    """Return the shared per-loop `httpx.AsyncClient` (HTTP/2 when `h2` is installed)."""
    loop = asyncio.get_running_loop()
    client = _shared_clients.get(loop)
    if client is None or client.is_closed:
        client = _build_async_http_client(timeout=timeout)
        _shared_clients[loop] = client
    return client


async def close_shared_github_http_client() -> None:
    """Close the shared GitHub `httpx.AsyncClient` bound to the current event loop, if any."""
    loop = asyncio.get_running_loop()
    client = _shared_clients.pop(loop, None)
    if client is not None and not client.is_closed:
        await client.aclose()


class AsyncGitHubAppAuth:
    """Async GitHub App RS256 JWT + per-installation cached access token provider."""

    def __init__(
        self,
        *,
        app_id: str,
        private_key_pem: str,
        org: str,
        installation_id: int | None = None,
        timeout: float = 30.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.app_id = str(app_id).strip()
        self.private_key_pem = private_key_pem
        self.org = org
        self._installation_id = installation_id
        self._timeout = timeout
        self._http_client = http_client
        self._cached_tokens: dict[tuple[int, tuple[str, ...] | None], tuple[str, float]] = {}
        self._locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
            weakref.WeakKeyDictionary()
        )

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        db: Session | None = None,
        installation_id: int | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> AsyncGitHubAppAuth:
        resolved_inst_id = (
            installation_id if installation_id is not None else settings.github_app_installation_id
        )
        if settings.github_app_id and settings.github_app_private_key_path:
            pem_path = Path(settings.github_app_private_key_path)
            if not pem_path.is_file():
                raise FileNotFoundError(f"GitHub App private key not found at {pem_path}")
            return cls(
                app_id=settings.github_app_id,
                private_key_pem=pem_path.read_text(encoding="utf-8"),
                org=settings.github_org,
                installation_id=resolved_inst_id,
                http_client=http_client,
            )
        if db is not None:
            creds = get_platform_github_app_credentials(db, settings)
            if creds is not None:
                return cls(
                    app_id=creds["app_id"],
                    private_key_pem=creds["pem"],
                    org=settings.github_org,
                    installation_id=resolved_inst_id,
                    http_client=http_client,
                )
        pem_env = settings.normalized_github_app_private_key_pem
        if settings.github_app_id and pem_env:
            return cls(
                app_id=settings.github_app_id,
                private_key_pem=pem_env,
                org=settings.github_org,
                installation_id=resolved_inst_id,
                http_client=http_client,
            )
        raise RuntimeError(
            "GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY_PATH or GITHUB_APP_PRIVATE_KEY_PEM "
            "(or DB platform_github_app) must be configured."
        )

    def _lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lk = self._locks.get(loop)
        if lk is None:
            lk = asyncio.Lock()
            self._locks[loop] = lk
        return lk

    def _client(self) -> httpx.AsyncClient:
        if self._http_client is not None:
            return self._http_client
        return get_shared_github_http_client(timeout=self._timeout)

    def build_app_jwt(self, *, now: float | None = None) -> str:
        ts = int(time.time() if now is None else now)
        payload = {
            "iat": ts - 60,
            "exp": ts + 540,
            "iss": self.app_id,
        }
        token = jwt.encode(payload, self.private_key_pem, algorithm="RS256")
        return token if isinstance(token, str) else token.decode("ascii")

    def _app_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.build_app_jwt()}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "bisect/0.1.0",
        }

    async def resolve_installation_id(self) -> int:
        if self._installation_id is not None:
            return self._installation_id
        http = self._client()
        headers = self._app_headers()
        resp = await http.get(
            f"{REST_BASE}/orgs/{self.org}/installation",
            headers=headers,
            timeout=self._timeout,
        )
        if resp.status_code == 200:
            self._installation_id = int(resp.json()["id"])
            return self._installation_id
        list_resp = await http.get(
            f"{REST_BASE}/app/installations",
            headers=headers,
            timeout=self._timeout,
        )
        list_resp.raise_for_status()
        installations = list_resp.json()
        for inst in installations:
            acct = (inst.get("account") or {}).get("login", "")
            if acct.lower() == self.org.lower():
                self._installation_id = int(inst["id"])
                return self._installation_id
        if len(installations) == 1:
            self._installation_id = int(installations[0]["id"])
            return self._installation_id
        raise RuntimeError(
            f"No GitHub App installation found for org {self.org!r}. "
            "Set GITHUB_APP_INSTALLATION_ID explicitly or install the app on the org."
        )

    async def get_installation_token(
        self,
        *,
        installation_id: int | None = None,
        repositories: Sequence[str] | None = None,
        force_refresh: bool = False,
    ) -> str:
        repo_scope = normalize_token_repositories(repositories)
        async with self._lock():
            inst_id = installation_id or await self.resolve_installation_id()
            cache_key = (inst_id, repo_scope)
            cached = self._cached_tokens.get(cache_key)
            now = time.time()
            if not force_refresh and cached and cached[1] - REFRESH_SKEW_SECONDS > now:
                return cached[0]

            http = self._client()
            post_kwargs: dict[str, Any] = {
                "headers": self._app_headers(),
                "timeout": self._timeout,
            }
            if repo_scope is not None:
                post_kwargs["json"] = {"repositories": list(repo_scope)}
            resp = await http.post(
                f"{REST_BASE}/app/installations/{inst_id}/access_tokens",
                **post_kwargs,
            )
            resp.raise_for_status()
            body = resp.json()
            token = str(body["token"])
            expires_raw = body.get("expires_at")
            expires_at = (
                datetime.fromisoformat(expires_raw.replace("Z", "+00:00")).timestamp()
                if expires_raw
                else now + 3000
            )
            if len(self._cached_tokens) >= _MAX_CACHED_TOKENS:
                expired_keys = [
                    k for k, (_, exp) in self._cached_tokens.items() if exp - REFRESH_SKEW_SECONDS <= now
                ]
                for k in expired_keys:
                    self._cached_tokens.pop(k, None)
                if len(self._cached_tokens) >= _MAX_CACHED_TOKENS:
                    self._cached_tokens.clear()
            self._cached_tokens[cache_key] = (token, expires_at)
            return token


_async_app_auth_key: tuple[str, str, str, int | None] | None = None
_async_app_auth_instance: AsyncGitHubAppAuth | None = None


def clear_async_github_app_auth_cache() -> None:
    """Clear the cached `AsyncGitHubAppAuth` singleton."""
    global _async_app_auth_key, _async_app_auth_instance
    _async_app_auth_key = None
    _async_app_auth_instance = None


def get_async_github_app_auth(
    settings: Settings, *, db: Session | None = None
) -> AsyncGitHubAppAuth:
    global _async_app_auth_key, _async_app_auth_instance
    if settings.github_app_id and settings.github_app_private_key_path:
        key = (
            str(settings.github_app_id),
            str(settings.github_app_private_key_path),
            settings.github_org,
            settings.github_app_installation_id,
        )
        if _async_app_auth_instance is None or _async_app_auth_key != key:
            _async_app_auth_instance = AsyncGitHubAppAuth.from_settings(settings)
            _async_app_auth_key = key
        return _async_app_auth_instance

    if db is not None:
        creds = get_platform_github_app_credentials(db, settings)
        if creds is not None:
            pem_fp = hashlib.sha256(creds["pem"].encode("utf-8")).hexdigest()[:16]
            key = (
                f"db:{creds['app_id']}",
                pem_fp,
                settings.github_org,
                settings.github_app_installation_id,
            )
            if _async_app_auth_instance is None or _async_app_auth_key != key:
                _async_app_auth_instance = AsyncGitHubAppAuth(
                    app_id=creds["app_id"],
                    private_key_pem=creds["pem"],
                    org=settings.github_org,
                    installation_id=settings.github_app_installation_id,
                )
                _async_app_auth_key = key
            return _async_app_auth_instance

    pem_env = settings.normalized_github_app_private_key_pem
    if settings.github_app_id and pem_env:
        pem_fp = hashlib.sha256(pem_env.encode("utf-8")).hexdigest()[:16]
        key = (
            f"env-pem:{settings.github_app_id}",
            pem_fp,
            settings.github_org,
            settings.github_app_installation_id,
        )
        if _async_app_auth_instance is None or _async_app_auth_key != key:
            _async_app_auth_instance = AsyncGitHubAppAuth(
                app_id=settings.github_app_id,
                private_key_pem=pem_env,
                org=settings.github_org,
                installation_id=settings.github_app_installation_id,
            )
            _async_app_auth_key = key
        return _async_app_auth_instance

    return AsyncGitHubAppAuth.from_settings(settings)


class AsyncGitHubClient:
    """Async GitHub REST + GraphQL client backed by a shared HTTP/2 `httpx.AsyncClient`."""

    REST_BASE = REST_BASE
    GRAPHQL_URL = GRAPHQL_URL

    def __init__(
        self,
        token: str | None = None,
        *,
        token_provider: Callable[[], Awaitable[str]] | None = None,
        token_refresher: Callable[[], Awaitable[str]] | None = None,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 60.0,
        max_retries: int = 5,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._static_token = token.strip() if token else None
        self._token_provider = token_provider
        self._token_refresher = token_refresher
        self._http_client = http_client
        self._owns_client = False
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self._sleep = sleep_fn
        self._last_token: str | None = self._static_token

    @property
    def token(self) -> str:
        return self._last_token or self._static_token or ""

    async def _resolve_token(self) -> str:
        if self._token_provider is not None:
            tok = (await self._token_provider()).strip()
            self._last_token = tok
            return tok
        if self._static_token:
            return self._static_token
        resolved = await asyncio.to_thread(resolve_github_token, None)
        self._static_token = resolved
        self._last_token = resolved
        return resolved

    def _client(self) -> httpx.AsyncClient:
        if self._http_client is not None:
            return self._http_client
        return get_shared_github_http_client(timeout=self.timeout)

    def set_request_policy(
        self, *, timeout: float | None = None, max_retries: int | None = None
    ) -> None:
        if timeout is not None:
            self.timeout = float(timeout)
        if max_retries is not None:
            self.max_retries = max(0, int(max_retries))

    async def aclose(self) -> None:
        if self._owns_client and self._http_client is not None and not self._http_client.is_closed:
            await self._http_client.aclose()

    async def __aenter__(self) -> AsyncGitHubClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def _auth_headers(self, extra_headers: dict[str, str] | None = None) -> dict[str, str]:
        tok = await self._resolve_token()
        headers = {
            "Authorization": f"Bearer {tok}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "bisect/0.1.0",
        }
        if extra_headers:
            headers.update(extra_headers)
        return headers

    async def _request_with_retry(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        delay = 2.0
        last_exc: Exception | None = None
        total_attempts = self.max_retries + 1
        client = self._client()
        extra_headers = kwargs.pop("headers", None)
        req_timeout = kwargs.pop("timeout", self.timeout)

        resp: httpx.Response | None = None
        refreshed_auth = False
        force_token: str | None = None
        attempt = 0
        while attempt < total_attempts:
            is_last = attempt >= total_attempts - 1
            if force_token is not None:
                headers = {
                    "Authorization": f"Bearer {force_token}",
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                    "User-Agent": "bisect/0.1.0",
                }
                if extra_headers:
                    headers.update(extra_headers)
                force_token = None
            else:
                headers = await self._auth_headers(extra_headers)
            try:
                resp = await client.request(
                    method, url, headers=headers, timeout=req_timeout, **kwargs
                )
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
                last_exc = exc
                if is_last:
                    raise
                logger.warning(
                    "Async GitHub transport error on %s (%s); retrying in %.1fs",
                    url,
                    exc,
                    delay,
                )
                await self._sleep(min(delay, 60.0))
                delay *= 2
                attempt += 1
                continue

            if resp.status_code == 401 and self._token_refresher is not None and not refreshed_auth:
                refreshed_auth = True
                try:
                    new_tok = (await self._token_refresher()).strip()
                except Exception as exc:
                    logger.warning("Async GitHub 401 token refresh failed on %s: %s", url, exc)
                    new_tok = ""
                if new_tok:
                    self._last_token = new_tok
                    force_token = new_tok
                    logger.warning(
                        "Async GitHub 401 on %s; refreshed installation token and retrying once",
                        url,
                    )
                    continue

            if not is_last and resp.status_code in (429, 500, 502, 503, 504):
                try:
                    retry_after = float(resp.headers.get("Retry-After", delay))
                except ValueError:
                    retry_after = delay
                logger.warning(
                    "Async GitHub %s on %s; retrying in %.1fs",
                    resp.status_code,
                    url,
                    retry_after,
                )
                await self._sleep(min(max(retry_after, 0.0), 60.0))
                delay *= 2
                attempt += 1
                continue

            if (
                not is_last
                and resp.status_code == 403
                and resp.headers.get("X-RateLimit-Remaining") == "0"
            ):
                try:
                    reset = int(resp.headers.get("X-RateLimit-Reset", "0"))
                except ValueError:
                    reset = 0
                sleep_s = max(5.0, min(reset - time.time() + 2.0, 120.0))
                logger.warning("Async GitHub primary rate limit reached; sleeping %.1fs", sleep_s)
                await self._sleep(sleep_s)
                attempt += 1
                continue

            if (
                not is_last
                and resp.status_code == 403
                and "secondary rate limit" in resp.text.lower()
            ):
                logger.warning("Async GitHub secondary rate limit hit; sleeping %.1fs", delay)
                await self._sleep(min(delay * 3, 90.0))
                delay *= 2
                attempt += 1
                continue

            resp.raise_for_status()
            return resp

        if last_exc is not None:
            raise last_exc
        assert resp is not None
        resp.raise_for_status()
        return resp

    async def rest_get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        url = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        return (await self._request_with_retry("GET", url, params=params)).json()

    async def rest_post(self, path: str, json_body: dict[str, Any] | None = None) -> Any:
        url = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        resp = await self._request_with_retry("POST", url, json=json_body)
        return resp.json() if resp.content else {}

    async def rest_patch(self, path: str, json_body: dict[str, Any] | None = None) -> Any:
        url = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        resp = await self._request_with_retry("PATCH", url, json=json_body)
        return resp.json() if resp.content else {}

    async def rest_put(self, path: str, json_body: dict[str, Any] | None = None) -> Any:
        url = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        resp = await self._request_with_retry("PUT", url, json=json_body)
        return resp.json() if resp.content else {}

    async def rest_delete(self, path: str) -> Any:
        url = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        resp = await self._request_with_retry("DELETE", url)
        return resp.json() if resp.content else {}

    async def rest_paginate(
        self, path: str, params: dict[str, Any] | None = None, max_pages: int = 100
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        query = dict(params or {})
        query.setdefault("per_page", 100)
        url: str | None = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        for _ in range(max_pages):
            if not url:
                break
            resp = await self._request_with_retry("GET", url, params=query)
            query = {}
            payload = resp.json()
            if isinstance(payload, list):
                results.extend(payload)
            else:
                break
            next_link = resp.links.get("next")
            url = next_link["url"] if next_link else None
        return results

    async def graphql(
        self,
        query: str,
        variables: dict[str, Any],
        *,
        allow_partial_forbidden: bool = False,
    ) -> dict[str, Any]:
        resp = await self._request_with_retry(
            "POST",
            self.GRAPHQL_URL,
            json={"query": query, "variables": variables},
        )
        body = resp.json()
        errors = body.get("errors")
        data = body.get("data")
        if errors:
            if (
                allow_partial_forbidden
                and isinstance(data, dict)
                and any(v is not None for v in data.values())
                and all(is_nested_forbidden_graphql_error(err) for err in errors)
            ):
                sample_path = ".".join(str(p) for p in (errors[0].get("path") or []))
                logger.debug(
                    "Ignoring %d partial async GitHub GraphQL FORBIDDEN field error(s) (sample path: %s)",
                    len(errors),
                    sample_path or "<unknown>",
                )
                return data
            msgs = "; ".join(err.get("message", str(err)) for err in errors)
            raise RuntimeError(f"GitHub GraphQL error: {msgs}")
        return data

    async def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        return await self.rest_get(f"repos/{owner}/{repo}/pulls/{number}")

    async def list_pr_issue_comments(
        self, owner: str, repo: str, number: int
    ) -> list[dict[str, Any]]:
        return await self.rest_paginate(f"repos/{owner}/{repo}/issues/{number}/comments")

    async def list_pr_reviews(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return await self.rest_paginate(f"repos/{owner}/{repo}/pulls/{number}/reviews")

    async def list_pr_review_comments(
        self, owner: str, repo: str, number: int
    ) -> list[dict[str, Any]]:
        return await self.rest_paginate(f"repos/{owner}/{repo}/pulls/{number}/comments")

    async def list_pr_review_threads(
        self, owner: str, repo: str, number: int
    ) -> list[dict[str, Any]]:
        query = """
        query($owner: String!, $repo: String!, $number: Int!, $cursor: String) {
          repository(owner: $owner, name: $repo) {
            pullRequest(number: $number) {
              reviewThreads(first: 100, after: $cursor) {
                pageInfo { hasNextPage endCursor }
                nodes {
                  id
                  isResolved
                  isOutdated
                  path
                  line
                  originalLine
                  comments(first: 20) {
                    nodes {
                      databaseId
                      author { __typename login }
                      body
                      createdAt
                    }
                  }
                }
              }
            }
          }
        }
        """
        threads: list[dict[str, Any]] = []
        cursor: str | None = None
        while True:
            data = await self.graphql(
                query, {"owner": owner, "repo": repo, "number": number, "cursor": cursor}
            )
            conn = (data.get("repository") or {}).get("pullRequest", {}).get("reviewThreads")
            if not conn:
                break
            threads.extend(conn.get("nodes") or [])
            if not conn["pageInfo"]["hasNextPage"]:
                break
            cursor = conn["pageInfo"]["endCursor"]
        return threads

    async def enable_auto_merge(
        self,
        pull_request_node_id: str,
        merge_method: str = "SQUASH",
        expected_head_oid: str | None = None,
    ) -> dict[str, Any]:
        mutation = """
        mutation($prId: ID!, $method: PullRequestMergeMethod!, $headOid: GitObjectID) {
          enablePullRequestAutoMerge(input: {
            pullRequestId: $prId,
            mergeMethod: $method,
            expectedHeadOid: $headOid
          }) {
            pullRequest {
              id
              number
              autoMergeRequest { enabledAt mergeMethod }
            }
          }
        }
        """
        return await self.graphql(
            mutation,
            {
                "prId": pull_request_node_id,
                "method": merge_method.upper(),
                "headOid": expected_head_oid,
            },
        )

    async def resolve_review_thread(self, thread_node_id: str) -> dict[str, Any]:
        mutation = """
        mutation($threadId: ID!) {
          resolveReviewThread(input: { threadId: $threadId }) {
            thread {
              id
              isResolved
            }
          }
        }
        """
        return await self.graphql(mutation, {"threadId": thread_node_id})

    async def create_issue_comment(
        self, owner: str, repo: str, number: int, body: str
    ) -> dict[str, Any]:
        return await self.rest_post(f"repos/{owner}/{repo}/issues/{number}/comments", {"body": body})

    async def reply_to_pull_request_review_comment(
        self, owner: str, repo: str, number: int, comment_id: int, body: str
    ) -> dict[str, Any]:
        return await self.rest_post(
            f"repos/{owner}/{repo}/pulls/{number}/comments/{comment_id}/replies",
            {"body": body},
        )

    async def get_pull_request_review_comment(
        self, owner: str, repo: str, comment_id: int
    ) -> dict[str, Any]:
        return await self.rest_get(f"repos/{owner}/{repo}/pulls/comments/{comment_id}")

    async def update_issue_comment(
        self, owner: str, repo: str, comment_id: int, body: str
    ) -> dict[str, Any]:
        return await self.rest_patch(
            f"repos/{owner}/{repo}/issues/comments/{comment_id}", {"body": body}
        )

    async def add_issue_comment_reaction(
        self, owner: str, repo: str, comment_id: int, content: str = "eyes"
    ) -> dict[str, Any]:
        return await self.rest_post(
            f"repos/{owner}/{repo}/issues/comments/{comment_id}/reactions",
            {"content": content},
        )

    async def add_pull_request_comment_reaction(
        self, owner: str, repo: str, comment_id: int, content: str = "eyes"
    ) -> dict[str, Any]:
        return await self.rest_post(
            f"repos/{owner}/{repo}/pulls/comments/{comment_id}/reactions",
            {"content": content},
        )

    async def delete_issue_comment_reaction(
        self, owner: str, repo: str, comment_id: int, reaction_id: int
    ) -> dict[str, Any]:
        return await self.rest_delete(
            f"repos/{owner}/{repo}/issues/comments/{comment_id}/reactions/{reaction_id}"
        )

    async def delete_pull_request_comment_reaction(
        self, owner: str, repo: str, comment_id: int, reaction_id: int
    ) -> dict[str, Any]:
        return await self.rest_delete(
            f"repos/{owner}/{repo}/pulls/comments/{comment_id}/reactions/{reaction_id}"
        )

    async def create_pull_request_review(
        self,
        owner: str,
        repo: str,
        number: int,
        *,
        commit_id: str,
        event: str = "COMMENT",
        body: str = "",
        comments: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "commit_id": commit_id,
            "event": event,
            "body": body,
        }
        if comments:
            payload["comments"] = comments
        return await self.rest_post(f"repos/{owner}/{repo}/pulls/{number}/reviews", payload)

    async def dismiss_pull_request_review(
        self, owner: str, repo: str, number: int, review_id: int, *, message: str
    ) -> dict[str, Any]:
        return await self.rest_put(
            f"repos/{owner}/{repo}/pulls/{number}/reviews/{review_id}/dismissals",
            {"message": message},
        )

    async def create_check_run(
        self,
        owner: str,
        repo: str,
        *,
        name: str,
        head_sha: str,
        status: str = "in_progress",
        conclusion: str | None = None,
        title: str | None = None,
        summary: str | None = None,
        text: str | None = None,
        details_url: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"name": name, "head_sha": head_sha, "status": status}
        if conclusion is not None:
            payload["conclusion"] = conclusion
        if details_url:
            payload["details_url"] = details_url
        if title is not None or summary is not None:
            output: dict[str, str] = {"title": title or name, "summary": summary or ""}
            if text:
                output["text"] = text[:65_000]
            payload["output"] = output
        return await self.rest_post(f"repos/{owner}/{repo}/check-runs", payload)

    async def update_check_run(
        self,
        owner: str,
        repo: str,
        check_run_id: int,
        *,
        status: str,
        conclusion: str | None = None,
        title: str | None = None,
        summary: str | None = None,
        text: str | None = None,
        details_url: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"status": status}
        if conclusion is not None:
            payload["conclusion"] = conclusion
        if details_url:
            payload["details_url"] = details_url
        if title is not None or summary is not None:
            output: dict[str, str] = {"title": title or "Bisect Review", "summary": summary or ""}
            if text:
                output["text"] = text[:65_000]
            payload["output"] = output
        return await self.rest_patch(f"repos/{owner}/{repo}/check-runs/{check_run_id}", payload)

    async def list_pull_request_files(
        self, owner: str, repo: str, number: int
    ) -> list[dict[str, Any]]:
        return await self.rest_paginate(f"repos/{owner}/{repo}/pulls/{number}/files")

    async def list_pull_request_commits(
        self, owner: str, repo: str, number: int, *, max_pages: int = 5
    ) -> list[dict[str, Any]]:
        return await self.rest_paginate(
            f"repos/{owner}/{repo}/pulls/{number}/commits", max_pages=max_pages
        )

    async def list_closed_pull_requests(
        self, owner: str, repo: str, *, per_page: int = 30
    ) -> list[dict[str, Any]]:
        bounded = min(max(int(per_page), 1), 100)
        data = await self.rest_get(
            f"repos/{owner}/{repo}/pulls",
            params={
                "state": "closed",
                "sort": "updated",
                "direction": "desc",
                "per_page": bounded,
            },
        )
        return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []

    async def get_branch_head_sha(self, owner: str, repo: str, branch: str) -> str:
        info = await self.rest_get(f"repos/{owner}/{repo}/commits/{branch}")
        return str(info["sha"])

    async def create_pull_request(
        self,
        owner: str,
        repo: str,
        *,
        title: str,
        body: str,
        head: str,
        base: str,
        draft: bool = False,
    ) -> dict[str, Any]:
        return await self.rest_post(
            f"repos/{owner}/{repo}/pulls",
            {"title": title, "body": body, "head": head, "base": base, "draft": draft},
        )

    async def update_pull_request(
        self,
        owner: str,
        repo: str,
        number: int,
        *,
        title: str | None = None,
        body: str | None = None,
        state: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if title is not None:
            payload["title"] = title
        if body is not None:
            payload["body"] = body
        if state is not None:
            payload["state"] = state
        return await self.rest_patch(f"repos/{owner}/{repo}/pulls/{number}", payload)

    async def add_issue_labels(
        self, owner: str, repo: str, number: int, labels: list[str]
    ) -> list[dict[str, Any]]:
        if not labels:
            return []
        res = await self.rest_post(
            f"repos/{owner}/{repo}/issues/{number}/labels", {"labels": labels}
        )
        return res if isinstance(res, list) else []

    async def request_pull_request_reviewers(
        self, owner: str, repo: str, number: int, reviewers: list[str]
    ) -> dict[str, Any]:
        cleaned = [r.strip().lstrip("@") for r in reviewers if r and r.strip().lstrip("@")]
        if not cleaned:
            return {}
        res = await self.rest_post(
            f"repos/{owner}/{repo}/pulls/{number}/requested_reviewers",
            {"reviewers": cleaned[:5]},
        )
        return res if isinstance(res, dict) else {}

    async def mark_pull_request_ready_for_review(self, pr_node_id: str) -> dict[str, Any]:
        mutation = """
        mutation($pullRequestId: ID!) {
          markPullRequestReadyForReview(input: { pullRequestId: $pullRequestId }) {
            pullRequest {
              id
              isDraft
              url
            }
          }
        }
        """
        return await self.graphql(mutation, {"pullRequestId": pr_node_id})

    async def get_commit_check_runs(self, owner: str, repo: str, ref: str) -> list[dict[str, Any]]:
        data = await self.rest_get(f"repos/{owner}/{repo}/commits/{ref}/check-runs", {"per_page": 100})
        runs = data.get("check_runs") if isinstance(data, dict) else None
        return [r for r in runs if isinstance(r, dict)] if isinstance(runs, list) else []

    async def get_commit_combined_status(self, owner: str, repo: str, ref: str) -> dict[str, Any]:
        data = await self.rest_get(f"repos/{owner}/{repo}/commits/{ref}/status")
        return data if isinstance(data, dict) else {}

    async def list_workflow_runs_for_sha(
        self, owner: str, repo: str, head_sha: str
    ) -> list[dict[str, Any]]:
        data = await self.rest_get(
            f"repos/{owner}/{repo}/actions/runs",
            {"head_sha": head_sha, "per_page": 50},
        )
        runs = data.get("workflow_runs") if isinstance(data, dict) else None
        return [r for r in runs if isinstance(r, dict)] if isinstance(runs, list) else []

    async def list_workflow_run_jobs(
        self, owner: str, repo: str, run_id: int
    ) -> list[dict[str, Any]]:
        data = await self.rest_get(
            f"repos/{owner}/{repo}/actions/runs/{run_id}/jobs",
            {"per_page": 100},
        )
        jobs = data.get("jobs") if isinstance(data, dict) else None
        return [j for j in jobs if isinstance(j, dict)] if isinstance(jobs, list) else []

    async def get_actions_job_logs(
        self, owner: str, repo: str, job_id: int, *, max_chars: int = 10_000
    ) -> str:
        """Download the tail of a GitHub Actions job log without leaking Authorization to signed storage."""
        url = f"{self.REST_BASE}/repos/{owner}/{repo}/actions/jobs/{job_id}/logs"
        headers = await self._auth_headers()
        resp = await self._client().get(
            url, headers=headers, follow_redirects=False, timeout=self.timeout
        )
        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
            signed_url = resp.headers["location"]
            async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as blob_client:
                log_resp = await blob_client.get(signed_url)
                log_resp.raise_for_status()
                text = log_resp.text
        elif resp.status_code == 200:
            text = resp.text
        else:
            return ""
        if len(text) > max_chars:
            return "... [log truncated; showing tail]\n" + text[-max_chars:]
        return text

    async def is_org_member(self, org: str, username: str) -> bool:
        url = f"{self.REST_BASE}/orgs/{org}/members/{username}"
        headers = await self._auth_headers()
        resp = await self._client().get(url, headers=headers, timeout=self.timeout)
        return resp.status_code == 204

    async def get_repository(self, owner: str, repo: str) -> dict[str, Any]:
        data = await self.rest_get(f"repos/{owner}/{repo}")
        return data if isinstance(data, dict) else {}

    async def update_repository(
        self, owner: str, repo: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        data = await self.rest_patch(f"repos/{owner}/{repo}", payload)
        return data if isinstance(data, dict) else {}

    async def list_repository_rulesets(
        self, owner: str, repo: str, *, includes_parents: bool = False
    ) -> list[dict[str, Any]]:
        return await self.rest_paginate(
            f"repos/{owner}/{repo}/rulesets",
            {"includes_parents": "true" if includes_parents else "false"},
        )

    async def create_repository_ruleset(
        self, owner: str, repo: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        data = await self.rest_post(f"repos/{owner}/{repo}/rulesets", payload)
        return data if isinstance(data, dict) else {}

    async def update_repository_ruleset(
        self, owner: str, repo: str, ruleset_id: int, payload: dict[str, Any]
    ) -> dict[str, Any]:
        data = await self.rest_put(f"repos/{owner}/{repo}/rulesets/{ruleset_id}", payload)
        return data if isinstance(data, dict) else {}

    async def delete_repository_ruleset(self, owner: str, repo: str, ruleset_id: int) -> None:
        await self.rest_delete(f"repos/{owner}/{repo}/rulesets/{ruleset_id}")


def create_async_github_client(
    settings: Settings,
    *,
    installation_id: int | None = None,
    repositories: Sequence[str] | None = None,
    db: Session | None = None,
    timeout: float = 60.0,
    max_retries: int = 5,
    http_client: httpx.AsyncClient | None = None,
) -> AsyncGitHubClient:
    """Build an `AsyncGitHubClient` using async GitHub App installation tokens when configured."""
    repo_scope = normalize_token_repositories(repositories)
    if has_configured_github_app(settings, db=db):
        auth = get_async_github_app_auth(settings, db=db)
        return AsyncGitHubClient(
            token_provider=lambda: auth.get_installation_token(
                installation_id=installation_id,
                repositories=repo_scope,
            ),
            token_refresher=lambda: auth.get_installation_token(
                installation_id=installation_id,
                repositories=repo_scope,
                force_refresh=True,
            ),
            http_client=http_client,
            timeout=timeout,
            max_retries=max_retries,
        )
    return AsyncGitHubClient(
        token=settings.github_token,
        http_client=http_client,
        timeout=timeout,
        max_retries=max_retries,
    )
