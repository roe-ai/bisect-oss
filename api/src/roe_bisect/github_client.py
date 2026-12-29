from __future__ import annotations

import logging
import subprocess
import threading
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal
from urllib.parse import quote

import httpx

logger = logging.getLogger(__name__)


def resolve_github_token(explicit: str | None = None) -> str:
    """Return an explicit token or fall back to the active `gh` CLI token."""
    if explicit:
        return explicit.strip()
    proc = subprocess.run(
        ["gh", "auth", "token"],
        capture_output=True,
        text=True,
        check=False,
    )
    token = proc.stdout.strip()
    if proc.returncode != 0 or not token:
        raise RuntimeError(
            "No GITHUB_TOKEN set and `gh auth token` failed. Set GITHUB_TOKEN in .env or run `gh auth login`."
        )
    return token


def parse_gh_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def is_bot_login(login: str | None, typename: str | None = None) -> bool:
    if typename == "Bot":
        return True
    if not login:
        return False
    lower = login.lower()
    return lower.endswith("[bot]") or lower.endswith("-bot")


def normalize_org_role(raw: object) -> Literal["admin", "member"] | None:
    """Normalize a GitHub organization membership role to 'admin', 'member', or None."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    if cleaned == "admin":
        return "admin"
    if cleaned == "member":
        return "member"
    return None


def is_nested_forbidden_graphql_error(err: Any) -> bool:
    """Return True when a GraphQL error is a nested-field FORBIDDEN / integration-scope error."""
    if not isinstance(err, dict):
        return False
    err_type = str(err.get("type") or "").strip().upper()
    msg = str(err.get("message") or "").strip().lower()
    if err_type != "FORBIDDEN" and "resource not accessible by integration" not in msg:
        return False
    path = err.get("path")
    return isinstance(path, list) and len(path) >= 2


def graphql_allow_partial_forbidden(
    gh: Any, query: str, variables: dict[str, Any]
) -> dict[str, Any]:
    """Call `gh.graphql(..., allow_partial_forbidden=True)` with fallback for simple test doubles."""
    if isinstance(gh, GitHubClient):
        return gh.graphql(query, variables, allow_partial_forbidden=True)
    try:
        return gh.graphql(query, variables, allow_partial_forbidden=True)
    except TypeError:
        return gh.graphql(query, variables)


class GitHubClient:
    """Synchronous GitHub REST + GraphQL client with rate-limit backoff."""

    REST_BASE = "https://api.github.com"
    GRAPHQL_URL = "https://api.github.com/graphql"

    def __init__(
        self,
        token: str | None = None,
        timeout: float = 60.0,
        max_retries: int = 5,
        *,
        token_refresher: Callable[[], str] | None = None,
    ) -> None:
        self.token = resolve_github_token(token)
        self.max_retries = max(0, int(max_retries))
        self._token_refresher = token_refresher
        self._token_lock = threading.Lock()
        self._client = httpx.Client(
            timeout=timeout,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "bisect/0.1.0",
            },
        )

    def set_request_policy(self, *, timeout: float | None = None, max_retries: int | None = None) -> None:
        """Adjust timeout and retry cap for interactive vs. background call paths."""
        if timeout is not None:
            self._client.timeout = httpx.Timeout(timeout)
        if max_retries is not None:
            self.max_retries = max(0, int(max_retries))

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _refresh_auth_token(self, failed_token: str) -> str | None:
        """Refresh the GitHub token once after a 401 when a `token_refresher` is configured."""
        if self._token_refresher is None:
            return None
        with self._token_lock:
            if self.token != failed_token and self.token:
                return self.token
            refreshed = self._token_refresher().strip()
            if not refreshed:
                return None
            self.token = refreshed
            return refreshed

    def _request_with_retry(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        delay = 2.0
        last_exc: Exception | None = None
        total_attempts = self.max_retries + 1
        refreshed_auth = False
        attempt = 0
        while attempt < total_attempts:
            is_last = attempt >= total_attempts - 1
            with self._token_lock:
                current_token = self.token
            req_kwargs = dict(kwargs)
            caller_headers = req_kwargs.get("headers")
            if caller_headers is not None:
                merged_headers = dict(caller_headers)
                merged_headers.setdefault("Authorization", f"Bearer {current_token}")
                req_kwargs["headers"] = merged_headers
            else:
                req_kwargs["headers"] = {"Authorization": f"Bearer {current_token}"}
            try:
                resp = self._client.request(method, url, **req_kwargs)
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
                last_exc = exc
                if is_last:
                    raise
                logger.warning("GitHub transport error on %s (%s); retrying in %.1fs", url, exc, delay)
                time.sleep(min(delay, 60.0))
                delay *= 2
                attempt += 1
                continue
            if resp.status_code == 401 and self._token_refresher is not None and not refreshed_auth:
                refreshed_auth = True
                try:
                    new_token = self._refresh_auth_token(current_token)
                except Exception as exc:
                    logger.warning("GitHub 401 token refresh failed on %s: %s", url, exc)
                    new_token = None
                if new_token:
                    logger.warning("GitHub 401 on %s; refreshed installation token and retrying once", url)
                    continue
            if not is_last and resp.status_code in (429, 500, 502, 503, 504):
                retry_after = float(resp.headers.get("Retry-After", delay))
                logger.warning("GitHub %s on %s; retrying in %.1fs", resp.status_code, url, retry_after)
                time.sleep(min(retry_after, 60.0))
                delay *= 2
                attempt += 1
                continue
            if not is_last and resp.status_code == 403 and resp.headers.get("X-RateLimit-Remaining") == "0":
                reset = int(resp.headers.get("X-RateLimit-Reset", "0"))
                sleep_s = max(5.0, min(reset - time.time() + 2.0, 120.0))
                logger.warning("GitHub primary rate limit reached; sleeping %.1fs", sleep_s)
                time.sleep(sleep_s)
                attempt += 1
                continue
            if not is_last and resp.status_code == 403 and "secondary rate limit" in resp.text.lower():
                logger.warning("GitHub secondary rate limit hit; sleeping %.1fs", delay)
                time.sleep(min(delay * 3, 90.0))
                delay *= 2
                attempt += 1
                continue
            resp.raise_for_status()
            return resp
        if last_exc is not None:
            raise last_exc
        resp.raise_for_status()
        return resp

    def rest_get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        url = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        return self._request_with_retry("GET", url, params=params).json()

    def rest_post(self, path: str, json_body: dict[str, Any] | None = None) -> Any:
        url = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        resp = self._request_with_retry("POST", url, json=json_body)
        return resp.json() if resp.content else {}

    def rest_patch(self, path: str, json_body: dict[str, Any] | None = None) -> Any:
        url = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        resp = self._request_with_retry("PATCH", url, json=json_body)
        return resp.json() if resp.content else {}

    def rest_put(self, path: str, json_body: dict[str, Any] | None = None) -> Any:
        url = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        resp = self._request_with_retry("PUT", url, json=json_body)
        return resp.json() if resp.content else {}

    def rest_delete(self, path: str) -> Any:
        url = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        resp = self._request_with_retry("DELETE", url)
        return resp.json() if resp.content else {}

    def rest_paginate(
        self, path: str, params: dict[str, Any] | None = None, max_pages: int = 100
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        query = dict(params or {})
        query.setdefault("per_page", 100)
        url: str | None = path if path.startswith("http") else f"{self.REST_BASE}/{path.lstrip('/')}"
        for _ in range(max_pages):
            if not url:
                break
            resp = self._request_with_retry("GET", url, params=query)
            query = {}
            payload = resp.json()
            if isinstance(payload, list):
                results.extend(payload)
            else:
                break
            next_link = resp.links.get("next")
            url = next_link["url"] if next_link else None
        return results

    def list_installation_repositories(self, max_pages: int = 100) -> list[dict[str, Any]]:
        """List all repositories accessible to the active GitHub App installation."""
        results: list[dict[str, Any]] = []
        query: dict[str, Any] = {"per_page": 100}
        url: str | None = f"{self.REST_BASE}/installation/repositories"
        for _ in range(max_pages):
            if not url:
                break
            resp = self._request_with_retry("GET", url, params=query)
            query = {}
            payload = resp.json()
            repos = payload.get("repositories") if isinstance(payload, dict) else payload
            if isinstance(repos, list):
                results.extend(r for r in repos if isinstance(r, dict))
            else:
                break
            next_link = resp.links.get("next")
            url = next_link["url"] if next_link else None
        return results

    def graphql(
        self,
        query: str,
        variables: dict[str, Any],
        *,
        allow_partial_forbidden: bool = False,
    ) -> dict[str, Any]:
        resp = self._request_with_retry(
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
                    "Ignoring %d partial GitHub GraphQL FORBIDDEN field error(s) (sample path: %s)",
                    len(errors),
                    sample_path or "<unknown>",
                )
                return data
            msgs = "; ".join(err.get("message", str(err)) for err in errors)
            raise RuntimeError(f"GitHub GraphQL error: {msgs}")
        return data

    def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        return self.rest_get(f"repos/{owner}/{repo}/pulls/{number}")

    def list_pr_issue_comments(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return self.rest_paginate(f"repos/{owner}/{repo}/issues/{number}/comments")

    def list_pr_reviews(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return self.rest_paginate(f"repos/{owner}/{repo}/pulls/{number}/reviews")

    def list_pr_review_comments(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return self.rest_paginate(f"repos/{owner}/{repo}/pulls/{number}/comments")

    def list_pr_review_threads(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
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
            data = self.graphql(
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

    def enable_auto_merge(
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
        return self.graphql(
            mutation,
            {
                "prId": pull_request_node_id,
                "method": merge_method.upper(),
                "headOid": expected_head_oid,
            },
        )

    def resolve_review_thread(self, thread_node_id: str) -> dict[str, Any]:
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
        return self.graphql(mutation, {"threadId": thread_node_id})

    def create_issue_comment(
        self, owner: str, repo: str, number: int, body: str
    ) -> dict[str, Any]:
        return self.rest_post(f"repos/{owner}/{repo}/issues/{number}/comments", {"body": body})

    def reply_to_pull_request_review_comment(
        self, owner: str, repo: str, number: int, comment_id: int, body: str
    ) -> dict[str, Any]:
        return self.rest_post(
            f"repos/{owner}/{repo}/pulls/{number}/comments/{comment_id}/replies",
            {"body": body},
        )

    def get_pull_request_review_comment(
        self, owner: str, repo: str, comment_id: int
    ) -> dict[str, Any]:
        return self.rest_get(f"repos/{owner}/{repo}/pulls/comments/{comment_id}")

    def update_issue_comment(
        self, owner: str, repo: str, comment_id: int, body: str
    ) -> dict[str, Any]:
        return self.rest_patch(
            f"repos/{owner}/{repo}/issues/comments/{comment_id}", {"body": body}
        )

    def add_issue_comment_reaction(
        self, owner: str, repo: str, comment_id: int, content: str = "eyes"
    ) -> dict[str, Any]:
        return self.rest_post(
            f"repos/{owner}/{repo}/issues/comments/{comment_id}/reactions",
            {"content": content},
        )

    def add_pull_request_comment_reaction(
        self, owner: str, repo: str, comment_id: int, content: str = "eyes"
    ) -> dict[str, Any]:
        return self.rest_post(
            f"repos/{owner}/{repo}/pulls/comments/{comment_id}/reactions",
            {"content": content},
        )

    def delete_issue_comment_reaction(
        self, owner: str, repo: str, comment_id: int, reaction_id: int
    ) -> dict[str, Any]:
        return self.rest_delete(
            f"repos/{owner}/{repo}/issues/comments/{comment_id}/reactions/{reaction_id}"
        )

    def delete_pull_request_comment_reaction(
        self, owner: str, repo: str, comment_id: int, reaction_id: int
    ) -> dict[str, Any]:
        return self.rest_delete(
            f"repos/{owner}/{repo}/pulls/comments/{comment_id}/reactions/{reaction_id}"
        )

    def create_pull_request_review(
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
        return self.rest_post(f"repos/{owner}/{repo}/pulls/{number}/reviews", payload)

    def dismiss_pull_request_review(
        self, owner: str, repo: str, number: int, review_id: int, *, message: str
    ) -> dict[str, Any]:
        return self.rest_put(
            f"repos/{owner}/{repo}/pulls/{number}/reviews/{review_id}/dismissals",
            {"message": message},
        )

    def create_check_run(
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
        return self.rest_post(f"repos/{owner}/{repo}/check-runs", payload)

    def update_check_run(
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
        return self.rest_patch(f"repos/{owner}/{repo}/check-runs/{check_run_id}", payload)

    def list_pull_request_files(
        self, owner: str, repo: str, number: int, *, max_pages: int = 100
    ) -> list[dict[str, Any]]:
        return self.rest_paginate(
            f"repos/{owner}/{repo}/pulls/{number}/files", max_pages=max_pages
        )

    def list_pull_request_commits(
        self, owner: str, repo: str, number: int, *, max_pages: int = 5
    ) -> list[dict[str, Any]]:
        return self.rest_paginate(
            f"repos/{owner}/{repo}/pulls/{number}/commits", max_pages=max_pages
        )

    def list_closed_pull_requests(
        self, owner: str, repo: str, *, per_page: int = 30
    ) -> list[dict[str, Any]]:
        bounded = min(max(int(per_page), 1), 100)
        data = self.rest_get(
            f"repos/{owner}/{repo}/pulls",
            params={
                "state": "closed",
                "sort": "updated",
                "direction": "desc",
                "per_page": bounded,
            },
        )
        return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []

    def get_branch_head_sha(self, owner: str, repo: str, branch: str) -> str:
        info = self.rest_get(f"repos/{owner}/{repo}/commits/{branch}")
        return str(info["sha"])

    def create_pull_request(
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
        return self.rest_post(
            f"repos/{owner}/{repo}/pulls",
            {"title": title, "body": body, "head": head, "base": base, "draft": draft},
        )

    def update_pull_request(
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
        return self.rest_patch(f"repos/{owner}/{repo}/pulls/{number}", payload)

    def add_issue_labels(
        self, owner: str, repo: str, number: int, labels: list[str]
    ) -> list[dict[str, Any]]:
        if not labels:
            return []
        res = self.rest_post(f"repos/{owner}/{repo}/issues/{number}/labels", {"labels": labels})
        return res if isinstance(res, list) else []

    def request_pull_request_reviewers(
        self, owner: str, repo: str, number: int, reviewers: list[str]
    ) -> dict[str, Any]:
        cleaned = [r.strip().lstrip("@") for r in reviewers if r and r.strip().lstrip("@")]
        if not cleaned:
            return {}
        res = self.rest_post(
            f"repos/{owner}/{repo}/pulls/{number}/requested_reviewers",
            {"reviewers": cleaned[:5]},
        )
        return res if isinstance(res, dict) else {}

    def mark_pull_request_ready_for_review(self, pr_node_id: str) -> dict[str, Any]:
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
        return self.graphql(mutation, {"pullRequestId": pr_node_id})

    def get_commit_check_runs(
        self,
        owner: str,
        repo: str,
        ref: str,
        check_name: str | None = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"per_page": 100}
        cleaned_name = (check_name or "").strip()
        if cleaned_name:
            params["check_name"] = cleaned_name
        data = self.rest_get(f"repos/{owner}/{repo}/commits/{ref}/check-runs", params)
        runs = data.get("check_runs") if isinstance(data, dict) else None
        return [r for r in runs if isinstance(r, dict)] if isinstance(runs, list) else []

    def get_commit_combined_status(self, owner: str, repo: str, ref: str) -> dict[str, Any]:
        data = self.rest_get(f"repos/{owner}/{repo}/commits/{ref}/status")
        return data if isinstance(data, dict) else {}

    def list_workflow_runs_for_sha(
        self, owner: str, repo: str, head_sha: str
    ) -> list[dict[str, Any]]:
        data = self.rest_get(
            f"repos/{owner}/{repo}/actions/runs",
            {"head_sha": head_sha, "per_page": 50},
        )
        runs = data.get("workflow_runs") if isinstance(data, dict) else None
        return [r for r in runs if isinstance(r, dict)] if isinstance(runs, list) else []

    def list_workflow_run_jobs(
        self, owner: str, repo: str, run_id: int
    ) -> list[dict[str, Any]]:
        data = self.rest_get(
            f"repos/{owner}/{repo}/actions/runs/{run_id}/jobs",
            {"per_page": 100},
        )
        jobs = data.get("jobs") if isinstance(data, dict) else None
        return [j for j in jobs if isinstance(j, dict)] if isinstance(jobs, list) else []

    def get_actions_job_logs(
        self, owner: str, repo: str, job_id: int, *, max_chars: int = 10_000
    ) -> str:
        """Download the tail of a GitHub Actions job log safely (following signed log redirect)."""
        url = f"{self.REST_BASE}/repos/{owner}/{repo}/actions/jobs/{job_id}/logs"
        resp = self._client.get(url, follow_redirects=False)
        if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("location"):
            signed_url = resp.headers["location"]
            # Download signed blob without sending GitHub Authorization header to third-party storage.
            with httpx.Client(timeout=30.0, follow_redirects=True) as blob_client:
                log_resp = blob_client.get(signed_url)
                log_resp.raise_for_status()
                text = log_resp.text
        elif resp.status_code == 200:
            text = resp.text
        else:
            return ""
        if len(text) > max_chars:
            return "... [log truncated; showing tail]\n" + text[-max_chars:]
        return text

    def is_org_member(self, org: str, username: str) -> bool:
        url = f"{self.REST_BASE}/orgs/{org}/members/{username}"
        resp = self._client.get(url)
        return resp.status_code == 204

    def get_collaborator_permission(self, owner: str, repo: str, username: str) -> str | None:
        """Return a user's GitHub repository permission ('admin', 'write', 'read', 'none'), or None."""
        cleaned_owner = (owner or "").strip()
        cleaned_repo = (repo or "").strip()
        cleaned_user = (username or "").strip()
        if (
            not cleaned_owner
            or not cleaned_repo
            or not cleaned_user
            or any(seg in (".", "..") for seg in (cleaned_owner, cleaned_repo, cleaned_user))
        ):
            return None
        path = (
            f"repos/{quote(cleaned_owner, safe='')}/{quote(cleaned_repo, safe='')}"
            f"/collaborators/{quote(cleaned_user, safe='')}/permission"
        )
        try:
            data = self.rest_get(path)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (403, 404):
                return None
            raise
        if not isinstance(data, dict):
            return None
        user_obj = data.get("user")
        if isinstance(user_obj, dict):
            resp_login = str(user_obj.get("login") or "").strip()
            if resp_login and resp_login.lower() != cleaned_user.lower():
                return None
        perm = str(data.get("permission") or "").strip().lower()
        return perm or None

    def get_repository(self, owner: str, repo: str) -> dict[str, Any]:
        data = self.rest_get(f"repos/{owner}/{repo}")
        return data if isinstance(data, dict) else {}

    def update_repository(
        self, owner: str, repo: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        data = self.rest_patch(f"repos/{owner}/{repo}", payload)
        return data if isinstance(data, dict) else {}

    def list_repository_rulesets(
        self, owner: str, repo: str, *, includes_parents: bool = False
    ) -> list[dict[str, Any]]:
        return self.rest_paginate(
            f"repos/{owner}/{repo}/rulesets",
            {"includes_parents": "true" if includes_parents else "false"},
        )

    def create_repository_ruleset(
        self, owner: str, repo: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        data = self.rest_post(f"repos/{owner}/{repo}/rulesets", payload)
        return data if isinstance(data, dict) else {}

    def update_repository_ruleset(
        self, owner: str, repo: str, ruleset_id: int, payload: dict[str, Any]
    ) -> dict[str, Any]:
        data = self.rest_put(f"repos/{owner}/{repo}/rulesets/{ruleset_id}", payload)
        return data if isinstance(data, dict) else {}

    def delete_repository_ruleset(self, owner: str, repo: str, ruleset_id: int) -> None:
        self.rest_delete(f"repos/{owner}/{repo}/rulesets/{ruleset_id}")
