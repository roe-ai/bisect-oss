from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect import scheduler as sched_mod
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.github_app import GitHubAppAuth
from roe_bisect.kb.pipeline import KbBuildResult
from roe_bisect.models import (
    AppSetting,
    AutoMergeEvent,
    Base,
    BotFinding,
    BotReviewRun,
    FindingReply,
    KbSnapshot,
    LocalPrereview,
    McpToken,
    PullRequest,
    Repo,
    ReviewJob,
)
from roe_bisect.reviewer.formatter import FOLLOWUP_MARKER, SUMMARY_MARKER, render_summary_comment
from roe_bisect.reviewer.schemas import CandidateFinding, ReviewResult
from roe_bisect.scheduler import (
    render_weekly_learnings_markdown,
    run_daily_kb_maintenance,
    run_weekly_learnings,
)
from roe_bisect.server import auth as auth_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import SESSION_COOKIE, sanitize_next_path, sign_payload
from roe_bisect.server.webhooks import (
    KB_DIRTY_REPOS_KEY,
    handle_github_webhook,
    parse_bot_mention,
    verify_github_signature,
)
from roe_bisect.worker import _user_has_bisect_mcp, claim_next_job, process_review_job


def _settings(**kwargs: Any) -> Settings:
    return Settings(_env_file=None, **kwargs)


def _make_session_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=True)


def _make_client(settings: Settings) -> tuple[TestClient, sessionmaker[Session]]:
    factory = _make_session_factory()
    app = create_app(settings_override=settings)

    def override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    return TestClient(app), factory


def _sign_webhook(payload: dict[str, Any], secret: str) -> tuple[bytes, str]:
    raw = json.dumps(payload).encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return raw, f"sha256={digest}"


def _generate_rsa_pem() -> tuple[str, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def test_github_app_jwt_and_cached_installation_token() -> None:
    priv_pem, pub_pem = _generate_rsa_pem()
    app_auth = GitHubAppAuth(app_id="12345", private_key_pem=priv_pem, org="roe-ai")

    now_ts = int(time.time())
    token_jwt = app_auth.build_app_jwt(now=now_ts)
    claims = jwt.decode(token_jwt, pub_pem, algorithms=["RS256"])
    assert claims["iss"] == "12345"
    assert claims["exp"] - claims["iat"] == 600

    calls: list[str] = []
    expires_at = (datetime.now(UTC) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(f"{request.method} {request.url.path}")
        if request.url.path == "/orgs/roe-ai/installation":
            return httpx.Response(200, json={"id": 999})
        if request.url.path == "/app/installations/999/access_tokens":
            return httpx.Response(201, json={"token": "ghs_test_token", "expires_at": expires_at})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        first = app_auth.get_installation_token(client=client)
        second = app_auth.get_installation_token(client=client)

    assert first == "ghs_test_token"
    assert second == "ghs_test_token"
    assert calls == [
        "GET /orgs/roe-ai/installation",
        "POST /app/installations/999/access_tokens",
    ]


def test_signature_verification_and_mention_parser() -> None:
    assert verify_github_signature(b"{}", None, "secret") is False
    raw, sig = _sign_webhook({"ok": True}, "topsecret")
    assert verify_github_signature(raw, sig, "topsecret") is True
    assert verify_github_signature(raw, sig, "wrong") is False

    quoted = "> @roe-bisect please ignore\n```\n@bisect\n```\n`@roe-bisect`\n<!-- @roe-bisect -->\nLGTM"
    assert parse_bot_mention(quoted, "roe-bisect,bisect") == (None, None)
    assert parse_bot_mention("@roe-bisect review: stacked on #42", "roe-bisect,bisect") == (
        "mention",
        "stacked on #42",
    )
    assert parse_bot_mention("@roe-bisect[bot] check auth", "roe-bisect,bisect") == (
        "mention",
        "check auth",
    )
    assert parse_bot_mention("@bisect", "roe-bisect,bisect") == ("mention", None)
    assert parse_bot_mention("@bisecter ignore", "roe-bisect,bisect") == (None, None)
    assert parse_bot_mention("@greptileai check auth", "roe-bisect,bisect", shadow_on_greptile=False) == (
        None,
        None,
    )
    assert parse_bot_mention("@greptileai check auth", "roe-bisect,bisect", shadow_on_greptile=True) == (
        "shadow_greptile",
        "check auth",
    )


def test_webhook_endpoints_queue_dedupe_replies_and_dirty_kb() -> None:
    secret = "whsec_test_123456"
    open_settings = _settings(github_webhook_secret=None, require_auth=False)
    no_secret_client, _ = _make_client(open_settings)
    assert no_secret_client.post("/webhooks/github", content=b"{}").status_code == 503

    settings = _settings(
        github_org="roe-ai",
        github_webhook_secret=secret,
        backend="agy",
        auth_scope="org",
        require_auth=False,
    )
    client, factory = _make_client(settings)

    def send(event: str, payload: dict[str, Any], *, override_sig: str | None = None) -> httpx.Response:
        raw, sig = _sign_webhook(payload, secret)
        return client.post(
            "/webhooks/github",
            content=raw,
            headers={"X-GitHub-Event": event, "X-Hub-Signature-256": override_sig or sig},
        )

    assert send("ping", {"zen": "hi"}, override_sig="sha256=bad").status_code == 401
    assert send("ping", {"zen": "hi"}).json()["event"] == "ping"
    assert (
        send("push", {"repository": {"full_name": "other-org/repo", "owner": {"login": "other-org"}}}).json()[
            "reason"
        ]
        == "outside_target_org"
    )

    with factory() as db:
        repo = Repo(
            full_name="roe-ai/roe-main",
            name="roe-main",
            kb_enabled=True,
            reviews_enabled=True,
            trigger_mode="push",
        )
        db.add(repo)
        db.commit()

    repo_payload = {
        "id": 1,
        "full_name": "roe-ai/roe-main",
        "name": "roe-main",
        "default_branch": "main",
        "owner": {"login": "roe-ai"},
    }
    sha1 = "a" * 40
    sha2 = "b" * 40
    r1 = send(
        "pull_request",
        {
            "action": "opened",
            "repository": repo_payload,
            "sender": {"login": "alice"},
            "pull_request": {
                "id": 100,
                "number": 7,
                "title": "Add guard",
                "state": "open",
                "draft": False,
                "user": {"login": "alice"},
                "base": {"ref": "main", "sha": "0" * 40},
                "head": {"ref": "feat", "sha": sha1, "repo": {"full_name": "roe-ai/roe-main"}},
            },
        },
    ).json()
    assert r1["queued_job_id"] is not None

    r2 = send(
        "pull_request",
        {
            "action": "synchronize",
            "repository": repo_payload,
            "sender": {"login": "alice"},
            "pull_request": {
                "id": 100,
                "number": 7,
                "title": "Add guard",
                "state": "open",
                "draft": False,
                "user": {"login": "alice"},
                "base": {"ref": "main", "sha": "0" * 40},
                "head": {"ref": "feat", "sha": sha2, "repo": {"full_name": "roe-ai/roe-main"}},
            },
        },
    ).json()
    assert r2["superseded_jobs"] == 1
    assert r2["queued_job_id"] != r1["queued_job_id"]

    # Mention comment deduplication on comment id
    mention_payload = {
        "action": "created",
        "repository": repo_payload,
        "issue": {"number": 7, "pull_request": {}, "user": {"login": "alice"}},
        "comment": {"id": 555, "user": {"login": "bob"}, "body": "@roe-bisect focus on retries"},
    }
    assert send("issue_comment", mention_payload).json()["status"] == "queued"
    assert send("issue_comment", mention_payload).json()["status"] == "duplicate"

    # Inline pushback updates BotFinding disposition
    with factory() as db:
        repo_row = db.scalar(select(Repo).where(Repo.full_name == "roe-ai/roe-main"))
        pr_row = db.scalar(select(PullRequest).where(PullRequest.number == 7))
        assert repo_row and pr_row
        run = BotReviewRun(source="bisect", repo_id=repo_row.id, pull_request_id=pr_row.id, pr_number=7)
        db.add(run)
        db.flush()
        db.add(
            BotFinding(
                source="bisect",
                run_id=run.id,
                repo_id=repo_row.id,
                pull_request_id=pr_row.id,
                pr_number=7,
                fingerprint="fp1",
                path="app.py",
                title="Check timeout",
                body="No timeout set",
                github_comment_id=888,
                status="open",
            )
        )
        db.commit()

    rep = send(
        "pull_request_review_comment",
        {
            "action": "created",
            "repository": repo_payload,
            "pull_request": {
                "id": 100,
                "number": 7,
                "title": "Add guard",
                "state": "open",
                "user": {"login": "alice"},
                "base": {"ref": "main", "sha": "0" * 40},
                "head": {"ref": "feat", "sha": sha2, "repo": {"full_name": "roe-ai/roe-main"}},
            },
            "comment": {
                "id": 889,
                "in_reply_to_id": 888,
                "path": "app.py",
                "user": {"login": "alice"},
                "body": "Intentional — caller wraps this in asyncio.timeout.",
            },
        },
    ).json()
    assert rep["reply_recorded"] is True

    # Default branch push records KB dirty entry
    assert (
        send(
            "push",
            {"repository": repo_payload, "ref": "refs/heads/main", "after": "c" * 40},
        ).json()["kb_dirty"]
        is True
    )

    with factory() as db:
        finding = db.scalar(select(BotFinding).where(BotFinding.github_comment_id == 888))
        assert finding is not None and finding.status == "dismissed"
        dirty = db.get(AppSetting, KB_DIRTY_REPOS_KEY)
        assert dirty is not None and "roe-ai/roe-main" in dirty.value_json


class _FakeGitHub:
    def __init__(
        self,
        pr_data: dict[str, Any],
        *,
        live_sha_after_review: str | None = None,
        threads_by_call: list[list[dict[str, Any]]] | None = None,
    ) -> None:
        self.token = "tok"
        self.pr_data = pr_data
        self.live_sha_after_review = live_sha_after_review
        self.threads_by_call = threads_by_call or []
        self.thread_fetches = 0
        self.pr_fetches = 0
        self.created_comments: list[str] = []
        self.updated_comments: list[tuple[int, str]] = []
        self.reviews: list[dict[str, Any]] = []
        self.check_runs: list[dict[str, Any]] = []
        self.auto_merges: list[tuple[str, str, str | None]] = []
        self.reactions: list[tuple[int, str]] = []
        self.pr_reactions: list[tuple[int, str]] = []
        self.deleted_reactions: list[tuple[str, int, int]] = []

    def close(self) -> None:
        pass

    def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        self.pr_fetches += 1
        data = json.loads(json.dumps(self.pr_data))
        if self.live_sha_after_review and self.pr_fetches >= 2:
            data["head"]["sha"] = self.live_sha_after_review
        return data

    def list_pr_review_threads(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        idx = self.thread_fetches
        self.thread_fetches += 1
        if not self.threads_by_call:
            return []
        return self.threads_by_call[min(idx, len(self.threads_by_call) - 1)]

    def list_pr_issue_comments(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        return []

    def create_issue_comment(self, owner: str, repo: str, number: int, body: str) -> dict[str, Any]:
        self.created_comments.append(body)
        return {"id": 700 + len(self.created_comments)}

    def update_issue_comment(self, owner: str, repo: str, comment_id: int, body: str) -> dict[str, Any]:
        self.updated_comments.append((comment_id, body))
        return {"id": comment_id}

    def add_issue_comment_reaction(self, owner: str, repo: str, comment_id: int, content: str = "eyes") -> dict[str, Any]:
        self.reactions.append((comment_id, content))
        return {"id": 500 + len(self.reactions) + len(self.pr_reactions), "content": content}

    def add_pull_request_comment_reaction(
        self, owner: str, repo: str, comment_id: int, content: str = "eyes"
    ) -> dict[str, Any]:
        self.pr_reactions.append((comment_id, content))
        return {"id": 500 + len(self.reactions) + len(self.pr_reactions), "content": content}

    def delete_issue_comment_reaction(
        self, owner: str, repo: str, comment_id: int, reaction_id: int
    ) -> dict[str, Any]:
        self.deleted_reactions.append(("issue", comment_id, reaction_id))
        return {}

    def delete_pull_request_comment_reaction(
        self, owner: str, repo: str, comment_id: int, reaction_id: int
    ) -> dict[str, Any]:
        self.deleted_reactions.append(("review", comment_id, reaction_id))
        return {}

    def create_pull_request_review(self, owner: str, repo: str, number: int, **kwargs: Any) -> dict[str, Any]:
        rid = 900 + len(self.reviews)
        self.reviews.append({"id": rid, **kwargs})
        return {"id": rid}

    def list_pr_review_comments(self, owner: str, repo: str, number: int) -> list[dict[str, Any]]:
        out = []
        for rev in self.reviews:
            for idx, c in enumerate(rev.get("comments") or []):
                out.append(
                    {
                        "id": rev["id"] * 10 + idx,
                        "pull_request_review_id": rev["id"],
                        "path": c["path"],
                        "line": c["line"],
                        "body": c["body"],
                        "html_url": f"https://github.com/{owner}/{repo}/pull/{number}#discussion_r{idx}",
                    }
                )
        return out

    def create_check_run(self, owner: str, repo: str, **kwargs: Any) -> dict[str, Any]:
        self.check_runs.append({"op": "create", **kwargs})
        return {"id": 42}

    def update_check_run(self, owner: str, repo: str, check_run_id: int, **kwargs: Any) -> dict[str, Any]:
        self.check_runs.append({"op": "update", "id": check_run_id, **kwargs})
        return {"id": check_run_id}

    def enable_auto_merge(
        self, pull_request_node_id: str, merge_method: str = "SQUASH", expected_head_oid: str | None = None
    ) -> dict[str, Any]:
        self.auto_merges.append((pull_request_node_id, merge_method, expected_head_oid))
        return {"ok": True}


class _FakeMirrors:
    @contextmanager
    def checkout_worktree(self, *args: Any, **kwargs: Any) -> Generator[object, None, None]:
        yield object()


class _FakeReviewer:
    def __init__(self, result: ReviewResult) -> None:
        self._result = result

    def review(self, *args: Any, **kwargs: Any) -> ReviewResult:
        return self._result


def test_worker_live_rereview_automerge_drift_and_shadow() -> None:
    factory = _make_session_factory()
    settings = _settings(github_org="roe-ai", backend="gemini-api", auth_scope="org", require_auth=False)
    sha1 = "1" * 40
    sha2 = "2" * 40
    sha3 = "3" * 40

    with factory() as db:
        repo = Repo(
            full_name="roe-ai/roe-main",
            name="roe-main",
            reviews_enabled=True,
            auto_merge_enabled=True,
            merge_method="SQUASH",
        )
        db.add(repo)
        db.flush()
        # Seed a stale running job to verify lock reclamation
        stale = ReviewJob(
            repo_id=repo.id,
            pr_number=99,
            head_sha=sha1,
            status="running",
            attempts=3,
            locked_at=datetime.now(UTC) - timedelta(minutes=45),
        )
        j1 = ReviewJob(
            repo_id=repo.id,
            pr_number=12,
            head_sha=sha1,
            triggered_by="alice",
            trigger_comment_id=10,
            status="queued",
        )
        db.add_all([stale, j1])
        db.commit()

    with factory() as db:
        claimed = claim_next_job(db, stale_lock_minutes=20, max_attempts=3)
        assert claimed is not None and claimed.pr_number == 12
        stale_after = db.scalar(select(ReviewJob).where(ReviewJob.pr_number == 99))
        assert stale_after is not None and stale_after.status == "failed"
        db.commit()
        j1_id = claimed.id

    pr_template = {
        "id": 1200,
        "node_id": "PR_node_12",
        "number": 12,
        "title": "Handle edge case",
        "state": "open",
        "draft": False,
        "author_association": "MEMBER",
        "user": {"login": "alice"},
        "base": {"ref": "main", "sha": "0" * 40},
        "head": {"ref": "fix", "sha": sha1, "repo": {"full_name": "roe-ai/roe-main"}},
        "labels": [],
    }
    r1_gh = _FakeGitHub(pr_template)
    r1_res = ReviewResult(
        repo_full_name="roe-ai/roe-main",
        pr_number=12,
        base_sha="0" * 40,
        head_sha=sha1,
        model="gemini-4-neon",
        thinking_level="medium",
        confidence_score=3,
        verifier_completed=True,
        findings=[
            CandidateFinding(
                path="svc.py",
                start_line=10,
                end_line=12,
                severity="P1",
                title="Null dereference",
                body="user may be None",
                verification_note="Checked svc.py:8-12.",
            )
        ],
    )
    assert (
        process_review_job(
            factory,
            settings,
            j1_id,
            gh_factory=lambda: r1_gh,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FakeReviewer(r1_res),
        )
        == "completed"
    )
    assert len(r1_gh.created_comments) == 1 and SUMMARY_MARKER in r1_gh.created_comments[0]
    assert len(r1_gh.reviews) == 1
    assert r1_gh.auto_merges == []
    assert r1_gh.check_runs[-1]["conclusion"] == "failure"
    assert r1_gh.reactions == [(10, "eyes")]
    assert r1_gh.deleted_reactions == [("issue", 10, 501)]

    # Round 2 clears finding and reaches 5/5 -> sticky comment patched, thumbs-up reaction, auto-merge enabled
    with factory() as db:
        repo = db.scalar(select(Repo))
        assert repo is not None
        j2 = ReviewJob(
            repo_id=repo.id,
            pr_number=12,
            head_sha=sha2,
            triggered_by="alice",
            trigger_comment_id=20,
            status="queued",
        )
        db.add(j2)
        db.commit()
        j2_id = j2.id

    pr_r2 = json.loads(json.dumps(pr_template))
    pr_r2["head"]["sha"] = sha2
    r2_gh = _FakeGitHub(pr_r2)
    r2_res = ReviewResult(
        repo_full_name="roe-ai/roe-main",
        pr_number=12,
        base_sha="0" * 40,
        head_sha=sha2,
        round_number=2,
        model="gemini-4-neon",
        thinking_level="medium",
        confidence_score=5,
        verifier_completed=True,
        resolved_prior_titles=["Null dereference"],
        findings=[],
    )
    assert (
        process_review_job(
            factory,
            settings,
            j2_id,
            gh_factory=lambda: r2_gh,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FakeReviewer(r2_res),
        )
        == "completed"
    )
    assert len(r2_gh.updated_comments) == 1 and r2_gh.updated_comments[0][0] == 701
    assert r2_gh.auto_merges == [("PR_node_12", "SQUASH", sha2)]
    assert any(rev.get("event") == "APPROVE" for rev in r2_gh.reviews)
    assert r2_gh.check_runs[-1]["conclusion"] == "success"
    assert r2_gh.reactions == [(20, "eyes"), (20, "+1")]
    assert r2_gh.deleted_reactions == [("issue", 20, 501)]
    assert len(r2_gh.created_comments) == 1
    assert FOLLOWUP_MARKER in r2_gh.created_comments[0]
    assert "✅ **5/5 — good to go**" in r2_gh.created_comments[0]
    assert "#issuecomment-701" in r2_gh.created_comments[0]

    # Round 3: head SHA drifts mid-review -> auto-merge must be blocked
    with factory() as db:
        repo = db.scalar(select(Repo))
        assert repo is not None
        j3 = ReviewJob(repo_id=repo.id, pr_number=12, head_sha=sha2, triggered_by="alice", status="queued")
        j_shadow = ReviewJob(
            repo_id=repo.id,
            pr_number=12,
            head_sha=sha2,
            triggered_by="alice",
            shadow_mode=True,
            status="queued",
        )
        db.add_all([j3, j_shadow])
        db.commit()
        j3_id, j_shadow_id = j3.id, j_shadow.id

    drift_gh = _FakeGitHub(pr_r2, live_sha_after_review=sha3)
    process_review_job(
        factory,
        settings,
        j3_id,
        gh_factory=lambda: drift_gh,  # type: ignore[arg-type,return-value]
        mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
        reviewer_factory=lambda _s: _FakeReviewer(r2_res),
    )
    assert drift_gh.auto_merges == []
    assert len(drift_gh.created_comments) == 1
    assert "✅" not in drift_gh.created_comments[0]
    assert f"head moved to `{sha3[:7]}` mid-review" in drift_gh.created_comments[0]

    shadow_gh = _FakeGitHub(pr_r2)
    process_review_job(
        factory,
        settings,
        j_shadow_id,
        gh_factory=lambda: shadow_gh,  # type: ignore[arg-type,return-value]
        mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
        reviewer_factory=lambda _s: _FakeReviewer(r1_res),
    )
    assert shadow_gh.created_comments == []
    assert shadow_gh.updated_comments == []
    assert shadow_gh.reviews == []
    assert shadow_gh.check_runs == []
    assert shadow_gh.auto_merges == []

    with factory() as db:
        events = db.scalars(select(AutoMergeEvent).order_by(AutoMergeEvent.id.asc())).all()
        assert [e.action for e in events] == ["blocked", "enabled", "blocked"]
        assert "head_sha_mismatch" in events[-1].reasons


def test_weekly_learnings_preserves_human_blocks(tmp_path: Path) -> None:
    factory = _make_session_factory()
    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main", kb_enabled=True)
        db.add(repo)
        db.flush()
        run = BotReviewRun(source="bisect", repo_id=repo.id, pr_number=5)
        db.add(run)
        db.flush()
        f1 = BotFinding(
            source="bisect",
            run_id=run.id,
            repo_id=repo.id,
            pr_number=5,
            fingerprint="fp-a",
            path="api.py",
            title="Legacy endpoint auth",
            body="...",
        )
        db.add(f1)
        db.flush()
        db.add(
            FindingReply(
                github_comment_id=1,
                finding_id=f1.id,
                author_login="alice",
                author_is_bot=False,
                body="Intentional public webhook route.",
                disposition="pushback",
                created_at_github=datetime.now(UTC),
            )
        )
        db.commit()

        existing = "<!-- human:start id=notes -->\nKeep custom team rule.\n<!-- human:end -->\n"
        md, count = render_weekly_learnings_markdown(db, repo, existing_markdown=existing)
        assert count == 1
        assert "Intentional public webhook route." in md
        assert "Keep custom team rule." in md

        settings = _settings(kb_dir=tmp_path)
        out = run_weekly_learnings(db, settings)
        db.commit()
        assert out["repos_updated"] == {"roe-ai/roe-main": 1}
        assert (tmp_path / "roe-main" / "learnings" / "conventions.md").is_file()


def test_github_oauth_gate_and_callback_flow(monkeypatch: Any) -> None:
    assert sanitize_next_path("https://evil.com") == "/analytics"
    assert sanitize_next_path("//evil.com/path") == "/analytics"
    assert sanitize_next_path("/pulls?repo=roe-main") == "/pulls?repo=roe-main"

    # Fail closed if require_auth=True without secrets
    broken = _settings(require_auth=True, session_secret=None, github_oauth_client_id=None)
    broken_client, _ = _make_client(broken)
    assert broken_client.get("/api/analytics/filters").status_code == 503
    assert broken_client.get("/api/auth/me").json()["misconfigured"] is True

    secret = "super-secret-session-signing-key-2026"
    settings = _settings(
        github_org="roe-ai",
        require_auth=True,
        session_secret=secret,
        github_oauth_client_id="cid_123",
        github_oauth_client_secret="csec_456",
        public_url="https://bisect.example.com",
        cors_origins="https://bisect.example.com",
        cookie_secure=False,
    )
    client, _ = _make_client(settings)

    assert client.get("/healthz").json()["auth_required"] is True
    assert client.get("/api/analytics/filters").status_code == 401
    assert client.get("/api/jobs").status_code == 401

    login_resp = client.get("/api/auth/login?next=/rules", follow_redirects=False)
    assert login_resp.status_code == 302
    loc = urlparse(login_resp.headers["location"])
    state = parse_qs(loc.query)["state"][0]

    monkeypatch.setattr(auth_mod, "exchange_oauth_code", lambda **_kw: "gho_user_token")
    monkeypatch.setattr(auth_mod, "fetch_verified_org_user", lambda _tok, _org: None)
    denied = client.get(f"/api/auth/callback?code=abc&state={state}", follow_redirects=False)
    assert denied.status_code == 302
    assert "not_org_member" in denied.headers["location"]

    # Fresh state for valid org member
    login_resp2 = client.get("/api/auth/login?next=/rules", follow_redirects=False)
    state2 = parse_qs(urlparse(login_resp2.headers["location"]).query)["state"][0]
    monkeypatch.setattr(
        auth_mod,
        "fetch_verified_org_user",
        lambda _tok, org: {"login": "alice", "name": "Alice", "avatar_url": None, "role": "admin", "org": org},
    )
    ok_cb = client.get(f"/api/auth/callback?code=xyz&state={state2}", follow_redirects=False)
    assert ok_cb.status_code == 302
    assert ok_cb.headers["location"] == "/rules"
    assert client.get("/api/auth/me").json()["authenticated"] is True
    assert client.get("/api/jobs").status_code == 200

    # Cross-origin mutating call blocked
    csrf = client.patch(
        "/api/settings/repos/1",
        json={"reviews_enabled": True},
        headers={"Origin": "https://evil.example"},
    )
    assert csrf.status_code == 403

    # Logout clears cookie
    out = client.post("/api/auth/logout")
    assert out.status_code == 200
    assert client.get("/api/jobs").status_code == 401

    # Expired cookie rejected
    expired = sign_payload({"login": "alice", "org": "roe-ai", "exp": int(time.time()) - 10}, secret)
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE, expired)
    assert client.get("/api/jobs").status_code == 401


def test_claim_next_job_respects_backoff() -> None:
    factory = _make_session_factory()
    now = datetime.now(UTC)
    with factory() as db:
        repo = Repo(full_name="roe-ai/backoff-test", name="backoff-test", reviews_enabled=True)
        db.add(repo)
        db.flush()
        db.add(
            ReviewJob(
                repo_id=repo.id,
                pr_number=7,
                head_sha="a" * 40,
                status="queued",
                attempts=1,
                check_run_id=987654,
                next_attempt_at=now + timedelta(seconds=60),
            )
        )
        db.commit()

    with factory() as db:
        assert claim_next_job(db) is None
        job = db.scalar(select(ReviewJob).where(ReviewJob.pr_number == 7))
        assert job is not None
        job.next_attempt_at = now - timedelta(seconds=1)
        db.commit()

    with factory() as db:
        claimed = claim_next_job(db)
        assert claimed is not None
        assert claimed.check_run_id == 987654
        assert claimed.next_attempt_at is None
        assert claimed.attempts == 2


def test_opt_in_label_and_stale_bisect_approval_dismissal() -> None:
    from roe_bisect.reviewer.auto_merge import (
        AutoMergeInput,
        dismiss_stale_bisect_approvals,
        evaluate_auto_merge,
    )

    base = AutoMergeInput(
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
        pr_state="OPEN",
        is_draft=False,
        is_fork=False,
        author_authorized=True,
        pr_labels=["enhancement"],
        opt_in_label="bisect-automerge",
    )
    blocked = evaluate_auto_merge(base)
    assert not blocked.eligible
    assert "missing_opt_in_label:bisect-automerge" in blocked.reasons

    from dataclasses import replace

    allowed = evaluate_auto_merge(replace(base, pr_labels=["Bisect-AutoMerge"]))
    assert allowed.eligible

    class _FakeGh:
        def __init__(self) -> None:
            self.dismissed: list[int] = []

        def list_pr_reviews(self, _o: str, _n: str, _pr: int) -> list[dict[str, Any]]:
            return [
                {"id": 1, "state": "APPROVED", "commit_id": "old", "user": {"login": "alice"}},
                {"id": 2, "state": "APPROVED", "commit_id": "old", "user": {"login": "roe-bisect[bot]"}},
                {"id": 3, "state": "APPROVED", "commit_id": "new", "user": {"login": "roe-bisect[bot]"}},
                {"id": 4, "state": "COMMENTED", "commit_id": "old", "user": {"login": "roe-bisect[bot]"}},
            ]

        def dismiss_pull_request_review(self, _o: str, _n: str, _pr: int, rid: int, *, message: str) -> dict[str, Any]:
            assert message
            self.dismissed.append(rid)
            return {}

    gh = _FakeGh()
    assert dismiss_stale_bisect_approvals(gh, "roe-ai", "roe-main", 1, "new", reason="new push") == [2]
    gh2 = _FakeGh()
    assert dismiss_stale_bisect_approvals(
        gh2, "roe-ai", "roe-main", 1, "new", reason="rereview blocked", include_current_sha=True
    ) == [2, 3]


def test_followup_thumbs_up_gates_and_review_comment_fallback() -> None:
    import httpx

    from roe_bisect.server.webhooks import handle_github_webhook
    from roe_bisect.worker import _react_to_comment_safely

    class _InlineCommentGh:
        def __init__(self) -> None:
            self.issue_calls = 0
            self.pr_reactions: list[tuple[int, str]] = []

        def add_issue_comment_reaction(
            self, _o: str, _n: str, cid: int, content: str = "eyes"
        ) -> dict[str, Any]:
            self.issue_calls += 1
            req = httpx.Request(
                "POST", f"https://api.github.com/repos/roe-ai/roe-main/issues/comments/{cid}/reactions"
            )
            raise httpx.HTTPStatusError("not found", request=req, response=httpx.Response(404, request=req))

        def add_pull_request_comment_reaction(
            self, _o: str, _n: str, cid: int, content: str = "eyes"
        ) -> dict[str, Any]:
            self.pr_reactions.append((cid, content))
            return {"id": 88, "content": content}

    inline_gh = _InlineCommentGh()
    # Explicit "review" kind routes directly without hitting issues/comments.
    assert _react_to_comment_safely(inline_gh, "roe-ai", "roe-main", 554, "+1", comment_kind="review") == (  # type: ignore[arg-type]
        "review",
        88,
    )
    assert inline_gh.issue_calls == 0
    # Explicit "issue" kind does not cross namespaces on 404.
    assert _react_to_comment_safely(inline_gh, "roe-ai", "roe-main", 556, "+1", comment_kind="issue") is None  # type: ignore[arg-type]
    assert inline_gh.issue_calls == 1
    # Legacy kind=None preserves the 404 fallback to inline review comments.
    assert _react_to_comment_safely(inline_gh, "roe-ai", "roe-main", 555, "+1") == ("review", 88)  # type: ignore[arg-type]
    assert inline_gh.pr_reactions == [(554, "+1"), (555, "+1")]

    # Webhooks tag issue_comment vs pull_request_review_comment distinctly.
    factory = _make_session_factory()
    settings = _settings(github_org="roe-ai", backend="gemini-api", auth_scope="org", require_auth=False)
    sha1 = "a" * 40
    sha2 = "b" * 40
    sha3 = "c" * 40
    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main", reviews_enabled=True)
        db.add(repo)
        db.commit()
        repo_payload = {"id": 1, "full_name": "roe-ai/roe-main", "name": "roe-main", "owner": {"login": "roe-ai"}}
        pr_payload = {
            "id": 4400,
            "number": 44,
            "title": "Mention routing",
            "state": "open",
            "user": {"login": "alice"},
            "base": {"ref": "main", "sha": "0" * 40},
            "head": {"ref": "feat", "sha": sha1, "repo": {"full_name": "roe-ai/roe-main"}},
        }
        handle_github_webhook(
            db,
            settings,
            "pull_request_review_comment",
            {
                "action": "created",
                "repository": repo_payload,
                "pull_request": pr_payload,
                "comment": {"id": 9001, "user": {"login": "alice"}, "body": "@bisect recheck", "path": "a.py"},
            },
        )
        handle_github_webhook(
            db,
            settings,
            "issue_comment",
            {
                "action": "created",
                "repository": repo_payload,
                "issue": {"number": 44, "user": {"login": "alice"}, "pull_request": {}},
                "comment": {"id": 9002, "user": {"login": "alice"}, "body": "@bisect recheck"},
            },
        )
        db.commit()
        kinds = {
            j.trigger_comment_id: j.trigger_comment_kind
            for j in db.scalars(select(ReviewJob).where(ReviewJob.pr_number == 44)).all()
        }
        assert kinds == {9001: "review", 9002: "issue"}

    def _enqueue(
        pr_num: int, sha: str, comment_id: int | None, comment_kind: str | None = "issue"
    ) -> int:
        with factory() as db:
            repo_row = db.scalar(select(Repo))
            assert repo_row is not None
            job = ReviewJob(
                repo_id=repo_row.id,
                pr_number=pr_num,
                head_sha=sha,
                triggered_by="alice",
                trigger_comment_id=comment_id,
                trigger_comment_kind=comment_kind,
                status="queued",
            )
            db.add(job)
            db.commit()
            return job.id

    def _pr_dict(pr_num: int, sha: str) -> dict[str, Any]:
        return {
            "id": pr_num * 100,
            "node_id": f"PR_{pr_num}",
            "number": pr_num,
            "title": "Follow-up test PR",
            "state": "open",
            "draft": False,
            "author_association": "MEMBER",
            "user": {"login": "alice"},
            "base": {"ref": "main", "sha": "0" * 40},
            "head": {"ref": "feat", "sha": sha, "repo": {"full_name": "roe-ai/roe-main"}},
            "labels": [],
        }

    # Round 1 clean 5/5 gets eyes (then cleared on completion), no "+1", and no follow-up comment.
    j1_id = _enqueue(33, sha1, 101)
    gh1 = _FakeGitHub(_pr_dict(33, sha1))
    res1 = ReviewResult(
        repo_full_name="roe-ai/roe-main",
        pr_number=33,
        base_sha="0" * 40,
        head_sha=sha1,
        round_number=1,
        model="gemini-4-neon",
        thinking_level="medium",
        confidence_score=5,
        verifier_completed=True,
        findings=[],
    )
    assert (
        process_review_job(
            factory,
            settings,
            j1_id,
            gh_factory=lambda: gh1,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FakeReviewer(res1),
        )
        == "completed"
    )
    assert gh1.reactions == [(101, "eyes")]
    assert gh1.deleted_reactions == [("issue", 101, 501)]
    assert len(gh1.created_comments) == 1 and SUMMARY_MARKER in gh1.created_comments[0]

    # Round 2 follow-up with confidence < 5 must NOT receive "+1", but posts a status update linking summary.
    j2_id = _enqueue(33, sha2, 102)
    gh2 = _FakeGitHub(_pr_dict(33, sha2))
    res2 = res1.model_copy(update={"head_sha": sha2, "round_number": 2, "confidence_score": 4})
    assert (
        process_review_job(
            factory,
            settings,
            j2_id,
            gh_factory=lambda: gh2,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FakeReviewer(res2),
        )
        == "completed"
    )
    assert gh2.reactions == [(102, "eyes")]
    assert gh2.deleted_reactions == [("issue", 102, 501)]
    assert len(gh2.created_comments) == 1
    assert "confidence is below 5/5" in gh2.created_comments[0]
    assert "#issuecomment-701" in gh2.created_comments[0]

    # Round 3 follow-up with verifier_completed=False must NOT receive "+1".
    j3_id = _enqueue(33, sha2, 103)
    gh3 = _FakeGitHub(_pr_dict(33, sha2))
    res3 = res1.model_copy(update={"head_sha": sha2, "round_number": 3, "verifier_completed": False})
    assert (
        process_review_job(
            factory,
            settings,
            j3_id,
            gh_factory=lambda: gh3,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FakeReviewer(res3),
        )
        == "completed"
    )
    assert gh3.reactions == [(103, "eyes")]
    assert gh3.deleted_reactions == [("issue", 103, 501)]
    assert "verification pass did not complete" in gh3.created_comments[0]

    # Round 4 button retrigger (trigger_comment_id=None) still posts the compact good-to-go comment.
    j4_id = _enqueue(33, sha2, None, None)
    gh4 = _FakeGitHub(_pr_dict(33, sha2))
    res4 = res1.model_copy(update={"head_sha": sha2, "round_number": 4})
    assert (
        process_review_job(
            factory,
            settings,
            j4_id,
            gh_factory=lambda: gh4,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FakeReviewer(res4),
        )
        == "completed"
    )
    assert gh4.reactions == []
    assert "✅ **5/5 — good to go**" in gh4.created_comments[0]

    # Round 5 head SHA drift on a mention comment withholds "+1" and explains the drift.
    j5_id = _enqueue(33, sha2, 105)
    gh5 = _FakeGitHub(_pr_dict(33, sha2), live_sha_after_review=sha3)
    res5 = res1.model_copy(update={"head_sha": sha2, "round_number": 5})
    assert (
        process_review_job(
            factory,
            settings,
            j5_id,
            gh_factory=lambda: gh5,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FakeReviewer(res5),
        )
        == "completed"
    )
    assert gh5.reactions == [(105, "eyes")]
    assert gh5.deleted_reactions == [("issue", 105, 501)]
    assert f"head moved to `{sha3[:7]}` mid-review" in gh5.created_comments[0]

    # PR 55 (auto_merge_enabled=False, auto_approve_on_5=False): prior open finding aligns summary & reply,
    # and resolving that thread mid-review flips both to clean and reacts on the inline review comment.
    p55_j1 = _enqueue(55, sha1, 201)
    p55_gh1 = _FakeGitHub(_pr_dict(55, sha1))
    p55_r1 = res1.model_copy(
        update={
            "pr_number": 55,
            "confidence_score": 4,
            "findings": [
                CandidateFinding(
                    path="auth.py",
                    start_line=14,
                    end_line=14,
                    severity="P2",
                    title="Missing cookie domain",
                    body="Set COOKIE_DOMAIN consistently.",
                    verification_note="Checked auth.py:14.",
                )
            ],
        }
    )
    assert (
        process_review_job(
            factory,
            settings,
            p55_j1,
            gh_factory=lambda: p55_gh1,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FakeReviewer(p55_r1),
        )
        == "completed"
    )
    with factory() as db:
        prior = db.scalar(select(BotFinding).where(BotFinding.pr_number == 55))
        assert prior is not None and prior.github_comment_id is not None
        prior_cid = prior.github_comment_id

    unresolved_thread = [{"id": "TH_55", "isResolved": False, "isOutdated": False, "comments": {"nodes": [{"databaseId": prior_cid}]}}]
    resolved_thread = [{"id": "TH_55", "isResolved": True, "isOutdated": False, "comments": {"nodes": [{"databaseId": prior_cid}]}}]

    # Still unresolved when model emits 5/5 without listing resolved_prior_titles -> summary and reply both flag it.
    p55_j2 = _enqueue(55, sha2, 202, comment_kind="review")
    p55_gh2 = _FakeGitHub(_pr_dict(55, sha2), threads_by_call=[unresolved_thread, unresolved_thread])
    p55_r2 = res1.model_copy(update={"pr_number": 55, "head_sha": sha2, "round_number": 2})
    assert (
        process_review_job(
            factory,
            settings,
            p55_j2,
            gh_factory=lambda: p55_gh2,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FakeReviewer(p55_r2),
        )
        == "completed"
    )
    assert p55_gh2.pr_reactions == [(202, "eyes")]
    assert p55_gh2.reactions == []
    assert p55_gh2.deleted_reactions == [("review", 202, 501)]
    assert "1 prior finding remains open" in p55_gh2.updated_comments[0][1]
    assert "safe to merge" not in p55_gh2.updated_comments[0][1]
    assert "1 prior finding remains open" in p55_gh2.created_comments[0]

    # Thread resolved mid-review -> post-review reconciliation clears it before summary and reaction gates.
    p55_j3 = _enqueue(55, sha2, 203, comment_kind="review")
    p55_gh3 = _FakeGitHub(_pr_dict(55, sha2), threads_by_call=[unresolved_thread, resolved_thread])
    p55_r3 = res1.model_copy(update={"pr_number": 55, "head_sha": sha2, "round_number": 3})
    assert (
        process_review_job(
            factory,
            settings,
            p55_j3,
            gh_factory=lambda: p55_gh3,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FakeReviewer(p55_r3),
        )
        == "completed"
    )
    assert p55_gh3.pr_reactions == [(203, "eyes"), (203, "+1")]
    assert p55_gh3.deleted_reactions == [("review", 203, 501)]
    assert "safe to merge" in p55_gh3.updated_comments[0][1]
    assert "✅ **5/5 — good to go**" in p55_gh3.created_comments[0]

    # Eyes reaction stays on transient requeue and clears on terminal failure.
    class _FailingReviewer:
        def review(self, *args: Any, **kwargs: Any) -> ReviewResult:
            raise RuntimeError("boom")

    fail_id = _enqueue(33, sha2, 106)
    fail_gh_retry = _FakeGitHub(_pr_dict(33, sha2))
    retry_settings = _settings(
        github_org="roe-ai", backend="gemini-api", auth_scope="org", require_auth=False, worker_max_attempts=2
    )
    with factory() as db:
        job_row = db.get(ReviewJob, fail_id)
        assert job_row is not None
        job_row.attempts = 1
        db.commit()
    assert (
        process_review_job(
            factory,
            retry_settings,
            fail_id,
            gh_factory=lambda: fail_gh_retry,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FailingReviewer(),
        )
        == "requeued"
    )
    assert fail_gh_retry.reactions == [(106, "eyes")]
    assert fail_gh_retry.deleted_reactions == []

    fail_gh_final = _FakeGitHub(_pr_dict(33, sha2))
    with factory() as db:
        job_row = db.get(ReviewJob, fail_id)
        assert job_row is not None
        job_row.attempts = 2
        db.commit()
    assert (
        process_review_job(
            factory,
            retry_settings,
            fail_id,
            gh_factory=lambda: fail_gh_final,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _FailingReviewer(),
        )
        == "failed"
    )
    assert fail_gh_final.reactions == [(106, "eyes")]
    assert fail_gh_final.deleted_reactions == [("issue", 106, 501)]


def test_repo_settings_kb_controls_and_auto_merge_option() -> None:
    factory = _make_session_factory()
    settings = _settings(github_org="roe-ai", backend="gemini-api", auth_scope="org", require_auth=False)
    app = create_app(settings)

    def _override_db() -> Generator[Session, None, None]:
        with factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    with factory() as db:
        r_indexed = Repo(
            full_name="roe-ai/roe-main",
            name="roe-main",
            kb_enabled=True,
            kb_tier="full",
        )
        r_plain = Repo(
            full_name="roe-ai/roe-small",
            name="roe-small",
            kb_enabled=False,
            kb_tier="micro",
        )
        db.add_all([r_indexed, r_plain])
        db.flush()
        db.add(
            KbSnapshot(
                repo_id=r_indexed.id,
                version_id="2026-12-11-abc1234",
                commit_sha="a" * 40,
                is_current=True,
            )
        )
        db.add(AppSetting(key=KB_DIRTY_REPOS_KEY, value_json={"roe-ai/roe-main": {"head_sha": "a" * 40}}))
        db.commit()
        indexed_id = r_indexed.id
        plain_id = r_plain.id

    listing = client.get("/api/settings/repos")
    assert listing.status_code == 200
    by_name = {item["full_name"]: item for item in listing.json()["items"]}
    assert by_name["roe-ai/roe-main"]["kb_enabled"] is True
    assert by_name["roe-ai/roe-main"]["kb_indexed"] is True
    assert by_name["roe-ai/roe-main"]["kb_tier"] == "monorepo"
    assert by_name["roe-ai/roe-small"]["kb_enabled"] is False
    assert by_name["roe-ai/roe-small"]["kb_indexed"] is False
    assert by_name["roe-ai/roe-small"]["merge_method"] == "AUTO"

    # Turning kb_enabled off clears pending dirty marker; AUTO merge and tier normalization persist.
    patched = client.patch(
        f"/api/settings/repos/{indexed_id}",
        json={"kb_enabled": False, "kb_tier": "standard", "merge_method": "AUTO"},
    )
    assert patched.status_code == 200
    assert patched.json()["kb_enabled"] is False
    assert patched.json()["kb_tier"] == "standard"
    assert patched.json()["merge_method"] == "AUTO"

    patched_plain = client.patch(
        f"/api/settings/repos/{plain_id}",
        json={"kb_enabled": True, "kb_tier": "full"},
    )
    assert patched_plain.status_code == 200
    assert patched_plain.json()["kb_enabled"] is True
    assert patched_plain.json()["kb_tier"] == "monorepo"

    with factory() as db:
        dirty = db.get(AppSetting, KB_DIRTY_REPOS_KEY)
        assert dirty is not None
        assert "roe-ai/roe-main" not in (dirty.value_json or {})

        # Push webhook skips dirty tracking for kb_enabled=False and records it for kb_enabled=True.
        res_off = handle_github_webhook(
            db,
            settings,
            event="push",
            payload={
                "ref": "refs/heads/main",
                "after": "b" * 40,
                "repository": {
                    "full_name": "roe-ai/roe-main",
                    "name": "roe-main",
                    "default_branch": "main",
                    "owner": {"login": "roe-ai"},
                },
            },
        )
        res_on = handle_github_webhook(
            db,
            settings,
            event="push",
            payload={
                "ref": "refs/heads/main",
                "after": "c" * 40,
                "repository": {
                    "full_name": "roe-ai/roe-small",
                    "name": "roe-small",
                    "default_branch": "main",
                    "owner": {"login": "roe-ai"},
                },
            },
        )
        assert res_off["kb_dirty"] is False
        assert res_on["kb_dirty"] is True


def test_daily_kb_maintenance_respects_kb_enabled_and_bootstraps(tmp_path: Path, monkeypatch: Any) -> None:
    factory = _make_session_factory()
    kb_dir = tmp_path / "kb"
    kb_dir.mkdir()
    settings = _settings(github_org="roe-ai", data_dir=tmp_path / "data", kb_dir=kb_dir)
    sha = "d" * 40

    with factory() as db:
        db.add_all(
            [
                Repo(full_name="roe-ai/disabled-repo", name="disabled-repo", kb_enabled=False, kb_tier="standard"),
                Repo(full_name="roe-ai/enabled-new", name="enabled-new", kb_enabled=True, kb_tier="micro"),
            ]
        )
        db.add(AppSetting(key=KB_DIRTY_REPOS_KEY, value_json={"roe-ai/disabled-repo": {"head_sha": sha}}))
        db.commit()

    calls: list[tuple[str, str | None]] = []

    class _FakeKbGh:
        token = "tok"

        def get_branch_head_sha(self, owner: str, name: str, branch: str) -> str:
            return sha

    class _FakeSandbox:
        root = tmp_path

    class _FakeKbMirrors:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        @contextmanager
        def checkout_worktree(self, *args: Any, **kwargs: Any) -> Generator[_FakeSandbox, None, None]:
            yield _FakeSandbox()

    def _fake_refresh(
        _settings: Settings,
        *,
        repo_full_name: str,
        head_sha: str,
        worktree_root: Path,
        kb_root: Path,
        tier_override: str | None = None,
        session: Session | None = None,
    ) -> KbBuildResult:
        calls.append((repo_full_name, tier_override))
        return KbBuildResult(
            repo_full_name=repo_full_name,
            version_id="2026-12-11-ddddddd",
            commit_sha=head_sha,
            tier=tier_override or "standard",
            docs_written=1,
            broken_citations_fixed=0,
            cost_usd=0.05,
            output_dir=str(kb_root / "enabled-new"),
        )

    monkeypatch.setattr(sched_mod, "MirrorManager", _FakeKbMirrors)
    monkeypatch.setattr(sched_mod, "refresh_dirty_kb_docs", _fake_refresh)
    monkeypatch.setattr(
        sched_mod,
        "generate_revert_dossiers",
        lambda *args, **kwargs: {"written": 0, "skipped": 0, "cost_usd": 0.0},
    )

    with factory() as db:
        results = run_daily_kb_maintenance(db, settings, _FakeKbGh())  # type: ignore[arg-type]
        db.commit()
        dirty = db.get(AppSetting, KB_DIRTY_REPOS_KEY)
        assert dirty is not None
        assert dirty.value_json == {}

    assert len(results) == 1
    assert calls == [("roe-ai/enabled-new", "micro")]


def test_worker_auto_merge_method_uses_model_choice_within_repo_policy() -> None:
    factory = _make_session_factory()
    settings = _settings(github_org="roe-ai", backend="gemini-api", auth_scope="org", require_auth=False)
    sha = "e" * 40
    with factory() as db:
        repo = Repo(
            full_name="roe-ai/roe-auto",
            name="roe-auto",
            reviews_enabled=True,
            auto_merge_enabled=True,
            merge_method="AUTO",
        )
        db.add(repo)
        db.flush()
        job = ReviewJob(
            repo_id=repo.id,
            pr_number=21,
            head_sha=sha,
            triggered_by="alice",
            status="queued",
        )
        db.add(job)
        db.commit()
        job_id = job.id

    pr_payload = {
        "number": 21,
        "node_id": "PR_kwAUTO21",
        "title": "Clean linear refactor",
        "body": "",
        "state": "open",
        "draft": False,
        "merged": False,
        "author_association": "MEMBER",
        "user": {"login": "alice"},
        "labels": [],
        "base": {
            "ref": "main",
            "sha": "0" * 40,
            "repo": {
                "full_name": "roe-ai/roe-auto",
                "allow_squash_merge": True,
                "allow_merge_commit": False,
                "allow_rebase_merge": True,
            },
        },
        "head": {"ref": "feat/clean", "sha": sha, "repo": {"full_name": "roe-ai/roe-auto"}},
    }
    gh = _FakeGitHub(pr_payload)
    seen_kwargs: dict[str, Any] = {}

    class _CapturingReviewer:
        def review(self, *args: Any, **kwargs: Any) -> ReviewResult:
            seen_kwargs.update(kwargs)
            return ReviewResult(
                repo_full_name="roe-ai/roe-auto",
                pr_number=21,
                base_sha="0" * 40,
                head_sha=sha,
                model="gemini-4-neon",
                thinking_level="low",
                confidence_score=5,
                impact_level="low",
                summary_bullets=["Clean refactor."],
                verifier_completed=True,
                recommended_merge_method="REBASE",
                merge_method_reason="Two clean atomic commits.",
            )

    status = process_review_job(
        factory,
        settings,
        job_id,
        gh_factory=lambda: gh,  # type: ignore[arg-type,return-value]
        mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
        reviewer_factory=lambda _s: _CapturingReviewer(),
    )
    assert status == "completed"
    assert seen_kwargs["choose_merge_method"] is True
    assert seen_kwargs["allowed_merge_methods"] == ("SQUASH", "REBASE")
    assert gh.auto_merges == [("PR_kwAUTO21", "REBASE", sha)]


def test_render_summary_comment_mcp_prereview_tip() -> None:
    result = ReviewResult(
        repo_full_name="roe-ai/roe-main",
        pr_number=42,
        base_sha="0" * 40,
        head_sha="a" * 40,
        model="gemini-4-neon",
        thinking_level="medium",
        confidence_score=5,
        impact_level="low",
        summary_bullets=["Looks clean."],
        verifier_completed=True,
    )
    with_install_tip = render_summary_comment(
        result,
        public_url="https://bisect.example.com/",
        mcp_prereview_tip="install",
    )
    assert "\n\n> [!TIP]\n> **No local pre-review detected — set up the [Bisect MCP](https://bisect.example.com/mcp).**" in with_install_tip
    assert "(`medium` effort)" in with_install_tip
    assert "`AGENTS.md`" in with_install_tip
    assert "do not modify repo or MCP config files automatically" in with_install_tip
    assert with_install_tip.index("> [!TIP]") < with_install_tip.index("<h3>Summary</h3>")

    with_remind_tip = render_summary_comment(
        result,
        public_url="https://bisect.example.com/",
        mcp_prereview_tip="remind",
    )
    assert "\n\n> [!TIP]\n> **No local pre-review on this commit — your [Bisect MCP](https://bisect.example.com/mcp) is already connected.**" in with_remind_tip
    assert "`prepare_local_review`" in with_remind_tip
    assert "`AGENTS.md`" in with_remind_tip
    assert with_remind_tip.index("> [!TIP]") < with_remind_tip.index("<h3>Summary</h3>")

    assert "Bisect MCP" not in render_summary_comment(
        result,
        public_url="https://bisect.example.com",
        mcp_prereview_tip=None,
    )
    injected = result.model_copy(update={"injection_detected": True})
    for mode in ("install", "remind"):
        assert "Bisect MCP" not in render_summary_comment(
            result,
            public_url="https://bisect.example.com",
            local_prereview_by="alice",
            mcp_prereview_tip=mode,
        )
        assert "Bisect MCP" not in render_summary_comment(
            injected,
            public_url="https://bisect.example.com",
            mcp_prereview_tip=mode,
        )
    for bad_url in (
        None,
        "",
        "http://localhost:3000",
        "https://",
        "https://bisect.example.com?x=1",
        'https://evil"host.example',
    ):
        assert "Bisect MCP" not in render_summary_comment(
            result,
            public_url=bad_url,
            mcp_prereview_tip="install",
        )
        assert "Bisect MCP" not in render_summary_comment(
            result,
            public_url=bad_url,
            mcp_prereview_tip="remind",
        )

    escaped = render_summary_comment(
        result,
        public_url='https://bisect.example.com/sub"(1)path',
        mcp_prereview_tip="install",
    )
    assert "[Bisect MCP](https://bisect.example.com/sub%22%281%29path/mcp)" in escaped


def test_user_has_bisect_mcp_tokens_and_prereviews() -> None:
    factory = _make_session_factory()
    now = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)
    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main")
        db.add(repo)
        db.flush()
        assert _user_has_bisect_mcp(db, "alice", now=now) is False

        db.add(
            McpToken(
                user_login="Alice",
                label="revoked",
                token_prefix="bmcp_revoked1",
                token_hash="h_revoked",
                org_verified_at=now,
                expires_at=now + timedelta(days=30),
                revoked_at=now - timedelta(minutes=5),
            )
        )
        db.add(
            McpToken(
                user_login="Alice",
                label="expired",
                token_prefix="bmcp_expired1",
                token_hash="h_expired",
                org_verified_at=now - timedelta(days=2),
                expires_at=now - timedelta(minutes=1),
            )
        )
        db.add(
            McpToken(
                user_login="Alice",
                label="boundary",
                token_prefix="bmcp_boundar1",
                token_hash="h_boundary",
                org_verified_at=now - timedelta(days=1),
                expires_at=now,
            )
        )
        db.commit()
        assert _user_has_bisect_mcp(db, "alice", now=now) is False

        db.add(
            McpToken(
                user_login="Alice",
                label="active",
                token_prefix="bmcp_active01",
                token_hash="h_active",
                org_verified_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        db.add(
            LocalPrereview(
                repo_id=repo.id,
                pr_number=7,
                branch="feat/x",
                head_sha="b" * 40,
                reviewer_login="Bob",
            )
        )
        db.commit()
        assert _user_has_bisect_mcp(db, "alice", now=now) is True
        assert _user_has_bisect_mcp(db, "bob", now=now) is True
        assert _user_has_bisect_mcp(db, "charlie", now=now) is False


def test_worker_mcp_prereview_tip_eligibility() -> None:
    now = datetime.now(UTC)

    def _run_case(
        *,
        thinking_level: str = "medium",
        author_login: str = "alice",
        author_type: str = "User",
        author_association: str = "MEMBER",
        head_repo: dict[str, Any] | None = None,
        omit_head_repo: bool = False,
        shadow_mode: bool = False,
        is_org_member: bool = False,
        seed_token: str | None = None,
        seed_prior_prereview: bool = False,
        seed_current_prereview: bool = False,
    ) -> tuple[str, int]:
        factory = _make_session_factory()
        settings = _settings(
            github_org="roe-ai",
            public_url="https://bisect.example.com",
            backend="gemini-api",
            auth_scope="org",
            require_auth=False,
        )
        sha = "c" * 40
        with factory() as db:
            repo = Repo(full_name="roe-ai/roe-tip", name="roe-tip", reviews_enabled=True)
            db.add(repo)
            db.flush()
            if seed_token == "active":
                db.add(
                    McpToken(
                        user_login=author_login.upper(),
                        label="active",
                        token_prefix="bmcp_act12345",
                        token_hash=f"hash_{author_login}_active",
                        org_verified_at=now,
                        expires_at=now + timedelta(days=7),
                    )
                )
            elif seed_token == "revoked":
                db.add(
                    McpToken(
                        user_login=author_login,
                        label="revoked",
                        token_prefix="bmcp_rev12345",
                        token_hash=f"hash_{author_login}_revoked",
                        org_verified_at=now,
                        expires_at=now + timedelta(days=7),
                        revoked_at=now - timedelta(hours=1),
                    )
                )
            elif seed_token == "expired":
                db.add(
                    McpToken(
                        user_login=author_login,
                        label="expired",
                        token_prefix="bmcp_exp12345",
                        token_hash=f"hash_{author_login}_expired",
                        org_verified_at=now - timedelta(days=2),
                        expires_at=now - timedelta(hours=1),
                    )
                )
            if seed_prior_prereview:
                db.add(
                    LocalPrereview(
                        repo_id=repo.id,
                        pr_number=1,
                        branch="feat/old",
                        head_sha="d" * 40,
                        reviewer_login=author_login.upper(),
                    )
                )
            if seed_current_prereview:
                db.add(
                    LocalPrereview(
                        repo_id=repo.id,
                        pr_number=31,
                        branch="feat/tip",
                        head_sha=sha,
                        reviewer_login="teammate",
                    )
                )
            job = ReviewJob(
                repo_id=repo.id,
                pr_number=31,
                head_sha=sha,
                triggered_by="alice",
                shadow_mode=shadow_mode,
                status="queued",
            )
            db.add(job)
            db.commit()
            job_id = job.id

        resolved_head_repo = None if omit_head_repo else (head_repo or {"full_name": "roe-ai/roe-tip"})
        pr_payload = {
            "number": 31,
            "node_id": "PR_kwTIP31",
            "title": "Add billing retry backoff",
            "body": "",
            "state": "open",
            "draft": False,
            "merged": False,
            "author_association": author_association,
            "user": {"login": author_login, "type": author_type},
            "labels": [],
            "base": {"ref": "main", "sha": "0" * 40, "repo": {"full_name": "roe-ai/roe-tip"}},
            "head": {"ref": "feat/tip", "sha": sha, "repo": resolved_head_repo},
        }
        org_checks = 0

        class _OrgAwareGitHub(_FakeGitHub):
            def is_org_member(self, org: str, username: str) -> bool:
                nonlocal org_checks
                org_checks += 1
                return is_org_member

        class _StaticReviewer:
            def review(self, *args: Any, **kwargs: Any) -> ReviewResult:
                return ReviewResult(
                    repo_full_name="roe-ai/roe-tip",
                    pr_number=31,
                    base_sha="0" * 40,
                    head_sha=sha,
                    model="gemini-4-neon",
                    thinking_level=thinking_level,
                    confidence_score=5,
                    impact_level="medium",
                    summary_bullets=["Added backoff."],
                    verifier_completed=True,
                )

        gh = _OrgAwareGitHub(pr_payload)
        status = process_review_job(
            factory,
            settings,
            job_id,
            gh_factory=lambda: gh,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _FakeMirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _StaticReviewer(),
        )
        assert status == "completed"
        if shadow_mode:
            assert gh.created_comments == []
            with factory() as db:
                run = db.scalar(select(BotReviewRun).order_by(BotReviewRun.id.desc()))
                assert run is not None
                return run.summary_markdown, org_checks
        assert len(gh.created_comments) == 1
        return gh.created_comments[0], org_checks

    tip_marker = "https://bisect.example.com/mcp"
    install_marker = "> [!TIP]\n> **No local pre-review detected — set up the [Bisect MCP]"
    remind_marker = "> [!TIP]\n> **No local pre-review on this commit — your [Bisect MCP]"

    for install_kwargs in (
        {"thinking_level": "medium"},
        {"thinking_level": "high"},
        {"seed_token": "revoked"},
        {"seed_token": "expired"},
    ):
        body, checks = _run_case(**install_kwargs)  # type: ignore[arg-type]
        assert tip_marker in body and install_marker in body and checks == 0

    body, checks = _run_case(author_association="COLLABORATOR", is_org_member=True)
    assert tip_marker in body and install_marker in body and checks == 1

    for remind_kwargs in (
        {"seed_token": "active"},
        {"seed_prior_prereview": True},
    ):
        body, checks = _run_case(**remind_kwargs)  # type: ignore[arg-type]
        assert tip_marker in body and remind_marker in body and checks == 0

    body, checks = _run_case(seed_token="active", author_association="COLLABORATOR", is_org_member=True)
    assert tip_marker in body and remind_marker in body and checks == 1

    for hidden_kwargs in (
        {"thinking_level": "low"},
        {"thinking_level": "low", "seed_token": "active"},
        {"seed_current_prereview": True},
        {"seed_current_prereview": True, "seed_token": "active"},
        {"author_login": "dependabot[bot]"},
        {"author_login": "release-helper", "author_type": "Bot"},
        {"author_login": "ghost"},
        {"head_repo": {"full_name": "external/roe-tip"}},
        {"head_repo": {"full_name": "external/roe-tip"}, "seed_token": "active"},
        {"omit_head_repo": True},
        {"shadow_mode": True},
        {"shadow_mode": True, "seed_token": "active"},
    ):
        body, checks = _run_case(**hidden_kwargs)  # type: ignore[arg-type]
        assert tip_marker not in body, f"expected tip hidden for {hidden_kwargs}"
        assert checks == 0, f"expected no org-membership API call for {hidden_kwargs}"

    for outside_kwargs in (
        {"author_association": "COLLABORATOR", "is_org_member": False},
        {"seed_token": "active", "author_association": "COLLABORATOR", "is_org_member": False},
    ):
        body, checks = _run_case(**outside_kwargs)  # type: ignore[arg-type]
        assert tip_marker not in body and checks == 1


def test_synchronize_webhook_applies_debounce_while_opened_is_immediate() -> None:
    secret = "whsec_debounce_test"
    settings = _settings(
        github_org="roe-ai",
        github_webhook_secret=secret,
        backend="agy",
        auth_scope="org",
        require_auth=False,
        synchronize_debounce_seconds=25,
    )
    client, factory = _make_client(settings)

    with factory() as db:
        db.add(
            Repo(
                full_name="roe-ai/roe-main",
                name="roe-main",
                reviews_enabled=True,
                trigger_mode="push",
            )
        )
        db.commit()

    def send_pr(action: str, sha: str) -> dict[str, Any]:
        payload = {
            "action": action,
            "repository": {
                "id": 1,
                "full_name": "roe-ai/roe-main",
                "name": "roe-main",
                "default_branch": "main",
                "owner": {"login": "roe-ai"},
            },
            "sender": {"login": "alice"},
            "pull_request": {
                "id": 200,
                "number": 42,
                "title": "Debounce PR",
                "state": "open",
                "draft": False,
                "user": {"login": "alice"},
                "base": {"ref": "main", "sha": "0" * 40},
                "head": {"ref": "feat", "sha": sha, "repo": {"full_name": "roe-ai/roe-main"}},
            },
        }
        raw, sig = _sign_webhook(payload, secret)
        resp = client.post(
            "/webhooks/github",
            content=raw,
            headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": sig},
        )
        assert resp.status_code == 200
        return resp.json()

    opened = send_pr("opened", "1" * 40)
    with factory() as db:
        j_open = db.get(ReviewJob, opened["queued_job_id"])
        assert j_open is not None
        assert j_open.next_attempt_at is None

    before_sync = datetime.now(UTC)
    synced = send_pr("synchronize", "2" * 40)
    assert synced["superseded_jobs"] == 1
    with factory() as db:
        j_sync = db.get(ReviewJob, synced["queued_job_id"])
        assert j_sync is not None
        assert j_sync.next_attempt_at is not None
        delay = (
            j_sync.next_attempt_at.replace(tzinfo=UTC)
            if j_sync.next_attempt_at.tzinfo is None
            else j_sync.next_attempt_at
        ) - before_sync
        assert 20 <= delay.total_seconds() <= 30

    # A rapid follow-up push supersedes the still-debounced job cleanly.
    synced2 = send_pr("synchronize", "3" * 40)
    assert synced2["superseded_jobs"] == 1
    assert synced2["queued_job_id"] != synced["queued_job_id"]

    # An immediate trigger (e.g. ready_for_review) for the same SHA clears the debounce timer.
    send_pr("ready_for_review", "3" * 40)
    with factory() as db:
        j_imm = db.get(ReviewJob, synced2["queued_job_id"])
        assert j_imm is not None
        assert j_imm.next_attempt_at is None
