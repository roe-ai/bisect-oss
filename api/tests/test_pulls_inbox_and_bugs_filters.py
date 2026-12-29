"""Tests for PR GitHub merge context, /api/pulls/inbox, and upgraded /api/analytics/findings."""
from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.models import Base, BotFinding, BotReviewRun, PullRequest, Repo
from roe_bisect.pr_context import (
    compute_pr_merge_status,
    extract_graphql_pr_context,
    refresh_open_prs_live_context,
    reset_pr_context_cache,
)
from roe_bisect.pulls_inbox import parse_inbox_search_tokens
from roe_bisect.server.app import create_app
from roe_bisect.server.webhooks import upsert_pr_from_rest


def _make_sf() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _make_client(sf: sessionmaker[Session], settings: Settings) -> TestClient:
    app = create_app(settings_override=settings)

    def _override_db():
        db = sf()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app)


def test_pr_context_extraction_merge_statuses_and_live_batch_refresh() -> None:
    reset_pr_context_cache()
    node = {
        "id": "PR_kwDO123",
        "state": "OPEN",
        "isDraft": False,
        "headRefOid": "b" * 40,
        "mergeable": "MERGEABLE",
        "mergeStateStatus": "BLOCKED",
        "reviewDecision": "REVIEW_REQUIRED",
        "reviewRequests": {
            "nodes": [
                {"requestedReviewer": {"__typename": "User", "login": "Alice"}},
                {"requestedReviewer": {"__typename": "Team", "slug": "platform"}},
            ]
        },
        "commits": {
            "nodes": [
                {
                    "commit": {
                        "oid": "b" * 40,
                        "statusCheckRollup": {
                            "state": "FAILURE",
                            "contexts": {
                                "nodes": [
                                    {"__typename": "CheckRun", "name": "pytest", "status": "COMPLETED", "conclusion": "FAILURE"},
                                    {"__typename": "CheckRun", "name": "ruff", "status": "COMPLETED", "conclusion": "SUCCESS"},
                                    {"__typename": "CheckRun", "name": "build", "status": "IN_PROGRESS", "conclusion": None},
                                    {"__typename": "StatusContext", "context": "deploy/preview", "state": "FAILURE"},
                                ]
                            },
                        },
                    }
                }
            ]
        },
    }
    ctx = extract_graphql_pr_context(node)
    assert ctx["checks_blocking_count"] == 2
    assert ctx["checks_pending_count"] == 1
    assert ctx["requested_reviewers"] == ["alice", "platform"]
    assert ctx["merge_state_status"] == "BLOCKED"

    # Status matrix assertions
    assert (
        compute_pr_merge_status(
            pr_state="OPEN",
            is_draft=False,
            pr_head_sha="b" * 40,
            mergeable="MERGEABLE",
            merge_state_status="CLEAN",
            review_decision="APPROVED",
            checks_state="SUCCESS",
            checks_blocking_count=0,
            checks_pending_count=0,
            github_context_synced_at=datetime.now(UTC),
            latest_run_head_sha="a" * 40,
            has_latest_run=True,
            has_active_job=False,
        )["code"]
        == "review_outdated"
    )
    blocking = compute_pr_merge_status(
        pr_state="OPEN",
        is_draft=False,
        pr_head_sha="b" * 40,
        mergeable="MERGEABLE",
        merge_state_status="BLOCKED",
        review_decision=None,
        checks_state="FAILURE",
        checks_blocking_count=2,
        checks_pending_count=0,
        github_context_synced_at=datetime.now(UTC),
        latest_run_head_sha="b" * 40,
        has_latest_run=True,
        has_active_job=False,
    )
    assert blocking["code"] == "checks_blocking"
    assert blocking["label"] == "2 checks blocking"

    ready = compute_pr_merge_status(
        pr_state="OPEN",
        is_draft=False,
        pr_head_sha="b" * 40,
        mergeable="MERGEABLE",
        merge_state_status="CLEAN",
        review_decision="APPROVED",
        checks_state="SUCCESS",
        checks_blocking_count=0,
        checks_pending_count=0,
        github_context_synced_at=datetime.now(UTC),
        latest_run_head_sha="b" * 40,
        has_latest_run=True,
        has_active_job=False,
    )
    assert ready["code"] == "ready_to_merge"
    assert ready["label"] == "Ready to merge"

    unstable = compute_pr_merge_status(
        pr_state="OPEN",
        is_draft=False,
        pr_head_sha="b" * 40,
        mergeable="MERGEABLE",
        merge_state_status="UNSTABLE",
        review_decision="APPROVED",
        checks_state="FAILURE",
        checks_blocking_count=0,
        checks_pending_count=0,
        github_context_synced_at=datetime.now(UTC),
        latest_run_head_sha="b" * 40,
        has_latest_run=True,
        has_active_job=False,
    )
    assert unstable["code"] == "checks_blocking"

    # Batched live refresh persists to DB and hits TTL cache on second call
    sf = _make_sf()
    now = datetime.now(UTC)
    with sf() as db:
        repo = Repo(github_id=10, full_name="roe-ai/bisect", name="bisect", default_branch="main")
        db.add(repo)
        db.flush()
        pr = PullRequest(
            github_id=1001,
            node_id="PR_kwDO123",
            repo_id=repo.id,
            number=42,
            title="Test live PR",
            state="OPEN",
            author_login="alice",
            head_sha="a" * 40,
            created_at_github=now,
            updated_at_github=now,
        )
        db.add(pr)
        db.commit()

        calls = {"n": 0}

        class _FakeGH:
            def graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
                calls["n"] += 1
                assert variables["ids"] == ["PR_kwDO123"]
                return {"nodes": [node]}

            def close(self) -> None:
                pass

        settings = Settings(_env_file=None, github_org="roe-ai")
        updated = refresh_open_prs_live_context(db, settings, [pr], gh_factory=lambda _s: _FakeGH())
        assert updated == 1
        assert calls["n"] == 1
        assert pr.checks_blocking_count == 2
        assert pr.requested_reviewers == ["alice", "platform"]

        # Second call within TTL does not hit GraphQL again.
        updated2 = refresh_open_prs_live_context(db, settings, [pr], gh_factory=lambda _s: _FakeGH())
        assert updated2 == 0
        assert calls["n"] == 1

        # Concurrent misses on the same PR coalesce into a single GraphQL batch (single-flight).
        reset_pr_context_cache()
        pr.github_context_synced_at = None
        db.commit()
        started_ev = threading.Event()
        release_ev = threading.Event()
        sf_calls = {"n": 0}

        class _SlowGH:
            def graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
                sf_calls["n"] += 1
                started_ev.set()
                release_ev.wait(timeout=2.0)
                return {"nodes": [node]}

            def close(self) -> None:
                pass

        results: list[int] = []

        def _worker_call() -> None:
            with sf() as db_t:
                pr_t = db_t.get(PullRequest, pr.id)
                assert pr_t is not None
                results.append(
                    refresh_open_prs_live_context(
                        db_t, settings, [pr_t], gh_factory=lambda _s: _SlowGH()
                    )
                )

        t1 = threading.Thread(target=_worker_call)
        t2 = threading.Thread(target=_worker_call)
        t1.start()
        assert started_ev.wait(timeout=2.0)
        t2.start()
        release_ev.set()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        assert sf_calls["n"] == 1
        assert sorted(results) == [0, 1]

        # Webhook push with a new head_sha resets stale check counts and forces re-sync.
        upsert_pr_from_rest(
            db,
            repo,
            {
                "id": 1001,
                "node_id": "PR_kwDO123",
                "number": 42,
                "title": "Test live PR",
                "state": "open",
                "draft": False,
                "user": {"login": "alice", "type": "User"},
                "head": {"ref": "feat/x", "sha": "c" * 40},
                "base": {"ref": "main"},
                "created_at": now.isoformat(),
                "updated_at": now.isoformat(),
            },
        )
        assert pr.head_sha == "c" * 40
        assert pr.checks_blocking_count == 0
        assert pr.checks_pending_count == 0
        assert pr.github_context_synced_at is None


def test_inbox_token_parser_and_endpoints_for_pulls_and_bugs() -> None:
    reset_pr_context_cache()
    parsed = parse_inbox_search_tokens(
        "author:alice -repo:legacy impact:high,critical confidence:>=4 status:outdated oauth"
    )
    assert parsed["authors"] == ["alice"]
    assert parsed["exclude_repos"] == ["legacy"]
    assert parsed["impacts"] == ["high", "critical"]
    assert parsed["confidence_op"] == "gte"
    assert parsed["confidence_val"] == 4
    assert parsed["statuses"] == ["review_outdated"]
    assert parsed["text"] == "oauth"

    sf = _make_sf()
    now = datetime.now(UTC)
    with sf() as db:
        repo1 = Repo(github_id=1, full_name="roe-ai/roe-main", name="roe-main", default_branch="main")
        repo2 = Repo(github_id=2, full_name="roe-ai/bisect", name="bisect", default_branch="main")
        db.add_all([repo1, repo2])
        db.flush()

        # PR #1: OPEN, Ready to merge, 5/5, high impact, review requested from jordan
        pr1 = PullRequest(
            github_id=101,
            repo_id=repo1.id,
            number=101,
            title="OAuth reconnect fix",
            state="OPEN",
            is_draft=False,
            author_login="alice",
            head_sha="1" * 40,
            mergeable="MERGEABLE",
            merge_state_status="CLEAN",
            checks_state="SUCCESS",
            checks_blocking_count=0,
            requested_reviewers=["jordan"],
            github_context_synced_at=now,
            created_at_github=now - timedelta(hours=3),
            updated_at_github=now - timedelta(minutes=10),
        )
        # PR #2: OPEN, Review outdated (head_sha != run head_sha), 2 checks blocking, P1 open finding
        pr2 = PullRequest(
            github_id=102,
            repo_id=repo1.id,
            number=102,
            title="Refactor billing webhook",
            state="OPEN",
            is_draft=False,
            author_login="bob",
            head_sha="9" * 40,
            mergeable="MERGEABLE",
            merge_state_status="BLOCKED",
            checks_state="FAILURE",
            checks_blocking_count=2,
            github_context_synced_at=now,
            created_at_github=now - timedelta(hours=6),
            updated_at_github=now - timedelta(minutes=20),
        )
        # PR #3: OPEN, Draft, Not reviewed
        pr3 = PullRequest(
            github_id=103,
            repo_id=repo2.id,
            number=103,
            title="WIP telemetry draft",
            state="OPEN",
            is_draft=True,
            author_login="alice",
            head_sha="3" * 40,
            github_context_synced_at=now,
            created_at_github=now - timedelta(hours=8),
            updated_at_github=now - timedelta(minutes=30),
        )
        # PR #4: MERGED (Closed tab), P0 security finding
        pr4 = PullRequest(
            github_id=104,
            repo_id=repo2.id,
            number=104,
            title="Harden webhook auth",
            state="MERGED",
            is_draft=False,
            author_login="alice",
            head_sha="4" * 40,
            merged_at=now - timedelta(hours=1),
            closed_at=now - timedelta(hours=1),
            created_at_github=now - timedelta(days=1),
            updated_at_github=now - timedelta(hours=1),
        )
        db.add_all([pr1, pr2, pr3, pr4])
        db.flush()

        run1 = BotReviewRun(
            repo_id=repo1.id,
            pull_request_id=pr1.id,
            pr_number=101,
            pr_author_login="alice",
            head_sha="1" * 40,
            source="bisect",
            backend="agy",
            status="completed",
            confidence_score=5,
            impact_level="high",
            trace_json={
                "effort_reason": "local_prereview_stepdown",
                "local_prereview_id": 77,
                "local_prereview_by": "alice",
            },
            started_at=now - timedelta(minutes=15),
        )
        run2 = BotReviewRun(
            repo_id=repo1.id,
            pull_request_id=pr2.id,
            pr_number=102,
            pr_author_login="bob",
            head_sha="2" * 40,  # older than pr2.head_sha -> Review outdated
            source="bisect",
            backend="agy",
            status="completed",
            confidence_score=3,
            impact_level="critical",
            started_at=now - timedelta(hours=2),
        )
        run4 = BotReviewRun(
            repo_id=repo2.id,
            pull_request_id=pr4.id,
            pr_number=104,
            pr_author_login="alice",
            head_sha="4" * 40,
            source="bisect",
            backend="agy",
            status="completed",
            confidence_score=2,
            impact_level="high",
            started_at=now - timedelta(hours=5),
        )
        db.add_all([run1, run2, run4])
        db.flush()

        f_open = BotFinding(
            run_id=run2.id,
            repo_id=repo1.id,
            pull_request_id=None,  # Legacy finding without pull_request_id FK still joins via (repo_id, pr_number)
            pr_number=102,
            pr_author_login="bob",
            source="bisect",
            severity="P1",
            is_security=False,
            path="backend/billing/views.py",
            start_line=10,
            end_line=15,
            title="Double charge retry race",
            body="Missing idempotency key check.",
            status="open",
            fingerprint="fp-open-1",
            created_at_github=now - timedelta(hours=2),
        )
        f_closed_p0 = BotFinding(
            run_id=run4.id,
            repo_id=repo2.id,
            pull_request_id=pr4.id,
            pr_number=104,
            pr_author_login="alice",
            source="bisect",
            severity="P0",
            is_security=True,
            path="api/src/roe_bisect/server/webhooks.py",
            start_line=50,
            end_line=60,
            title="Missing HMAC signature check",
            body="Webhook bypassed verification.",
            status="addressed",
            fingerprint="fp-closed-0",
            created_at_github=now - timedelta(hours=5),
        )
        db.add_all([f_open, f_closed_p0])
        db.commit()

    settings = Settings(_env_file=None, require_auth=False, github_org="roe-ai")
    client = _make_client(sf, settings)

    # 1. Default OPEN inbox returns 3 open PRs with state counts and GitHub merge statuses
    res_open = client.get("/api/pulls/inbox?state=open&refresh_live=false")
    assert res_open.status_code == 200
    body = res_open.json()
    assert body["total"] == 3
    assert body["state_counts"] == {"open": 3, "closed": 1, "all": 4}
    by_num = {item["pr_number"]: item for item in body["items"]}
    assert by_num[101]["merge_status"]["code"] == "ready_to_merge"
    assert by_num[101]["latest_run"]["local_prereview_id"] == 77
    assert by_num[101]["latest_run"]["local_prereview_by"] == "alice"
    assert by_num[102]["merge_status"]["code"] == "review_outdated"
    assert by_num[102]["open_findings_count"] == 1
    assert by_num[103]["merge_status"]["code"] == "draft"
    assert by_num[103]["latest_run"] is None

    # 2. Closed tab returns merged PR #104
    res_closed = client.get("/api/pulls/inbox?state=closed&refresh_live=false")
    assert res_closed.status_code == 200
    assert [i["pr_number"] for i in res_closed.json()["items"]] == [104]
    assert res_closed.json()["items"][0]["merge_status"]["code"] == "merged"

    # 3. Structured filters: review_requested_for, impact, confidence, status:outdated
    res_req = client.get("/api/pulls/inbox?state=open&review_requested_for=jordan&refresh_live=false")
    assert [i["pr_number"] for i in res_req.json()["items"]] == [101]

    res_outdated = client.get("/api/pulls/inbox?state=open&q=status:outdated&refresh_live=false")
    assert [i["pr_number"] for i in res_outdated.json()["items"]] == [102]

    res_conf = client.get("/api/pulls/inbox?state=open&confidence_op=gte&confidence_val=5&refresh_live=false")
    assert [i["pr_number"] for i in res_conf.json()["items"]] == [101]

    # 4. /api/pulls now includes total and has_more for numbered pagination
    res_runs = client.get("/api/pulls?limit=2&offset=0")
    assert res_runs.status_code == 200
    runs_body = res_runs.json()
    assert runs_body["total"] == 3
    assert runs_body["has_more"] is True
    assert len(runs_body["items"]) == 2

    # 5. /api/analytics/findings supports pr_state=open|closed|all, pr_state_counts, sort=severity, and PR context
    f_all = client.get("/api/analytics/findings?sort=severity")
    assert f_all.status_code == 200
    fa_body = f_all.json()
    assert fa_body["total"] == 2
    assert fa_body["pr_state_counts"] == {"all": 2, "open": 1, "closed": 1}
    # Severity sort puts P0 first even though it is older than P1
    assert [i["severity"] for i in fa_body["items"]] == ["P0", "P1"]
    assert fa_body["items"][0]["pr_state"] == "MERGED"
    assert fa_body["items"][0]["pr_merge_status"]["code"] == "merged"
    assert fa_body["items"][1]["pr_state"] == "OPEN"
    assert fa_body["items"][1]["pr_merge_status"]["code"] == "review_outdated"
    assert fa_body["items"][1]["run_id"] is not None

    f_open_res = client.get("/api/analytics/findings?pr_state=open")
    assert f_open_res.status_code == 200
    assert f_open_res.json()["total"] == 1
    assert f_open_res.json()["items"][0]["pr_number"] == 102
    assert f_open_res.json()["pr_state_counts"] == {"all": 2, "open": 1, "closed": 1}

    f_closed_res = client.get("/api/analytics/findings?pr_state=closed")
    assert f_closed_res.status_code == 200
    assert f_closed_res.json()["total"] == 1
    assert f_closed_res.json()["items"][0]["pr_number"] == 104

    # 6. CSV export supports pr_state and flattens pr_merge_status to a plain label
    csv_res = client.get("/api/analytics/export?dataset=findings&fmt=csv&pr_state=open")
    assert csv_res.status_code == 200
    assert "Review outdated" in csv_res.text
    assert "{'code':" not in csv_res.text
    assert "Missing HMAC signature check" not in csv_res.text

    # 7. Multi-round PR: round 2 reviews latest head_sha with 0 new findings while round 1 finding stays open.
    #    - PR inbox status:findings includes it and status:clean excludes it
    #    - Bugs page shows the PR's LATEST merge status (checks_blocking), not stale review_outdated
    with sf() as db:
        run2_r2 = BotReviewRun(
            repo_id=repo1.id,
            pull_request_id=pr2.id,
            pr_number=102,
            pr_author_login="bob",
            head_sha="9" * 40,  # matches pr2.head_sha now
            round_number=2,
            source="bisect",
            backend="agy",
            status="completed",
            confidence_score=4,
            impact_level="critical",
            started_at=now - timedelta(minutes=5),
        )
        db.add(run2_r2)
        db.commit()

    res_has_findings = client.get("/api/pulls/inbox?state=open&merge_status=findings&refresh_live=false")
    assert [i["pr_number"] for i in res_has_findings.json()["items"]] == [102]
    res_clean = client.get("/api/pulls/inbox?state=open&merge_status=clean&refresh_live=false")
    assert [i["pr_number"] for i in res_clean.json()["items"]] == [101]

    f_after_r2 = client.get("/api/analytics/findings?pr_state=open")
    assert f_after_r2.status_code == 200
    assert f_after_r2.json()["items"][0]["pr_merge_status"]["code"] == "checks_blocking"


def test_pulls_inbox_enforces_strict_multi_org_isolation(monkeypatch: Any) -> None:
    import time

    from roe_bisect.models import GitHubUser, Organization, OrgMembership
    from roe_bisect.server import auth as auth_mod
    from roe_bisect.server.auth import SESSION_COOKIE, sign_payload

    monkeypatch.setattr(
        auth_mod, "check_org_membership_role_for_org", lambda *_a, **_k: (True, "admin")
    )
    secret = "test-inbox-isolation-secret-0123456789"
    sf = _make_sf()
    settings = Settings(
        _env_file=None,
        deployment_mode="saas",
        require_auth=True,
        session_secret=secret,
        github_oauth_client_id="cid",
        github_oauth_client_secret="csec",
    )
    now = datetime.now(UTC)
    with sf() as db:
        org_a = Organization(
            github_account_id=1001,
            github_login="org-a",
            account_type="Organization",
            installation_id=11,
            installation_status="active",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=2002,
            github_login="org-b",
            account_type="Organization",
            installation_id=22,
            installation_status="active",
            setup_complete=True,
        )
        db.add_all([org_a, org_b])
        db.flush()

        user_b = GitHubUser(github_id=77, login="bob-b", is_org_member=True, org_role="admin")
        db.add(user_b)
        db.flush()
        db.add(OrgMembership(org_id=org_b.id, user_id=user_b.id, role="admin"))

        repo_a = Repo(
            org_id=org_a.id,
            github_id=501,
            full_name="org-a/secret-core",
            name="secret-core",
            default_branch="main",
        )
        repo_b = Repo(
            org_id=org_b.id,
            github_id=502,
            full_name="org-b/public-app",
            name="public-app",
            default_branch="main",
        )
        db.add_all([repo_a, repo_b])
        db.flush()
        db.add_all(
            [
                PullRequest(
                    github_id=9001,
                    repo_id=repo_a.id,
                    number=7,
                    title="Secret Org A PR",
                    state="OPEN",
                    author_login="alice-secret",
                    head_sha="a" * 40,
                    created_at_github=now,
                    updated_at_github=now,
                ),
                PullRequest(
                    github_id=9002,
                    repo_id=repo_b.id,
                    number=8,
                    title="Org B PR",
                    state="OPEN",
                    author_login="bob-b",
                    head_sha="b" * 40,
                    created_at_github=now,
                    updated_at_github=now,
                ),
            ]
        )
        db.commit()
        org_b_id = org_b.id

    token = sign_payload(
        {
            "login": "bob-b",
            "github_user_id": 77,
            "role": "admin",
            "org": "org-b",
            "active_org_id": org_b_id,
            "account_type": "Organization",
            "multi_org": True,
            "exp": int(time.time()) + 3600,
        },
        secret,
    )
    headers = {"Cookie": f"{SESSION_COOKIE}={token}"}
    client = _make_client(sf, settings)

    # Org B only sees Org B PRs, repos, and authors — never Org A's facets.
    res = client.get("/api/pulls/inbox?state=open&refresh_live=false", headers=headers)
    assert res.status_code == 200
    body = res.json()
    assert [i["repository"] for i in body["items"]] == ["org-b/public-app"]
    assert body["repos"] == ["org-b/public-app"]
    assert body["authors"] == ["bob-b"]
    assert body["effective_backend"] == "gemini-api"

    # Even explicit q="repo:org-a/secret-core" search token cannot leak Org A PRs.
    res_probe = client.get(
        "/api/pulls/inbox?state=open&q=repo:org-a/secret-core&refresh_live=false",
        headers=headers,
    )
    assert res_probe.status_code == 200
    assert res_probe.json()["items"] == []
    assert res_probe.json()["repos"] == ["org-b/public-app"]


def test_settings_repos_default_sorted_by_last_pushed_or_reviewed() -> None:
    sf = _make_sf()
    now = datetime.now(UTC)
    with sf() as db:
        # 1. Recently reviewed (older push, newest review -> should rank #1)
        r_rev = Repo(
            github_id=1,
            full_name="acme/zebra-reviewed",
            name="zebra-reviewed",
            default_branch="main",
            pushed_at=now - timedelta(days=5),
        )
        # 2. Recently pushed (no reviews -> should rank #2)
        r_push = Repo(
            github_id=2,
            full_name="acme/mid-pushed",
            name="mid-pushed",
            default_branch="main",
            pushed_at=now - timedelta(hours=2),
        )
        # 3. Older review only, pushed_at=None -> should rank #3
        r_old_rev = Repo(
            github_id=3,
            full_name="acme/alpha-old-review",
            name="alpha-old-review",
            default_branch="main",
            pushed_at=None,
        )
        # 4 & 5. Never pushed or reviewed -> should rank last, alphabetically
        r_idle_b = Repo(
            github_id=4,
            full_name="acme/beta-idle",
            name="beta-idle",
            default_branch="main",
            pushed_at=None,
        )
        r_idle_a = Repo(
            github_id=5,
            full_name="acme/aardvark-idle",
            name="aardvark-idle",
            default_branch="main",
            pushed_at=None,
        )
        db.add_all([r_rev, r_push, r_old_rev, r_idle_b, r_idle_a])
        db.flush()

        db.add_all(
            [
                BotReviewRun(
                    repo_id=r_rev.id,
                    pr_number=10,
                    source="bisect",
                    backend="gemini-api",
                    status="completed",
                    started_at=now - timedelta(minutes=15),
                ),
                BotReviewRun(
                    repo_id=r_old_rev.id,
                    pr_number=2,
                    source="bisect",
                    backend="gemini-api",
                    status="completed",
                    started_at=now - timedelta(days=3),
                ),
            ]
        )
        db.commit()

    settings = Settings(_env_file=None, require_auth=False, github_org="acme")
    client = _make_client(sf, settings)

    expected = [
        "acme/zebra-reviewed",
        "acme/mid-pushed",
        "acme/alpha-old-review",
        "acme/aardvark-idle",
        "acme/beta-idle",
    ]
    res = client.get("/api/settings/repos?include_kb_costs=false")
    assert res.status_code == 200
    items = res.json()["items"]
    assert [r["full_name"] for r in items] == expected

    by_name = {r["full_name"]: r for r in items}
    assert by_name["acme/zebra-reviewed"]["pushed_at"] is not None
    assert by_name["acme/zebra-reviewed"]["last_reviewed_at"] is not None
    assert (
        by_name["acme/zebra-reviewed"]["last_activity_at"]
        == by_name["acme/zebra-reviewed"]["last_reviewed_at"]
    )
    assert by_name["acme/mid-pushed"]["last_reviewed_at"] is None
    assert by_name["acme/mid-pushed"]["last_activity_at"] == by_name["acme/mid-pushed"]["pushed_at"]
    assert by_name["acme/aardvark-idle"]["last_activity_at"] is None

    # Paginated SQL path must match the exact same ordering.
    p1 = client.get("/api/settings/repos?include_kb_costs=false&limit=2&offset=0").json()
    p2 = client.get("/api/settings/repos?include_kb_costs=false&limit=3&offset=2").json()
    assert [r["full_name"] for r in p1["items"] + p2["items"]] == expected


def test_pulls_inbox_and_runs_multi_column_sorting() -> None:
    reset_pr_context_cache()
    sf = _make_sf()
    now = datetime.now(UTC)
    with sf() as db:
        repo_a = Repo(github_id=11, full_name="acme/alpha", name="alpha", default_branch="main")
        repo_b = Repo(github_id=12, full_name="acme/zeta", name="zeta", default_branch="main")
        db.add_all([repo_a, repo_b])
        db.flush()

        # PR 1: ready_to_merge, score 5, impact medium, 0 open findings, small diff (15 lines), title "Charlie fix"
        pr1 = PullRequest(
            github_id=201,
            repo_id=repo_a.id,
            number=1,
            title="Charlie fix",
            state="OPEN",
            author_login="carol",
            head_sha="1" * 40,
            additions=10,
            deletions=5,
            mergeable="MERGEABLE",
            merge_state_status="CLEAN",
            checks_state="SUCCESS",
            github_context_synced_at=now,
            created_at_github=now - timedelta(hours=10),
            updated_at_github=now - timedelta(minutes=30),
        )
        # PR 2: checks_blocking, score 2, impact critical, 2 open findings, huge diff (500 lines), title "Alpha refactor"
        pr2 = PullRequest(
            github_id=202,
            repo_id=repo_b.id,
            number=2,
            title="Alpha refactor",
            state="OPEN",
            author_login="alice",
            head_sha="2" * 40,
            additions=400,
            deletions=100,
            mergeable="MERGEABLE",
            merge_state_status="BLOCKED",
            checks_state="FAILURE",
            checks_blocking_count=2,
            github_context_synced_at=now,
            created_at_github=now - timedelta(hours=2),
            updated_at_github=now - timedelta(minutes=5),
        )
        # PR 3: draft, unreviewed (null score & null impact), 0 findings, medium diff (80 lines), title "Bravo wip"
        pr3 = PullRequest(
            github_id=203,
            repo_id=repo_a.id,
            number=3,
            title="Bravo wip",
            state="OPEN",
            is_draft=True,
            author_login="bob",
            head_sha="3" * 40,
            additions=50,
            deletions=30,
            github_context_synced_at=now,
            created_at_github=now - timedelta(hours=6),
            updated_at_github=now - timedelta(minutes=15),
        )
        db.add_all([pr1, pr2, pr3])
        db.flush()

        # Run 1 (PR #1): bisect, score 5, round 1, 0 findings, low effort, 80% cache, 10s, $0.10
        run1 = BotReviewRun(
            repo_id=repo_a.id,
            pull_request_id=pr1.id,
            pr_number=1,
            pr_author_login="carol",
            head_sha="1" * 40,
            source="bisect",
            backend="gemini-api",
            round_number=1,
            status="completed",
            confidence_score=5,
            impact_level="medium",
            thinking_level="low",
            turns_used=4,
            prompt_tokens=1000,
            cached_tokens=800,
            cost_usd=0.10,
            latency_ms=10_000,
            started_at=now - timedelta(minutes=30),
        )
        # Run 2 (PR #2): bisect, score 2, round 3, 2 findings, xhigh effort, 25% cache, 45s, $0.80
        run2 = BotReviewRun(
            repo_id=repo_b.id,
            pull_request_id=pr2.id,
            pr_number=2,
            pr_author_login="alice",
            head_sha="2" * 40,
            source="bisect",
            backend="agy",
            round_number=3,
            status="completed",
            confidence_score=2,
            impact_level="critical",
            thinking_level="xhigh",
            turns_used=12,
            prompt_tokens=2000,
            cached_tokens=500,
            cost_usd=0.80,
            latency_ms=45_000,
            started_at=now - timedelta(minutes=5),
        )
        # Run 3 (PR #1, older): greptile, null score, round 2, 1 finding, no effort/cache/cost/latency
        run3 = BotReviewRun(
            repo_id=repo_a.id,
            pull_request_id=pr1.id,
            pr_number=1,
            pr_author_login="",
            head_sha="1" * 40,
            source="greptile",
            backend="greptile",
            round_number=2,
            status="completed",
            confidence_score=None,
            impact_level=None,
            thinking_level=None,
            turns_used=0,
            prompt_tokens=0,
            cached_tokens=0,
            cost_usd=0.0,
            latency_ms=None,
            started_at=now - timedelta(minutes=60),
        )
        db.add_all([run1, run2, run3])
        db.flush()

        db.add_all(
            [
                BotFinding(
                    run_id=run2.id,
                    repo_id=repo_b.id,
                    pull_request_id=pr2.id,
                    pr_number=2,
                    source="bisect",
                    severity="P1",
                    path="a.py",
                    title="Bug A",
                    body="Detail A",
                    status="open",
                    fingerprint="sort-fp-1",
                    created_at_github=now - timedelta(minutes=5),
                ),
                BotFinding(
                    run_id=run2.id,
                    repo_id=repo_b.id,
                    pull_request_id=pr2.id,
                    pr_number=2,
                    source="bisect",
                    severity="P1",
                    path="b.py",
                    title="Bug B",
                    body="Detail B",
                    status="open",
                    fingerprint="sort-fp-2",
                    created_at_github=now - timedelta(minutes=5),
                ),
                BotFinding(
                    run_id=run3.id,
                    repo_id=repo_a.id,
                    pull_request_id=pr1.id,
                    pr_number=1,
                    source="greptile",
                    severity="P2",
                    path="c.py",
                    title="Old nit",
                    body="Detail C",
                    status="addressed",
                    fingerprint="sort-fp-3",
                    created_at_github=now - timedelta(minutes=60),
                ),
            ]
        )
        db.commit()
        r1_id, r2_id, r3_id = run1.id, run2.id, run3.id

    settings = Settings(_env_file=None, require_auth=False, github_org="acme")
    client = _make_client(sf, settings)

    def _inbox_nums(sort: str, sort_dir: str = "desc") -> list[int]:
        r = client.get(
            "/api/pulls/inbox",
            params={"state": "open", "sort": sort, "sort_dir": sort_dir, "refresh_live": "false"},
        )
        assert r.status_code == 200, r.text
        return [item["pr_number"] for item in r.json()["items"]]

    # Inbox SQL-pushed sorts (both directions)
    assert _inbox_nums("activity", "desc") == [2, 3, 1]
    assert _inbox_nums("activity", "asc") == [1, 3, 2]
    assert _inbox_nums("created", "desc") == [2, 3, 1]
    assert _inbox_nums("created", "asc") == [1, 3, 2]
    assert _inbox_nums("title", "asc") == [2, 3, 1]
    assert _inbox_nums("title", "desc") == [1, 3, 2]
    assert _inbox_nums("size", "desc") == [2, 3, 1]
    assert _inbox_nums("size", "asc") == [1, 3, 2]

    # Inbox post-hydration sorts (nulls last for confidence & impact)
    assert _inbox_nums("confidence", "desc") == [1, 2, 3]
    assert _inbox_nums("confidence", "asc") == [2, 1, 3]
    assert _inbox_nums("impact", "desc") == [2, 1, 3]
    assert _inbox_nums("impact", "asc") == [1, 2, 3]
    assert _inbox_nums("merge_status", "desc") == [1, 2, 3]
    assert _inbox_nums("merge_status", "asc") == [3, 2, 1]
    assert _inbox_nums("findings", "desc") == [2, 3, 1]
    assert _inbox_nums("findings", "asc") == [3, 1, 2]

    def _run_ids(sort_by: str, sort_dir: str = "desc") -> list[int]:
        r = client.get("/api/pulls", params={"sort_by": sort_by, "sort_dir": sort_dir})
        assert r.status_code == 200, r.text
        return [item["id"] for item in r.json()["items"]]

    # Review runs table sorting across every column (both directions, nulls/greptile last where appropriate)
    assert _run_ids("started_at", "desc") == [r2_id, r1_id, r3_id]
    assert _run_ids("started_at", "asc") == [r3_id, r1_id, r2_id]
    assert _run_ids("pr", "asc") == [r1_id, r3_id, r2_id]
    assert _run_ids("pr", "desc") == [r2_id, r3_id, r1_id]
    assert _run_ids("confidence_score", "desc") == [r1_id, r2_id, r3_id]
    assert _run_ids("confidence_score", "asc") == [r2_id, r1_id, r3_id]
    assert _run_ids("round_number", "desc") == [r2_id, r3_id, r1_id]
    assert _run_ids("round_number", "asc") == [r1_id, r3_id, r2_id]
    assert _run_ids("findings_count", "desc") == [r2_id, r3_id, r1_id]
    assert _run_ids("findings_count", "asc") == [r1_id, r3_id, r2_id]
    assert _run_ids("pr_author", "asc") == [r2_id, r1_id, r3_id]
    assert _run_ids("pr_author", "desc") == [r1_id, r2_id, r3_id]
    assert _run_ids("reviewer", "asc") == [r2_id, r1_id, r3_id]
    assert _run_ids("reviewer", "desc") == [r3_id, r1_id, r2_id]
    assert _run_ids("effort", "desc") == [r2_id, r1_id, r3_id]
    assert _run_ids("effort", "asc") == [r1_id, r2_id, r3_id]
    assert _run_ids("cache_hit_pct", "desc") == [r1_id, r2_id, r3_id]
    assert _run_ids("cache_hit_pct", "asc") == [r2_id, r1_id, r3_id]
    assert _run_ids("latency_ms", "desc") == [r2_id, r1_id, r3_id]
    assert _run_ids("latency_ms", "asc") == [r1_id, r2_id, r3_id]
    assert _run_ids("cost", "desc") == [r2_id, r1_id, r3_id]
    assert _run_ids("cost", "asc") == [r1_id, r2_id, r3_id]


