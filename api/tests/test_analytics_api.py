import csv
import io
from collections.abc import Generator
from datetime import UTC, datetime

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.models import (
    Base,
    BotFinding,
    BotReviewRun,
    EvalCase,
    EvalRun,
    EvalVote,
    GitHubUser,
    HumanReview,
    KbSnapshot,
    PullRequest,
    Repo,
    ReviewJob,
)
from roe_bisect.server.app import create_app


def _make_client() -> tuple[TestClient, sessionmaker[Session]]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    app = create_app(
        settings_override=Settings(_env_file=None, backend="gemini-api", require_auth=False)
    )

    def override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    return TestClient(app), factory


def test_overview_users_findings_and_blind_vote() -> None:
    client, factory = _make_client()
    t1 = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)

    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main")
        alice = GitHubUser(login="alice", is_bot=False, is_org_member=True)
        bob = GitHubUser(login="bob", is_bot=False, is_org_member=True)
        bot = GitHubUser(login="dependabot[bot]", is_bot=True, is_org_member=False)
        db.add_all([repo, alice, bob, bot])
        db.flush()

        pr = PullRequest(
            repo_id=repo.id,
            number=42,
            title="Fix webhook retry",
            state="MERGED",
            author_login="alice",
            author_is_bot=False,
            additions=120,
            deletions=20,
            changed_files=4,
            created_at_github=t1,
            updated_at_github=t2,
            merged_at=t2,
            merge_time_seconds=86400,
        )
        db.add(pr)
        db.flush()

        db.add(
            HumanReview(
                github_id=101,
                pull_request_id=pr.id,
                repo_id=repo.id,
                author_login="bob",
                state="APPROVED",
                comments_count=2,
                submitted_at=t2,
            )
        )
        run = BotReviewRun(
            source="bisect",
            backend="gemini-api",
            external_id="r1",
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=42,
            pr_author_login="alice",
            triggered_by="alice",
            round_number=1,
            status="completed",
            confidence_score=4,
            prompt_tokens=100_000,
            cached_tokens=80_000,
            output_tokens=2_000,
            thinking_tokens=3_000,
            cost_usd=0.147,
            latency_ms=42_000,
            started_at=t1,
            completed_at=t1,
        )
        db.add(run)
        db.flush()
        db.add(
            BotFinding(
                source="bisect",
                external_id="f1",
                run_id=run.id,
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=42,
                pr_author_login="alice",
                fingerprint="abc",
                path="backend/webhooks.py",
                start_line=15,
                end_line=18,
                severity="P1",
                is_security=False,
                title="Missing retry cap",
                body="Retries indefinitely on 400.",
                status="addressed",
                created_at_github=t1,
            )
        )
        case = EvalCase(
            dataset_name="v1-60pr",
            bucket="A_confirmed_catch",
            repo_full_name="roe-ai/roe-main",
            pr_number=42,
            pr_title="Fix webhook retry",
            base_sha="1111111",
            head_sha="2222222",
            greptile_baseline_json={"findings": [{"severity": "P1", "title": "Baseline bug"}]},
            ground_truth_json=[],
        )
        db.add(case)
        db.flush()
        erun = EvalRun(
            experiment_name="exp1",
            ablation="A1",
            case_id=case.id,
            findings_json=[{"severity": "P1", "title": "Candidate bug"}],
            cost_usd=0.25,
            latency_ms=30_000,
            recall_score=1.0,
        )
        db.add(erun)
        db.commit()
        erun_id = erun.id

    params = {"start_time": "2026-12-01T00:00:00Z", "end_time": "2026-12-10T00:00:00Z"}
    ov = client.get("/api/analytics/overview", params=params).json()
    assert ov["summary"]["merged_prs_all"] == 1
    assert ov["summary"]["total_reviews"] == 1
    assert ov["summary"]["bugs_caught"] == 1
    assert ov["summary"]["addressed_rate_pct"] == 100.0
    assert ov["summary"]["cache_hit_pct"] == 80.0

    users = client.get("/api/analytics/users", params=params).json()["items"]
    by_login = {u["login"]: u for u in users}
    assert by_login["alice"]["prs_merged"] == 1
    assert by_login["alice"]["findings_addressed"] == 1
    assert by_login["bob"]["human_approvals_given"] == 1

    usage = client.get("/api/analytics/usage", params=params).json()
    assert usage["totals"]["estimated_savings_vs_greptile_usd"] == 0.85

    blind = client.get("/api/evals/blind/exp1", params={"voter_login": "bob"}).json()
    assert len(blind["items"]) == 1
    resp = client.post(
        "/api/evals/votes",
        json={"eval_run_id": erun_id, "voter_login": "bob", "picked_side": "A"},
    )
    assert resp.status_code == 200
    with factory() as db:
        vote = db.query(EvalVote).one()
        assert vote.winner in ("bisect", "greptile")
        # Legacy Greptile runs with placeholder cost_usd must never surface as measured cost.
        repo = db.query(Repo).one()
        pr = db.query(PullRequest).one()
        db.add(
            BotReviewRun(
                source="greptile",
                external_id="g1",
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=42,
                pr_author_login="alice",
                triggered_by="bob",
                round_number=1,
                status="completed",
                cost_usd=1.0,
                started_at=t1,
                completed_at=t1,
            )
        )
        db.commit()

    grep_usage = client.get("/api/analytics/usage", params={**params, "source": "greptile"}).json()
    assert grep_usage["totals"]["runs"] == 1
    assert grep_usage["totals"]["reference_review_cost_usd"] is None
    assert grep_usage["totals"]["estimated_savings_vs_greptile_usd"] is None
    assert grep_usage["by_repository"][0]["cost_usd"] is None
    assert grep_usage["by_user"][0]["cost_usd"] is None
    all_usage = client.get("/api/analytics/usage", params=params).json()
    assert all_usage["totals"]["reference_review_cost_usd"] == 0.147


def test_pr_urls_and_cost_reporting_breakdown() -> None:
    client, factory = _make_client()
    t1 = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
    expected_pr_url = "https://github.com/roe-ai/roe-main/pull/77"

    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main")
        alice = GitHubUser(login="alice", is_bot=False, is_org_member=True)
        db.add_all([repo, alice])
        db.flush()

        # Unsafe non-GitHub stored URL must be rejected in favor of canonical GitHub PR URL.
        pr = PullRequest(
            repo_id=repo.id,
            number=77,
            title="Harden billing ledger",
            url="javascript:alert(1)",
            state="OPEN",
            author_login="alice",
            author_is_bot=False,
            additions=80,
            deletions=10,
            changed_files=3,
            created_at_github=t1,
            updated_at_github=t1,
        )
        db.add(pr)
        db.flush()

        live_run = BotReviewRun(
            source="bisect",
            backend="gemini-api",
            external_id="live-77",
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=77,
            pr_author_login="alice",
            triggered_by="alice",
            round_number=1,
            status="completed",
            shadow_mode=False,
            model="gemini-4-neon",
            thinking_level="medium",
            turns_used=6,
            prompt_tokens=1_000_000,
            cached_tokens=800_000,
            output_tokens=2_000,
            thinking_tokens=4_000,
            cost_usd=0.81,
            latency_ms=35_000,
            started_at=t1,
            completed_at=t1,
        )
        shadow_run = BotReviewRun(
            source="bisect",
            backend="gemini-api",
            external_id="shadow-77",
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=77,
            pr_author_login="alice",
            triggered_by="alice",
            round_number=2,
            status="completed",
            shadow_mode=True,
            budget_exhausted=True,
            model="gemini-4-neon",
            thinking_level="high",
            turns_used=12,
            prompt_tokens=500_000,
            cached_tokens=400_000,
            output_tokens=1_000,
            thinking_tokens=2_000,
            cost_usd=0.405,
            latency_ms=80_000,
            started_at=t1,
            completed_at=t1,
        )
        failed_run = BotReviewRun(
            source="bisect",
            backend="gemini-api",
            external_id="failed-77",
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=77,
            pr_author_login="alice",
            triggered_by="alice",
            round_number=3,
            status="failed",
            shadow_mode=False,
            error_message="upstream 503",
            model="gemini-4-neon",
            thinking_level="low",
            turns_used=2,
            prompt_tokens=100_000,
            cached_tokens=50_000,
            output_tokens=500,
            thinking_tokens=500,
            cost_usd=0.1725,
            latency_ms=12_000,
            started_at=t1,
            completed_at=t1,
        )
        greptile_run = BotReviewRun(
            source="greptile",
            external_id="grep-77",
            repo_id=repo.id,
            pull_request_id=pr.id,
            pr_number=77,
            pr_author_login="alice",
            triggered_by="alice",
            round_number=1,
            status="completed",
            cost_usd=1.0,
            started_at=t1,
            completed_at=t1,
        )
        db.add_all([live_run, shadow_run, failed_run, greptile_run])
        db.flush()
        live_run_id = live_run.id

        db.add(
            BotFinding(
                source="bisect",
                external_id="f-77",
                run_id=live_run.id,
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=77,
                pr_author_login="alice",
                fingerprint="fp-77",
                path="billing.py",
                start_line=10,
                severity="P1",
                is_security=False,
                title="Double charge edge case",
                body="Retry lacks idempotency key.",
                status="open",
                upvotes=2,
                url="",
                created_at_github=t1,
            )
        )
        db.add(
            KbSnapshot(
                repo_id=repo.id,
                version_id="v1",
                commit_sha="abcdef1",
                cost_usd=0.5,
                created_at=t1,
            )
        )
        case = EvalCase(
            dataset_name="v1",
            bucket="A",
            repo_full_name="roe-ai/roe-main",
            pr_number=77,
            pr_title="Harden billing ledger",
            base_sha="111",
            head_sha="222",
            greptile_baseline_json={"findings": []},
            ground_truth_json=[],
        )
        db.add(case)
        db.flush()
        db.add(
            EvalRun(
                experiment_name="cost-exp",
                ablation="A1",
                case_id=case.id,
                findings_json=[],
                cost_usd=0.3,
                judge_cost_usd=0.05,
                latency_ms=10_000,
                created_at=t1,
            )
        )
        db.add(
            ReviewJob(
                repo_id=repo.id,
                pr_number=77,
                trigger_type="mention",
                triggered_by="alice",
                head_sha="abcdef1",
            )
        )
        db.commit()

    params = {"start_time": "2026-12-01T00:00:00Z", "end_time": "2026-12-10T00:00:00Z"}

    ov = client.get("/api/analytics/overview", params=params).json()
    assert ov["leaderboards"]["prs_with_most_comments"][0]["pr_url"] == expected_pr_url
    assert ov["leaderboards"]["top_prs_by_cost"][0]["pr_url"] == expected_pr_url
    assert ov["leaderboards"]["most_upvoted_comments"][0]["pr_url"] == expected_pr_url
    assert ov["summary"]["bisect_runs"] == 1
    assert ov["summary"]["kb_cost_usd"] == 0.5
    assert len(ov["series"]["cost"]) == 1

    findings = client.get("/api/analytics/findings", params=params).json()["items"]
    assert findings[0]["pr_url"] == expected_pr_url

    pulls = client.get("/api/pulls").json()["items"]
    assert all(p["pr_url"] == expected_pr_url for p in pulls)

    detail = client.get(f"/api/pulls/{live_run_id}").json()
    assert detail["pr_url"] == expected_pr_url
    assert detail["pr_title"] == "Harden billing ledger"
    assert detail["uncached_prompt_tokens"] == 200_000
    assert detail["cache_hit_pct"] == 80.0
    assert detail["cost_breakdown"]["total_usd"] == 0.81

    jobs = client.get("/api/jobs").json()["items"]
    assert jobs[0]["pr_url"] == expected_pr_url

    blind = client.get("/api/evals/blind/cost-exp", params={"voter_login": "alice"}).json()["items"]
    assert blind[0]["pr_url"] == expected_pr_url

    usage = client.get("/api/analytics/usage", params=params).json()
    tot = usage["totals"]
    assert tot["bisect_runs"] == 1
    assert tot["billed_bisect_runs"] == 3
    assert tot["shadow_runs"] == 1
    assert tot["failed_runs"] == 1
    assert tot["eval_runs"] == 1
    assert tot["reference_review_cost_usd"] == 0.81
    assert tot["shadow_review_cost_usd"] == 0.405
    assert tot["failed_review_cost_usd"] == 0.1725
    assert tot["billed_review_cost_usd"] == 1.3875
    assert tot["kb_cost_usd"] == 0.5
    assert tot["eval_review_cost_usd"] == 0.3
    assert tot["eval_judge_cost_usd"] == 0.05
    assert tot["eval_cost_usd"] == 0.35
    assert tot["total_api_spend_usd"] == 2.2375
    assert tot["budget_exhausted_runs"] == 1
    assert {e["thinking_level"] for e in usage["by_effort"]} == {"low", "medium", "high"}
    assert usage["by_model"][0]["model"] == "gemini-4-neon"
    assert usage["top_prs"][0]["pr_url"] == expected_pr_url
    assert usage["top_prs"][0]["rounds"] == 3
    assert usage["top_prs"][0]["budget_exhausted_count"] == 1
    assert len(usage["expensive_runs"]) == 3
    assert usage["expensive_runs"][0]["cost_usd"] == 0.81
    assert "daily_budget_usd" in usage["budget"]
    assert "gemini-4-neon" in usage["rates"]

    grep_usage = client.get("/api/analytics/usage", params={**params, "source": "greptile"}).json()
    assert grep_usage["totals"]["billed_bisect_runs"] == 0
    assert grep_usage["totals"]["billed_review_cost_usd"] is None
    assert grep_usage["totals"]["eval_runs"] == 0
    assert grep_usage["top_prs"] == []
    assert grep_usage["expensive_runs"] == []

    csv_resp = client.get("/api/analytics/export", params={**params, "dataset": "runs", "fmt": "csv"})
    assert csv_resp.status_code == 200
    rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
    assert len(rows) == 3
    assert all(r["pr_url"] == expected_pr_url for r in rows)
    assert "cache_savings_usd" in rows[0]

    assert usage["kb"]["totals"]["snapshots"] == 1
    assert usage["kb"]["totals"]["billed_snapshots"] == 1
    assert usage["kb"]["totals"]["cost_usd"] == 0.5
    assert usage["kb"]["snapshots"][0]["kind"] == "initial"
    assert usage["kb"]["schedule"]["cadence"] in ("daily", "manual")
    assert usage["kb"]["schedule"]["gated_by_review_budget"] is False
    assert grep_usage["kb"]["totals"]["snapshots"] == 0
    assert grep_usage["totals"]["kb_cost_usd"] == 0.0

    kb_csv = client.get("/api/analytics/export", params={**params, "dataset": "kb", "fmt": "csv"})
    assert kb_csv.status_code == 200
    kb_rows = list(csv.DictReader(io.StringIO(kb_csv.text)))
    assert len(kb_rows) == 1
    assert kb_rows[0]["kind"] == "initial"
    assert kb_rows[0]["cost_usd"] == "0.5"


def test_summary_comment_header_buttons() -> None:
    from roe_bisect.reviewer.formatter import render_summary_comment
    from roe_bisect.reviewer.schemas import ReviewResult

    res = ReviewResult(
        repo_full_name="roe-ai/roe-main",
        pr_number=42,
        base_sha="0000000000000000",
        confidence_score=5,
        impact_level="medium",
        summary_bullets=["Clean change."],
        findings=[],
        head_sha="abcdef1234567890",
        round_number=2,
        model="gemini-4-neon",
        thinking_level="medium",
    )
    plain = render_summary_comment(res)
    assert "<h2>Confidence Score: 5/5</h2>" in plain

    http_only = render_summary_comment(res, public_url="http://localhost:3000")
    assert "<h2>Confidence Score: 5/5</h2>" in http_only

    md = render_summary_comment(res, public_url="https://bisect.example.com/")
    assert "Confidence Score: 5/5" in md
    retrigger_pos = md.index("https://bisect.example.com/retrigger?repo=roe-ai%2Froe-main&amp;pr=42")
    view_pos = md.index("https://bisect.example.com/pulls?repo=roe-ai%2Froe-main&amp;pr=42&amp;round=2")
    # Floated right-to-left so View in Bisect renders to the left of Retrigger.
    assert retrigger_pos < view_pos
    assert "https://bisect.example.com/badges/view-in-bisect-dark.svg?v=1" in md
    assert "https://bisect.example.com/badges/retrigger-dark.svg?v=1" in md


def test_retrigger_endpoint_and_pr_filter(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from roe_bisect.server import app as app_mod

    sha = "a" * 40
    pr_payload = {"state": "open", "head": {"sha": sha}, "user": {"login": "alice"}}

    class _FakeGH:
        def __enter__(self) -> "_FakeGH":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, object]:
            assert (owner, repo, number) == ("roe-ai", "roe-main", 99)
            return pr_payload

    monkeypatch.setattr(app_mod, "create_github_client", lambda settings: _FakeGH())
    monkeypatch.setattr(
        app_mod,
        "get_agy_usage",
        lambda *_a, **_k: {"available": False, "error": "disabled in test"},
    )
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    def override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    personal_app = create_app(
        Settings(
            _env_file=None,
            BISECT_BACKEND="agy",
            BISECT_AUTH_SCOPE="personal",
            BISECT_ALLOWED_TRIGGERS="",
            BISECT_REQUIRE_AUTH=False,
        )
    )
    personal_app.dependency_overrides[get_db] = override_db
    personal_client = TestClient(personal_app)

    org_app = create_app(
        Settings(
            _env_file=None,
            BISECT_BACKEND="gemini-api",
            BISECT_AUTH_SCOPE="org",
            BISECT_REQUIRE_AUTH=False,
        )
    )
    org_app.dependency_overrides[get_db] = override_db
    client = TestClient(org_app)
    t1 = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)

    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main", reviews_enabled=True)
        disabled = Repo(full_name="roe-ai/off", name="off", reviews_enabled=False)
        db.add_all([repo, disabled])
        db.flush()
        db.add_all(
            [
                BotReviewRun(
                    source="bisect",
                    backend="gemini-api",
                    external_id="r99",
                    repo_id=repo.id,
                    pr_number=99,
                    pr_author_login="alice",
                    round_number=1,
                    status="completed",
                    started_at=t1,
                ),
                BotReviewRun(
                    source="bisect",
                    backend="gemini-api",
                    external_id="r100",
                    repo_id=repo.id,
                    pr_number=100,
                    pr_author_login="alice",
                    round_number=1,
                    status="completed",
                    started_at=t1,
                ),
            ]
        )
        db.commit()

    filtered = client.get("/api/pulls", params={"repo": "roe-ai/roe-main", "pr": 99}).json()["items"]
    assert [r["pr_number"] for r in filtered] == [99]

    r_disabled = client.post("/api/pulls/retrigger", json={"repo": "roe-ai/off", "pr_number": 1})
    assert r_disabled.status_code == 400

    r_missing = client.post("/api/pulls/retrigger", json={"repo": "roe-ai/nope", "pr_number": 1})
    assert r_missing.status_code == 404

    r_forbidden = personal_client.post("/api/pulls/retrigger", json={"repo": "roe-ai/roe-main", "pr_number": 99})
    assert r_forbidden.status_code == 403

    r_ok = client.post(
        "/api/pulls/retrigger",
        json={"repo": "roe-ai/roe-main", "pr_number": 99, "hint": "check retry cap"},
    )
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["status"] == "queued"
    assert body["head_sha"] == sha
    with factory() as db:
        job = db.get(ReviewJob, body["job_id"])
        assert job is not None
        assert job.trigger_type == "retrigger"
        assert job.trigger_hint == "check retry cap"

    r_dup = client.post("/api/pulls/retrigger", json={"repo": "roe-ai/roe-main", "pr_number": 99})
    assert r_dup.status_code == 200
    assert r_dup.json()["status"] == "already_queued"
    assert r_dup.json()["job_id"] == body["job_id"]

    pr_payload["state"] = "closed"
    r_closed = client.post("/api/pulls/retrigger", json={"repo": "roe-ai/roe-main", "pr_number": 99})
    assert r_closed.status_code == 409
