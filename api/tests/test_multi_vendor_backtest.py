"""Comprehensive tests for multi-vendor PR review backtesting, budget cap, and ROI report."""
from __future__ import annotations

import json
import time
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool
from typer.testing import CliRunner

from roe_bisect.backfill.vendors import (
    backfill_vendor_history,
    detect_imported_vendors,
    detect_vendor_for_login,
    get_vendor_spec,
    import_vendor_for_pr,
    normalize_vendor_id,
    parse_vendor_inline_comment,
)
from roe_bisect.cli import app as cli_app
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.evals.dataset import BucketTargets, harvest_eval_dataset
from roe_bisect.evals.judge import JudgeVerdict, sanitize_finding_for_judge, strip_vendor_markers
from roe_bisect.evals.report import (
    RoiAssumptions,
    build_experiment_summary_report,
    render_backtest_report_markdown,
)
from roe_bisect.evals.runner import BacktestBudgetGuard, run_eval_experiment
from roe_bisect.models import (
    Base,
    BotFinding,
    BotReviewRun,
    EvalCase,
    EvalRun,
    EvalVote,
    GitHubUser,
    Organization,
    OrgMembership,
    PullRequest,
    Repo,
)
from roe_bisect.reviewer.schemas import CandidateFinding, ReviewResult
from roe_bisect.secrets_crypto import generate_encryption_key
from roe_bisect.server import auth as auth_mod
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import SESSION_COOKIE, clear_org_role_cache, sign_payload


def _make_factory():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)


def _make_client(factory, settings: Settings | None = None) -> TestClient:
    cfg = settings or Settings(_env_file=None, require_auth=False)
    app = create_app(settings_override=cfg)

    def _override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app)


# ---------------------------------------------------------------------------
# 1. Vendor registry, auto-detection, and multi-vendor comment parsing
# ---------------------------------------------------------------------------


def test_vendor_login_detection_and_aliases() -> None:
    expected = {
        "greptile-apps[bot]": "greptile",
        "coderabbitai[bot]": "coderabbit",
        "copilot-pull-request-reviewer[bot]": "copilot",
        "github-copilot[bot]": "copilot",
        "cursor[bot]": "cursor_bugbot",
        "cursor-bugbot[bot]": "cursor_bugbot",
        "bugbot[bot]": "cursor_bugbot",
        "qodo-merge-pro[bot]": "qodo",
        "codiumai-agent[bot]": "qodo",
        "pr-agent-pro[bot]": "qodo",
        "claude[bot]": "claude",
        "claude-code[bot]": "claude",
        "chatgpt-codex-connector[bot]": "codex",
        "openai-codex[bot]": "codex",
    }
    for login, vendor_id in expected.items():
        spec = detect_vendor_for_login(login)
        assert spec is not None, f"Expected {login} to match {vendor_id}"
        assert spec.id == vendor_id

    # Must NEVER match Bisect itself, human users, or non-reviewer coding agents.
    for ignored in (
        "roe-bisect[bot]",
        "bisect[bot]",
        "claude",
        "cursor",
        "codex",
        "alice",
        "copilot-swe-agent[bot]",
    ):
        assert detect_vendor_for_login(ignored) is None, f"Should not match {ignored}"

    # Custom bot login matches cleanly.
    custom_spec = detect_vendor_for_login(
        "acme-reviewer[bot]", custom_bot_logins=["acme-reviewer[bot]"]
    )
    assert custom_spec is not None and custom_spec.id == "custom"

    # Aliases normalize deterministically.
    assert normalize_vendor_id("bugbot") == "cursor_bugbot"
    assert normalize_vendor_id("codium") == "qodo"
    assert normalize_vendor_id("github-copilot") == "copilot"
    assert normalize_vendor_id("openai-codex") == "codex"
    assert get_vendor_spec("cursor").display_name == "Cursor Bugbot"

    with pytest.raises(ValueError, match="Unknown PR review vendor"):
        normalize_vendor_id("nonexistent-bot")


def test_multi_vendor_inline_comment_parsing_and_blind_stripping() -> None:
    # CodeRabbit inline comment with fingerprinting, status header, and AI agent prompt details.
    cr_comment = (
        "<!-- fingerprinting:phantom:poseidon:abcdef -->\n"
        "_⚠️ Potential issue_ | _🟠 Major_\n\n"
        "**Missing tenant check before updating webhook secret**\n\n"
        "Any signed-in user can overwrite another org's secret if `org_id` is not verified.\n\n"
        "<details>\n<summary>🤖 Prompt for AI Agents</summary>\n"
        "Fix the missing org check in webhooks.py.\n</details>\n"
        '<a href="https://coderabbit.ai/docs">CodeRabbit</a>'
    )
    cr = parse_vendor_inline_comment("coderabbit", cr_comment)
    assert cr.severity == "P1"
    assert cr.title == "Missing tenant check before updating webhook secret"
    assert cr.is_security is True
    assert "coderabbit.ai" not in cr.body
    assert "Prompt for AI Agents" not in cr.body
    assert "fingerprinting" not in cr.body

    # CodeRabbit nitpick -> P2.
    cr_nit = "_🛠️ Refactor suggestion_ | _🟡 Minor_\n\n**Extract helper function**\n\nSimplifies readability."
    assert parse_vendor_inline_comment("coderabbit", cr_nit).severity == "P2"

    # Cursor Bugbot comment with ### Bug heading, High Severity, and Fix in Cursor link.
    bugbot_comment = (
        "<!-- DESCRIPTION START -->\n"
        "### Bug: Race condition in OAuth token refresh\n\n"
        "**High Severity**\n\n"
        "Two concurrent requests invalidate each other's refresh token.\n"
        "<!-- DESCRIPTION END -->\n"
        "[Fix in Cursor](https://cursor.com/open?data=abc123)"
    )
    bb = parse_vendor_inline_comment("cursor_bugbot", bugbot_comment)
    assert bb.severity == "P1"
    assert bb.title == "Race condition in OAuth token refresh"
    assert "cursor.com" not in bb.body
    assert "DESCRIPTION START" not in bb.body

    # Codex badge comment.
    codex_comment = (
        "**<sub><sub>![P1 Badge](https://img.shields.io/badge/P1-orange?style=flat)</sub></sub> "
        "Unvalidated open redirect in callback**\n\n"
        "The `next` query parameter is passed straight to `RedirectResponse`."
    )
    cx = parse_vendor_inline_comment("codex", codex_comment)
    assert cx.severity == "P1"
    assert cx.title == "Unvalidated open redirect in callback"
    assert cx.is_security is True
    assert "img.shields.io" not in cx.body
    assert "<sub>" not in cx.body

    # Qodo / Codium comment with numeric importance score.
    qodo_comment = (
        "**Possible issue:** SQL query interpolates table filter\n\n"
        "Importance: 9/10\n\n"
        "This allows SQL injection via the `sort` parameter.\n"
        "---\nReviewed by Qodo"
    )
    qd = parse_vendor_inline_comment("qodo", qodo_comment)
    assert qd.severity == "P0"
    assert qd.is_security is True
    assert "Reviewed by Qodo" not in qd.body

    # GitHub Copilot unbadged comment with security keyword promotes to P1 + strips footer.
    copilot_comment = (
        "This endpoint leaks the raw API key in the error response when validation fails.\n\n"
        "Copilot is powered by AI, so mistakes are possible."
    )
    cp = parse_vendor_inline_comment("copilot", copilot_comment)
    assert cp.severity == "P1"
    assert cp.is_security is True
    assert "Copilot is powered by AI" not in cp.body

    # Claude review comment.
    claude_comment = (
        "### [Critical] Command injection in git wrapper\n\n"
        "Passing `shell=True` with untrusted branch names allows arbitrary execution.\n"
        "Generated with Claude"
    )
    cl = parse_vendor_inline_comment("claude", claude_comment)
    assert cl.severity == "P0"
    assert cl.is_security is True
    assert "Generated with Claude" not in cl.body

    # Verify sanitize_finding_for_judge strips all vendor artifacts cleanly for blind judging.
    sanitized = sanitize_finding_for_judge(
        {
            "path": "api/auth.py",
            "start_line": 42,
            "severity": "P1",
            "title": "Token leak",
            "body": cr_comment,
            "status": "addressed",
            "replies": [{"author": "dev", "body": "Fixed!"}],
        },
        index=0,
    )
    assert "coderabbit" not in sanitized["body"].lower()
    assert "Prompt for AI Agents" not in sanitized["body"]
    assert "replies" not in sanitized
    assert "status" not in sanitized
    assert "cursor.com" not in strip_vendor_markers(bugbot_comment)


# ---------------------------------------------------------------------------
# 2. Multi-vendor GitHub backfill + auto-detect + harvest
# ---------------------------------------------------------------------------


class _FakeGitHubClient:
    def __init__(self, reviews, issue_comments, inline_comments, threads=None) -> None:
        self._reviews = reviews
        self._issue_comments = issue_comments
        self._inline_comments = inline_comments
        self._threads = threads or {}

    def list_pr_reviews(self, owner: str, name: str, number: int):
        return list(self._reviews.get(number, []))

    def list_pr_issue_comments(self, owner: str, name: str, number: int):
        return list(self._issue_comments.get(number, []))

    def list_pr_review_comments(self, owner: str, name: str, number: int):
        return list(self._inline_comments.get(number, []))

    def list_pr_review_threads(self, owner: str, name: str, number: int):
        return list(self._threads.get(number, []))


def test_import_and_harvest_multi_vendor_auto_detect_and_custom_bot() -> None:
    factory = _make_factory()
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    t1 = t0 + timedelta(minutes=2)
    t2 = t0 + timedelta(minutes=10)

    with factory() as db:
        repo = Repo(full_name="acme/payments", name="payments", is_archived=False)
        db.add(repo)
        db.flush()

        # PR 1: CodeRabbit caught an addressed P1 bug + Custom internal bot also commented.
        pr1 = PullRequest(
            repo_id=repo.id,
            number=101,
            title="Add webhook replay handler",
            state="MERGED",
            author_login="alice",
            author_is_bot=False,
            base_sha="base101",
            head_sha="head101",
            created_at_github=t0,
            updated_at_github=t2,
            merged_at=t2,
        )
        # PR 2: Clean merged PR reviewed by CodeRabbit with 0 findings & NO confidence score.
        pr2 = PullRequest(
            repo_id=repo.id,
            number=102,
            title="Refactor invoice formatter",
            state="MERGED",
            author_login="bob",
            author_is_bot=False,
            base_sha="base102",
            head_sha="head102",
            created_at_github=t0,
            updated_at_github=t2,
            merged_at=t2,
        )
        db.add_all([pr1, pr2])
        db.commit()

        gh = _FakeGitHubClient(
            reviews={
                101: [
                    {
                        "id": 9001,
                        "user": {"login": "coderabbitai[bot]"},
                        "commit_id": "head101",
                        "submitted_at": t1.isoformat(),
                        "body": "Summary by CodeRabbit",
                    },
                    {
                        "id": 9002,
                        "user": {"login": "acme-guard[bot]"},
                        "commit_id": "head101",
                        "submitted_at": t1.isoformat(),
                        "body": "Internal guard check",
                    },
                ],
                102: [
                    {
                        "id": 9003,
                        "user": {"login": "coderabbitai[bot]"},
                        "commit_id": "head102",
                        "submitted_at": t1.isoformat(),
                        "body": "Looks clean!",
                    }
                ],
            },
            issue_comments={101: [], 102: []},
            inline_comments={
                101: [
                    {
                        "id": 5001,
                        "pull_request_review_id": 9001,
                        "user": {"login": "coderabbitai[bot]"},
                        "path": "src/webhooks.py",
                        "line": 44,
                        "body": "_⚠️ Potential issue_ | _🟠 Major_\n\n**Unchecked HMAC signature**\n\nMissing constant-time compare.",
                        "html_url": "https://github.com/acme/payments/pull/101#discussion_r5001",
                        "created_at": t1.isoformat(),
                    },
                    {
                        "id": 5002,
                        "in_reply_to_id": 5001,
                        "user": {"login": "alice"},
                        "body": "Good catch, fixed in next commit!",
                        "created_at": (t1 + timedelta(minutes=3)).isoformat(),
                    },
                    {
                        "id": 5003,
                        "pull_request_review_id": 9002,
                        "user": {"login": "acme-guard[bot]"},
                        "path": "src/webhooks.py",
                        "line": 50,
                        "body": "[P1] **Missing idempotency key**\n\nRetries can double-charge.",
                        "html_url": "https://github.com/acme/payments/pull/101#discussion_r5003",
                        "created_at": t1.isoformat(),
                    },
                ],
                102: [],
            },
        )

        # Auto-detect backfill imports CodeRabbit (ignores unknown custom bot unless requested).
        stats = backfill_vendor_history(db, gh, vendor="auto", days=3650)  # type: ignore[arg-type]
        assert stats.prs_scanned == 2
        assert stats.by_vendor["coderabbit"]["runs"] == 2
        assert stats.by_vendor["coderabbit"]["findings"] == 1
        assert stats.by_vendor["coderabbit"]["replies"] == 1

        # Custom bot login filter imports acme-guard[bot] cleanly.
        custom_res = import_vendor_for_pr(
            db,
            gh,  # type: ignore[arg-type]
            repo,
            pr1,
            vendor="custom",
            custom_bot_logins=["acme-guard[bot]"],
        )
        db.commit()
        assert custom_res["custom"] == (1, 1, 0)

        # Verify auto-review latency was computed for PR 101 (t1 - t0 = 120s).
        cr_run = db.scalar(
            select(BotReviewRun).where(
                BotReviewRun.source == "coderabbit", BotReviewRun.pr_number == 101
            )
        )
        assert cr_run is not None
        assert cr_run.latency_ms == 120_000

        # Detect imported vendors ranks coderabbit #1 (2 runs) and custom #2 (1 run).
        detected = detect_imported_vendors(db)
        assert [d["vendor"] for d in detected] == ["coderabbit", "custom"]
        assert detected[0]["prs"] == 2

        # Harvest with vendor="auto" picks CodeRabbit and populates BOTH Bucket A and Bucket D (even with confidence_score=None!).
        counts = harvest_eval_dataset(
            db,
            dataset_name="cr-test",
            vendor="auto",
            targets=BucketTargets(confirmed_catches=5, clean_and_large=5),
        )
        assert counts["A_confirmed_catch"] == 1
        assert counts["D_clean_or_large"] == 1

        cases = db.scalars(
            select(EvalCase).where(EvalCase.dataset_name == "cr-test").order_by(EvalCase.pr_number)
        ).all()
        assert len(cases) == 2
        base_json = cases[0].greptile_baseline_json
        assert base_json["vendor"] == "coderabbit"
        assert base_json["vendor_label"] == "CodeRabbit"
        assert base_json["cost_usd"] == 1.0  # vendor default fallback when run.cost_usd == 0.0
        assert base_json["findings"][0]["status"] == "addressed"

        # Harvest specifically for the custom bot login with custom cost override.
        custom_counts = harvest_eval_dataset(
            db,
            dataset_name="custom-test",
            vendor="custom",
            bot_login="acme-guard[bot]",
            incumbent_cost_usd=1.75,
            include_p2=True,
        )
        # Finding on PR 101 has status "open" (unresolved), so Bucket A won't pick it,
        # but let's verify updating status -> addressed harvests it cleanly.
        assert sum(custom_counts.values()) == 0
        custom_f = db.scalar(select(BotFinding).where(BotFinding.source == "custom"))
        assert custom_f is not None
        custom_f.status = "addressed"
        db.commit()

        custom_counts2 = harvest_eval_dataset(
            db,
            dataset_name="custom-test",
            vendor="custom",
            bot_login="acme-guard",  # omitting [bot] suffix still matches acme-guard[bot]
            incumbent_cost_usd=1.75,
        )
        assert custom_counts2["A_confirmed_catch"] == 1
        custom_case = db.scalar(select(EvalCase).where(EvalCase.dataset_name == "custom-test"))
        assert custom_case is not None
        assert custom_case.greptile_baseline_json["vendor"] == "custom"
        assert custom_case.greptile_baseline_json["vendor_label"] == "acme-guard[bot]"
        assert custom_case.greptile_baseline_json["bot_login"] == "acme-guard[bot]"
        assert custom_case.greptile_baseline_json["cost_usd"] == 1.75

        # Named vendor paired with --bot-login stores bot_login in BotReviewRun.model and harvests cleanly.
        named_gh = _FakeGitHubClient(
            reviews={
                101: [
                    {
                        "id": 9105,
                        "user": {"login": "acme-rabbit[bot]"},
                        "commit_id": "head101",
                        "submitted_at": t1.isoformat(),
                        "body": "Summary by CodeRabbit",
                    }
                ]
            },
            issue_comments={101: []},
            inline_comments={
                101: [
                    {
                        "id": 5105,
                        "pull_request_review_id": 9105,
                        "user": {"login": "acme-rabbit[bot]"},
                        "path": "src/webhooks.py",
                        "line": 60,
                        "body": "_⚠️ Potential issue_ | _🟠 Major_\n\n**Missing nonce check**\n\nReplayable.",
                        "html_url": "https://github.com/acme/payments/pull/101#discussion_r5105",
                        "created_at": t1.isoformat(),
                    },
                    {
                        "id": 5106,
                        "in_reply_to_id": 5105,
                        "user": {"login": "alice"},
                        "body": "Fixed!",
                        "created_at": (t1 + timedelta(minutes=2)).isoformat(),
                    },
                ]
            },
        )
        named_res = import_vendor_for_pr(
            db,
            named_gh,  # type: ignore[arg-type]
            repo,
            pr1,
            vendor="coderabbit",
            custom_bot_logins=["acme-rabbit[bot]"],
        )
        db.commit()
        assert named_res["coderabbit"] == (1, 1, 1)

        named_counts = harvest_eval_dataset(
            db,
            dataset_name="named-override-test",
            vendor="coderabbit",
            bot_login="acme-rabbit",
        )
        assert named_counts["A_confirmed_catch"] == 1
        named_case = db.scalar(
            select(EvalCase).where(EvalCase.dataset_name == "named-override-test")
        )
        assert named_case is not None
        assert named_case.greptile_baseline_json["vendor"] == "coderabbit"
        assert named_case.greptile_baseline_json["vendor_label"] == "CodeRabbit"
        assert named_case.greptile_baseline_json["bot_login"] == "acme-rabbit[bot]"


# ---------------------------------------------------------------------------
# 3. Budget guard & run_eval_experiment budget enforcement
# ---------------------------------------------------------------------------


def test_backtest_budget_guard_calibration_and_stop_before_exceeding() -> None:
    with pytest.raises(ValueError, match="positive"):
        BacktestBudgetGuard(0.0)
    with pytest.raises(ValueError, match="positive"):
        BacktestBudgetGuard(-5.0)

    guard = BacktestBudgetGuard(1.00)
    # Before first sample, allow 1 calibration case, hold parallel wave until sample arrives.
    assert guard.can_dispatch_next(in_flight=0) == (True, None)
    assert guard.can_dispatch_next(in_flight=1) == (False, "awaiting_calibration_sample")

    # Calibration finishes at $0.30 -> remaining $0.70 allows 2 concurrent tasks ($0.30 + 2*$0.30 = $0.90 <= $1.00).
    guard.record_spend(0.30)
    assert guard.can_dispatch_next(in_flight=0) == (True, None)
    assert guard.can_dispatch_next(in_flight=1) == (True, None)
    assert guard.can_dispatch_next(in_flight=2) == (False, "awaiting_inflight_completion")

    # After 2 more at $0.30 -> spent $0.90; next case projects $1.20 > $1.00 -> terminal stop!
    guard.record_spend(0.30)
    guard.record_spend(0.30)
    assert guard.can_dispatch_next(in_flight=0) == (False, "projected_next_case_exceeds_budget")
    assert round(guard.remaining_usd or 0.0, 2) == 0.10

    # Zero-cost runs (e.g. CLI backend) never falsely stop.
    zero_guard = BacktestBudgetGuard(1.00)
    zero_guard.record_spend(0.0)
    assert zero_guard.can_dispatch_next(in_flight=3) == (True, None)


def test_run_eval_experiment_stops_cleanly_under_budget_and_emits_roi_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    factory = _make_factory()
    with factory() as db:
        for i in range(1, 6):
            db.add(
                EvalCase(
                    dataset_name="budget-ds",
                    bucket="A_confirmed_catch",
                    repo_full_name="acme/payments",
                    pr_number=i,
                    pr_title=f"PR #{i}",
                    base_sha=f"base{i}",
                    head_sha=f"head{i}",
                    greptile_baseline_json={
                        "vendor": "cursor_bugbot",
                        "vendor_label": "Cursor Bugbot",
                        "cost_usd": 1.25,
                        "total_rounds": 2,
                        "latency_ms": 60_000,
                        "findings": [
                            {
                                "severity": "P1",
                                "is_security": False,
                                "path": "app.py",
                                "start_line": 10,
                                "title": "Bug",
                                "body": "Details",
                                "status": "addressed",
                            }
                        ],
                    },
                    ground_truth_json=[
                        {"kind": "confirmed_bug", "severity": "P1", "path": "app.py", "title": "Bug"}
                    ],
                )
            )
        db.commit()

    class _FakeReviewer:
        def __init__(self) -> None:
            self.calls = 0

        def review(self, *args: Any, **kwargs: Any) -> ReviewResult:
            self.calls += 1
            pr_num = int(kwargs.get("pr_number", self.calls))
            return ReviewResult(
                repo_full_name=str(kwargs.get("repo_full_name", "acme/payments")),
                pr_number=pr_num,
                base_sha=f"base{pr_num}",
                head_sha=f"head{pr_num}",
                confidence_score=4,
                impact_level="medium",
                summary_bullets=["Found bug"],
                findings=[
                    CandidateFinding(
                        path="app.py",
                        start_line=10,
                        end_line=12,
                        severity="P1",
                        is_security=False,
                        title="Bug",
                        body="Concrete defect",
                        verification_note="Verified at app.py:10-12.",
                    )
                ],
                model="gemini-4-neon",
                thinking_level="medium",
                prompt_tokens=100_000,
                cached_tokens=80_000,
                output_tokens=1_000,
                thinking_tokens=500,
                cost_usd=0.25,
                latency_ms=25_000,
                valid_anchor_rate=1.0,
            )

    class _FakeJudge:
        def score(self, **kwargs: Any) -> tuple[JudgeVerdict, float]:
            return (
                JudgeVerdict(
                    matches=[],
                    recall_score=1.0,
                    false_positive_hits=0,
                    extra_likely_real_bugs=1,
                    extra_likely_noise=0,
                    candidate_vs_baseline="candidate",
                    summary="Bisect found an extra real bug.",
                ),
                0.05,
            )

    class _FakeMirrors:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        @contextmanager
        def checkout_worktree(self, *args: Any, **kwargs: Any):
            yield object()

    fake_reviewer = _FakeReviewer()
    monkeypatch.setattr("roe_bisect.evals.runner.create_reviewer", lambda *a, **k: fake_reviewer)
    monkeypatch.setattr("roe_bisect.evals.runner.NeonEvalJudge", lambda *a, **k: _FakeJudge())
    monkeypatch.setattr("roe_bisect.evals.runner.resolve_runtime_github_token", lambda *a, **k: "tok")
    monkeypatch.setattr("roe_bisect.evals.runner.MirrorManager", _FakeMirrors)

    # Each case costs $0.25 review + $0.05 judge = $0.30.
    # With max_budget_usd=$1.00 and concurrency=3, it should run 3 cases ($0.90) and skip 2!
    settings = Settings(_env_file=None, backend="gemini-api", kb_dir=tmp_path / "no-kb")
    with factory() as db:
        report = run_eval_experiment(
            db,
            settings,
            dataset_name="budget-ds",
            experiment_name="bugbot-exp",
            ablation_name="A4",
            concurrency=3,
            include_stacked=False,
            max_budget_usd=1.00,
            monthly_prs=100,
            team_size=10,
        )

    assert report.cases_run == 3
    assert fake_reviewer.calls == 3
    assert report.total_cost_usd == pytest.approx(0.75, abs=1e-4)
    assert report.total_judge_cost_usd == pytest.approx(0.15, abs=1e-4)
    assert report.total_spend_usd == pytest.approx(0.90, abs=1e-4)
    assert report.total_spend_usd <= 1.00
    assert report.budget_stopped is True
    assert report.budget_stop_reason == "projected_next_case_exceeds_budget"
    assert report.cases_skipped_for_budget == 2
    assert report.budget_remaining_usd == pytest.approx(0.10, abs=1e-4)
    assert report.incumbent_vendor == "cursor_bugbot"
    assert report.incumbent_vendor_label == "Cursor Bugbot"

    # End-of-run summary report should include quality + ROI savings.
    assert report.summary_report is not None
    roi = report.summary_report["roi"]
    assert roi["per_review"]["bisect_ai_usd"] == pytest.approx(0.25, abs=1e-4)
    assert roi["per_review"]["incumbent_usd"] == pytest.approx(1.25, abs=1e-4)
    assert roi["monthly"]["incumbent_usd"] == pytest.approx(250.0, abs=0.01)  # 100 PRs * 2 rounds * $1.25
    assert roi["monthly"]["bisect_total_usd"] == pytest.approx(70.0, abs=0.01)  # $50 AI + $20 platform min
    assert roi["monthly"]["savings_usd"] == pytest.approx(180.0, abs=0.01)
    assert roi["annual"]["savings_usd"] == pytest.approx(2160.0, abs=0.01)

    # Resuming with the SAME $1.00 budget immediately stops without running another case.
    with factory() as db:
        resumed = run_eval_experiment(
            db,
            settings,
            dataset_name="budget-ds",
            experiment_name="bugbot-exp",
            ablation_name="A4",
            concurrency=2,
            include_stacked=False,
            max_budget_usd=1.00,
        )
    assert resumed.cases_run == 3
    assert fake_reviewer.calls == 3
    assert resumed.budget_stopped is True
    assert resumed.cases_skipped_for_budget == 2


# ---------------------------------------------------------------------------
# 4. ROI report math (per-review, per-seat, custom override, negative savings, Markdown)
# ---------------------------------------------------------------------------


def test_roi_report_pricing_modes_quality_and_markdown() -> None:
    case = EvalCase(
        id=1,
        dataset_name="copilot-ds",
        bucket="A_confirmed_catch",
        repo_full_name="acme/web",
        pr_number=10,
        pr_title="Fix auth middleware",
        base_sha="a",
        head_sha="b",
        greptile_baseline_json={
            "vendor": "copilot",
            "vendor_label": "GitHub Copilot",
            "total_rounds": 2,
            "latency_ms": 40_000,
            "findings": [
                {"severity": "P1", "is_security": True, "status": "addressed", "title": "Auth bug"},
                {"severity": "P2", "is_security": False, "status": "dismissed", "title": "Style nit"},
            ],
        },
        ground_truth_json=[],
    )
    run = EvalRun(
        id=1,
        experiment_name="exp-copilot",
        ablation="A4",
        case_id=1,
        model="gemini-4-neon",
        findings_json=[
            {"severity": "P0", "is_security": True, "title": "Auth bypass"},
            {"severity": "P1", "is_security": False, "title": "Null deref"},
        ],
        prompt_tokens=100_000,
        cached_tokens=85_000,
        cost_usd=0.20,
        judge_cost_usd=0.03,
        latency_ms=20_000,
        recall_score=1.0,
        false_positive_hits=1,
        judge_result_json={
            "candidate_vs_baseline": "candidate",
            "extra_likely_real_bugs": 1,
            "extra_likely_noise": 0,
            "matches": [{"kind": "confirmed_bug", "matched": True}],
            "_max_budget_usd": 2.0,
            "_budget_stopped": False,
            "_cases_skipped_for_budget": 0,
        },
    )
    votes = [
        EvalVote(eval_run_id=1, voter_login="alice", bisect_side="A", winner="bisect"),
        EvalVote(eval_run_id=1, voter_login="bob", bisect_side="B", winner="copilot"),
    ]

    # Copilot defaults to per_seat ($19/dev/mo). For 20 devs = $380/mo.
    # Bisect: 100 PRs * 2 rounds * $0.20 = $40 AI + $20 platform = $60/mo -> saves $320/mo ($3,840/yr).
    rep = build_experiment_summary_report(
        experiment_name="exp-copilot",
        runs_with_cases=[(run, case)],
        votes=votes,
        assumptions=RoiAssumptions(monthly_prs=100, team_size=20),
    )
    assert rep.incumbent_vendor == "copilot"
    assert rep.roi["assumptions"]["pricing_model"] == "per_seat"
    assert rep.roi["monthly"]["incumbent_usd"] == 380.0
    assert rep.roi["monthly"]["bisect_total_usd"] == 60.0
    assert rep.roi["monthly"]["savings_usd"] == 320.0
    assert rep.roi["annual"]["savings_usd"] == 3840.0
    assert rep.roi["annual"]["self_hosted_savings_usd"] == 4080.0

    # Quality metrics: 1 matched GT + 1 extra real = 2 positive; 1 FP + 0 extra noise = 1 negative -> 66.7% precision.
    assert rep.quality["bisect"]["severity_counts"] == {"P0": 1, "P1": 1, "P2": 0}
    assert rep.quality["bisect"]["security_findings"] == 1
    assert rep.quality["bisect"]["estimated_precision_pct"] == 66.7
    assert rep.quality["incumbent"]["historical_addressed_rate_pct"] == 50.0
    assert rep.quality["head_to_head"]["blind_votes_bisect"] == 1
    assert rep.quality["head_to_head"]["blind_votes_incumbent"] == 1
    assert rep.latency["speedup_factor"] == 2.0

    md = render_backtest_report_markdown(rep)
    assert "GitHub Copilot" in md
    assert "$3,840.00" in md
    assert "Budget Guard" in md
    assert "Blinded Human Votes" in md

    # Negative savings honesty (e.g. tiny custom incumbent cost of $0.05/review).
    rep_neg = build_experiment_summary_report(
        experiment_name="exp-copilot",
        runs_with_cases=[(run, case)],
        assumptions=RoiAssumptions(
            monthly_prs=100,
            pricing_model="custom",
            incumbent_cost_per_review_usd=0.05,
        ),
    )
    assert rep_neg.roi["monthly"]["savings_usd"] < 0
    assert "-$" in render_backtest_report_markdown(rep_neg)


# ---------------------------------------------------------------------------
# 5. API endpoints + multi-org isolation + blind vote vendor recording
# ---------------------------------------------------------------------------


def test_evals_multi_vendor_api_endpoints_and_org_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clear_org_role_cache()
    factory = _make_factory()
    t0 = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)

    with factory() as db:
        org_a = Organization(
            github_account_id=21001,
            github_login="org-alpha",
            account_type="Organization",
            installation_id=71001,
            installation_status="active",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=21002,
            github_login="org-beta",
            account_type="Organization",
            installation_id=71002,
            installation_status="active",
            setup_complete=True,
        )
        db.add_all([org_a, org_b])
        db.flush()

        user_a = GitHubUser(github_id=9501, login="alice", is_org_member=True, org_role="admin")
        user_lonely = GitHubUser(github_id=9502, login="lonely", is_org_member=False)
        db.add_all([user_a, user_lonely])
        db.flush()
        db.add(OrgMembership(user_id=user_a.id, org_id=org_a.id, role="admin"))

        repo_a = Repo(full_name="org-alpha/api", name="api", org_id=org_a.id)
        repo_b = Repo(full_name="org-beta/web", name="web", org_id=org_b.id)
        db.add_all([repo_a, repo_b])
        db.flush()

        db.add(
            BotReviewRun(
                source="coderabbit",
                external_id="gh-review:1",
                repo_id=repo_a.id,
                pr_number=11,
                pr_author_login="alice",
                model="coderabbit",
                started_at=t0,
            )
        )
        db.add(
            BotReviewRun(
                source="copilot",
                external_id="gh-review:2",
                repo_id=repo_b.id,
                pr_number=22,
                pr_author_login="bob",
                model="copilot",
                started_at=t0,
            )
        )

        case_a = EvalCase(
            dataset_name="ds-a",
            bucket="A_confirmed_catch",
            repo_full_name="org-alpha/api",
            pr_number=11,
            pr_title="Fix auth",
            base_sha="111",
            head_sha="222",
            greptile_baseline_json={
                "vendor": "coderabbit",
                "vendor_label": "CodeRabbit",
                "cost_usd": 1.0,
                "total_rounds": 2,
                "latency_ms": 50_000,
                "findings": [
                    {
                        "severity": "P1",
                        "path": "auth.py",
                        "start_line": 10,
                        "title": "Bad token",
                        "body": "_⚠️ Potential issue_\n\nBody\n<a href='https://coderabbit.ai/x'>Link</a>",
                        "status": "addressed",
                    }
                ],
            },
            ground_truth_json=[],
        )
        db.add(case_a)
        db.flush()

        run_a = EvalRun(
            experiment_name="exp-cr",
            ablation="A4",
            case_id=case_a.id,
            model="gemini-4-neon",
            findings_json=[
                {"severity": "P1", "path": "auth.py", "start_line": 10, "title": "Bad token", "body": "Details"}
            ],
            prompt_tokens=50_000,
            cached_tokens=40_000,
            cost_usd=0.22,
            judge_cost_usd=0.04,
            latency_ms=22_000,
            recall_score=1.0,
            false_positive_hits=0,
            judge_result_json={
                "candidate_vs_baseline": "candidate",
                "extra_likely_real_bugs": 1,
                "extra_likely_noise": 0,
                "summary": "Better signal.",
                "_max_budget_usd": 5.0,
                "_budget_stopped": True,
                "_budget_stop_reason": "projected_next_case_exceeds_budget",
                "_cases_skipped_for_budget": 3,
            },
            created_at=t0,
        )
        db.add(run_a)
        db.commit()
        run_a_id = run_a.id
        org_a_id = org_a.id

    def _fake_live(
        _settings: Settings, login: str, *, org_login: str, **_kw: Any
    ) -> tuple[bool, str | None]:
        if (login, org_login) == ("alice", "org-alpha"):
            return (True, "admin")
        return (False, None)

    monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _fake_live)

    secret = "test-secret-for-multi-vendor-evals-32b!"
    saas_settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=secret,
        GITHUB_OAUTH_CLIENT_ID="Iv1.evals",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_ENCRYPTION_KEYS=generate_encryption_key(),
    )
    client = _make_client(factory, saas_settings)
    tok_a = sign_payload(
        {
            "login": "alice",
            "org": "org-alpha",
            "role": "admin",
            "account_type": "Organization",
            "multi_org": True,
            "active_org_id": org_a_id,
            "github_user_id": 9501,
            "exp": int(time.time()) + 3600,
        },
        secret,
    )
    tok_lonely = sign_payload(
        {
            "login": "lonely",
            "org": "",
            "role": "member",
            "account_type": "User",
            "multi_org": True,
            "github_user_id": 9502,
            "exp": int(time.time()) + 3600,
        },
        secret,
    )
    hdr_a = {"Cookie": f"{SESSION_COOKIE}={tok_a}"}
    hdr_lonely = {"Cookie": f"{SESSION_COOKIE}={tok_lonely}"}

    # SaaS user without active org gets HTTP 403 on new /api/evals/vendors & /report too.
    assert client.get("/api/evals/vendors", headers=hdr_lonely).status_code == 403
    assert client.get("/api/evals/experiments/exp-cr/report", headers=hdr_lonely).status_code == 403

    # /api/evals/vendors is org-scoped (org-alpha sees CodeRabbit, NOT org-beta's Copilot).
    vendors_res = client.get("/api/evals/vendors", headers=hdr_a)
    assert vendors_res.status_code == 200
    v_data = vendors_res.json()
    assert len(v_data["supported"]) >= 7
    assert [d["vendor"] for d in v_data["detected"]] == ["coderabbit"]

    # /api/evals/experiments exposes incumbent vendor, budget cap, and estimated savings.
    exps_res = client.get("/api/evals/experiments", headers=hdr_a).json()["items"]
    assert len(exps_res) == 1
    exp = exps_res[0]
    assert exp["incumbent_vendor"] == "coderabbit"
    assert exp["incumbent_vendor_label"] == "CodeRabbit"
    assert exp["max_budget_usd"] == 5.0
    assert exp["budget_stopped"] is True
    assert exp["cases_skipped_for_budget"] == 3
    assert exp["total_spend_usd"] == pytest.approx(0.26, abs=1e-4)
    assert exp["estimated_savings_per_pr_usd"] == pytest.approx(1.56, abs=0.01)

    # /api/evals/experiments/{exp}/report supports custom ROI inputs and returns Markdown.
    rep_res = client.get(
        "/api/evals/experiments/exp-cr/report",
        params={
            "monthly_prs": 200,
            "team_size": 15,
            "incumbent_pricing_model": "per_seat",
            "incumbent_seat_usd_monthly": 24.0,
            "include_bisect_platform_fee": "true",
        },
        headers=hdr_a,
    )
    assert rep_res.status_code == 200
    rep = rep_res.json()
    assert rep["incumbent_vendor"] == "coderabbit"
    assert rep["execution"]["budget_stopped"] is True
    assert rep["roi"]["monthly"]["incumbent_usd"] == 360.0  # 15 * $24
    assert "CodeRabbit" in rep["markdown"]

    # /api/evals/experiments/{exp}/cases returns both vendor-agnostic and legacy keys.
    cases_res = client.get("/api/evals/experiments/exp-cr/cases", headers=hdr_a).json()
    c_item = cases_res["items"][0]
    assert c_item["incumbent_vendor"] == "coderabbit"
    assert c_item["incumbent_vendor_label"] == "CodeRabbit"
    assert c_item["incumbent_findings"] == c_item["greptile_findings"]

    # Blind vote records "coderabbit" (not hardcoded "greptile") when incumbent side is picked.
    blind_res = client.get(
        "/api/evals/blind/exp-cr", params={"voter_login": "alice"}, headers=hdr_a
    ).json()
    # Verify vendor link was stripped from blind review payload.
    blob = json.dumps(blind_res["items"])
    assert "coderabbit.ai" not in blob

    # Determine which side is incumbent by voting A and checking DB winner is either bisect or coderabbit.
    vote_res = client.post(
        "/api/evals/votes",
        json={"eval_run_id": run_a_id, "voter_login": "alice", "picked_side": "A"},
        headers=hdr_a,
    )
    assert vote_res.status_code == 200
    with factory() as db:
        vote = db.scalar(select(EvalVote).where(EvalVote.eval_run_id == run_a_id))
        assert vote is not None
        assert vote.winner in ("bisect", "coderabbit")
        incumbent_side = "B" if vote.bisect_side == "A" else "A"

    # Now explicitly pick incumbent side and assert winner == "coderabbit".
    client.post(
        "/api/evals/votes",
        json={"eval_run_id": run_a_id, "voter_login": "alice", "picked_side": incumbent_side},
        headers=hdr_a,
    )
    with factory() as db:
        vote = db.scalar(select(EvalVote).where(EvalVote.eval_run_id == run_a_id))
        assert vote is not None and vote.winner == "coderabbit"


# ---------------------------------------------------------------------------
# 6. CLI commands (`eval-report`, `eval-harvest`, `backfill-vendor`)
# ---------------------------------------------------------------------------


def test_cli_eval_report_and_harvest_commands(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    factory = _make_factory()
    with factory() as db:
        case = EvalCase(
            dataset_name="cli-ds",
            bucket="A_confirmed_catch",
            repo_full_name="acme/core",
            pr_number=7,
            pr_title="Fix retry loop",
            base_sha="aaa",
            head_sha="bbb",
            greptile_baseline_json={
                "vendor": "coderabbit",
                "vendor_label": "CodeRabbit",
                "cost_usd": 1.0,
                "total_rounds": 2,
                "findings": [{"severity": "P1", "title": "Retry leak", "status": "addressed"}],
            },
            ground_truth_json=[],
        )
        db.add(case)
        db.flush()
        db.add(
            EvalRun(
                experiment_name="cli-exp",
                ablation="A4",
                case_id=case.id,
                model="gemini-4-neon",
                findings_json=[{"severity": "P1", "title": "Retry leak"}],
                cost_usd=0.25,
                judge_cost_usd=0.02,
                latency_ms=15_000,
                recall_score=1.0,
                false_positive_hits=0,
                judge_result_json={"candidate_vs_baseline": "candidate", "extra_likely_real_bugs": 1},
            )
        )
        db.commit()

    @contextmanager
    def _fake_scope():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr("roe_bisect.cli.session_scope", _fake_scope)
    monkeypatch.setattr("roe_bisect.cli.get_settings", lambda: Settings(_env_file=None))

    runner = CliRunner()
    out_md = tmp_path / "roi.md"
    res = runner.invoke(
        cli_app,
        [
            "eval-report",
            "cli-exp",
            "--monthly-prs",
            "150",
            "--incumbent-cost-per-review",
            "1.50",
            "--output",
            str(out_md),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "CodeRabbit" in res.output
    assert "Estimated Dollar Savings (ROI)" in res.output
    assert out_md.is_file()
    assert "CodeRabbit" in out_md.read_text(encoding="utf-8")

    res_json = runner.invoke(cli_app, ["eval-report", "cli-exp", "--format", "json"])
    assert res_json.exit_code == 0, res_json.output
    parsed = json.loads(res_json.output)
    assert parsed["incumbent_vendor"] == "coderabbit"
    assert parsed["roi"]["annual"]["savings_usd"] > 0

    # Verify eval-run CLI forwards --max-budget-usd and writes Markdown/JSON reports cleanly.
    from roe_bisect.evals.runner import ExperimentReport

    captured_kwargs: dict[str, Any] = {}

    def _fake_run_eval(_session: Any, _settings: Any, **kwargs: Any) -> ExperimentReport:
        captured_kwargs.update(kwargs)
        return ExperimentReport(
            experiment_name="cli-exp",
            ablation="A4",
            backend="gemini-api",
            cases_run=1,
            cases_failed=0,
            avg_recall=1.0,
            total_false_positive_hits=0,
            avg_findings_per_pr=1.0,
            avg_valid_anchor_rate=1.0,
            avg_cache_hit_rate=0.8,
            avg_cost_usd=0.25,
            total_cost_usd=0.25,
            p50_latency_s=15.0,
            p90_latency_s=15.0,
            judge_wins=1,
            judge_ties=0,
            judge_losses=0,
            incumbent_vendor="coderabbit",
            incumbent_vendor_label="CodeRabbit",
            max_budget_usd=kwargs["max_budget_usd"],
            total_judge_cost_usd=0.02,
            total_spend_usd=0.27,
            budget_stopped=False,
            summary_report=parsed,
        )

    monkeypatch.setattr("roe_bisect.cli.run_eval_experiment", _fake_run_eval)
    run_md = tmp_path / "run_summary.md"
    run_json = tmp_path / "run_summary.json"
    res_run = runner.invoke(
        cli_app,
        [
            "eval-run",
            "--dataset",
            "cli-ds",
            "--experiment",
            "cli-exp",
            "--ablation",
            "A4",
            "--max-budget-usd",
            "2.50",
            "--monthly-prs",
            "120",
            "--incumbent-cost-per-review",
            "1.25",
            "--report-md",
            str(run_md),
            "--report-json",
            str(run_json),
            "--print-report",
        ],
    )
    assert res_run.exit_code == 0, res_run.output
    assert captured_kwargs["max_budget_usd"] == 2.50
    assert captured_kwargs["monthly_prs"] == 120
    assert captured_kwargs["incumbent_cost_per_review_usd"] == 1.25
    assert "CodeRabbit" in res_run.output
    assert run_md.is_file() and "Estimated Dollar Savings (ROI)" in run_md.read_text(encoding="utf-8")
    assert run_json.is_file() and json.loads(run_json.read_text(encoding="utf-8"))["max_budget_usd"] == 2.50


# ---------------------------------------------------------------------------
# 7. SQLite/D1 naive-datetime & D1 100-bind-parameter safety regressions
# ---------------------------------------------------------------------------


def test_import_vendor_handles_sqlite_naive_datetimes_across_fresh_session() -> None:
    """Re-querying PullRequest in a fresh SQLite session returns offset-naive datetimes.

    Both auto-review latency calculation and @mention trigger matching must normalize
    naive DB timestamps vs. aware GitHub ISO timestamps without raising TypeError.
    """
    factory = _make_factory()
    t0 = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)
    t_trig = t0 + timedelta(minutes=1)
    t_rev = t0 + timedelta(minutes=3)

    with factory() as db:
        repo = Repo(full_name="acme/sqlite-tz", name="sqlite-tz", is_archived=False)
        db.add(repo)
        db.flush()
        db.add_all(
            [
                PullRequest(
                    repo_id=repo.id,
                    number=201,
                    title="Auto-reviewed PR",
                    state="MERGED",
                    author_login="alice",
                    author_is_bot=False,
                    base_sha="b201",
                    head_sha="h201",
                    created_at_github=t0,
                    updated_at_github=t_rev,
                    merged_at=t_rev,
                ),
                PullRequest(
                    repo_id=repo.id,
                    number=202,
                    title="Trigger-reviewed PR missing submitted_at",
                    state="OPEN",
                    author_login="bob",
                    author_is_bot=False,
                    base_sha="b202",
                    head_sha="h202",
                    created_at_github=t0,
                    updated_at_github=t_rev,
                ),
            ]
        )
        db.commit()

    # Fresh session guarantees SQLite returns offset-naive datetimes (tzinfo is None).
    with factory() as db2:
        repo2 = db2.scalar(select(Repo).where(Repo.full_name == "acme/sqlite-tz"))
        pr201 = db2.scalar(select(PullRequest).where(PullRequest.number == 201))
        pr202 = db2.scalar(select(PullRequest).where(PullRequest.number == 202))
        assert repo2 is not None and pr201 is not None and pr202 is not None
        assert pr201.created_at_github.tzinfo is None
        assert pr202.updated_at_github.tzinfo is None

        gh = _FakeGitHubClient(
            reviews={
                201: [
                    {
                        "id": 8101,
                        "user": {"login": "coderabbitai[bot]"},
                        "commit_id": "h201",
                        "submitted_at": t_rev.isoformat(),
                        "body": "Summary by CodeRabbit",
                    }
                ],
                202: [
                    {
                        "id": 8102,
                        "user": {"login": "coderabbitai[bot]"},
                        "commit_id": "h202",
                        # Missing submitted_at forces fallback to naive pr202.updated_at_github!
                        "submitted_at": None,
                        "body": "Summary by CodeRabbit",
                    }
                ],
            },
            issue_comments={
                201: [],
                202: [
                    {
                        "id": 7102,
                        "user": {"login": "bob"},
                        "body": "@coderabbitai review check edge cases",
                        "created_at": t_trig.isoformat(),
                    }
                ],
            },
            inline_comments={201: [], 202: []},
        )

        res1 = import_vendor_for_pr(db2, gh, repo2, pr201, vendor="auto")  # type: ignore[arg-type]
        res2 = import_vendor_for_pr(db2, gh, repo2, pr202, vendor="auto")  # type: ignore[arg-type]
        db2.commit()
        assert res1["coderabbit"] == (1, 0, 0)
        assert res2["coderabbit"] == (1, 0, 0)

        run201 = db2.scalar(select(BotReviewRun).where(BotReviewRun.pr_number == 201))
        run202 = db2.scalar(select(BotReviewRun).where(BotReviewRun.pr_number == 202))
        assert run201 is not None and run201.latency_ms == 180_000
        assert run202 is not None and run202.latency_ms == 120_000
        assert run202.trigger_hint == "check edge cases"


def test_d1_bind_param_limit_safe_over_120_runs_and_findings() -> None:
    """Verify queries stay well below Cloudflare D1's 100-bind-parameter ceiling for >120 rows."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    max_binds = 0

    def _track_binds(_conn: Any, _cursor: Any, _stmt: str, params: Any, _ctx: Any, _many: bool) -> None:
        nonlocal max_binds
        if _many:
            return
        if isinstance(params, (list, tuple, dict)):
            max_binds = max(max_binds, len(params))

    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    t1 = t0 + timedelta(minutes=5)
    with factory() as db:
        repo = Repo(full_name="acme/large-org", name="large-org", is_archived=False)
        db.add(repo)
        db.flush()
        repo_ids_bulk = [repo.id]
        # Seed 120 extra repos + 125 PRs/runs/findings/replies + 125 EvalCases/EvalRuns/EvalVotes.
        for idx in range(1, 121):
            extra = Repo(full_name=f"acme/extra-{idx}", name=f"extra-{idx}", is_archived=False)
            db.add(extra)
            db.flush()
            repo_ids_bulk.append(extra.id)

        for idx in range(1, 126):
            pr = PullRequest(
                repo_id=repo.id,
                number=idx,
                title=f"PR {idx}",
                state="MERGED",
                author_login="alice",
                author_is_bot=False,
                base_sha=f"base{idx}",
                head_sha=f"head{idx}",
                created_at_github=t0,
                updated_at_github=t1,
                merged_at=t1,
            )
            db.add(pr)
            db.flush()
            run = BotReviewRun(
                source="coderabbit",
                external_id=f"gh-review:{idx}",
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=idx,
                pr_author_login="alice",
                model="coderabbit",
                head_sha=f"head{idx}",
                base_sha=f"base{idx}",
                started_at=t0,
            )
            db.add(run)
            db.flush()
            finding = BotFinding(
                source="coderabbit",
                external_id=f"gh-comment:{idx}",
                run_id=run.id,
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=idx,
                pr_author_login="alice",
                fingerprint=f"fp-{idx}",
                path="app.py",
                start_line=10,
                severity="P1",
                title=f"Bug {idx}",
                body="Details",
                status="addressed",
                created_at_github=t0,
            )
            db.add(finding)
            db.flush()

            case = EvalCase(
                dataset_name="d1-large",
                bucket="A_confirmed_catch",
                repo_full_name="acme/large-org",
                pr_number=idx,
                pr_title=f"PR {idx}",
                base_sha=f"base{idx}",
                head_sha=f"head{idx}",
                greptile_baseline_json={"vendor": "coderabbit", "vendor_label": "CodeRabbit", "findings": []},
                ground_truth_json=[],
            )
            db.add(case)
            db.flush()
            er = EvalRun(
                experiment_name="d1-exp",
                ablation="A4",
                case_id=case.id,
                model="gemini-4-neon",
                findings_json=[],
                cost_usd=0.20,
                judge_cost_usd=0.02,
                latency_ms=10_000,
                judge_result_json={"candidate_vs_baseline": "candidate"},
            )
            db.add(er)
            db.flush()
            db.add(EvalVote(eval_run_id=er.id, voter_login="alice", bisect_side="A", winner="bisect"))
        db.commit()

    # Now attach the bind-parameter monitor and exercise every multi-row path!
    event.listen(engine, "before_cursor_execute", _track_binds)
    try:
        with factory() as db:
            detected = detect_imported_vendors(db, repo_ids=repo_ids_bulk)
            assert detected[0]["vendor"] == "coderabbit"
            assert detected[0]["runs"] == 125

            counts = harvest_eval_dataset(
                db,
                dataset_name="d1-harvested",
                vendor="coderabbit",
                targets=BucketTargets(confirmed_catches=125),
            )
            assert counts["A_confirmed_catch"] == 125

        client = _make_client(factory)
        rep_res = client.get("/api/evals/experiments/d1-exp/report")
        assert rep_res.status_code == 200
        rep = rep_res.json()
        assert rep["execution"]["cases_run"] == 125
        assert rep["quality"]["head_to_head"]["blind_votes_bisect"] == 125
    finally:
        event.remove(engine, "before_cursor_execute", _track_binds)

    assert max_binds <= 90, f"Exceeded safe D1 bind param ceiling: max_binds={max_binds}"


