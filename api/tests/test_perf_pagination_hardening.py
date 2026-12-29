"""Regression tests for Cloudflare speed, pagination, and query hardening pass."""
from __future__ import annotations

import csv
import io
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.models import (
    AuditAutofixJob,
    Base,
    BotFinding,
    BotReviewRun,
    EvalCase,
    EvalRun,
    GitHubUser,
    KbDoc,
    KbSnapshot,
    LocalPrereview,
    McpToken,
    Organization,
    OrgMembership,
    PullRequest,
    Repo,
    RepoAuditRun,
)
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import (
    SESSION_COOKIE,
    hash_secret,
    sign_payload,
)

SESSION_SECRET = "perf-hardening-test-secret-0123456789abcdef"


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


def _cookie_headers(
    login: str, *, org: str, active_org_id: int | None = None, role: str = "admin"
) -> dict[str, str]:
    payload: dict[str, Any] = {
        "login": login,
        "role": role,
        "org": org,
        "exp": int(datetime.now(UTC).timestamp()) + 3600,
    }
    if active_org_id is not None:
        payload["active_org_id"] = active_org_id
    tok = sign_payload(payload, SESSION_SECRET)
    return {"Cookie": f"{SESSION_COOKIE}={tok}"}


def test_pulls_inbox_options_search_pushdown_and_no_default_live_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sf = _make_sf()
    now = datetime.now(UTC)
    with sf() as db:
        repo = Repo(name="app", full_name="acme/app", reviews_enabled=True)
        db.add(repo)
        db.flush()
        pr1 = PullRequest(
            repo_id=repo.id,
            number=101,
            title="Fix Stripe webhook signature check",
            body="Giant PR body " * 50,
            author_login="alice",
            state="OPEN",
            head_sha="a" * 40,
            url="https://github.com/acme/app/pull/101",
            created_at_github=now - timedelta(hours=3),
            updated_at_github=now - timedelta(minutes=15),
        )
        pr2 = PullRequest(
            repo_id=repo.id,
            number=102,
            title="Refactor billing invoice table",
            body="Another body",
            author_login="bob",
            state="OPEN",
            head_sha="b" * 40,
            url="https://github.com/acme/app/pull/102",
            created_at_github=now - timedelta(hours=2),
            updated_at_github=now - timedelta(minutes=5),
        )
        db.add_all([pr1, pr2])
        db.flush()
        run = BotReviewRun(
            repo_id=repo.id,
            pr_number=101,
            source="bisect",
            head_sha="a" * 40,
            confidence_score=4,
            started_at=now - timedelta(minutes=10),
        )
        db.add(run)
        db.commit()

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("refresh_live=false default must not make live GitHub calls")

    monkeypatch.setattr("roe_bisect.pulls_inbox.refresh_open_prs_live_context", _boom)

    settings = Settings(_env_file=None, BISECT_REQUIRE_AUTH=False, GITHUB_ORG="acme")
    client = _make_client(sf, settings)

    # Default refresh_live=false + include_facets=false + include_recent_runs=true
    resp = client.get(
        "/api/pulls/inbox",
        params={"state": "open", "include_facets": "false", "include_recent_runs": "true"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 2
    assert data["repos"] == []
    assert data["authors"] == []
    assert "recent_runs" in data
    assert len(data["recent_runs"]) == 1
    assert data["recent_runs"][0]["pr_number"] == 101

    # SQL search pushdown matches PR title and PR number
    r_title = client.get("/api/pulls/inbox", params={"state": "open", "q": "Stripe"})
    assert r_title.status_code == 200
    assert [item["pr_number"] for item in r_title.json()["items"]] == [101]

    r_num = client.get("/api/pulls/inbox", params={"state": "open", "q": "#102"})
    assert r_num.status_code == 200
    assert [item["pr_number"] for item in r_num.json()["items"]] == [102]


def test_analytics_findings_sql_search_and_csv_formula_sanitization() -> None:
    sf = _make_sf()
    now = datetime.now(UTC)
    with sf() as db:
        repo = Repo(name="payments", full_name="acme/payments")
        db.add(repo)
        db.flush()
        db.add(
            PullRequest(
                repo_id=repo.id,
                number=42,
                title="Add payout endpoint",
                author_login="alice",
                state="OPEN",
                head_sha="c" * 40,
                url="https://github.com/acme/payments/pull/42",
                created_at_github=now - timedelta(hours=2),
                updated_at_github=now - timedelta(hours=1),
            )
        )
        run = BotReviewRun(
            repo_id=repo.id,
            pr_number=42,
            source="bisect",
            head_sha="c" * 40,
            started_at=now - timedelta(hours=1),
        )
        db.add(run)
        db.flush()
        f1 = BotFinding(
            run_id=run.id,
            repo_id=repo.id,
            pr_number=42,
            source="bisect",
            fingerprint="fp-1",
            path="src/payout.py",
            severity="P0",
            is_security=True,
            title="=cmd|' /C calc'!A0 missing auth check",
            body="Detailed body",
            status="open",
            created_at_github=now - timedelta(minutes=30),
        )
        f2 = BotFinding(
            run_id=run.id,
            repo_id=repo.id,
            pr_number=42,
            source="bisect",
            fingerprint="fp-2",
            path="src/format.py",
            severity="P2",
            is_security=False,
            title="+1 minor formatting nit",
            body="Detailed body 2",
            status="addressed",
            created_at_github=now - timedelta(minutes=20),
        )
        db.add_all([f1, f2])
        db.commit()

    settings = Settings(_env_file=None, BISECT_REQUIRE_AUTH=False, GITHUB_ORG="acme")
    client = _make_client(sf, settings)

    # SQL search pushdown by PR number, severity, path, and repo
    for q, expected_count in (("#42", 2), ("P0", 1), ("payout.py", 1), ("payments", 2)):
        r = client.get("/api/analytics/findings", params={"days": 30, "search": q})
        assert r.status_code == 200
        body = r.json()
        assert body["total"] == expected_count, f"search={q!r} returned {body['total']}"

    # CSV export sanitizes formula-injection prefixes and honors active search/status filters
    exp = client.get(
        "/api/analytics/export",
        params={"dataset": "findings", "days": 30, "status": "open", "search": "missing auth"},
    )
    assert exp.status_code == 200
    rows = list(csv.DictReader(io.StringIO(exp.text)))
    assert len(rows) == 1
    assert rows[0]["title"].startswith("'=cmd|")


def test_kb_direct_lookup_batched_counts_and_sql_search(tmp_path: Path) -> None:
    sf = _make_sf()
    now = datetime.now(UTC)
    with sf() as db:
        repo = Repo(name="core", full_name="acme/core", kb_enabled=True, kb_tier="standard")
        db.add(repo)
        db.flush()
        snap = KbSnapshot(
            repo_id=repo.id,
            version_id="v1",
            commit_sha="d" * 40,
            is_current=True,
            manifest_json={"huge": "x" * 2048},
            created_at=now,
        )
        db.add(snap)
        db.flush()
        db.add_all(
            [
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    section="docs",
                    path="docs/architecture.md",
                    title="System Architecture",
                    globs=["src/**"],
                    content="Authentication uses HMAC session cookies and D1 read replicas.",
                    character_count=63,
                ),
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    section="learnings",
                    path="learnings/security.md",
                    title="Security Invariants",
                    globs=["src/auth/**"],
                    content="Always validate org_id before returning rows.",
                    character_count=45,
                ),
            ]
        )
        db.commit()

    settings = Settings(
        _env_file=None,
        BISECT_REQUIRE_AUTH=False,
        GITHUB_ORG="acme",
        BISECT_KB_DIR=tmp_path,
    )
    client = _make_client(sf, settings)

    repos_res = client.get("/api/kb/repos")
    assert repos_res.status_code == 200
    items = repos_res.json()["items"]
    assert len(items) == 1
    assert items[0]["counts"] == {"docs": 1, "learnings": 1}

    tree_res = client.get("/api/kb/core/tree")
    assert tree_res.status_code == 200
    docs = tree_res.json()["items"]
    assert len(docs) == 2
    assert all("content" not in d for d in docs)

    doc_res = client.get("/api/kb/core/doc", params={"path": "docs/architecture.md"})
    assert doc_res.status_code == 200
    assert "HMAC session cookies" in doc_res.json()["content"]

    search_res = client.get("/api/kb/core/search", params={"q": "org_id"})
    assert search_res.status_code == 200
    matches = search_res.json()["results"]
    assert len(matches) == 1
    assert matches[0]["path"] == "learnings/security.md"


def test_evals_scalar_aggregates_and_server_pagination() -> None:
    sf = _make_sf()
    now = datetime.now(UTC)
    with sf() as db:
        for i in range(1, 4):
            case = EvalCase(
                dataset_name="bench-v1",
                bucket="real_bugs",
                repo_full_name="acme/app",
                pr_number=i,
                pr_title=f"PR #{i}",
                base_sha="0" * 40,
                head_sha=str(i) * 40,
                greptile_baseline_json={"findings": []},
            )
            db.add(case)
            db.flush()
            db.add(
                EvalRun(
                    experiment_name="exp-alpha",
                    ablation="A1",
                    case_id=case.id,
                    confidence_score=4,
                    findings_json=[{"title": f"Bug {i}", "severity": "P1"}],
                    summary_markdown="Very long markdown " * 50,
                    judge_result_json={"candidate_vs_baseline": "candidate" if i <= 2 else "tie"},
                    cost_usd=0.05,
                    latency_ms=1200,
                    created_at=now - timedelta(minutes=10 - i),
                )
            )
        db.commit()

    settings = Settings(_env_file=None, BISECT_REQUIRE_AUTH=False, GITHUB_ORG="acme")
    client = _make_client(sf, settings)

    exps = client.get("/api/evals/experiments")
    assert exps.status_code == 200
    exp_items = exps.json()["items"]
    assert len(exp_items) == 1
    assert exp_items[0]["experiment_name"] == "exp-alpha"
    assert exp_items[0]["cases"] == 3
    assert exp_items[0]["judge_wins"] == 2
    assert exp_items[0]["judge_ties"] == 1

    # Server-side pagination + verdict filter on /cases
    p1 = client.get(
        "/api/evals/experiments/exp-alpha/cases",
        params={"verdict": "candidate", "limit": 1, "offset": 0},
    )
    assert p1.status_code == 200
    b1 = p1.json()
    assert b1["total"] == 2
    assert b1["has_more"] is True
    assert len(b1["items"]) == 1

    p2 = client.get(
        "/api/evals/experiments/exp-alpha/cases",
        params={"verdict": "candidate", "limit": 1, "offset": 1},
    )
    assert p2.status_code == 200
    b2 = p2.json()
    assert b2["total"] == 2
    assert b2["has_more"] is False
    assert len(b2["items"]) == 1
    assert b2["items"][0]["eval_run_id"] != b1["items"][0]["eval_run_id"]

    # Server-side pagination on /blind
    bl = client.get(
        "/api/evals/blind/exp-alpha",
        params={"voter_login": "alice", "limit": 2, "offset": 0},
    )
    assert bl.status_code == 200
    bl_data = bl.json()
    assert bl_data["total"] == 3
    assert bl_data["has_more"] is True
    assert len(bl_data["items"]) == 2


def test_mcp_status_pagination_active_counts_and_org_isolation() -> None:
    sf = _make_sf()
    now = datetime.now(UTC)
    with sf() as db:
        org_a = Organization(
            github_login="org-alpha",
            account_type="Organization",
            installation_id=1001,
            installation_status="active",
        )
        org_b = Organization(
            github_login="org-beta",
            account_type="Organization",
            installation_id=1002,
            installation_status="active",
        )
        alice = GitHubUser(github_id=7001, login="alice", name="Alice")
        db.add_all([org_a, org_b, alice])
        db.flush()
        db.add_all(
            [
                OrgMembership(org_id=org_a.id, user_id=alice.id, role="admin", synced_at=now),
                OrgMembership(org_id=org_b.id, user_id=alice.id, role="admin", synced_at=now),
            ]
        )
        repo_a = Repo(org_id=org_a.id, name="alpha-app", full_name="org-alpha/alpha-app")
        repo_b = Repo(org_id=org_b.id, name="beta-app", full_name="org-beta/beta-app")
        db.add_all([repo_a, repo_b])
        db.flush()

        # 4 tokens in org_a: oldest active one is seen (page 2 when limit=2), newest 2 active unseen, 1 revoked
        tok_seen = McpToken(
            org_id=org_a.id,
            user_login="alice",
            label="Seen token",
            token_prefix="bsct_seen1",
            token_hash=hash_secret("bsct_seen_secret_1"),
            expires_at=now + timedelta(days=30),
            last_seen_at=now - timedelta(minutes=2),
            last_transport="stdio",
            last_tool="whoami",
            created_at=now - timedelta(hours=3),
        )
        tok_new1 = McpToken(
            org_id=org_a.id,
            user_login="alice",
            label="New token 1",
            token_prefix="bsct_new01",
            token_hash=hash_secret("bsct_new_secret_1"),
            expires_at=now + timedelta(days=30),
            created_at=now - timedelta(hours=2),
        )
        tok_new2 = McpToken(
            org_id=org_a.id,
            user_login="alice",
            label="New token 2",
            token_prefix="bsct_new02",
            token_hash=hash_secret("bsct_new_secret_2"),
            expires_at=now + timedelta(days=30),
            created_at=now - timedelta(hours=1),
        )
        tok_revoked = McpToken(
            org_id=org_a.id,
            user_login="alice",
            label="Revoked token",
            token_prefix="bsct_rev01",
            token_hash=hash_secret("bsct_rev_secret_1"),
            expires_at=now + timedelta(days=30),
            revoked_at=now - timedelta(minutes=30),
            created_at=now - timedelta(hours=4),
        )
        tok_org_b = McpToken(
            org_id=org_b.id,
            user_login="alice",
            label="Org B token",
            token_prefix="bsct_orgb1",
            token_hash=hash_secret("bsct_orgb_secret_1"),
            expires_at=now + timedelta(days=30),
            created_at=now,
        )
        db.add_all([tok_seen, tok_new1, tok_new2, tok_revoked, tok_org_b])

        for idx in range(3):
            db.add(
                LocalPrereview(
                    repo_id=repo_a.id,
                    reviewer_login="alice",
                    head_sha=f"{idx}" * 40,
                    lenses_completed=["A", "B", "C", "D"],
                    verifier_completed=True,
                    local_confidence_score=5,
                    created_at=now - timedelta(minutes=idx),
                )
            )
        db.add(
            LocalPrereview(
                repo_id=repo_b.id,
                reviewer_login="alice",
                head_sha="f" * 40,
                lenses_completed=["A", "B", "C", "D"],
                verifier_completed=True,
                local_confidence_score=5,
                created_at=now,
            )
        )
        db.commit()
        org_a_id = org_a.id
        tok_org_b_id = tok_org_b.id

    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.test",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
    )
    client = _make_client(sf, settings)
    hdrs = _cookie_headers("alice", org="org-alpha", active_org_id=org_a_id)

    # Page 1 of tokens (limit=2): tok_seen is on page 2, yet connected MUST still be True & active_token_count == 3
    res = client.get(
        "/api/mcp/status",
        params={
            "tokens_limit": 2,
            "tokens_offset": 0,
            "prereviews_limit": 2,
            "prereviews_offset": 1,
        },
        headers=hdrs,
    )
    assert res.status_code == 200
    data = res.json()
    assert data["org"] == "org-alpha"
    assert data["tokens_total"] == 4
    assert data["active_token_count"] == 3
    assert len(data["tokens"]) == 2
    assert data["connected"] is True
    assert data["last_tool"] == "whoami"
    assert data["prereview_count"] == 3
    assert len(data["recent_prereviews"]) == 2

    # Cross-org token revocation MUST be rejected with 404
    revoke_other = client.delete(f"/api/mcp/tokens/{tok_org_b_id}", headers=hdrs)
    assert revoke_other.status_code == 404


def test_settings_repos_lightweight_and_audits_pagination() -> None:
    sf = _make_sf()
    now = datetime.now(UTC)
    with sf() as db:
        r1 = Repo(name="alpha-svc", full_name="acme/alpha-svc", reviews_enabled=True)
        r2 = Repo(name="beta-svc", full_name="acme/beta-svc", reviews_enabled=True)
        r3 = Repo(name="gamma-web", full_name="acme/gamma-web", reviews_enabled=False)
        db.add_all([r1, r2, r3])
        db.flush()
        for i in range(3):
            db.add(
                RepoAuditRun(
                    repo_id=r1.id,
                    audit_kind="security",
                    status="succeeded",
                    created_at=now - timedelta(minutes=i),
                )
            )
            db.add(
                AuditAutofixJob(
                    repo_id=r1.id,
                    audit_kind="security",
                    status="completed",
                    title=f"Fix issue {i}",
                    summary_markdown="Very big markdown " * 100,
                    created_at=now - timedelta(minutes=i),
                )
            )
        db.commit()

    settings = Settings(_env_file=None, BISECT_REQUIRE_AUTH=False, GITHUB_ORG="acme")
    client = _make_client(sf, settings)

    # Lightweight /api/settings/repos with search + pagination
    repos_res = client.get(
        "/api/settings/repos",
        params={"include_kb_costs": "false", "search": "svc", "limit": 1, "offset": 1},
    )
    assert repos_res.status_code == 200
    rdata = repos_res.json()
    assert rdata["total"] == 2
    assert rdata["has_more"] is False
    assert rdata["kb_spend_summary"] is None
    assert len(rdata["items"]) == 1
    assert rdata["items"][0]["full_name"] == "acme/beta-svc"

    # Server-side pagination on /api/audits/security/runs and /autofix
    runs_res = client.get("/api/audits/security/runs", params={"limit": 2, "offset": 0})
    assert runs_res.status_code == 200
    assert runs_res.json()["total"] == 3
    assert runs_res.json()["has_more"] is True
    assert len(runs_res.json()["items"]) == 2

    af_res = client.get("/api/audits/security/autofix", params={"limit": 1, "offset": 2})
    assert af_res.status_code == 200
    af_body = af_res.json()
    assert af_body["total"] == 3
    assert af_body["has_more"] is False
    assert len(af_body["items"]) == 1
    assert af_body["items"][0]["summary_markdown"] is None


def test_migration_0028_perf_indexes_upgrade_and_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlalchemy as sa
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from sqlalchemy import inspect as sa_inspect

    from alembic import command
    from roe_bisect.config import get_settings

    api_dir = Path(__file__).resolve().parents[1]
    db_file = tmp_path / "mig_0028.sqlite"
    sqlite_url = f"sqlite+pysqlite:///{db_file}"
    monkeypatch.setenv("DATABASE_URL", sqlite_url)
    get_settings.cache_clear()

    cfg = Config(str(api_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(api_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", sqlite_url)

    try:
        scripts = ScriptDirectory.from_config(cfg)
        heads = scripts.get_heads()
        assert len(heads) == 1

        eng = create_engine(sqlite_url)
        Base.metadata.create_all(eng)
        eng.dispose()

        # Start from 0029, downgrade to 0027 so both 0028 and 0029 artifacts are removed,
        # seed a legacy row with trace_json only, then verify upgrade -> backfill -> idempotency.
        command.stamp(cfg, "0029_run_meta_columns_and_indexes")
        command.downgrade(cfg, "0027_installation_permissions")
        eng2 = create_engine(sqlite_url)
        insp2 = sa_inspect(eng2)
        pr_indexes_after_down = {ix["name"] for ix in insp2.get_indexes("pull_requests")}
        run_cols_after_down = {c["name"] for c in insp2.get_columns("bot_review_runs")}
        assert "ix_pr_repo_state_updated" not in pr_indexes_after_down
        assert "ix_pr_repo_author" not in pr_indexes_after_down
        assert "billing_mode" not in run_cols_after_down
        with Session(eng2) as seed_sess:
            seed_sess.add(Repo(id=1, full_name="acme/app", name="app"))
            seed_sess.commit()
        with eng2.begin() as conn:
            conn.execute(
                sa.text(
                    "INSERT INTO bot_review_runs "
                    "(id, source, external_id, repo_id, pr_number, pr_author_login, round_number, "
                    "shadow_mode, status, backend, model, thinking_level, turns_used, prompt_tokens, "
                    "cached_tokens, output_tokens, thinking_tokens, cost_usd, latency_ms, "
                    "budget_exhausted, verifier_completed, injection_detected, "
                    "trace_json, started_at) "
                    "VALUES (1, 'bisect', 'mig-run-1', 1, 42, 'alice', 1, 0, 'completed', 'agy', "
                    "'m', 'high', 3, 100, 0, 10, 0, 0.5, 1000, 0, 1, 0, :tj, CURRENT_TIMESTAMP)"
                ),
                {
                    "tj": '{"billing_mode":"agy_org","cli_weekly_usage_pct":1.25,'
                    '"cli_5h_usage_pct":3.5,"cli_usage_method":"measured_isolated",'
                    '"fallback_from_backend":"agy","fallback_reason":"quota",'
                    '"effort_reason":"large diff","local_prereview_id":77,'
                    '"local_prereview_by":"alice"}'
                },
            )
        eng2.dispose()

        command.upgrade(cfg, "head")
        eng3 = create_engine(sqlite_url)
        insp3 = sa_inspect(eng3)
        pr_indexes_after_up = {ix["name"] for ix in insp3.get_indexes("pull_requests")}
        run_indexes_after_up = {ix["name"] for ix in insp3.get_indexes("bot_review_runs")}
        finding_indexes_after_up = {ix["name"] for ix in insp3.get_indexes("bot_findings")}
        assert "ix_pr_repo_state_updated" in pr_indexes_after_up
        assert "ix_pr_repo_author" in pr_indexes_after_up
        assert "ix_bot_runs_repo_source_started" in run_indexes_after_up
        assert "ix_bot_runs_repo_pr_author" in run_indexes_after_up
        assert "ix_bot_findings_repo_source_created" in finding_indexes_after_up
        with eng3.connect() as conn:
            backfilled = conn.execute(
                sa.text(
                    "SELECT billing_mode, cli_weekly_usage_pct, cli_5h_usage_pct, "
                    "cli_usage_method, fallback_from_backend, fallback_reason, "
                    "effort_reason, local_prereview_id, local_prereview_by "
                    "FROM bot_review_runs WHERE id = 1"
                )
            ).one()
            assert backfilled == (
                "agy_org",
                1.25,
                3.5,
                "measured_isolated",
                "agy",
                "quota",
                "large diff",
                77,
                "alice",
            )
        eng3.dispose()
    finally:
        get_settings.cache_clear()


def test_prereview_hardening_regressions(tmp_path: Path) -> None:
    from roe_bisect.org_service import upsert_org_from_installation
    from roe_bisect.server.app import _AnalyticsCache, _sanitize_csv_cell
    from roe_bisect.server.auth import is_multi_org_strict

    # 1. CSV formula sanitization neutralizes leading newline and leading spaces
    assert _sanitize_csv_cell("\n=cmd|' /C calc'!A0").startswith("'")
    assert _sanitize_csv_cell(" =HYPERLINK(\"https://evil.example\")").startswith("'")
    assert _sanitize_csv_cell("-nan").startswith("'")
    assert _sanitize_csv_cell("-42.5") == "-42.5"

    # 2. Per-org _AnalyticsCache.invalidate(org_id=A) preserves org B's epoch & entry
    cache = _AnalyticsCache()
    ep_a = cache.epoch_for(1)
    ep_b = cache.epoch_for(2)
    key_a = ("overview", ep_a, 1)
    key_b = ("overview", ep_b, 2)
    cache.set(key_a, {"org": 1}, expected_epoch=ep_a, org_id=1)
    cache.set(key_b, {"org": 2}, expected_epoch=ep_b, org_id=2)
    cache.invalidate(org_id=1)
    assert cache.epoch_for(1) != ep_a
    assert cache.epoch_for(2) == ep_b
    assert cache.get(key_a) is None
    assert cache.get(key_b) == {"org": 2}

    # 3. Multi-org EvalRun isolation + /api/setup/status tenant scoping + org insert strict flip
    sf = _make_sf()
    now = datetime.now(UTC)
    self_hosted_settings = Settings(_env_file=None, BISECT_REQUIRE_AUTH=False, GITHUB_ORG="org-a")
    with sf() as db:
        org_a = upsert_org_from_installation(
            db,
            github_account_id=101,
            github_login="org-a",
            installation_id=501,
            settings=self_hosted_settings,
        )
        assert is_multi_org_strict(db, self_hosted_settings) is False
        org_b = upsert_org_from_installation(
            db,
            github_account_id=102,
            github_login="org-b",
            installation_id=502,
            settings=self_hosted_settings,
        )
        # Session cache MUST be invalidated on insert so 2nd org flips strict mode immediately.
        assert is_multi_org_strict(db, self_hosted_settings) is True
        org_a.setup_complete = True
        org_b.setup_complete = True
        u_a = GitHubUser(github_id=8001, login="admin-a", name="Admin A")
        u_b = GitHubUser(github_id=8002, login="admin-b", name="Admin B")
        db.add_all([u_a, u_b])
        db.flush()
        db.add_all(
            [
                OrgMembership(org_id=org_a.id, user_id=u_a.id, role="admin", synced_at=now),
                OrgMembership(org_id=org_b.id, user_id=u_b.id, role="admin", synced_at=now),
            ]
        )
        repo_a1 = Repo(org_id=org_a.id, name="a1", full_name="org-a/a1")
        repo_a2 = Repo(org_id=org_a.id, name="a2", full_name="org-a/a2")
        repo_b1 = Repo(org_id=org_b.id, name="b1", full_name="org-b/b1")
        db.add_all([repo_a1, repo_a2, repo_b1])
        db.flush()
        eval_case_b = EvalCase(
            dataset_name="d1",
            bucket="bugs",
            repo_full_name="org-b/b1",
            pr_number=1,
            pr_title="Org B PR",
            base_sha="0" * 40,
            head_sha="1" * 40,
            greptile_baseline_json={},
        )
        db.add(eval_case_b)
        db.flush()
        db.add(
            EvalRun(
                experiment_name="exp-b",
                ablation="A1",
                case_id=eval_case_b.id,
                cost_usd=15.0,
                judge_cost_usd=0.0,
                created_at=now - timedelta(hours=1),
            )
        )
        snap = KbSnapshot(
            repo_id=repo_a1.id,
            version_id="v1",
            commit_sha="a" * 40,
            is_current=True,
            manifest_json={},
            created_at=now,
        )
        db.add(snap)
        db.flush()
        db.add(
            KbDoc(
                snapshot_id=snap.id,
                repo_id=repo_a1.id,
                section="docs",
                path="docs/overview.md",
                title="Overview",
                globs=[],
                content="Hello world",
                character_count=11,
            )
        )
        db.commit()
        org_a_id, org_b_id = org_a.id, org_b.id

    saas_settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.saas",
        GITHUB_OAUTH_CLIENT_SECRET="secret",
        BISECT_KB_DIR=tmp_path,
    )
    client = _make_client(sf, saas_settings)
    hdr_a = _cookie_headers("admin-a", org="org-a", active_org_id=org_a_id)
    hdr_b = _cookie_headers("admin-b", org="org-b", active_org_id=org_b_id)

    # Org A usage analytics MUST NOT include Org B's $15 EvalRun spend!
    usage_a = client.get("/api/analytics/usage", headers=hdr_a)
    assert usage_a.status_code == 200
    assert usage_a.json()["totals"]["eval_cost_usd"] == 0.0

    # Org B admin calling /api/setup/status MUST see Org B's 1 repo, NOT Org A's 2 repos!
    setup_b = client.get("/api/setup/status", headers=hdr_b)
    assert setup_b.status_code == 200
    assert setup_b.json()["repos_count"] == 1

    # Overflowing numeric search queries MUST NOT raise 500
    r_inbox = client.get(
        "/api/pulls/inbox", params={"q": "99999999999999999999"}, headers=hdr_a
    )
    assert r_inbox.status_code == 200
    r_find = client.get(
        "/api/analytics/findings", params={"search": "#99999999999999999999"}, headers=hdr_a
    )
    assert r_find.status_code == 200

    # Whitespace-only KB search returns empty list
    r_kb = client.get("/api/kb/a1/search", params={"q": "   "}, headers=hdr_a)
    assert r_kb.status_code == 200
    assert r_kb.json()["results"] == []

    # Non-ASCII digit in X-Bisect-Org header MUST NOT raise ValueError
    from roe_bisect.server.auth import _lookup_org_by_header, resolve_effective_org_user_with_meta

    with sf() as db:
        assert _lookup_org_by_header(db, "\u00b2") is None
        eff_u, meta = resolve_effective_org_user_with_meta(
            saas_settings,
            {"login": "admin-a", "org": "org-a", "active_org_id": org_a_id, "role": "admin"},
            use_cache=True,
            db=db,
            header_org="\u00b2",
        )
        assert eff_u is not None
        assert meta is None


def test_d1_100_param_cap_enforced_across_heavy_endpoints() -> None:
    """Verify every SQL statement binds <= 95 params even with 110 repos & 100 open PRs."""
    from sqlalchemy import event

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    now = datetime.now(UTC)
    with sf() as db:
        repos: list[Repo] = []
        for idx in range(110):
            r = Repo(name=f"svc-{idx:03d}", full_name=f"acme/svc-{idx:03d}", kb_enabled=True)
            db.add(r)
            repos.append(r)
        db.flush()
        for idx, r in enumerate(repos):
            db.add(
                KbSnapshot(
                    repo_id=r.id,
                    version_id="v1",
                    commit_sha="a" * 40,
                    is_current=True,
                    cost_usd=0.25,
                    manifest_json={},
                    created_at=now - timedelta(days=2),
                )
            )
            db.add(
                KbSnapshot(
                    repo_id=r.id,
                    version_id="v2",
                    commit_sha="b" * 40,
                    is_current=False,
                    cost_usd=0.05,
                    manifest_json={},
                    created_at=now - timedelta(hours=1),
                )
            )
            if idx < 100:
                db.add(
                    PullRequest(
                        repo_id=r.id,
                        number=idx + 1,
                        title=f"PR {idx}",
                        author_login="alice",
                        state="OPEN",
                        head_sha="c" * 40,
                        url=f"https://github.com/acme/svc-{idx:03d}/pull/{idx + 1}",
                        created_at_github=now - timedelta(hours=2),
                        updated_at_github=now - timedelta(minutes=idx),
                    )
                )
        db.commit()

    max_params_seen = 0
    offending_sql: list[tuple[int, str]] = []

    @event.listens_for(engine, "before_cursor_execute")
    def _track_params(_conn: Any, _cursor: Any, stmt: str, params: Any, _ctx: Any, executemany: bool) -> None:
        nonlocal max_params_seen
        if executemany:
            return
        n = len(params) if isinstance(params, (list, tuple, dict)) else 0
        if n > max_params_seen:
            max_params_seen = n
        if n > 95:
            offending_sql.append((n, stmt[:200]))

    settings = Settings(_env_file=None, BISECT_REQUIRE_AUTH=False, GITHUB_ORG="acme")
    client = _make_client(sf, settings)

    r_repos = client.get("/api/settings/repos")
    assert r_repos.status_code == 200
    assert len(r_repos.json()["items"]) == 110

    r_inbox = client.get("/api/pulls/inbox", params={"state": "open", "page_size": 100})
    assert r_inbox.status_code == 200
    assert len(r_inbox.json()["items"]) == 100

    r_sec = client.get("/api/audits/security/overview")
    assert r_sec.status_code == 200
    assert len(r_sec.json()["repositories"]) == 110

    r_rules = client.get("/api/rules")
    assert r_rules.status_code == 200

    for ep in (
        "/api/kb/repos",
        "/api/analytics/filters",
        "/api/analytics/overview",
        "/api/analytics/findings",
        "/api/analytics/findings?search=acme",
        "/api/analytics/users",
        "/api/analytics/usage",
    ):
        resp = client.get(ep)
        assert resp.status_code == 200, f"{ep} failed: {resp.status_code}"

    # Also verify the 46-80 repo boundary with a search query matching every repo prefix.
    engine_60 = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine_60)
    sf_60 = sessionmaker(bind=engine_60, autoflush=False, autocommit=False, expire_on_commit=False)
    with sf_60() as db:
        for idx in range(60):
            db.add(Repo(name=f"svc-{idx:03d}", full_name=f"acme/svc-{idx:03d}", kb_enabled=True))
        db.commit()

    @event.listens_for(engine_60, "before_cursor_execute")
    def _track_params_60(_conn: Any, _cursor: Any, stmt: str, params: Any, _ctx: Any, executemany: bool) -> None:
        nonlocal max_params_seen
        if executemany:
            return
        n = len(params) if isinstance(params, (list, tuple, dict)) else 0
        if n > max_params_seen:
            max_params_seen = n
        if n > 95:
            offending_sql.append((n, stmt[:200]))

    client_60 = _make_client(sf_60, settings)
    resp_60 = client_60.get("/api/analytics/findings", params={"search": "acme"})
    assert resp_60.status_code == 200

    assert offending_sql == [], f"Exceeded D1 95-param safety limit: {offending_sql}"
    assert max_params_seen <= 95
