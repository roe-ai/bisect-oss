"""Tests for Security and CI/CD Test Hygiene audits, lifecycle, API routes, MCP tools, and Slack digests."""
from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.audits.ci_test_scanner import run_deterministic_ci_test_scan
from roe_bisect.audits.github_signals import fetch_actions_ci_metrics
from roe_bisect.audits.runner import (
    enqueue_audit_run,
    format_security_oncall_alert,
    format_weekly_oncall_digest,
    reconcile_audit_findings,
    run_repo_audit,
)
from roe_bisect.audits.schemas import AuditCandidate, make_audit_fingerprint
from roe_bisect.audits.security_scanner import (
    check_major_outdated_dependencies,
    parse_repository_dependencies,
    run_deterministic_security_scan,
)
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.mcp_server import call_server_mcp_tool, render_prompt
from roe_bisect.models import Base, Repo, RepoAuditFinding, RepoAuditRun
from roe_bisect.server.analytics import AnalyticsFilters, get_usage_analytics
from roe_bisect.server.app import create_app
from roe_bisect.server.webhooks import handle_github_webhook


def _make_session() -> tuple[sessionmaker[Session], Session]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    return factory, factory()


def _init_git_repo(tmp_path: Path) -> Path:
    repo_dir = tmp_path / "sample-repo"
    repo_dir.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo_dir, check=True, capture_output=True)
    return repo_dir


def _git_commit_all(repo_dir: Path, message: str = "initial commit") -> str:
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", message], cwd=repo_dir, check=True, capture_output=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_dir, check=True, capture_output=True, text=True
    ).stdout.strip()


class _FakeGitHubClient:
    def __init__(
        self,
        *,
        dependabot_alerts: list[dict[str, Any]] | None = None,
        secret_alerts: list[dict[str, Any]] | None = None,
        code_alerts: list[dict[str, Any]] | None = None,
        actions_runs: list[dict[str, Any]] | None = None,
        actions_jobs: dict[int, list[dict[str, Any]]] | None = None,
        forbidden_paths: set[str] | None = None,
    ) -> None:
        self.token = "ghs_fake"
        self.dependabot_alerts = dependabot_alerts or []
        self.secret_alerts = secret_alerts or []
        self.code_alerts = code_alerts or []
        self.actions_runs = actions_runs or []
        self.actions_jobs = actions_jobs or {}
        self.forbidden_paths = forbidden_paths or set()

    def _maybe_403(self, path: str) -> None:
        for prefix in self.forbidden_paths:
            if prefix in path:
                req = httpx.Request("GET", f"https://api.github.com/{path}")
                resp = httpx.Response(403, request=req)
                raise httpx.HTTPStatusError("Forbidden", request=req, response=resp)

    def rest_paginate(self, path: str, params: dict[str, Any] | None = None, max_pages: int = 100) -> list[dict[str, Any]]:
        self._maybe_403(path)
        if "dependabot/alerts" in path:
            return self.dependabot_alerts
        if "secret-scanning/alerts" in path:
            return self.secret_alerts
        if "code-scanning/alerts" in path:
            return self.code_alerts
        return []

    def rest_get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        self._maybe_403(path)
        if path.endswith("/actions/runs"):
            return {"workflow_runs": self.actions_runs}
        if "/actions/runs/" in path and path.endswith("/jobs"):
            run_id = int(path.split("/actions/runs/")[1].split("/")[0])
            return {"jobs": self.actions_jobs.get(run_id, [])}
        return {}


def test_security_scanner_parses_manifests_merges_dependabot_osv_and_major_only(tmp_path: Path) -> None:
    repo_dir = _init_git_repo(tmp_path)
    (repo_dir / "api").mkdir()
    (repo_dir / "api" / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi>=0.110.0", "httpx>=0.27.0", "pydantic>=1.10.0"]\n',
        encoding="utf-8",
    )
    (repo_dir / "api" / "uv.lock").write_text(
        '\n'.join(
            [
                '[[package]]',
                'name = "fastapi"',
                'version = "0.110.0"',
                '[[package]]',
                'name = "httpx"',
                'version = "0.27.0"',
                '[[package]]',
                'name = "pydantic"',
                'version = "1.10.15"',
                '[[package]]',
                'name = "urllib3"',
                'version = "2.0.1"',
            ]
        ),
        encoding="utf-8",
    )
    (repo_dir / "Dockerfile").write_text("FROM python:3.9-slim\nWORKDIR /app\n", encoding="utf-8")
    (repo_dir / ".github" / "workflows").mkdir(parents=True)
    (repo_dir / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\non: [pull_request]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: random-org/custom-action@main\n"
        "      - run: echo ${{ github.event.pull_request.title }}\n",
        encoding="utf-8",
    )
    (repo_dir / ".env").write_text("SECRET_KEY=supersecret\n", encoding="utf-8")
    _git_commit_all(repo_dir)

    deps = parse_repository_dependencies(
        repo_dir,
        ["api/pyproject.toml", "api/uv.lock", "Dockerfile", ".github/workflows/ci.yml", ".env"],
    )
    by_name = {d.name: d for d in deps}
    assert by_name["pydantic"].is_direct is True
    assert by_name["urllib3"].is_direct is False

    # Mock OSV.dev + PyPI HTTP responses via httpx.MockTransport
    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://api.osv.dev/v1/querybatch":
            body = json.loads(request.content.decode("utf-8"))
            results = []
            for q in body["queries"]:
                if q["package"]["name"] == "urllib3":
                    results.append({"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}]})
                else:
                    results.append({})
            return httpx.Response(200, json={"results": results})
        if url.endswith("/v1/vulns/GHSA-aaaa-bbbb-cccc"):
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-aaaa-bbbb-cccc",
                    "aliases": ["CVE-2026-9999"],
                    "summary": "Redirect leak in urllib3",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "package": {"name": "urllib3", "ecosystem": "PyPI"},
                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.2.3"}]}],
                        }
                    ],
                },
            )
        if "/pypi/pydantic/json" in url:
            return httpx.Response(200, json={"info": {"version": "2.10.6", "yanked": False}})
        if "/pypi/fastapi/json" in url:
            # Same major version (0.x -> 0.x): must NOT be flagged as major outdated!
            return httpx.Response(200, json={"info": {"version": "0.115.0", "yanked": False}})
        if "/pypi/httpx/json" in url:
            # Same major version (0.x -> 0.x): must NOT be flagged!
            return httpx.Response(200, json={"info": {"version": "0.28.1", "yanked": False}})
        return httpx.Response(404)

    mock_http = httpx.Client(transport=httpx.MockTransport(_handler))

    # Dependabot also reports the same GHSA for urllib3 — must deduplicate & enrich!
    fake_gh = _FakeGitHubClient(
        dependabot_alerts=[
            {
                "number": 12,
                "html_url": "https://github.com/roe-ai/demo/security/dependabot/12",
                "dependency": {
                    "package": {"ecosystem": "pip", "name": "urllib3"},
                    "manifest_path": "api/uv.lock",
                    "scope": "runtime",
                },
                "security_advisory": {
                    "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                    "cve_id": "CVE-2026-9999",
                    "summary": "Redirect leak in urllib3",
                    "severity": "high",
                    "cvss": {"score": 7.5},
                },
                "security_vulnerability": {
                    "first_patched_version": {"identifier": "2.2.3"},
                    "vulnerable_version_range": "< 2.2.3",
                },
            }
        ],
        forbidden_paths={"secret-scanning", "code-scanning"},
    )

    try:
        outdated, registry_complete = check_major_outdated_dependencies(deps, http_client=mock_http)
        assert registry_complete is True
        assert [c.package_name for c in outdated] == ["pydantic"]
        assert outdated[0].current_version == "1.10.15"
        assert outdated[0].target_version == "2.10.6"

        bundle = run_deterministic_security_scan(
            repo_dir,
            owner="roe-ai",
            repo_name="demo",
            gh=fake_gh,  # type: ignore[arg-type]
            enable_semgrep=False,
            query_external_apis=True,
            http_client=mock_http,
        )
    finally:
        mock_http.close()

    vulns = [c for c in bundle.candidates if c.category == "dep_vuln"]
    assert len(vulns) == 1  # Dependabot + OSV deduplicated into one finding!
    assert vulns[0].current_version == "2.0.1"  # Enriched with exact lockfile version
    assert vulns[0].target_version == "2.2.3"
    assert vulns[0].source == "dependabot"

    categories = {c.category for c in bundle.candidates}
    assert "dep_outdated" in categories  # pydantic major lag + EOL python:3.9 Dockerfile
    assert "ci_security" in categories  # unpinned @main + script injection
    assert "secret" in categories  # tracked .env
    assert bundle.metrics["dependabot_api_status"] == "ok"
    assert bundle.metrics["secret_scanning_status"] == "unavailable_403"


def test_ci_test_scanner_detects_dead_prod_code_mock_theater_skips_and_ci_flakiness(tmp_path: Path) -> None:
    repo_dir = _init_git_repo(tmp_path)
    (repo_dir / "api" / "src" / "demo").mkdir(parents=True)
    (repo_dir / "api" / "tests").mkdir(parents=True)
    (repo_dir / "web" / "src").mkdir(parents=True)
    (repo_dir / "infra").mkdir(parents=True)
    (repo_dir / ".github" / "workflows").mkdir(parents=True)

    # Live prod module imported by app.py
    (repo_dir / "api" / "src" / "demo" / "live_service.py").write_text(
        "def compute(x: int) -> int:\n    return x + 1\n", encoding="utf-8"
    )
    (repo_dir / "api" / "src" / "demo" / "app.py").write_text(
        "from demo.live_service import compute\n\ndef handle(x: int) -> int:\n    return compute(x)\n",
        encoding="utf-8",
    )
    # Dead legacy prod module imported ONLY by tests!
    (repo_dir / "api" / "src" / "demo" / "legacy_v1.py").write_text(
        "def _old_helper(v: str) -> str:\n    return v.upper()\n", encoding="utf-8"
    )
    (repo_dir / "web" / "src" / "index.ts").write_text("export const ok = true;\n", encoding="utf-8")
    (repo_dir / "infra" / "main.tf").write_text("# terraform\n", encoding="utf-8")

    # Bloated legacy + mock-theater + skipped + sleep test file
    (repo_dir / "api" / "tests" / "test_legacy_bloat.py").write_text(
        "import time\n"
        "from unittest.mock import MagicMock, patch\n"
        "import pytest\n"
        "from demo.legacy_v1 import _old_helper\n\n"
        "@pytest.mark.skip(reason='old')\n"
        "def test_skip_1():\n    assert _old_helper('a') == 'A'\n\n"
        "@pytest.mark.skip(reason='old')\n"
        "def test_skip_2():\n    assert _old_helper('b') == 'B'\n\n"
        "@pytest.mark.skip(reason='old')\n"
        "def test_skip_3():\n    assert _old_helper('c') == 'C'\n\n"
        "def test_mock_theater():\n"
        "    m1, m2, m3, m4, m5, m6 = MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock(), MagicMock()\n"
        "    time.sleep(0.1)\n"
        "    time.sleep(0.1)\n"
        "    m1(); m2(); m3()\n"
        "    m1.assert_called_once()\n"
        "    m2.assert_called_once()\n",
        encoding="utf-8",
    )
    # Workflow with double push+pull_request, no concurrency, no paths, no cache
    (repo_dir / ".github" / "workflows" / "test.yml").write_text(
        "name: Tests\n"
        "on: [push, pull_request]\n"
        "jobs:\n"
        "  pytest:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/setup-python@v5\n"
        "      - run: pytest\n",
        encoding="utf-8",
    )
    _git_commit_all(repo_dir, "add tests and workflows")

    now = datetime.now(UTC)
    t0 = (now - timedelta(minutes=25)).isoformat().replace("+00:00", "Z")
    t1 = (now - timedelta(minutes=12)).isoformat().replace("+00:00", "Z")
    t2 = (now - timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    t3 = (now - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
    fake_gh = _FakeGitHubClient(
        actions_runs=[
            {
                "id": 101,
                "name": "Tests",
                "path": ".github/workflows/test.yml",
                "status": "completed",
                "conclusion": "failure",
                "head_sha": "abc1234",
                "run_started_at": t0,
                "created_at": t0,
                "updated_at": t1,
            },
            {
                "id": 102,
                "name": "Tests",
                "path": ".github/workflows/test.yml",
                "status": "completed",
                "conclusion": "success",
                "head_sha": "abc1234",
                "run_started_at": t2,
                "created_at": t2,
                "updated_at": t3,
            },
        ],
        actions_jobs={
            101: [{"name": "pytest", "conclusion": "failure", "started_at": t0, "completed_at": t1}],
            102: [{"name": "pytest", "conclusion": "success", "started_at": t2, "completed_at": t3}],
        },
    )

    ci_metrics = fetch_actions_ci_metrics(fake_gh, "roe-ai", "demo")  # type: ignore[arg-type]
    assert ci_metrics["status"] == "ok"
    assert ci_metrics["flaky_jobs_count"] == 1
    assert ci_metrics["flaky_jobs"][0]["job"] == "pytest"

    bundle = run_deterministic_ci_test_scan(
        repo_dir,
        owner="roe-ai",
        repo_name="demo",
        gh=fake_gh,  # type: ignore[arg-type]
    )
    assert bundle.metrics["dead_prod_symbols"] == 1
    assert "api/src/demo/legacy_v1.py" in bundle.metrics["dead_prod_files_sample"]
    assert "api/src/demo/live_service.py" not in bundle.metrics["dead_prod_files_sample"]
    assert len(bundle.hotspots) >= 1
    assert bundle.hotspots[0].path == "api/tests/test_legacy_bloat.py"
    assert "api/src/demo/legacy_v1.py" in bundle.hotspots[0].dead_only_prod_files

    cats = {c.category for c in bundle.candidates}
    assert "skipped_test" in cats
    assert "slow_test" in cats
    assert "ci_workflow" in cats
    assert "flaky_ci" in cats


def test_reconciliation_lifecycle_webhook_autoclose_and_slack_digest() -> None:
    _, db = _make_session()
    repo = Repo(
        full_name="roe-ai/roe-main",
        name="roe-main",
        default_branch="main",
        security_audit_cadence="daily",
        test_audit_cadence="weekly",
    )
    db.add(repo)
    db.commit()

    run1 = RepoAuditRun(repo_id=repo.id, audit_kind="security", status="running")
    db.add(run1)
    db.flush()

    fp_a = make_audit_fingerprint("dep_vuln", "PyPI", "urllib3", "CVE-2026-1")
    fp_b = make_audit_fingerprint("dep_outdated", "PyPI", "pydantic", "api/uv.lock")
    cand_a = AuditCandidate(
        audit_kind="security",
        fingerprint=fp_a,
        category="dep_vuln",
        action_type="upgrade",
        severity="P0",
        risk_level="high",
        reachability="reachable",
        source="dependabot",
        title="urllib3 critical CVE",
        summary="Upgrade urllib3",
        package_name="urllib3",
        ecosystem="PyPI",
        current_version="2.0.0",
        target_version="2.2.3",
    )
    cand_b = AuditCandidate(
        audit_kind="security",
        fingerprint=fp_b,
        category="dep_outdated",
        action_type="upgrade",
        severity="P2",
        risk_level="medium",
        reachability="needs_review",
        source="registry",
        title="Major version behind: pydantic",
        summary="Upgrade pydantic",
        package_name="pydantic",
        ecosystem="PyPI",
        current_version="1.10.0",
        target_version="2.10.0",
    )
    rec1 = reconcile_audit_findings(
        db, repo=repo, audit_kind="security", run=run1, candidates=[cand_a, cand_b], commit_sha="1111111"
    )
    assert rec1["new_count"] == 2
    assert len(rec1["new_p0_p1"]) == 1

    # Dismiss finding B, link finding A to PR #42, and mark run1 completed
    run1.status = "completed"
    row_a = db.query(RepoAuditFinding).filter_by(fingerprint=fp_a).one()
    row_b = db.query(RepoAuditFinding).filter_by(fingerprint=fp_b).one()
    row_b.status = "dismissed"
    row_a.status = "in_pr"
    row_a.linked_pr_number = 42
    db.commit()

    # Subsequent scan still seeing both MUST preserve dismissed and in_pr states
    run2 = RepoAuditRun(repo_id=repo.id, audit_kind="security", status="running")
    db.add(run2)
    db.flush()
    reconcile_audit_findings(
        db, repo=repo, audit_kind="security", run=run2, candidates=[cand_a, cand_b], commit_sha="2222222"
    )
    db.refresh(row_a)
    db.refresh(row_b)
    assert row_a.status == "in_pr"
    assert row_b.status == "dismissed"

    # Webhook PR #42 merged into main auto-resolves linked finding A!
    settings = Settings(BISECT_PUBLIC_URL="https://bisect.example.com")
    wh_res = handle_github_webhook(
        db,
        settings,
        event="pull_request",
        payload={
            "action": "closed",
            "repository": {
                "full_name": "roe-ai/roe-main",
                "name": "roe-main",
                "owner": {"login": "roe-ai"},
                "default_branch": "main",
            },
            "pull_request": {
                "number": 42,
                "title": "fix(sec): bump urllib3",
                "state": "closed",
                "merged": True,
                "merged_at": datetime.now(UTC).isoformat(),
                "merge_commit_sha": "3333333",
                "user": {"login": "alice", "type": "User"},
                "base": {"ref": "main", "sha": "2222222"},
                "head": {"ref": "fix/sec", "sha": "4444444"},
            },
        },
    )
    db.commit()
    db.refresh(row_a)
    assert wh_res["audit_findings_resolved"] == 1
    assert row_a.status == "resolved"

    # Slack alert formatting includes P0 counts and MCP prompt hint
    alert_text = format_security_oncall_alert(settings, [(repo.full_name, row_a)])
    assert "Bisect Security Alert" in alert_text
    assert "bisect_fix_security" in alert_text
    assert "https://bisect.example.com/security" in alert_text

    # Re-open row_a to verify weekly digest format + partial-source protection + LLM triage preservation
    row_a.status = "open"
    row_a.severity = "P2"
    row_a.reachability = "unlikely"
    row_a.evidence_json = {**(row_a.evidence_json or {}), "llm_triaged": True}
    db.commit()

    run2.status = "completed"
    run3 = RepoAuditRun(repo_id=repo.id, audit_kind="security", status="running")
    db.add(run3)
    db.flush()
    # Deterministic re-scan with raw P0/reachable MUST preserve prior LLM P2/unlikely triage!
    reconcile_audit_findings(
        db, repo=repo, audit_kind="security", run=run3, candidates=[cand_a], commit_sha="3333333"
    )
    db.refresh(row_a)
    assert row_a.severity == "P2"
    assert row_a.reachability == "unlikely"

    # Partial run where `dependabot` errored MUST NOT auto-resolve row_a!
    run3.status = "completed"
    run4 = RepoAuditRun(repo_id=repo.id, audit_kind="security", status="running")
    db.add(run4)
    db.flush()
    reconcile_audit_findings(
        db,
        repo=repo,
        audit_kind="security",
        run=run4,
        candidates=[],
        commit_sha="4444444",
        incomplete_sources={"dependabot"},
    )
    db.refresh(row_a)
    assert row_a.status == "open"
    run4.status = "completed"
    db.commit()

    digest = format_weekly_oncall_digest(db, settings)
    assert digest is not None
    assert "Bisect Weekly Repo Health Digest" in digest
    assert "bisect_clean_tests" in digest


def test_rest_api_mcp_tools_and_usage_attribution(tmp_path: Path) -> None:
    factory, db = _make_session()
    repo_dir = _init_git_repo(tmp_path)
    (repo_dir / "Dockerfile").write_text("FROM node:18-alpine\n", encoding="utf-8")
    _git_commit_all(repo_dir)

    repo = Repo(full_name="roe-ai/bisect", name="bisect", default_branch="main")
    db.add(repo)
    db.commit()

    settings = Settings(BISECT_REQUIRE_AUTH=False, BISECT_PUBLIC_URL="https://bisect.example.com")
    # Run an offline deterministic security audit against our local tmp repo
    run = run_repo_audit(
        db,
        settings,
        gh=None,
        repo=repo,
        audit_kind="security",
        trigger_type="manual",
        requested_by="jordan",
        local_repo=repo_dir,
        enable_llm=False,
        query_external_apis=False,
    )
    assert run.status == "completed"
    # Simulate billed audit cost to verify usage analytics rollup
    run.cost_usd = 0.42
    db.commit()

    # Check FastAPI endpoints
    app = create_app(settings)

    def _override_db():
        with factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    # Update cadence via repo settings endpoint
    patch_resp = client.patch(
        f"/api/settings/repos/{repo.id}",
        json={"security_audit_cadence": "daily", "test_audit_cadence": "weekly"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["security_audit_cadence"] == "daily"
    assert patch_resp.json()["test_audit_cadence"] == "weekly"

    # Overview & findings endpoints
    ov = client.get("/api/audits/security/overview")
    assert ov.status_code == 200
    assert ov.json()["kpis"]["open_total"] >= 1

    flist = client.get("/api/audits/security/findings?status=active&category=dep_outdated,secret")
    assert flist.status_code == 200
    items = flist.json()["items"]
    assert len(items) == 1
    fid = items[0]["id"]

    # Queue manual scan twice -> second returns already_queued
    q1 = client.post("/api/audits/ci_tests/scan", json={"repo_id": repo.id})
    assert q1.status_code == 200
    assert q1.json()["status"] == "queued"
    q2 = client.post("/api/audits/ci_tests/scan", json={"repo_id": repo.id})
    assert q2.status_code == 200
    assert q2.json()["status"] == "already_queued"

    # MCP claim -> second user gets conflict -> first user resolves to in_pr
    with factory() as s:
        listed = call_server_mcp_tool(
            s, settings, user={"login": "alice"}, name="list_security_findings", args={"repo": "bisect"}
        )
        assert listed["total"] == 1

        pack = call_server_mcp_tool(
            s, settings, user={"login": "alice"}, name="claim_security_finding", args={"finding_ids": [fid]}
        )
        assert pack["claimed_count"] == 1
        assert pack["claimed_by"] == "alice"
        assert len(pack["protocol"]) >= 4

        conflict_pack = call_server_mcp_tool(
            s, settings, user={"login": "bob"}, name="claim_security_finding", args={"finding_ids": [fid]}
        )
        assert conflict_pack["claimed_count"] == 0
        assert len(conflict_pack["conflicts"]) == 1

        resolved = call_server_mcp_tool(
            s,
            settings,
            user={"login": "alice"},
            name="resolve_security_finding",
            args={"finding_ids": [fid], "resolution": "in_pr", "pr_number": 99, "reason": "Upgraded to node:22-alpine"},
        )
        assert resolved["updated_count"] == 1
        assert resolved["findings"][0]["status"] == "in_pr"
        assert resolved["findings"][0]["linked_pr_number"] == 99

        # Usage analytics includes audit cost
        now = datetime.now(UTC)
        usage = get_usage_analytics(
            s,
            AnalyticsFilters(
                start_time=now - timedelta(days=7),
                end_time=now + timedelta(hours=1),
                time_zone="UTC",
                granularity="day",
                team_names=None,
                repository_names=None,
                author_logins=None,
                exclude_bots=True,
                source="all",
            ),
        )
        assert usage["totals"]["audit_cost_usd"] == 0.42
        assert usage["budget"]["mtd_audit_usd"] == 0.42

    # Prompts render cleanly
    p_sec = render_prompt("bisect_fix_security", {"repo": "roe-ai/bisect", "finding_ids": str(fid)})
    assert "claim_security_finding" in p_sec["messages"][0]["content"]["text"]
    p_ci = render_prompt("bisect_clean_tests", {"repo": "roe-ai/bisect"})
    assert "claim_test_health_finding" in p_ci["messages"][0]["content"]["text"]

    # Enqueue helper deduplication sanity check
    with factory() as s:
        r_row = s.get(Repo, repo.id)
        assert r_row is not None
        _, created_dup = enqueue_audit_run(s, repo=r_row, audit_kind="ci_tests", requested_by="alice")
        assert created_dup is False


def test_load_kb_context_reads_index_and_reverts(tmp_path: Path) -> None:
    from roe_bisect.audits.llm_auditor import _load_kb_context
    from roe_bisect.reviewer.context import LocalKbReader

    kb_repo = tmp_path / "roe-atlas"
    (kb_repo / "reverts").mkdir(parents=True)
    (kb_repo / "index.md").write_text("# roe-atlas KB\nCore services overview.\n", encoding="utf-8")
    (kb_repo / "reverts" / "2026-10-01_incident.md").write_text(
        "# Auth token regression\nBroke OAuth refresh.\n", encoding="utf-8"
    )
    reader = LocalKbReader(tmp_path, "roe-ai/roe-atlas")
    ctx, reverts = _load_kb_context(reader, include_reverts=True)
    assert "Core services overview." in ctx
    assert "Auth token regression" in ctx
    assert reverts == ["reverts/2026-10-01_incident.md"]


def test_bundled_semgrep_rule_files_are_valid_yaml() -> None:
    import yaml

    from roe_bisect.reviewer.prechecks import BUNDLED_SEMGREP_RULES

    rules_dir = BUNDLED_SEMGREP_RULES.parent
    yaml_files = sorted(rules_dir.glob("*.yaml"))
    assert len(yaml_files) >= 2
    for yf in yaml_files:
        parsed = yaml.safe_load(yf.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict) and isinstance(parsed.get("rules"), list) and parsed["rules"], (
            f"{yf.name} must contain a non-empty 'rules' list"
        )
        for rule in parsed["rules"]:
            assert rule.get("id") and rule.get("languages") and rule.get("message")


def test_audit_llm_schemas_avoid_gemini_grammar_explosion() -> None:
    from roe_bisect.audits.schemas import (
        SecurityTriagePayload,
        TestAuditDraftPayload,
        TestAuditVerifierPayload,
    )

    forbidden_keys = {"maxItems", "minItems", "maxLength", "minLength", "minimum", "maximum", "anyOf", "oneOf"}

    def _walk(node: object, path: str) -> list[str]:
        hits: list[str] = []
        if isinstance(node, dict):
            for k, v in node.items():
                if k in forbidden_keys:
                    hits.append(f"{path}.{k}")
                if k == "enum" and isinstance(v, list) and any(item == "" for item in v):
                    hits.append(f"{path}.enum(empty-string)")
                hits.extend(_walk(v, f"{path}.{k}"))
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                hits.extend(_walk(item, f"{path}[{idx}]"))
        return hits

    for model_cls in (SecurityTriagePayload, TestAuditDraftPayload, TestAuditVerifierPayload):
        hits = _walk(model_cls.model_json_schema(), model_cls.__name__)
        assert hits == [], f"{model_cls.__name__} contains Gemini-FST-unsafe schema keys: {hits}"


def test_audit_overview_compacts_repo_runs_and_expires_claims_in_sql() -> None:
    from datetime import UTC, datetime, timedelta

    from roe_bisect.audits.service import get_audit_overview
    from roe_bisect.models import RepoAuditFinding, RepoAuditRun

    factory, initial_session = _make_session()
    initial_session.close()
    settings = Settings(_env_file=None, require_auth=False, audit_claim_ttl_hours=24)
    now = datetime.now(UTC)
    with factory() as s:
        repo = Repo(full_name="roe-ai/compact-test", name="compact-test", test_audit_cadence="daily")
        s.add(repo)
        s.flush()
        run = RepoAuditRun(
            repo_id=repo.id,
            audit_kind="ci_tests",
            status="completed",
            commit_sha="abc1234",
            summary_markdown="A very large markdown summary " * 50,
            metrics_json={
                "test_cases": 42,
                "test_to_code_ratio": 1.2,
                "workflows": [{"name": "CI", "runs": 10, "p50_seconds": 30, "p95_seconds": 90, "weekly_minutes": 15.0, "failure_rate_pct": 0.0, "flaky_shas": 0}],
            },
            completed_at=now,
        )
        s.add(run)
        s.flush()
        s.add_all(
            [
                RepoAuditFinding(
                    repo_id=repo.id,
                    audit_kind="ci_tests",
                    fingerprint="stale-claim",
                    category="slow_test",
                    action_type="optimize",
                    severity="P1",
                    risk_level="low",
                    reachability="reachable",
                    source="pytest",
                    title="Stale claimed test",
                    summary="Long summary",
                    status="claimed",
                    claimed_by="alice",
                    claimed_at=now - timedelta(hours=48),
                    remediation_json={"est_tests_removed": 3, "est_time_saved_seconds": 12.5},
                ),
                RepoAuditFinding(
                    repo_id=repo.id,
                    audit_kind="ci_tests",
                    fingerprint="expired-snooze",
                    category="skipped_test",
                    action_type="delete",
                    severity="P2",
                    risk_level="low",
                    reachability="reachable",
                    source="pytest",
                    title="Expired snooze test",
                    summary="Long summary",
                    status="snoozed",
                    snooze_until=now - timedelta(hours=1),
                ),
            ]
        )
        s.commit()

    with factory() as s:
        ov = get_audit_overview(s, settings, audit_kind="ci_tests")
        assert ov["kpis"]["open_total"] == 2
        assert ov["kpis"]["claimed_count"] == 0
        assert ov["kpis"]["est_prunable_tests"] == 3
        assert len(ov["workflows"]) == 1
        repo_row = ov["repositories"][0]
        assert repo_row["latest_metrics"]["test_cases"] == 42
        assert "workflows" not in repo_row["latest_metrics"]
        assert repo_row["latest_run"]["summary_markdown"] is None
        assert "workflows" not in repo_row["latest_run"]["metrics"]
        assert ov["recent_runs"][0]["summary_markdown"] is None


def test_major_outdated_dependencies_never_emit_p0_or_p1_without_cve(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Version-only major lag or upstream deprecation without a CVE must stay P2 across scan, LLM triage, and reconciliation."""
    from roe_bisect.audits import llm_auditor
    from roe_bisect.audits.schemas import (
        DependencyRecord,
        SecurityScanBundle,
        SecurityTriageItem,
        SecurityTriagePayload,
    )

    deps = [
        DependencyRecord(
            ecosystem="PyPI",
            name="pydantic",
            version="1.10.15",
            manifest_path="api/uv.lock",
            is_direct=True,
        ),
        DependencyRecord(
            ecosystem="npm",
            name="eslint",
            version="6.8.0",
            manifest_path="web/package.json",
            is_direct=True,
        ),
        DependencyRecord(
            ecosystem="npm",
            name="legacy-pkg",
            version="1.0.0",
            manifest_path="web/package.json",
            is_direct=True,
        ),
    ]

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/pypi/pydantic/json" in url:
            # 3 major versions behind (1.x -> 4.x) — still no CVE!
            return httpx.Response(200, json={"info": {"version": "4.2.0", "yanked": False}})
        if "/eslint/latest" in url:
            # 4 major versions behind (6.x -> 10.x) — still no CVE!
            return httpx.Response(200, json={"version": "10.0.0", "deprecated": False})
        if "/legacy-pkg/latest" in url:
            # Deprecated upstream without a CVE
            return httpx.Response(200, json={"version": "1.0.0", "deprecated": "Use new-pkg instead"})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(_handler)) as mock_http:
        outdated, complete = check_major_outdated_dependencies(deps, http_client=mock_http)

    assert complete is True
    assert len(outdated) == 3
    for cand in outdated:
        assert cand.category == "dep_outdated"
        assert cand.source == "registry"
        assert cand.severity == "P2"
        assert cand.risk_level in ("low", "medium")

    # Even if LLM triage attempts to escalate version-only dep_outdated to P0/P1, deterministic cap enforces P2,
    # while real CVE (`dep_vuln`) severity adjustments remain unrestricted.
    cve_cand = AuditCandidate(
        audit_kind="security",
        fingerprint=make_audit_fingerprint("dep_vuln", "PyPI", "urllib3", "CVE-2026-9999"),
        category="dep_vuln",
        action_type="upgrade",
        severity="P1",
        risk_level="high",
        reachability="needs_review",
        source="osv",
        title="urllib3 (2.0.1): Redirect leak",
        summary="Known CVE",
        package_name="urllib3",
        ecosystem="PyPI",
        current_version="2.0.1",
        target_version="2.2.3",
        advisory_ids=["CVE-2026-9999"],
    )
    outdated_cand = outdated[0]

    def _fake_llm(*_args: Any, **_kwargs: Any) -> SecurityTriagePayload:
        return SecurityTriagePayload(
            executive_summary="Triaged",
            decisions=[
                SecurityTriageItem(
                    fingerprint=outdated_cand.fingerprint,
                    keep=True,
                    severity="P1",
                    risk_level="high",
                    reachability="reachable",
                    summary_note="Major version lag",
                ),
                SecurityTriageItem(
                    fingerprint=cve_cand.fingerprint,
                    keep=True,
                    severity="P0",
                    risk_level="high",
                    reachability="reachable",
                    summary_note="Reachable critical CVE",
                ),
            ],
        )

    monkeypatch.setattr(llm_auditor, "_run_structured_llm", _fake_llm)
    bundle = SecurityScanBundle(
        candidates=[outdated_cand, cve_cand],
        metrics={},
        verify_commands=["pytest"],
        dependencies_scanned=4,
    )
    enriched, _, _, _, _ = llm_auditor.triage_security_findings(
        Settings(_env_file=None, backend="gemini-api"),
        repo_full_name="roe-ai/demo",
        commit_sha="abcdef1234567890",
        worktree_root=tmp_path,
        bundle=bundle,
        untriaged_fingerprints={outdated_cand.fingerprint, cve_cand.fingerprint},
        dismissed_titles=[],
    )
    by_fp = {c.fingerprint: c for c in enriched}
    assert by_fp[outdated_cand.fingerprint].severity == "P2"
    assert by_fp[outdated_cand.fingerprint].risk_level == "medium"
    assert by_fp[cve_cand.fingerprint].severity == "P0"

    # Reconciliation must never alert as P0/P1 for version-only dep_outdated AND must heal legacy P1 rows.
    _, db = _make_session()
    repo = Repo(full_name="roe-ai/demo", name="demo", default_branch="main")
    db.add(repo)
    db.flush()
    run1 = RepoAuditRun(repo_id=repo.id, audit_kind="security", status="running")
    db.add(run1)
    db.flush()

    # Seed a legacy P1 llm_triaged row for outdated_cand to confirm automatic healing on next scan.
    legacy_row = RepoAuditFinding(
        repo_id=repo.id,
        audit_kind="security",
        fingerprint=outdated_cand.fingerprint,
        category="dep_outdated",
        action_type="upgrade",
        severity="P1",
        risk_level="high",
        reachability="needs_review",
        source="registry",
        title=outdated_cand.title,
        summary=outdated_cand.summary,
        advisory_ids_json=[],
        evidence_json={"llm_triaged": True, "major_lag": 3},
        status="open",
    )
    db.add(legacy_row)
    db.flush()

    # Fresh scan (without llm_triaged on candidate) heals legacy_row -> P2, and a brand-new P1
    # version-only candidate is also clamped to P2 (not included in new_p0_p1!).
    bad_p1_version_only = AuditCandidate(
        audit_kind="security",
        fingerprint=outdated[1].fingerprint,
        category="dep_outdated",
        action_type="upgrade",
        severity="P1",
        risk_level="low",
        reachability="needs_review",
        source="registry",
        title=outdated[1].title,
        summary=outdated[1].summary,
    )
    outdated_cand_rescan = AuditCandidate(
        audit_kind="security",
        fingerprint=outdated_cand.fingerprint,
        category="dep_outdated",
        action_type="upgrade",
        severity="P2",
        risk_level="low",
        reachability="needs_review",
        source="registry",
        title=outdated_cand.title,
        summary=outdated_cand.summary,
    )
    rec = reconcile_audit_findings(
        db,
        repo=repo,
        audit_kind="security",
        run=run1,
        candidates=[outdated_cand_rescan, bad_p1_version_only, cve_cand],
        commit_sha="1234567",
    )
    db.refresh(legacy_row)
    new_outdated_row = db.query(RepoAuditFinding).filter_by(fingerprint=outdated[1].fingerprint).one()
    cve_row = db.query(RepoAuditFinding).filter_by(fingerprint=cve_cand.fingerprint).one()

    assert legacy_row.severity == "P2"
    assert new_outdated_row.severity == "P2"
    assert cve_row.severity == "P0"
    assert [r.fingerprint for r in rec["new_p0_p1"]] == [cve_cand.fingerprint]
    assert rec["open_p0"] == 1
    assert rec["open_p1"] == 0
    assert rec["open_p2"] == 2
