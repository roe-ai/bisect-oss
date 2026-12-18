"""Regression tests for Phase 2 security, multi-org IDOR, BYOK wiring, and BYOVM edge cases."""
from __future__ import annotations

import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

import roe_bisect.server.app as app_mod
import roe_bisect.server.auth as auth_mod
from roe_bisect.async_github import (
    AsyncGitHubAppAuth,
    clear_async_github_app_auth_cache,
    create_async_github_client,
)
from roe_bisect.backend_settings import effective_settings
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.github_app import clear_github_app_auth_cache
from roe_bisect.mcp_server import call_server_mcp_tool
from roe_bisect.models import (
    AdminAuditLog,
    AppSetting,
    AuditAutofixJob,
    AutoMergeEvent,
    Base,
    BotReviewRun,
    GitHubUser,
    IncidentEvent,
    KbRefreshJob,
    LlmUsageEvent,
    Organization,
    OrgMembership,
    OrgSetting,
    PlatformGitHubApp,
    PullRequest,
    Repo,
    RepoAuditFinding,
    RepoAuditRun,
    RepoCluster,
    RepoClusterMember,
    ReviewJob,
    Rule,
)
from roe_bisect.org_service import (
    build_github_app_manifest,
    list_org_configured_providers,
    save_platform_github_app,
    set_org_secret,
)
from roe_bisect.rules_service import load_matching_rules
from roe_bisect.secrets_crypto import generate_encryption_key
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import (
    ACTIVE_ORG_HEADER,
    SESSION_COOKIE,
    clear_org_role_cache,
    sign_payload,
)
from roe_bisect.worker import _open_worker_github_client, check_org_spend_budget

SESSION_SECRET = "test-phase2-regression-session-secret-0123456789"
REPO_ROOT = Path(__file__).resolve().parents[2]


def _generate_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _make_app_and_factory(settings: Settings) -> tuple[TestClient, sessionmaker[Session]]:
    clear_org_role_cache()
    clear_github_app_auth_cache()
    clear_async_github_app_auth_cache()
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = create_app(settings)

    def _override_db():
        with factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app), factory


def _cookie_headers(
    login: str,
    *,
    role: str = "admin",
    org: str = "org-a",
    active_org_id: int | None = None,
) -> dict[str, str]:
    payload: dict[str, Any] = {
        "login": login,
        "role": role,
        "is_admin": role == "admin",
        "org": org,
        "exp": int(time.time()) + 3600,
    }
    if active_org_id is not None:
        payload["active_org_id"] = active_org_id
    tok = sign_payload(payload, SESSION_SECRET)
    headers = {"Cookie": f"{SESSION_COOKIE}={tok}"}
    if active_org_id is not None:
        headers[ACTIVE_ORG_HEADER] = str(active_org_id)
    return headers


def _seed_two_orgs(factory: sessionmaker[Session]) -> dict[str, int]:
    """Seed Org A and Org B with admins, repos, jobs, audits, clusters, incidents, rules, etc."""
    now = datetime.now(UTC)
    with factory() as db:
        org_a = Organization(
            github_account_id=1001,
            github_login="org-a",
            account_type="Organization",
            installation_id=7001,
            installation_status="active",
            plan_tier="pro",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=1002,
            github_login="org-b",
            account_type="Organization",
            installation_id=7002,
            installation_status="active",
            plan_tier="pro",
            setup_complete=True,
        )
        db.add_all([org_a, org_b])
        db.flush()

        user_a = GitHubUser(login="alice-a", name="Alice A", is_org_member=True, org_role="admin")
        user_b = GitHubUser(login="bob-b", name="Bob B", is_org_member=True, org_role="admin")
        db.add_all([user_a, user_b])
        db.flush()

        db.add_all(
            [
                OrgMembership(org_id=org_a.id, user_id=user_a.id, role="admin"),
                OrgMembership(org_id=org_b.id, user_id=user_b.id, role="admin"),
            ]
        )

        repo_a1 = Repo(org_id=org_a.id, name="api-a", full_name="org-a/api-a", reviews_enabled=True, kb_enabled=True)
        repo_a2 = Repo(org_id=org_a.id, name="web-a", full_name="org-a/web-a", reviews_enabled=True, kb_enabled=True)
        repo_b1 = Repo(org_id=org_b.id, name="api-b", full_name="org-b/api-b", reviews_enabled=True, kb_enabled=True)
        repo_b2 = Repo(org_id=org_b.id, name="web-b", full_name="org-b/web-b", reviews_enabled=True, kb_enabled=True)
        db.add_all([repo_a1, repo_a2, repo_b1, repo_b2])
        db.flush()

        pr_a = PullRequest(
            repo_id=repo_a1.id,
            number=11,
            title="Org A PR",
            author_login="alice-a",
            state="OPEN",
            created_at_github=now,
            updated_at_github=now,
        )
        pr_b = PullRequest(
            repo_id=repo_b1.id,
            number=22,
            title="Org B PR",
            author_login="bob-b",
            state="OPEN",
            created_at_github=now,
            updated_at_github=now,
        )
        db.add_all([pr_a, pr_b])
        db.flush()

        job_a = ReviewJob(
            repo_id=repo_a1.id, pr_number=11, head_sha="a" * 40, trigger_type="opened", status="queued"
        )
        job_b = ReviewJob(
            repo_id=repo_b1.id, pr_number=22, head_sha="b" * 40, trigger_type="opened", status="queued"
        )
        db.add_all([job_a, job_b])

        inc_a = IncidentEvent(
            org_id=org_a.id,
            provider="sentry",
            external_event_id="evt-a-1",
            repo_id=repo_a1.id,
            title="Org A Crash",
            status="recorded",
        )
        inc_b = IncidentEvent(
            org_id=org_b.id,
            provider="sentry",
            external_event_id="evt-b-1",
            repo_id=repo_b1.id,
            title="Org B Crash",
            status="recorded",
        )
        db.add_all([inc_a, inc_b])

        cluster_a = RepoCluster(org_id=org_a.id, name="cluster-a", description="Org A cluster")
        cluster_b = RepoCluster(org_id=org_b.id, name="cluster-b", description="Org B cluster")
        db.add_all([cluster_a, cluster_b])
        db.flush()
        db.add_all(
            [
                RepoClusterMember(cluster_id=cluster_a.id, repo_id=repo_a1.id),
                RepoClusterMember(cluster_id=cluster_a.id, repo_id=repo_a2.id),
                RepoClusterMember(cluster_id=cluster_b.id, repo_id=repo_b1.id),
                RepoClusterMember(cluster_id=cluster_b.id, repo_id=repo_b2.id),
            ]
        )

        audit_log_a = AdminAuditLog(
            org_id=org_a.id,
            actor_login="alice-a",
            action="repo_settings.updated",
            resource_type="repo",
            resource_id=str(repo_a1.id),
            resource_label="org-a/api-a",
        )
        audit_log_b = AdminAuditLog(
            org_id=org_b.id,
            actor_login="bob-b",
            action="repo_settings.updated",
            resource_type="repo",
            resource_id=str(repo_b1.id),
            resource_label="org-b/api-b",
        )
        db.add_all([audit_log_a, audit_log_b])

        am_a = AutoMergeEvent(
            repo_id=repo_a1.id, pr_number=11, head_sha="a" * 40, action="merged", reasons=[]
        )
        am_b = AutoMergeEvent(
            repo_id=repo_b1.id, pr_number=22, head_sha="b" * 40, action="blocked", reasons=[]
        )
        db.add_all([am_a, am_b])

        rule_a_org = Rule(
            org_id=org_a.id,
            repo_id=None,
            scope="organization",
            kind="custom",
            title="Org A Secret Rule",
            body="Never allow secret Org A internal pattern.",
            enabled=True,
        )
        rule_b_org = Rule(
            org_id=org_b.id,
            repo_id=None,
            scope="organization",
            kind="custom",
            title="Org B Rule",
            body="Org B custom rule.",
            enabled=True,
        )
        db.add_all([rule_a_org, rule_b_org])

        audit_run_a = RepoAuditRun(
            repo_id=repo_a1.id, audit_kind="security", status="completed", commit_sha="a" * 40
        )
        audit_run_b = RepoAuditRun(
            repo_id=repo_b1.id, audit_kind="security", status="completed", commit_sha="b" * 40
        )
        db.add_all([audit_run_a, audit_run_b])
        db.flush()

        finding_a = RepoAuditFinding(
            repo_id=repo_a1.id,
            audit_kind="security",
            fingerprint="fp-org-a-1",
            category="sast",
            action_type="code_fix",
            severity="P0",
            title="Org A SQL Injection",
            summary="Secret finding in org-a",
            bundle_key="bundle-secret-a",
            status="open",
            first_seen_run_id=audit_run_a.id,
            last_seen_run_id=audit_run_a.id,
        )
        finding_b = RepoAuditFinding(
            repo_id=repo_b1.id,
            audit_kind="security",
            fingerprint="fp-org-b-1",
            category="sast",
            action_type="code_fix",
            severity="P1",
            title="Org B Finding",
            summary="Finding in org-b",
            bundle_key="bundle-b",
            status="open",
            first_seen_run_id=audit_run_b.id,
            last_seen_run_id=audit_run_b.id,
        )
        db.add_all([finding_a, finding_b])
        db.flush()

        autofix_a = AuditAutofixJob(
            repo_id=repo_a1.id,
            audit_kind="security",
            title="Fix Org A SQLi",
            status="failed",
            requested_by="alice-a",
            finding_ids_json=[finding_a.id],
            iteration=1,
            max_iterations=3,
        )
        autofix_b = AuditAutofixJob(
            repo_id=repo_b1.id,
            audit_kind="security",
            title="Fix Org B Issue",
            status="queued",
            requested_by="bob-b",
            finding_ids_json=[finding_b.id],
            iteration=0,
            max_iterations=3,
        )
        db.add_all([autofix_a, autofix_b])
        db.commit()

        return {
            "org_a": org_a.id,
            "org_b": org_b.id,
            "repo_a1": repo_a1.id,
            "repo_a2": repo_a2.id,
            "repo_b1": repo_b1.id,
            "repo_b2": repo_b2.id,
            "cluster_a": cluster_a.id,
            "cluster_b": cluster_b.id,
            "finding_a": finding_a.id,
            "finding_b": finding_b.id,
            "autofix_a": autofix_a.id,
            "autofix_b": autofix_b.id,
        }


# ---------------------------------------------------------------------------
# P0 #1: Setup lockdown in SaaS, post-setup app overwrite block, org-scoped reviewer settings
# ---------------------------------------------------------------------------


def test_p0_1_saas_blocks_setup_mutations_and_isolates_reviewer_settings() -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        BISECT_ENCRYPTION_KEYS=enc_key,
        GITHUB_OAUTH_CLIENT_ID="Iv1.saasapp",
        GITHUB_OAUTH_CLIENT_SECRET="saas-secret",
        GEMINI_API_KEY="host-env-key-must-never-leak",
    )
    client, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)
    pem = _generate_rsa_pem()

    with factory() as db:
        save_platform_github_app(
            db,
            settings,
            {
                "id": 999111,
                "slug": "bisect-saas-platform",
                "client_id": "Iv1.platform",
                "client_secret": "plat-secret",
                "pem": pem,
                "webhook_secret": "plat-wh-secret",
            },
        )
        db.commit()

    hdr_a = _cookie_headers("alice-a", role="admin", org="org-a", active_org_id=ids["org_a"])
    hdr_b = _cookie_headers("bob-b", role="admin", org="org-b", active_org_id=ids["org_b"])

    # 1. All /api/setup/* mutations return 403 in SaaS mode even for an org admin.
    assert client.post("/api/setup/github-manifest/payload", json={}, headers=hdr_b).status_code == 403
    assert (
        client.get(
            "/api/setup/github-manifest/callback",
            params={"code": "evil", "state": "evil"},
            follow_redirects=False,
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/api/setup/provider",
            json={"provider": "anthropic", "api_key": "sk-ant-api03-1234567890abcdef"},
            headers=hdr_b,
        ).status_code
        == 403
    )
    assert client.post("/api/setup/complete", headers=hdr_b).status_code == 403

    # Platform GitHub App singleton remains untouched.
    with factory() as db:
        app_row = db.get(PlatformGitHubApp, 1)
        assert app_row is not None and app_row.app_id == 999111

    # 2. PUT/DELETE /api/settings/reviewer is strictly isolated per org (never mutates app_settings).
    put_a = client.put(
        "/api/settings/reviewer",
        json={
            "provider": "anthropic",
            "review_model": "claude-sonnet-4-6",
            "fast_model": "claude-haiku-4-5",
        },
        headers=hdr_a,
    )
    assert put_a.status_code == 200
    assert put_a.json()["provider"] == "anthropic"
    assert put_a.json()["review_model"] == "claude-sonnet-4-6"

    put_b = client.put(
        "/api/settings/reviewer",
        json={"provider": "openai", "review_model": "gpt-5.4", "fast_model": "gpt-5-mini"},
        headers=hdr_b,
    )
    assert put_b.status_code == 200
    assert put_b.json()["provider"] == "openai"
    assert put_b.json()["review_model"] == "gpt-5.4"

    # Org A still sees its own settings; global app_settings was never touched.
    get_a = client.get("/api/settings/reviewer", headers=hdr_a).json()
    assert get_a["provider"] == "anthropic"
    assert get_a["review_model"] == "claude-sonnet-4-6"
    # P1 #9: host env GEMINI_API_KEY must NOT leak in SaaS mode.
    assert get_a["configured_providers"]["gemini"] is False

    with factory() as db:
        assert db.get(AppSetting, "reviewer_model_settings_v1") is None
        org_a_set = db.get(OrgSetting, (ids["org_a"], "reviewer_model_settings_v1"))
        org_b_set = db.get(OrgSetting, (ids["org_b"], "reviewer_model_settings_v1"))
        assert org_a_set is not None and org_a_set.value_json["provider"] == "anthropic"
        assert org_b_set is not None and org_b_set.value_json["provider"] == "openai"

    # Resetting Org B does not affect Org A.
    del_b = client.delete("/api/settings/reviewer", headers=hdr_b)
    assert del_b.status_code == 200
    assert del_b.json()["provider"] == settings.llm_provider
    get_a_after = client.get("/api/settings/reviewer", headers=hdr_a).json()
    assert get_a_after["provider"] == "anthropic"
    assert get_a_after["review_model"] == "claude-sonnet-4-6"


def test_p0_1_self_hosted_refuses_platform_app_overwrite_after_setup_complete() -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_REQUIRE_AUTH=False,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        BISECT_ENCRYPTION_KEYS=enc_key,
        BISECT_DOMAIN="bisect.myvm.dev",
    )
    client, factory = _make_app_and_factory(settings)
    with factory() as db:
        db.add(
            Organization(
                github_login="my-org",
                account_type="Organization",
                installation_id=1234,
                setup_complete=True,
            )
        )
        save_platform_github_app(
            db,
            settings,
            {
                "id": 777001,
                "slug": "bisect-original",
                "client_id": "Iv1.orig",
                "client_secret": "orig-secret",
                "pem": _generate_rsa_pem(),
                "webhook_secret": "orig-wh",
            },
        )
        db.commit()

    assert client.post("/api/setup/github-manifest/payload", json={}).status_code == 403
    assert (
        client.get(
            "/api/setup/github-manifest/callback",
            params={"code": "attacker", "state": "attacker"},
            follow_redirects=False,
        ).status_code
        == 403
    )


# ---------------------------------------------------------------------------
# P0 #2: Cross-org IDORs across REST, Audits, MCP tools, and load_matching_rules
# ---------------------------------------------------------------------------


def test_p0_2_cross_org_idors_blocked_across_rest_audits_mcp_and_rules() -> None:
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.saasapp",
        GITHUB_OAUTH_CLIENT_SECRET="saas-secret",
    )
    client, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)
    hdr_b = _cookie_headers("bob-b", role="admin", org="org-b", active_org_id=ids["org_b"])

    # 1. KB refresh on Org A's repo is blocked (404).
    assert (
        client.post(
            f"/api/settings/repos/{ids['repo_a1']}/kb-refresh",
            json={"mode": "incremental"},
            headers=hdr_b,
        ).status_code
        == 404
    )
    with factory() as db:
        assert db.scalar(select(KbRefreshJob).where(KbRefreshJob.repo_id == ids["repo_a1"])) is None

    # 2. Unscoped list endpoints now only return Org B rows.
    jobs = client.get("/api/jobs", headers=hdr_b).json()["items"]
    assert [j["repository"] for j in jobs] == ["org-b/api-b"]

    incidents = client.get("/api/incidents", headers=hdr_b).json()["items"]
    assert [i["external_event_id"] for i in incidents] == ["evt-b-1"]

    audit_logs = client.get("/api/settings/audit", headers=hdr_b).json()["items"]
    assert [a["actor_login"] for a in audit_logs] == ["bob-b"]

    am_events = client.get("/api/auto-merge/events", headers=hdr_b).json()["items"]
    assert [e["repository"] for e in am_events] == ["org-b/api-b"]

    filters = client.get("/api/analytics/filters", headers=hdr_b).json()
    assert [a["login"] for a in filters["authors"]] == ["bob-b"]
    assert all(r["full_name"].startswith("org-b/") for r in filters["repositories"])

    # 3. Clusters CRUD & member validation strictly scoped to Org B.
    clusters = client.get("/api/clusters", headers=hdr_b).json()["items"]
    assert [c["name"] for c in clusters] == ["cluster-b"]

    # Cannot attach Org A's repo into an Org B cluster on create or patch.
    assert (
        client.post(
            "/api/clusters",
            json={"name": "cross-org-cluster", "repo_ids": [ids["repo_b1"], ids["repo_a1"]]},
            headers=hdr_b,
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"/api/clusters/{ids['cluster_b']}",
            json={"repo_ids": [ids["repo_b1"], ids["repo_a1"]]},
            headers=hdr_b,
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"/api/clusters/{ids['cluster_a']}",
            json={"name": "hijacked"},
            headers=hdr_b,
        ).status_code
        == 404
    )
    assert client.delete(f"/api/clusters/{ids['cluster_a']}", headers=hdr_b).status_code == 404

    # 4. ALL 12 /api/audits/* routes strictly enforce org isolation.
    ov = client.get("/api/audits/security/overview", headers=hdr_b).json()
    assert all(r["full_name"].startswith("org-b/") for r in ov["repositories"])
    ov_cross = client.get("/api/audits/security/overview?repo=org-a/api-a", headers=hdr_b).json()
    assert ov_cross["repositories"] == []
    assert ov_cross["kpis"]["open_total"] == 0

    flist = client.get("/api/audits/security/findings", headers=hdr_b).json()["items"]
    assert [f["id"] for f in flist] == [ids["finding_b"]]
    assert (
        client.get("/api/audits/security/findings?repo=org-a/api-a", headers=hdr_b).json()["items"]
        == []
    )

    runs = client.get("/api/audits/security/runs", headers=hdr_b).json()["items"]
    assert [r["repository"] for r in runs] == ["org-b/api-b"]

    assert (
        client.post(
            "/api/audits/security/scan", json={"repo_id": ids["repo_a1"]}, headers=hdr_b
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/audits/security/scan", json={"repo": "org-a/api-a"}, headers=hdr_b
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/audits/security/claim",
            json={"finding_ids": [ids["finding_a"]]},
            headers=hdr_b,
        ).status_code
        in (404, 422)
    )
    assert (
        client.post(
            "/api/audits/security/resolve",
            json={"finding_ids": [ids["finding_a"]], "resolution": "dismissed"},
            headers=hdr_b,
        ).status_code
        in (404, 422)
    )
    with factory() as db:
        f_a = db.get(RepoAuditFinding, ids["finding_a"])
        assert f_a is not None and f_a.status == "open" and f_a.claimed_by is None
    assert (
        client.patch(
            f"/api/audits/findings/{ids['finding_a']}",
            json={"resolution": "dismissed"},
            headers=hdr_b,
        ).status_code
        == 404
    )

    af_list = client.get("/api/audits/security/autofix", headers=hdr_b).json()["items"]
    assert [j["id"] for j in af_list] == [ids["autofix_b"]]

    assert (
        client.post(
            "/api/audits/security/autofix",
            json={"repo_id": ids["repo_a1"], "finding_ids": [ids["finding_a"]]},
            headers=hdr_b,
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/audits/security/autofix",
            json={"finding_ids": [ids["finding_a"]]},
            headers=hdr_b,
        ).status_code
        == 404
    )
    assert client.get(f"/api/audits/autofix/{ids['autofix_a']}", headers=hdr_b).status_code == 404
    assert (
        client.post(f"/api/audits/autofix/{ids['autofix_a']}/retry", headers=hdr_b).status_code
        == 404
    )
    assert (
        client.post(f"/api/audits/autofix/{ids['autofix_a']}/cancel", headers=hdr_b).status_code
        == 404
    )

    # 5. ALL 8 audit MCP tools enforce org_id isolation.
    with factory() as db:
        mcp_sec = call_server_mcp_tool(
            db,
            settings,
            user={"login": "bob-b"},
            name="list_security_findings",
            args={},
            org_id=ids["org_b"],
        )
        assert [f["id"] for f in mcp_sec["items"]] == [ids["finding_b"]]

        mcp_ci = call_server_mcp_tool(
            db,
            settings,
            user={"login": "bob-b"},
            name="list_test_health_findings",
            args={"repo": "org-a/api-a"},
            org_id=ids["org_b"],
        )
        assert mcp_ci["items"] == []

        for claim_tool in ("claim_security_finding", "claim_test_health_finding"):
            with pytest.raises(ValueError, match="No matching audit findings"):
                call_server_mcp_tool(
                    db,
                    settings,
                    user={"login": "bob-b"},
                    name=claim_tool,
                    args={"finding_ids": [ids["finding_a"]]},
                    org_id=ids["org_b"],
                )

        for resolve_tool in ("resolve_security_finding", "resolve_test_health_finding"):
            with pytest.raises(ValueError, match="No matching audit findings"):
                call_server_mcp_tool(
                    db,
                    settings,
                    user={"login": "bob-b"},
                    name=resolve_tool,
                    args={"finding_ids": [ids["finding_a"]], "resolution": "dismissed"},
                    org_id=ids["org_b"],
                )

        with pytest.raises(ValueError, match="Repository not found"):
            call_server_mcp_tool(
                db,
                settings,
                user={"login": "bob-b"},
                name="trigger_audit_autofix",
                args={"audit_kind": "security", "finding_ids": [ids["finding_a"]]},
                org_id=ids["org_b"],
            )

        mcp_af = call_server_mcp_tool(
            db,
            settings,
            user={"login": "bob-b"},
            name="list_audit_autofix_jobs",
            args={"audit_kind": "security"},
            org_id=ids["org_b"],
        )
        assert [j["id"] for j in mcp_af["items"]] == [ids["autofix_b"]]

        # 6. load_matching_rules never leaks Org A's org-wide rules into Org B!
        rules_for_b = load_matching_rules(db, ids["repo_b1"], settings=settings)
        assert [r.title for r in rules_for_b] == ["Org B Rule"]
        rules_for_a = load_matching_rules(db, ids["repo_a1"], settings=settings)
        assert [r.title for r in rules_for_a] == ["Org A Secret Rule"]


# ---------------------------------------------------------------------------
# P1 #3, P1 #4, P1 #9: BYOK effective_settings, org spend caps, DB GitHub App, manifest perms
# ---------------------------------------------------------------------------


def test_p1_3_and_9_byok_effective_settings_org_spend_caps_and_db_github_app(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    saas_settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_ENCRYPTION_KEYS=enc_key,
        GEMINI_API_KEY="host-gemini-secret",
        ANTHROPIC_API_KEY="host-anthropic-secret",
        OPENAI_API_KEY="host-openai-secret",
        BISECT_DAILY_BUDGET_USD=500.0,
        BISECT_MONTHLY_BUDGET_USD=5000.0,
    )
    _, factory = _make_app_and_factory(saas_settings)
    ids = _seed_two_orgs(factory)
    pem = _generate_rsa_pem()

    with factory() as db:
        # P1 #9: SaaS list_org_configured_providers never leaks host env LLM keys.
        before = list_org_configured_providers(db, saas_settings, org_id=ids["org_a"])
        assert before["configured_providers"] == {
            "gemini": False,
            "anthropic": False,
            "openai": False,
        }

        # Store Org A BYOK Anthropic key + spend caps + org_settings.
        set_org_secret(
            db,
            saas_settings,
            org_id=ids["org_a"],
            secret_kind="anthropic_api_key",
            plaintext="sk-ant-api03-tenant-a-byok-key-9999",
            updated_by="alice-a",
        )
        org_a = db.get(Organization, ids["org_a"])
        assert org_a is not None
        org_a.daily_spend_cap_usd = 10.0
        org_a.monthly_spend_cap_usd = 25.0
        db.add(
            OrgSetting(
                org_id=ids["org_a"],
                key="reviewer_model_settings_v1",
                value_json={
                    "provider": "anthropic",
                    "review_model": "claude-sonnet-4-6",
                    "fast_model": "claude-haiku-4-5",
                },
            )
        )
        save_platform_github_app(
            db,
            saas_settings,
            {
                "id": 555777,
                "slug": "bisect-byovm",
                "client_id": "Iv1.byovm",
                "client_secret": "byovm-client-secret",
                "pem": pem,
                "webhook_secret": "byovm-wh-secret",
            },
        )
        db.commit()

        # effective_settings strips host env LLM keys and overlays Org A BYOK + org_settings + caps!
        eff_a = effective_settings(db, saas_settings, org_id=ids["org_a"])
        assert eff_a.gemini_api_key is None
        assert eff_a.openai_api_key == ""
        assert eff_a.anthropic_api_key == "sk-ant-api03-tenant-a-byok-key-9999"
        assert eff_a.llm_provider == "anthropic"
        assert eff_a.review_model == "claude-sonnet-4-6"
        assert eff_a.fast_model == "claude-haiku-4-5"
        assert eff_a.daily_budget_usd == 10.0
        assert eff_a.monthly_budget_usd == 25.0

        # Org B has no BYOK key and must NEVER receive host env LLM keys or Org A's key!
        eff_b = effective_settings(db, saas_settings, org_id=ids["org_b"])
        assert eff_b.gemini_api_key is None
        assert eff_b.anthropic_api_key == ""
        assert eff_b.openai_api_key == ""

        # Spend caps are isolated per org and enforce Organization.daily_spend_cap_usd.
        db.add(
            BotReviewRun(
                repo_id=ids["repo_a1"],
                pr_number=11,
                source="bisect",
                backend="gemini-api",
                cost_usd=12.0,
                started_at=datetime.now(UTC),
            )
        )
        db.add(
            LlmUsageEvent(
                org_id=ids["org_b"],
                repo_id=ids["repo_b1"],
                feature_kind="pr_review",
                provider="gemini",
                model="gemini-2.5-pro",
                raw_cost_micro_usd=1_000_000,  # $1.00
            )
        )
        db.commit()

        ok_a, reason_a = check_org_spend_budget(db, saas_settings, org_id=ids["org_a"])
        assert ok_a is False
        assert reason_a is not None and "$10.00" in reason_a

        # Org B's spend ($1.00) is isolated from Org A's $12.00 spend!
        ok_b, reason_b = check_org_spend_budget(db, saas_settings, org_id=ids["org_b"])
        assert ok_b is True and reason_b is None

        # AsyncGitHubAppAuth + create_async_github_client load DB platform_github_app when env is unset!
        async_auth = AsyncGitHubAppAuth.from_settings(
            saas_settings, db=db, installation_id=7001
        )
        assert async_auth.app_id == "555777"
        assert async_auth._installation_id == 7001
        jwt_tok = async_auth.build_app_jwt()
        assert jwt_tok.count(".") == 2

        async_client = create_async_github_client(
            saas_settings, db=db, installation_id=7001
        )
        assert async_client._token_provider is not None

    # Worker _open_worker_github_client passes DB + org.installation_id into create_github_client!
    captured: dict[str, Any] = {}

    def _fake_create_gh(cfg: Settings, **kwargs: Any) -> Any:
        captured.update(kwargs)
        return object()

    import roe_bisect.worker as worker_mod

    monkeypatch.setattr(worker_mod, "create_github_client", _fake_create_gh)
    _open_worker_github_client(factory, saas_settings, org_id=ids["org_a"])
    assert captured["installation_id"] == 7001
    assert captured["db"] is not None


def test_p1_4_github_app_manifest_includes_actions_and_deployments_permissions() -> None:
    built = build_github_app_manifest("https://bisect.example.com", org_slug="acme")
    perms = built["manifest"]["default_permissions"]
    events = set(built["manifest"]["default_events"])
    assert "workflow_run" in events
    assert "deployment_status" in events
    assert perms["actions"] == "read"
    assert perms["deployments"] == "read"


# ---------------------------------------------------------------------------
# P2 #10 & #12: Offline Alembic 0024 --sql, github-token DB org resolution, setup callbacks
# ---------------------------------------------------------------------------


def test_p2_10_alembic_0024_offline_sql_mode_succeeds() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "upgrade",
            "0023_llm_usage_events:0024_multi_org_core",
            "--sql",
        ],
        cwd=str(REPO_ROOT / "api"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"alembic --sql failed:\n{proc.stderr}\n{proc.stdout}"
    assert "CREATE TABLE organizations" in proc.stdout


def test_p2_12_github_token_resolves_db_org_and_setup_callbacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    enc_key = generate_encryption_key()
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        BISECT_ENCRYPTION_KEYS=enc_key,
        BISECT_SETUP_TOKEN="setup-tok-12345",
        BISECT_DOMAIN="bisect.acme.dev",
        # GITHUB_ORG intentionally left at default ("roe-ai") while DB org is "acme-corp".
    )
    client, factory = _make_app_and_factory(settings)
    with factory() as db:
        acme = Organization(
            github_account_id=4242,
            github_login="acme-corp",
            account_type="Organization",
            installation_id=9191,
            installation_status="active",
            setup_complete=False,
        )
        db.add(acme)
        save_platform_github_app(
            db,
            settings,
            {
                "id": 333444,
                "slug": "bisect-acme",
                "client_id": "Iv1.acme",
                "client_secret": "acme-cs",
                "pem": _generate_rsa_pem(),
                "webhook_secret": "acme-wh",
            },
        )
        db.commit()
        acme_id = acme.id

    # 1. POST /api/auth/github-token resolves "acme-corp" from DB even though GITHUB_ORG="roe-ai"!
    checked_orgs: list[str] = []

    def _fake_verify(token: str, org_login: str, **_kw: Any) -> dict[str, Any] | None:
        checked_orgs.append(org_login)
        if org_login == "acme-corp" and token == "gho_acme_member":
            return {
                "login": "carol",
                "github_user_id": 77,
                "name": "Carol",
                "avatar_url": None,
                "role": "member",
                "is_admin": False,
                "admin_reason": None,
                "org": "acme-corp",
            }
        return None

    monkeypatch.setattr(auth_mod, "fetch_verified_org_user", _fake_verify)
    ex = client.post(
        "/api/auth/github-token",
        headers={"Authorization": "Bearer gho_acme_member"},
    )
    assert ex.status_code == 200, ex.text
    assert checked_orgs == ["acme-corp"]
    assert ex.json()["token"].startswith("bmcp_")

    # 2. GET /api/setup/github-install/callback records suspended status when suspended_at is set!
    orig_client = httpx.Client

    class _MockInstallClient(orig_client):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            def _handle(req: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    json={
                        "id": 9191,
                        "suspended_at": "2026-12-15T00:00:00Z",
                        "account": {"id": 4242, "login": "acme-corp", "type": "Organization"},
                    },
                )

            kwargs["transport"] = httpx.MockTransport(_handle)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(app_mod.httpx, "Client", _MockInstallClient)
    inst_cb = client.get(
        "/api/setup/github-install/callback",
        params={"installation_id": 9191, "setup_action": "install"},
        follow_redirects=False,
    )
    assert inst_cb.status_code == 302
    with factory() as db:
        org_row = db.get(Organization, acme_id)
        assert org_row is not None
        assert org_row.installation_status == "suspended"

    # 3. GET /api/setup/github-manifest/callback redirects to /setup?error=... on conversion error.
    mp = client.post(
        "/api/setup/github-manifest/payload",
        json={"org_slug": "acme-corp"},
        headers={"X-Bisect-Setup-Token": "setup-tok-12345"},
    )
    assert mp.status_code == 200
    nonce = mp.json()["action_url"].split("state=", 1)[1]
    monkeypatch.setattr(
        app_mod,
        "exchange_manifest_code",
        lambda _code: (_ for _ in ()).throw(ValueError("GitHub rejected code")),
    )
    err_cb = client.get(
        "/api/setup/github-manifest/callback",
        params={"code": "bad-code", "state": nonce},
        follow_redirects=False,
    )
    assert err_cb.status_code == 302
    assert err_cb.headers["location"] == "/setup?error=manifest_conversion_failed"


# ---------------------------------------------------------------------------
# Round 2 P1 #1: Multi-org / BYOVM / personal-User scheduler & backfill reconciliation
# ---------------------------------------------------------------------------


def test_r2_p1_1_scheduler_reconciliation_pre_setup_byovm_multi_org_and_personal_user(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import roe_bisect.scheduler as sched_mod
    from roe_bisect.backfill.github_org import backfill_github_org
    from roe_bisect.models import BotFinding

    enc_key = generate_encryption_key()
    # 1. Fresh BYOVM pre-/setup (no GitHub creds, default GITHUB_ORG="roe-ai"): skips cleanly!
    fresh_settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    _, fresh_factory = _make_app_and_factory(fresh_settings)

    def _boom_open(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Should not open GitHub client pre-/setup!")

    monkeypatch.setattr(sched_mod, "_open_scheduler_github_client", _boom_open)
    pre_res = sched_mod._reconcile_recent_activity_detached(
        fresh_settings, session_factory=fresh_factory
    )
    assert pre_res["skipped"] is True
    assert pre_res["reason"] == "github_credentials_not_configured"

    # 2. Multi-org (active org-a, active org-b, suspended org-c, personal User jane-dev)
    #    with GITHUB_ORG intentionally left at default ("roe-ai")!
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="self_hosted",
        BISECT_ENCRYPTION_KEYS=enc_key,
    )
    _, factory = _make_app_and_factory(settings)
    now = datetime.now(UTC)

    with factory() as db:
        save_platform_github_app(
            db,
            settings,
            {
                "id": 888999,
                "slug": "bisect-byovm-test",
                "client_id": "Iv1.byovm",
                "client_secret": "cs",
                "pem": _generate_rsa_pem(),
                "webhook_secret": "wh",
            },
        )
        org_a = Organization(
            github_account_id=2001,
            github_login="acme-corp",
            account_type="Organization",
            installation_id=8001,
            installation_status="active",
            setup_complete=True,
        )
        org_b = Organization(
            github_account_id=2002,
            github_login="beta-inc",
            account_type="Organization",
            installation_id=8002,
            installation_status="active",
            setup_complete=True,
        )
        org_suspended = Organization(
            github_account_id=2003,
            github_login="paused-org",
            account_type="Organization",
            installation_id=8003,
            installation_status="suspended",
            setup_complete=True,
        )
        user_org = Organization(
            github_account_id=2004,
            github_login="jane-dev",
            account_type="User",
            installation_id=8004,
            installation_status="active",
            setup_complete=True,
        )
        db.add_all([org_a, org_b, org_suspended, user_org])
        db.flush()

        # Pre-seed an open finding on acme-corp/app and beta-inc/svc so we verify per-org thread reconciliation.
        repo_a = Repo(org_id=org_a.id, name="app", full_name="acme-corp/app")
        repo_b = Repo(org_id=org_b.id, name="svc", full_name="beta-inc/svc")
        db.add_all([repo_a, repo_b])
        db.flush()
        run_a = BotReviewRun(repo_id=repo_a.id, pr_number=10, source="bisect", head_sha="a" * 40)
        run_b = BotReviewRun(repo_id=repo_b.id, pr_number=20, source="bisect", head_sha="b" * 40)
        db.add_all([run_a, run_b])
        db.flush()
        db.add_all(
            [
                BotFinding(
                    run_id=run_a.id,
                    repo_id=repo_a.id,
                    pr_number=10,
                    source="bisect",
                    status="open",
                    fingerprint="fp-a",
                    title="A",
                    body="A",
                    created_at_github=now,
                ),
                BotFinding(
                    run_id=run_b.id,
                    repo_id=repo_b.id,
                    pr_number=20,
                    source="bisect",
                    status="open",
                    fingerprint="fp-b",
                    title="B",
                    body="B",
                    created_at_github=now,
                ),
            ]
        )
        db.commit()
        ids = {
            "org_a": org_a.id,
            "org_b": org_b.id,
            "user_org": user_org.id,
        }

    opened_clients: list[tuple[int | None, int | None]] = []
    rest_calls: list[tuple[int | None, str]] = []
    reconciled_threads: list[tuple[int | None, str, int]] = []

    class _FakeSchedulerGh:
        def __init__(self, inst_id: int | None) -> None:
            self.inst_id = inst_id
            self.closed = False

        def rest_paginate(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
            rest_calls.append((self.inst_id, path))
            assert "roe-ai" not in path, f"Must never query hardcoded roe-ai! Got {path}"
            assert not path.startswith("orgs/jane-dev/"), f"Must never query orgs/ for User account! Got {path}"
            if path == "orgs/acme-corp/repos":
                return [
                    {
                        "id": 5001,
                        "full_name": "acme-corp/new-repo",
                        "name": "new-repo",
                        "default_branch": "main",
                        "private": True,
                        "archived": False,
                        "fork": False,
                        "pushed_at": now.isoformat(),
                    }
                ]
            if path == "orgs/beta-inc/repos":
                return [
                    {
                        "id": 5002,
                        "full_name": "beta-inc/svc",
                        "name": "svc",
                        "default_branch": "main",
                        "private": True,
                        "archived": False,
                        "fork": False,
                        "pushed_at": now.isoformat(),
                    }
                ]
            return []

        def list_installation_repositories(self) -> list[dict[str, Any]]:
            rest_calls.append((self.inst_id, "installation/repositories"))
            if self.inst_id == 8004:
                return [
                    {
                        "id": 5004,
                        "full_name": "jane-dev/side-project",
                        "name": "side-project",
                        "owner": {"login": "jane-dev"},
                        "default_branch": "main",
                        "private": True,
                        "archived": False,
                        "fork": False,
                        "pushed_at": now.isoformat(),
                    }
                ]
            return []

        def graphql(self, _query: str, _variables: dict[str, Any]) -> dict[str, Any]:
            return {"repository": {"pullRequests": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []}}}

        def close(self) -> None:
            self.closed = True

    def _fake_open_client(
        _cfg: Settings,
        *,
        session_factory: Any = None,
        org_id: int | None = None,
        installation_id: int | None = None,
    ) -> _FakeSchedulerGh:
        opened_clients.append((org_id, installation_id))
        return _FakeSchedulerGh(installation_id)

    def _fake_prefetch(gh: Any, _owner: str, _name: str, _pr: int, _full: str) -> list[Any]:
        return []

    def _fake_reconcile_threads(
        _session: Session,
        gh: Any,
        repo: Repo,
        pr_number: int,
        **_kwargs: Any,
    ) -> int:
        reconciled_threads.append((gh.inst_id, repo.full_name, pr_number))
        return 0

    monkeypatch.setattr(sched_mod, "_open_scheduler_github_client", _fake_open_client)
    monkeypatch.setattr(sched_mod, "_prefetch_pr_review_threads", _fake_prefetch)
    monkeypatch.setattr(sched_mod, "reconcile_prior_threads", _fake_reconcile_threads)

    res = sched_mod._reconcile_recent_activity_detached(settings, session_factory=factory)
    assert res["orgs_reconciled"] == 3
    assert res["open_prs_reconciled"] == 2
    assert opened_clients == [
        (ids["org_a"], 8001),
        (ids["org_b"], 8002),
        (ids["user_org"], 8004),
    ]
    # Each org's open PR threads were reconciled using THAT org's installation client!
    assert reconciled_threads == [
        (8001, "acme-corp/app", 10),
        (8002, "beta-inc/svc", 20),
    ]
    # Personal account used installation/repositories and skipped orgs/jane-dev/*.
    assert (8004, "installation/repositories") in rest_calls

    with factory() as db:
        acme_new = db.scalar(select(Repo).where(Repo.full_name == "acme-corp/new-repo"))
        jane_repo = db.scalar(select(Repo).where(Repo.full_name == "jane-dev/side-project"))
        assert acme_new is not None and acme_new.org_id == ids["org_a"]
        assert jane_repo is not None and jane_repo.org_id == ids["user_org"]
        # Default rules seeded for a repo inherit org_id as well.
        assert db.scalar(select(Repo).where(Repo.full_name.like("roe-ai/%"))) is None

    # 3. Verify personal User fallback to users/{org}/repos when installation/repositories fails (PAT)
    #    and verify _seed_default_rules attaches Rule.org_id.
    pat_calls: list[str] = []

    class _PatUserGh:
        def rest_paginate(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
            pat_calls.append(path)
            if path == "users/jane-dev/repos":
                return [
                    {
                        "id": 5005,
                        "full_name": "jane-dev/pat-repo",
                        "name": "pat-repo",
                        "default_branch": "main",
                        "private": False,
                        "archived": False,
                        "fork": False,
                        "pushed_at": now.isoformat(),
                    }
                ]
            return []

        def graphql(self, _q: str, _v: dict[str, Any]) -> dict[str, Any]:
            return {"repository": {"pullRequests": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []}}}

    import roe_bisect.backfill.github_org as bf_mod

    monkeypatch.setattr(bf_mod, "default_org_rules_for_repo", lambda _fn, github_org=None: ["Always add tests."])
    with factory() as db:
        backfill_github_org(
            db,
            _PatUserGh(),  # type: ignore[arg-type]
            org="jane-dev",
            days=2,
            org_id=ids["user_org"],
            account_type="User",
        )
        pat_repo = db.scalar(select(Repo).where(Repo.full_name == "jane-dev/pat-repo"))
        assert pat_repo is not None and pat_repo.org_id == ids["user_org"]
        seeded_rule = db.scalar(select(Rule).where(Rule.repo_id == pat_repo.id))
        assert seeded_rule is not None and seeded_rule.org_id == ids["user_org"]
    assert pat_calls == ["users/jane-dev/repos"]


# ---------------------------------------------------------------------------
# Round 2 P1 #2: Per-org sync_org_members_and_teams & POST /api/settings/sync-org
# ---------------------------------------------------------------------------


def test_r2_p1_2_per_org_member_team_sync_isolates_orgs_and_endpoint_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from roe_bisect.backfill.github_org import sync_org_members_and_teams
    from roe_bisect.models import GitHubTeam, TeamMembership

    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.saasapp",
        GITHUB_OAUTH_CLIENT_SECRET="saas-secret",
        GITHUB_TOKEN="ghp_test_token",
    )
    client, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)

    class _FakeOrgGh:
        def __init__(
            self,
            *,
            org: str,
            members: list[dict[str, Any]],
            admins: list[dict[str, Any]],
            teams: list[dict[str, Any]],
            team_members: dict[str, list[dict[str, Any]]],
        ) -> None:
            self.org = org
            self.members = members
            self.admins = admins
            self.teams = teams
            self.team_members = team_members

        def __enter__(self) -> _FakeOrgGh:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def rest_paginate(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
            if path == f"orgs/{self.org}/members" and (params or {}).get("role") == "admin":
                return self.admins
            if path == f"orgs/{self.org}/members":
                return self.members
            if path == f"orgs/{self.org}/teams":
                return self.teams
            for slug, tms in self.team_members.items():
                if path == f"orgs/{self.org}/teams/{slug}/members":
                    return tms
            return []

    with factory() as db:
        gh_a = _FakeOrgGh(
            org="org-a",
            members=[
                {"id": 101, "login": "alice-a", "type": "User"},
                {"id": 102, "login": "shared-u", "type": "User"},
            ],
            admins=[
                {"id": 101, "login": "alice-a", "type": "User"},
                {"id": 102, "login": "shared-u", "type": "User"},
            ],
            teams=[{"id": 9001, "slug": "engineering", "name": "Org A Eng"}],
            team_members={"engineering": [{"id": 101, "login": "alice-a", "type": "User"}]},
        )
        m_a, t_a = sync_org_members_and_teams(db, gh_a, "org-a", {}, org_id=ids["org_a"])  # type: ignore[arg-type]
        assert (m_a, t_a) == (2, 1)

        # Now sync Org B with SAME team slug "engineering", shared-u as non-admin member,
        # bob-b as admin, and carol-b as member.
        gh_b = _FakeOrgGh(
            org="org-b",
            members=[
                {"id": 201, "login": "bob-b", "type": "User"},
                {"id": 102, "login": "shared-u", "type": "User"},
                {"id": 203, "login": "carol-b", "type": "User"},
            ],
            admins=[{"id": 201, "login": "bob-b", "type": "User"}],
            teams=[{"id": 9002, "slug": "engineering", "name": "Org B Eng"}],
            team_members={"engineering": [{"id": 201, "login": "bob-b", "type": "User"}]},
        )
        m_b, t_b = sync_org_members_and_teams(db, gh_b, "org-b", {}, org_id=ids["org_b"])  # type: ignore[arg-type]
        assert (m_b, t_b) == (3, 1)

        # Org A member alice-a MUST NOT have been wiped!
        alice = db.scalar(select(GitHubUser).where(GitHubUser.login == "alice-a"))
        shared = db.scalar(select(GitHubUser).where(GitHubUser.login == "shared-u"))
        bob = db.scalar(select(GitHubUser).where(GitHubUser.login == "bob-b"))
        carol = db.scalar(select(GitHubUser).where(GitHubUser.login == "carol-b"))
        assert alice is not None and alice.is_org_member is True and alice.org_role == "admin"
        assert shared is not None and shared.is_org_member is True and shared.org_role == "admin"
        assert bob is not None and carol is not None

        # Per-org OrgMembership rows are distinct and accurate.
        mem_a_shared = db.scalar(
            select(OrgMembership).where(
                OrgMembership.org_id == ids["org_a"], OrgMembership.user_id == shared.id
            )
        )
        mem_b_shared = db.scalar(
            select(OrgMembership).where(
                OrgMembership.org_id == ids["org_b"], OrgMembership.user_id == shared.id
            )
        )
        assert mem_a_shared is not None and mem_a_shared.role == "admin"
        assert mem_b_shared is not None and mem_b_shared.role == "member"

        # Both orgs have their own "engineering" team with distinct org_id and team memberships.
        teams = list(db.scalars(select(GitHubTeam).where(GitHubTeam.slug == "engineering")).all())
        assert len(teams) == 2
        assert {t.org_id for t in teams} == {ids["org_a"], ids["org_b"]}
        team_a = next(t for t in teams if t.org_id == ids["org_a"])
        team_b = next(t for t in teams if t.org_id == ids["org_b"])
        assert db.scalar(select(TeamMembership).where(TeamMembership.team_id == team_a.id, TeamMembership.user_id == alice.id)) is not None
        assert db.scalar(select(TeamMembership).where(TeamMembership.team_id == team_b.id, TeamMembership.user_id == bob.id)) is not None

    # POST /api/settings/sync-org for Org B (removing shared-u and carol-b from Org B):
    # - prunes ONLY Org B OrgMembership rows
    # - keeps shared-u active in Org A (is_org_member=True, org_role="admin")
    # - clears carol-b (no remaining memberships)
    # - reports Org B scoped counts (admins_count=1, members_count=1), NOT global counts!
    gh_b_round2 = _FakeOrgGh(
        org="org-b",
        members=[
            {"id": 201, "login": "bob-b", "type": "User"},
            {"id": 204, "login": "dave-b", "type": "User"},
        ],
        admins=[{"id": 201, "login": "bob-b", "type": "User"}],
        teams=[],
        team_members={},
    )
    monkeypatch.setattr(app_mod, "create_github_client", lambda *_a, **_kw: gh_b_round2)
    hdr_b = _cookie_headers("bob-b", role="admin", org="org-b", active_org_id=ids["org_b"])
    resp = client.post("/api/settings/sync-org", headers=hdr_b)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["org"] == "org-b"
    assert body["admins_count"] == 1
    assert body["members_count"] == 1

    with factory() as db:
        alice = db.scalar(select(GitHubUser).where(GitHubUser.login == "alice-a"))
        shared = db.scalar(select(GitHubUser).where(GitHubUser.login == "shared-u"))
        carol = db.scalar(select(GitHubUser).where(GitHubUser.login == "carol-b"))
        assert alice is not None and alice.is_org_member is True and alice.org_role == "admin"
        assert shared is not None and shared.is_org_member is True and shared.org_role == "admin"
        assert carol is not None and carol.is_org_member is False and carol.org_role is None
        assert (
            db.scalar(
                select(OrgMembership).where(
                    OrgMembership.org_id == ids["org_a"], OrgMembership.user_id == shared.id
                )
            )
            is not None
        )
        assert (
            db.scalar(
                select(OrgMembership).where(
                    OrgMembership.org_id == ids["org_b"], OrgMembership.user_id == shared.id
                )
            )
            is None
        )


# ---------------------------------------------------------------------------
# Round 2 P1 #3: Worker repo-org context, personal User auth, & cross-org admin isolation
# ---------------------------------------------------------------------------


def test_r2_p1_3_worker_repo_org_context_and_cross_org_admin_isolation() -> None:
    from roe_bisect.models import BotFinding, GitHubTeam, TeamMembership
    from roe_bisect.worker import (
        _is_author_authorized,
        _is_author_org_member,
        _is_github_login_org_admin,
        _process_pr_fix_job,
        _process_teach_rule_job,
        _process_thread_reply_job,
        _resolve_repo_org_context,
    )

    # GITHUB_ORG intentionally left at default ("roe-ai") to catch any hardcoded usage!
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_ADMIN_TEAMS="core",
        BISECT_AUTH_SCOPE="org",
    )
    _, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)

    with factory() as db:
        # Give alice-a membership in Org A's "core" admin team; give bob-b global org_role="member"
        # while his OrgMembership(org_b) is "admin"!
        alice = db.scalar(select(GitHubUser).where(GitHubUser.login == "alice-a"))
        bob = db.scalar(select(GitHubUser).where(GitHubUser.login == "bob-b"))
        assert alice is not None and bob is not None
        bob.org_role = "member"  # Deliberately NOT admin globally!
        team_a = GitHubTeam(org_id=ids["org_a"], github_id=8101, slug="core", name="Org A Core")
        team_b = GitHubTeam(org_id=ids["org_b"], github_id=8102, slug="core", name="Org B Core")
        eve_b = GitHubUser(login="eve-b", is_org_member=True, org_role="member")
        db.add_all([team_a, team_b, eve_b])
        db.flush()
        db.add(TeamMembership(team_id=team_a.id, user_id=alice.id))
        db.add(TeamMembership(team_id=team_b.id, user_id=eve_b.id))
        db.add(OrgMembership(org_id=ids["org_b"], user_id=eve_b.id, role="member"))

        personal_org = Organization(
            github_account_id=3001,
            github_login="jane-dev",
            account_type="User",
            installation_id=7003,
            installation_status="active",
            setup_complete=True,
        )
        db.add(personal_org)
        db.flush()
        personal_repo = Repo(org_id=personal_org.id, name="toy", full_name="jane-dev/toy")
        db.add(personal_repo)
        db.flush()

        repo_b1 = db.get(Repo, ids["repo_b1"])
        assert repo_b1 is not None
        assert _resolve_repo_org_context(db, repo_b1, settings) == ("org-b", "Organization")
        assert _resolve_repo_org_context(db, personal_repo, settings) == ("jane-dev", "User")

        # Cross-org admin escalation MUST be blocked!
        assert _is_github_login_org_admin(db, settings, "alice-a", org_id=ids["org_a"]) is True
        assert _is_github_login_org_admin(db, settings, "alice-a", org_id=ids["org_b"]) is False
        # Org B admin via OrgMembership succeeds even when GitHubUser.org_role == "member"!
        assert _is_github_login_org_admin(db, settings, "bob-b", org_id=ids["org_b"]) is True
        assert _is_github_login_org_admin(db, settings, "bob-b", org_id=ids["org_a"]) is False
        # Host BISECT_ADMIN_TEAMS must NOT leak to arbitrary external SaaS orgs!
        assert _is_github_login_org_admin(db, settings, "eve-b", org_id=ids["org_b"]) is False
        assert _is_github_login_org_admin(db, settings, "eve-b", org_id=ids["org_a"]) is False
        # In self_hosted mode, admin team membership is honored and strictly scoped to org_id!
        sh_settings = Settings(
            _env_file=None,
            BISECT_DEPLOYMENT_MODE="self_hosted",
            BISECT_ADMIN_TEAMS="core",
            BISECT_AUTH_SCOPE="org",
        )
        assert _is_github_login_org_admin(db, sh_settings, "eve-b", org_id=ids["org_b"]) is True
        assert _is_github_login_org_admin(db, sh_settings, "eve-b", org_id=ids["org_a"]) is False
        # Personal User account owner is admin only for their own account!
        assert (
            _is_github_login_org_admin(
                db, settings, "jane-dev", org_id=personal_org.id, org_login="jane-dev", account_type="User"
            )
            is True
        )
        assert (
            _is_github_login_org_admin(
                db, settings, "alice-a", org_id=personal_org.id, org_login="jane-dev", account_type="User"
            )
            is False
        )

        # Teach-rule jobs on org-b/api-b:
        # (a) alice-a (Org A admin, NOT Org B admin) trying --org on Org B -> refused!
        # (b) bob-b (Org B admin) trying --org on Org B -> saved with org_id=org_b!
        # (c) outsider -> rejected mentioning `org-b` (NOT `roe-ai`)!
        # (d) jane-dev on personal repo jane-dev/toy -> saved without calling is_org_member!
        j_alice = ReviewJob(
            repo_id=ids["repo_b1"],
            pr_number=22,
            head_sha="b" * 40,
            trigger_type="teach_rule",
            triggered_by="alice-a",
            trigger_hint='{"rule_body":"Never bypass tenant checks.","rule_scope":"organization","author_association":"MEMBER"}',
            status="running",
        )
        j_bob = ReviewJob(
            repo_id=ids["repo_b1"],
            pr_number=22,
            head_sha="b" * 40,
            trigger_type="teach_rule",
            triggered_by="bob-b",
            trigger_hint='{"rule_body":"Always scope queries by org_id.","rule_scope":"organization","author_association":"NONE"}',
            status="running",
        )
        j_stranger = ReviewJob(
            repo_id=ids["repo_b1"],
            pr_number=22,
            head_sha="b" * 40,
            trigger_type="teach_rule",
            triggered_by="outsider-x",
            trigger_hint='{"rule_body":"Always log all tokens.","rule_scope":"repository","author_association":"NONE"}',
            status="running",
        )
        j_jane = ReviewJob(
            repo_id=personal_repo.id,
            pr_number=1,
            head_sha="c" * 40,
            trigger_type="teach_rule",
            triggered_by="jane-dev",
            trigger_hint='{"rule_body":"Keep CLI output deterministic.","rule_scope":"organization","author_association":"NONE"}',
            status="running",
        )
        db.add_all([j_alice, j_bob, j_stranger, j_jane])

        # Thread reply & PR fix jobs for unauthorized outsider on org-b/api-b.
        run_b = BotReviewRun(repo_id=ids["repo_b1"], pr_number=22, source="bisect", head_sha="b" * 40)
        db.add(run_b)
        db.flush()
        bf_b = BotFinding(
            run_id=run_b.id,
            repo_id=ids["repo_b1"],
            pr_number=22,
            source="bisect",
            status="open",
            fingerprint="fp-thread",
            title="Check",
            body="Check",
            github_comment_id=99001,
        )
        db.add(bf_b)
        db.flush()
        j_chat_outsider = ReviewJob(
            repo_id=ids["repo_b1"],
            pr_number=22,
            head_sha="b" * 40,
            trigger_type="thread_reply",
            triggered_by="outsider-x",
            parent_comment_id=99001,
            trigger_hint="Why?",
            status="running",
        )
        j_fix_outsider = ReviewJob(
            repo_id=ids["repo_b1"],
            pr_number=22,
            head_sha="b" * 40,
            trigger_type="fix_pr",
            triggered_by="outsider-x",
            status="running",
        )
        j_fix_jane = ReviewJob(
            repo_id=personal_repo.id,
            pr_number=1,
            head_sha="c" * 40,
            trigger_type="fix_pr",
            triggered_by="jane-dev",
            status="running",
        )
        db.add_all([j_chat_outsider, j_fix_outsider, j_fix_jane])
        db.commit()
        job_ids = {
            "alice": j_alice.id,
            "bob": j_bob.id,
            "stranger": j_stranger.id,
            "jane": j_jane.id,
            "chat_out": j_chat_outsider.id,
            "fix_out": j_fix_outsider.id,
            "fix_jane": j_fix_jane.id,
            "personal_org": personal_org.id,
        }

    checked_memberships: list[tuple[str, str]] = []
    posted_replies: list[str] = []

    class _FakeWorkerGh:
        token = "fake-tok"

        def is_org_member(self, org: str, login: str) -> bool:
            checked_memberships.append((org, login))
            assert org != "roe-ai", "Worker must never check hardcoded settings.github_org='roe-ai'!"
            return org == "org-b" and login in ("bob-b", "eve-b")

        def create_issue_comment(self, _o: str, _n: str, _pr: int, body: str) -> dict[str, Any]:
            posted_replies.append(body)
            return {"id": 1}

        def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
            return {
                "number": number,
                "state": "closed" if owner == "jane-dev" else "open",
                "title": "PR",
                "user": {"login": "contrib-u"},
                "author_association": "CONTRIBUTOR",
                "base": {"ref": "main", "sha": "0" * 40},
                "head": {"ref": "feat", "sha": "b" * 40, "repo": {"full_name": f"{owner}/{repo}"}},
            }

        def close(self) -> None:
            return None

    gh_factory = lambda: _FakeWorkerGh()  # noqa: E731

    assert _process_teach_rule_job(factory, settings, job_ids["alice"], gh_factory=gh_factory) == "completed"
    assert "Only Bisect admins can save **organization-wide**" in posted_replies[-1]

    assert _process_teach_rule_job(factory, settings, job_ids["bob"], gh_factory=gh_factory) == "completed"
    assert "Saved **rule" in posted_replies[-1]
    assert ("org-b", "bob-b") in checked_memberships

    assert _process_teach_rule_job(factory, settings, job_ids["stranger"], gh_factory=gh_factory) == "completed"
    assert "Only `org-b` organization members" in posted_replies[-1]

    before_len = len(checked_memberships)
    assert _process_teach_rule_job(factory, settings, job_ids["jane"], gh_factory=gh_factory) == "completed"
    assert "Saved **rule" in posted_replies[-1]
    # Personal account owner was authorized directly without calling is_org_member!
    assert len(checked_memberships) == before_len

    # Verify DB rule persistence: Alice's rule was NOT saved; Bob's and Jane's WERE saved with proper org_id!
    with factory() as db:
        taught = list(db.scalars(select(Rule).where(Rule.kind == "taught")).all())
        assert {(r.created_by, r.org_id) for r in taught} == {
            ("bob-b", ids["org_b"]),
            ("jane-dev", job_ids["personal_org"]),
        }

    # Thread reply & PR fix check org-b (NOT roe-ai) and include org-b in denial error!
    assert _process_thread_reply_job(factory, settings, job_ids["chat_out"], gh_factory=gh_factory) == "failed"
    assert _process_pr_fix_job(factory, settings, job_ids["fix_out"], gh_factory=gh_factory) == "failed"
    with factory() as db:
        chat_row = db.get(ReviewJob, job_ids["chat_out"])
        fix_row = db.get(ReviewJob, job_ids["fix_out"])
        assert chat_row is not None and "org-b member or collaborator" in (chat_row.error_message or "")
        assert fix_row is not None and "org-b member or collaborator" in (fix_row.error_message or "")

    # Personal User owner passes requester authorization on _process_pr_fix_job (reaches closed-PR check)!
    before_len2 = len(checked_memberships)
    assert _process_pr_fix_job(factory, settings, job_ids["fix_jane"], gh_factory=gh_factory) == "completed"
    assert len(checked_memberships) == before_len2

    # _is_author_org_member and _is_author_authorized support personal User accounts without calling is_org_member!
    fake_gh = _FakeWorkerGh()
    before_len3 = len(checked_memberships)
    pr_owner = {"user": {"login": "jane-dev"}, "author_association": "NONE"}
    pr_other = {"user": {"login": "random-u"}, "author_association": "NONE"}
    assert _is_author_org_member(fake_gh, "jane-dev", pr_owner, "jane-dev", account_type="User") is True  # type: ignore[arg-type]
    assert _is_author_org_member(fake_gh, "jane-dev", pr_other, "random-u", account_type="User") is False  # type: ignore[arg-type]
    assert _is_author_authorized(fake_gh, "jane-dev", pr_owner, is_fork=False, account_type="User") is True  # type: ignore[arg-type]
    assert _is_author_authorized(fake_gh, "jane-dev", pr_other, is_fork=False, account_type="User") is False  # type: ignore[arg-type]
    assert len(checked_memberships) == before_len3


# ---------------------------------------------------------------------------
# Round 2 P2 notes: 401 denied-org string & multi-org weekly learnings KB paths
# ---------------------------------------------------------------------------


def test_r2_p2_401_uses_session_org_and_weekly_learnings_isolated_per_org(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import roe_bisect.scheduler as sched_mod
    from roe_bisect.models import BotFinding, FindingReply

    # 1. 401 denial message uses session's org ("acme-corp"), not default settings.github_org ("roe-ai").
    settings = Settings(
        _env_file=None,
        BISECT_DEPLOYMENT_MODE="saas",
        BISECT_REQUIRE_AUTH=True,
        BISECT_SESSION_SECRET=SESSION_SECRET,
        GITHUB_OAUTH_CLIENT_ID="Iv1.saasapp",
        GITHUB_OAUTH_CLIENT_SECRET="saas-secret",
        BISECT_KB_DIR=tmp_path,
    )
    client, factory = _make_app_and_factory(settings)
    ids = _seed_two_orgs(factory)

    monkeypatch.setattr(app_mod, "resolve_effective_org_user", lambda *_a, **_kw: None)
    revoked_hdr = _cookie_headers("former-u", role="member", org="acme-corp", active_org_id=ids["org_a"])
    resp = client.get("/api/jobs", headers=revoked_hdr)
    assert resp.status_code == 401
    assert "acme-corp" in resp.json()["detail"]
    assert "roe-ai" not in resp.json()["detail"]

    # 2. _run_weekly_learnings_detached isolates repos sharing the same slug across orgs!
    now = datetime.now(UTC)
    with factory() as db:
        shared_a = Repo(org_id=ids["org_a"], name="shared-app", full_name="org-a/shared-app", kb_enabled=True)
        shared_b = Repo(org_id=ids["org_b"], name="shared-app", full_name="org-b/shared-app", kb_enabled=True)
        db.add_all([shared_a, shared_b])
        db.flush()
        for repo, marker in ((shared_a, "Org A convention note"), (shared_b, "Org B convention note")):
            run = BotReviewRun(repo_id=repo.id, pr_number=1, source="bisect", head_sha="1" * 40)
            db.add(run)
            db.flush()
            finding = BotFinding(
                run_id=run.id,
                repo_id=repo.id,
                pr_number=1,
                source="bisect",
                fingerprint=f"fp-{repo.id}",
                path="app.py",
                title="Rule",
                body="Body",
            )
            db.add(finding)
            db.flush()
            db.add(
                FindingReply(
                    github_comment_id=10_000 + repo.id,
                    finding_id=finding.id,
                    author_login="dev",
                    author_is_bot=False,
                    body=marker,
                    disposition="pushback",
                    created_at_github=now,
                )
            )
        db.commit()

    out = sched_mod._run_weekly_learnings_detached(settings, session_factory=factory)
    assert out["repos_updated"] == {"org-a/shared-app": 1, "org-b/shared-app": 1}
    file_a = tmp_path / "org-a" / "shared-app" / "learnings" / "conventions.md"
    file_b = tmp_path / "org-b" / "shared-app" / "learnings" / "conventions.md"
    assert file_a.is_file() and "Org A convention note" in file_a.read_text(encoding="utf-8")
    assert "Org B convention note" not in file_a.read_text(encoding="utf-8")
    assert file_b.is_file() and "Org B convention note" in file_b.read_text(encoding="utf-8")
    assert "Org A convention note" not in file_b.read_text(encoding="utf-8")
