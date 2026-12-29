"""Tests for Bisect's retroactive changelog service and /api/changelog endpoint."""
from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.changelog import (
    CHANGELOG_REPO_DEFAULT,
    CURATED_PR_NUMBERS,
    CURATED_RELEASES,
    CURRENT_VERSION,
    MAX_CURATED_PR_NUMBER,
    build_changelog_payload,
    classify_pr_category,
    infer_feature_links_from_title,
    reset_live_changelog_cache,
)
from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.models import Base
from roe_bisect.server.app import create_app


def _make_client(settings: Settings) -> TestClient:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    app = create_app(settings_override=settings)

    def _override_db():
        db = sf()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    return TestClient(app)


def test_curated_changelog_integrity_and_categories() -> None:
    assert CURATED_RELEASES[0].version == CURRENT_VERSION
    assert MAX_CURATED_PR_NUMBER == 53
    # All 50 historical merged PRs (#2-#53, excluding unmerged #1/#18/#36) are represented without duplicates.
    seen_prs: set[int] = set()
    for rel in CURATED_RELEASES:
        assert rel.version
        assert rel.date
        assert rel.title
        assert rel.highlights
        assert rel.entries
        for h in rel.highlights:
            assert h.text
            for link in h.links:
                assert link.href.startswith("/") and not link.href.startswith("//")
        for entry in rel.entries:
            for link in entry.links:
                assert link.href.startswith("/") and not link.href.startswith("//")
            if entry.pr_number is not None:
                assert entry.pr_number not in seen_prs, f"Duplicate PR #{entry.pr_number}"
                seen_prs.add(entry.pr_number)
    assert seen_prs == CURATED_PR_NUMBERS
    assert len(seen_prs) == 50

    assert infer_feature_links_from_title("feat: add /kb editor and /pulls tour") == [
        {"label": "Code reviews", "href": "/pulls"},
        {"label": "Knowledge base", "href": "/kb"},
    ]
    assert infer_feature_links_from_title("feat: update /analytics/users pause switch") == [
        {"label": "GitHub users", "href": "/analytics/users"},
    ]
    assert infer_feature_links_from_title("chore: bump docker image") == []

    assert classify_pr_category("feat: add /changelog page") == "feature"
    assert classify_pr_category("fix(security): harden webhook auth") == "security"
    assert classify_pr_category("perf: speed up analytics queries") == "perf"
    assert classify_pr_category("feat(web): redesign rules table") == "ui"
    assert classify_pr_category("feat(mcp): add rule CRUD tools") == "mcp"
    assert classify_pr_category("fix: handle missing label") == "fix"
    assert classify_pr_category("chore: bump docker base image") == "infra"


def test_live_changelog_sync_caching_dedup_and_error_fallback() -> None:
    reset_live_changelog_cache()
    settings = Settings(_env_file=None, github_org="roe-ai")
    calls = {"count": 0}

    expected_owner, expected_repo = CHANGELOG_REPO_DEFAULT.split("/", 1)

    class _FakeGH:
        def list_closed_pull_requests(self, owner: str, repo: str, *, per_page: int = 30) -> list[dict[str, Any]]:
            calls["count"] += 1
            assert owner == expected_owner
            assert repo == expected_repo
            return [
                # Curated PR must be filtered out
                {
                    "number": 53,
                    "title": "feat: old curated PR",
                    "merged_at": "2026-12-14T13:13:46Z",
                    "html_url": f"https://github.com/{CHANGELOG_REPO_DEFAULT}/pull/53",
                    "user": {"login": "example-dev"},
                },
                # Unmerged closed PR must be filtered out
                {
                    "number": 54,
                    "title": "feat: abandoned draft",
                    "merged_at": None,
                    "html_url": f"https://github.com/{CHANGELOG_REPO_DEFAULT}/pull/54",
                    "user": {"login": "example-dev"},
                },
                # Newly merged PR beyond curated max must appear with sanitized URL
                {
                    "number": 55,
                    "title": "feat(web): retroactive changelog page",
                    "merged_at": "2026-12-14T14:00:00Z",
                    "html_url": "https://evil.example/pull/55",
                    "user": {"login": "example-dev"},
                },
                {
                    "number": 56,
                    "title": "fix(security): tighten webhook limits",
                    "merged_at": "2026-12-14T15:00:00Z",
                    "html_url": f"https://github.com/{CHANGELOG_REPO_DEFAULT}/pull/56",
                    "user": {"login": "alice"},
                },
            ]

        def close(self) -> None:
            pass

    payload = build_changelog_payload(settings, gh_factory=lambda _s: _FakeGH())
    assert calls["count"] == 1
    assert payload["current_version"] == CURRENT_VERSION
    assert payload["total_prs"] == 52
    live_items = payload["unreleased"]["items"]
    assert [i["pr_number"] for i in live_items] == [56, 55]
    assert live_items[0]["category"] == "security"
    assert live_items[1]["category"] == "ui"
    assert live_items[1]["url"] == f"https://github.com/{CHANGELOG_REPO_DEFAULT}/pull/55"
    assert payload["live_sync"]["enabled"] is True
    assert payload["live_sync"]["error"] is None

    # Second call hits cache (including force_refresh within 30s cooldown).
    payload2 = build_changelog_payload(settings, force_refresh=True, gh_factory=lambda _s: _FakeGH())
    assert calls["count"] == 1
    assert len(payload2["unreleased"]["items"]) == 2

    # Failure degrades gracefully without raising.
    reset_live_changelog_cache()

    class _FailingGH:
        def list_closed_pull_requests(self, owner: str, repo: str, *, per_page: int = 30) -> list[dict[str, Any]]:
            raise RuntimeError("GitHub rate limited")

        def close(self) -> None:
            pass

    degraded = build_changelog_payload(settings, gh_factory=lambda _s: _FailingGH())
    assert degraded["live_sync"]["enabled"] is True
    assert degraded["live_sync"]["synced_at"] is None
    assert degraded["live_sync"]["error"] is not None
    assert len(degraded["releases"]) == len(CURATED_RELEASES)


def test_changelog_endpoint_and_healthz_version() -> None:
    reset_live_changelog_cache()
    settings = Settings(_env_file=None, require_auth=False, github_org="roe-ai")
    client = _make_client(settings)

    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["version"] == CURRENT_VERSION

    res = client.get("/api/changelog")
    assert res.status_code == 200
    body = res.json()
    assert body["repo"] == CHANGELOG_REPO_DEFAULT
    assert body["current_version"] == CURRENT_VERSION
    assert body["total_releases"] == len(CURATED_RELEASES)
    assert body["releases"][0]["version"] == CURRENT_VERSION
    assert body["releases"][-1]["version"] == "0.1.0"
    assert body["releases"][0]["highlight_items"][0]["links"][0]["href"] == "/settings"
    assert body["releases"][0]["entries"][0]["links"]
    # Internal infra PR #48 intentionally carries no in-app feature link.
    v05 = next(r for r in body["releases"] if r["version"] == "0.5.0")
    pr48 = next(e for e in v05["entries"] if e["pr_number"] == 48)
    assert pr48["links"] == []
