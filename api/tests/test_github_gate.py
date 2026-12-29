from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.github_gate import (
    BISECT_GATE_RULESET_NAME,
    CHECK_RUN_NAME,
    build_bisect_gate_ruleset_payload,
    sync_repo_github_gate,
)
from roe_bisect.models import AutoMergeEvent, Base, Repo, ReviewJob
from roe_bisect.reviewer.schemas import CandidateFinding, ReviewResult
from roe_bisect.server.app import create_app
from roe_bisect.server.webhooks import handle_github_webhook
from roe_bisect.worker import process_review_job


def _make_session_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class _FakeRulesetGitHub:
    def __init__(
        self,
        *,
        rulesets: list[dict[str, Any]] | None = None,
        allow_auto_merge: bool = False,
        fail_status: int | None = None,
        fail_on: str | None = None,
    ) -> None:
        self.rulesets: list[dict[str, Any]] = [dict(r) for r in (rulesets or [])]
        self.allow_auto_merge = allow_auto_merge
        self.fail_status = fail_status
        self.fail_on = fail_on
        self.next_id = 900
        self.created: list[dict[str, Any]] = []
        self.updated: list[tuple[int, dict[str, Any]]] = []
        self.deleted: list[int] = []
        self.repo_patches: list[dict[str, Any]] = []

    def __enter__(self) -> _FakeRulesetGitHub:
        return self

    def __exit__(self, *_args: object) -> None:
        pass

    def _maybe_fail(self, op: str) -> None:
        if self.fail_status is not None and (self.fail_on is None or self.fail_on == op):
            req = httpx.Request("GET", f"https://api.github.com/{op}")
            resp = httpx.Response(
                self.fail_status,
                json={"message": "Resource not accessible by integration"},
                request=req,
            )
            raise httpx.HTTPStatusError("err", request=req, response=resp)

    def list_repository_rulesets(
        self, owner: str, repo: str, *, includes_parents: bool = False
    ) -> list[dict[str, Any]]:
        self._maybe_fail("list")
        return [dict(r) for r in self.rulesets]

    def create_repository_ruleset(
        self, owner: str, repo: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        self._maybe_fail("create")
        self.next_id += 1
        row = {"id": self.next_id, **payload}
        self.rulesets.append(row)
        self.created.append(payload)
        return dict(row)

    def update_repository_ruleset(
        self, owner: str, repo: str, ruleset_id: int, payload: dict[str, Any]
    ) -> dict[str, Any]:
        self._maybe_fail("update")
        self.updated.append((ruleset_id, payload))
        for idx, rs in enumerate(self.rulesets):
            if int(rs["id"]) == ruleset_id:
                self.rulesets[idx] = {"id": ruleset_id, **payload}
                return dict(self.rulesets[idx])
        raise AssertionError(f"Unknown ruleset {ruleset_id}")

    def delete_repository_ruleset(self, owner: str, repo: str, ruleset_id: int) -> None:
        self._maybe_fail("delete")
        self.deleted.append(ruleset_id)
        self.rulesets = [r for r in self.rulesets if int(r["id"]) != ruleset_id]

    def get_repository(self, owner: str, repo: str) -> dict[str, Any]:
        self._maybe_fail("get_repo")
        return {"full_name": f"{owner}/{repo}", "allow_auto_merge": self.allow_auto_merge}

    def update_repository(
        self, owner: str, repo: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        self._maybe_fail("patch_repo")
        self.repo_patches.append(dict(payload))
        if "allow_auto_merge" in payload:
            self.allow_auto_merge = bool(payload["allow_auto_merge"])
        return {"full_name": f"{owner}/{repo}", "allow_auto_merge": self.allow_auto_merge}


def test_build_bisect_gate_ruleset_payload_and_sync_lifecycle() -> None:
    payload = build_bisect_gate_ruleset_payload(integration_id=12345)
    assert payload["name"] == BISECT_GATE_RULESET_NAME
    assert payload["conditions"]["ref_name"]["include"] == ["~DEFAULT_BRANCH"]
    assert payload["bypass_actors"] == [
        {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}
    ]
    checks = payload["rules"][0]["parameters"]["required_status_checks"]
    assert checks == [{"context": CHECK_RUN_NAME, "integration_id": 12345}]

    # Human ruleset and org-level ruleset with the same name must never be modified or deleted.
    gh = _FakeRulesetGitHub(
        rulesets=[
            {"id": 10, "name": "CI Required", "target": "branch", "source_type": "Repository"},
            {"id": 11, "name": BISECT_GATE_RULESET_NAME, "target": "branch", "source_type": "Organization"},
        ],
        allow_auto_merge=False,
    )

    # 1. Every push (auto-merge off) -> creates Bisect 5/5 Gate without flipping allow_auto_merge.
    res1 = sync_repo_github_gate(
        gh,
        full_name="roe-ai/roe-crawlspace",
        reviews_enabled=True,
        trigger_mode="push",
        auto_merge_enabled=False,
        app_id="12345",
    )
    assert res1.ok and res1.gated and res1.ruleset_action == "created"
    assert res1.ruleset_id == 901
    assert gh.repo_patches == []
    assert gh.allow_auto_merge is False

    # 2. Turning Auto-merge 5/5 on -> updates ruleset and flips GitHub allow_auto_merge=True.
    res2 = sync_repo_github_gate(
        gh,
        full_name="roe-ai/roe-crawlspace",
        reviews_enabled=True,
        trigger_mode="push",
        auto_merge_enabled=True,
        tracked_ruleset_id=res1.ruleset_id,
        app_id="12345",
    )
    assert res2.ok and res2.gated and res2.ruleset_action == "updated"
    assert res2.allow_auto_merge_enabled is True
    assert gh.repo_patches == [{"allow_auto_merge": True}]

    # 3. Switching back to manual (@mention, auto-merge off) -> removes ONLY Bisect 5/5 Gate,
    # leaves human ruleset #10 and allow_auto_merge intact.
    res3 = sync_repo_github_gate(
        gh,
        full_name="roe-ai/roe-crawlspace",
        reviews_enabled=True,
        trigger_mode="mention",
        auto_merge_enabled=False,
        tracked_ruleset_id=res2.ruleset_id,
        app_id="12345",
    )
    assert res3.ok and not res3.gated and res3.ruleset_action == "deleted"
    assert res3.ruleset_id is None
    assert gh.deleted == [901]
    assert [r["id"] for r in gh.rulesets] == [10, 11]
    assert gh.allow_auto_merge is True


def test_settings_api_approve_on_5_independent_from_auto_merge(monkeypatch: Any) -> None:
    from roe_bisect.repo_settings import load_repo_defaults, repo_defaults_to_model_kwargs

    factory = _make_session_factory()
    settings = Settings(_env_file=None, require_auth=False, github_token="ghp_test", github_app_id="777")
    app = create_app(settings_override=settings)

    def _override_db() -> Generator[Session, None, None]:
        with factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    fake_gh = _FakeRulesetGitHub()
    monkeypatch.setattr("roe_bisect.server.app.create_github_client", lambda _s: fake_gh)

    with factory() as db:
        repo = Repo(
            full_name="roe-ai/manual-merge-repo",
            name="manual-merge-repo",
            reviews_enabled=True,
            trigger_mode="mention",
            auto_merge_enabled=False,
            auto_approve_on_5=False,
        )
        db.add(repo)
        db.commit()
        repo_id = repo.id

    client = TestClient(app)

    # 1. Turning Approve 5/5 ON creates Bisect 5/5 Gate without enabling GitHub allow_auto_merge.
    r_app = client.patch(f"/api/settings/repos/{repo_id}", json={"auto_approve_on_5": True})
    assert r_app.status_code == 200
    body_app = r_app.json()
    assert body_app["auto_approve_on_5"] is True
    assert body_app["auto_merge_enabled"] is False
    assert body_app["strict_5_gated"] is True
    assert body_app["github_ruleset_id"] == 901
    assert fake_gh.allow_auto_merge is False
    assert fake_gh.repo_patches == []

    # 2. Unrelated patch preserves auto_approve_on_5=True and does not hit GitHub ruleset API.
    r_kb = client.patch(f"/api/settings/repos/{repo_id}", json={"kb_enabled": True})
    assert r_kb.status_code == 200
    assert r_kb.json()["auto_approve_on_5"] is True
    assert r_kb.json()["auto_merge_enabled"] is False
    assert r_kb.json()["github_gate_sync"] is None

    # 3. GET /api/settings/repos exposes auto_approve_on_5 alongside auto_merge_enabled.
    r_list = client.get("/api/settings/repos")
    assert r_list.status_code == 200
    item = r_list.json()["items"][0]
    assert item["auto_approve_on_5"] is True
    assert item["auto_merge_enabled"] is False
    assert item["strict_5_gated"] is True

    # 4. Enabling Auto-merge 5/5 keeps auto_approve_on_5=True and enables GitHub allow_auto_merge.
    r_am = client.patch(f"/api/settings/repos/{repo_id}", json={"auto_merge_enabled": True})
    assert r_am.status_code == 200
    assert r_am.json()["auto_approve_on_5"] is True
    assert r_am.json()["auto_merge_enabled"] is True
    assert fake_gh.allow_auto_merge is True

    # 5. Turning Auto-merge 5/5 OFF keeps Approve 5/5 ON and keeps Bisect 5/5 Gate ruleset active.
    r_am_off = client.patch(f"/api/settings/repos/{repo_id}", json={"auto_merge_enabled": False})
    assert r_am_off.status_code == 200
    assert r_am_off.json()["auto_approve_on_5"] is True
    assert r_am_off.json()["auto_merge_enabled"] is False
    assert r_am_off.json()["strict_5_gated"] is True
    assert fake_gh.deleted == []

    # 6. Re-enable Auto-merge, then turning Approve 5/5 OFF disables both and removes the ruleset.
    assert client.patch(f"/api/settings/repos/{repo_id}", json={"auto_merge_enabled": True}).status_code == 200
    r_app_off = client.patch(f"/api/settings/repos/{repo_id}", json={"auto_approve_on_5": False})
    assert r_app_off.status_code == 200
    assert r_app_off.json()["auto_approve_on_5"] is False
    assert r_app_off.json()["auto_merge_enabled"] is False
    assert r_app_off.json()["strict_5_gated"] is False
    assert fake_gh.deleted == [901]

    # 7. Bulk update and org defaults preserve independent auto_approve_on_5=True.
    r_bulk = client.patch(
        "/api/settings/repos/bulk",
        json={"repo_ids": [repo_id], "patch": {"auto_approve_on_5": True}},
    )
    assert r_bulk.status_code == 200
    assert r_bulk.json()["updated"] == 1
    with factory() as db:
        refreshed = db.get(Repo, repo_id)
        assert refreshed is not None
        assert refreshed.auto_approve_on_5 is True
        assert refreshed.auto_merge_enabled is False

    r_def = client.put(
        "/api/settings/defaults",
        json={"auto_approve_on_5": True, "auto_merge_enabled": False},
    )
    assert r_def.status_code == 200
    assert r_def.json()["auto_approve_on_5"] is True
    assert r_def.json()["auto_merge_enabled"] is False
    with factory() as db:
        loaded = load_repo_defaults(db)
        kwargs = repo_defaults_to_model_kwargs(loaded)
        assert loaded["auto_approve_on_5"] is True
        assert loaded["auto_merge_enabled"] is False
        assert kwargs["auto_approve_on_5"] is True
        assert kwargs["auto_merge_enabled"] is False

    # Turning defaults auto_merge_enabled=True implies auto_approve_on_5=True; disabling approve disables both.
    r_def2 = client.put("/api/settings/defaults", json={"auto_merge_enabled": True})
    assert r_def2.status_code == 200
    assert r_def2.json()["auto_approve_on_5"] is True
    assert r_def2.json()["auto_merge_enabled"] is True
    r_def3 = client.put("/api/settings/defaults", json={"auto_approve_on_5": False})
    assert r_def3.status_code == 200
    assert r_def3.json()["auto_approve_on_5"] is False
    assert r_def3.json()["auto_merge_enabled"] is False

    # 8. Legacy inconsistent row (auto_merge_enabled=True, auto_approve_on_5=False) keeps Approve 5/5
    # enabled when turning Auto-merge 5/5 off (matching what GET /api/settings/repos displayed).
    with factory() as db:
        legacy_repo = Repo(
            full_name="roe-ai/legacy-am-only",
            name="legacy-am-only",
            reviews_enabled=True,
            trigger_mode="push",
            auto_merge_enabled=True,
            auto_approve_on_5=False,
        )
        db.add(legacy_repo)
        db.commit()
        legacy_id = legacy_repo.id
    r_leg = client.patch(f"/api/settings/repos/{legacy_id}", json={"auto_merge_enabled": False})
    assert r_leg.status_code == 200
    assert r_leg.json()["auto_merge_enabled"] is False
    assert r_leg.json()["auto_approve_on_5"] is True


def test_sync_repo_github_gate_403_handling() -> None:
    gh_403 = _FakeRulesetGitHub(fail_status=403)
    res_gated = sync_repo_github_gate(
        gh_403,
        full_name="roe-ai/roe-crawlspace",
        reviews_enabled=True,
        trigger_mode="push",
        auto_merge_enabled=True,
    )
    assert not res_gated.ok
    assert res_gated.error is not None and "Administration: Read and write" in res_gated.error

    # Ungated repo with no tracked ruleset clears cleanly instead of warning.
    res_ungated = sync_repo_github_gate(
        gh_403,
        full_name="roe-ai/roe-crawlspace",
        reviews_enabled=True,
        trigger_mode="mention",
        auto_merge_enabled=False,
        tracked_ruleset_id=None,
    )
    assert res_ungated.ok and res_ungated.ruleset_action == "noop" and res_ungated.error is None

    # Ungated repo WITH a tracked ruleset still reports the 403 warning so stale rulesets are visible.
    res_stale = sync_repo_github_gate(
        gh_403,
        full_name="roe-ai/roe-crawlspace",
        reviews_enabled=False,
        trigger_mode="push",
        auto_merge_enabled=False,
        tracked_ruleset_id=901,
    )
    assert not res_stale.ok and res_stale.ruleset_id == 901


def test_settings_api_syncs_github_gate_and_rejects_opened(monkeypatch: Any) -> None:
    factory = _make_session_factory()
    settings = Settings(_env_file=None, require_auth=False, github_token="ghp_test", github_app_id="777")
    app = create_app(settings_override=settings)

    def _override_db() -> Generator[Session, None, None]:
        with factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    fake_gh = _FakeRulesetGitHub()
    monkeypatch.setattr("roe_bisect.server.app.create_github_client", lambda _s: fake_gh)

    with factory() as db:
        repo = Repo(
            full_name="roe-ai/roe-crawlspace",
            name="roe-crawlspace",
            reviews_enabled=True,
            trigger_mode="mention",
            auto_merge_enabled=False,
            auto_approve_on_5=False,
        )
        db.add(repo)
        db.commit()
        repo_id = repo.id

    client = TestClient(app)
    # Legacy 'opened' trigger mode is rejected.
    assert client.patch(f"/api/settings/repos/{repo_id}", json={"trigger_mode": "opened"}).status_code == 422

    # Unrelated patch (kb_enabled) does NOT hit GitHub ruleset API.
    r_kb = client.patch(f"/api/settings/repos/{repo_id}", json={"kb_enabled": True})
    assert r_kb.status_code == 200
    assert r_kb.json()["github_gate_sync"] is None
    assert fake_gh.created == []

    # Enabling auto_merge_enabled creates ruleset, enables allow_auto_merge, and keeps auto_approve_on_5 synced.
    r_on = client.patch(f"/api/settings/repos/{repo_id}", json={"auto_merge_enabled": True})
    assert r_on.status_code == 200
    body_on = r_on.json()
    assert body_on["strict_5_gated"] is True
    assert body_on["github_ruleset_id"] == 901
    assert body_on["github_gate_sync_error"] is None
    assert body_on["github_gate_sync"]["ruleset_action"] == "created"
    assert fake_gh.allow_auto_merge is True
    with factory() as db:
        refreshed = db.get(Repo, repo_id)
        assert refreshed is not None
        assert refreshed.auto_merge_enabled is True
        assert refreshed.auto_approve_on_5 is True

    # Simulate 403 on retry endpoint and verify error is persisted cleanly.
    fake_gh.fail_status = 403
    r_retry = client.post(f"/api/settings/repos/{repo_id}/sync-gate")
    assert r_retry.status_code == 200
    assert r_retry.json()["status"] == "warning"
    assert "Administration: Read and write" in (r_retry.json()["github_gate_sync_error"] or "")


def test_webhook_check_runs_for_gated_and_ungated_repos() -> None:
    factory = _make_session_factory()
    settings = Settings(_env_file=None, github_org="roe-ai", auth_scope="org", require_auth=False)

    class _CheckRunGH:
        def __init__(self) -> None:
            self.check_runs: list[dict[str, Any]] = []

        def __enter__(self) -> _CheckRunGH:
            return self

        def __exit__(self, *_a: object) -> None:
            pass

        def create_check_run(self, owner: str, repo: str, **kwargs: Any) -> dict[str, Any]:
            self.check_runs.append({"owner": owner, "repo": repo, **kwargs})
            return {"id": 300 + len(self.check_runs)}

        def list_pr_reviews(self, *_a: Any, **_kw: Any) -> list[dict[str, Any]]:
            return []

    repo_ids = {"manual": 10, "push-gated": 11, "mention-automerge": 12}

    def _pr_payload(
        repo_name: str,
        *,
        action: str = "opened",
        pr_num: int = 1,
        sha: str = "a" * 40,
        author: str = "alice",
        draft: bool = False,
    ) -> dict[str, Any]:
        return {
            "action": action,
            "repository": {
                "id": repo_ids[repo_name],
                "full_name": f"roe-ai/{repo_name}",
                "name": repo_name,
                "default_branch": "main",
                "owner": {"login": "roe-ai"},
            },
            "sender": {"login": author},
            "pull_request": {
                "id": repo_ids[repo_name] * 1000 + pr_num,
                "number": pr_num,
                "title": "PR",
                "state": "open",
                "draft": draft,
                "user": {"login": author},
                "base": {"ref": "main", "sha": "0" * 40},
                "head": {"ref": "feat", "sha": sha, "repo": {"full_name": f"roe-ai/{repo_name}"}},
            },
        }

    with factory() as db:
        db.add_all(
            [
                Repo(
                    full_name="roe-ai/manual",
                    name="manual",
                    reviews_enabled=True,
                    trigger_mode="mention",
                    auto_merge_enabled=False,
                ),
                Repo(
                    full_name="roe-ai/push-gated",
                    name="push-gated",
                    reviews_enabled=True,
                    trigger_mode="push",
                    auto_merge_enabled=False,
                    excluded_authors=["dependabot[bot]"],
                ),
                Repo(
                    full_name="roe-ai/mention-automerge",
                    name="mention-automerge",
                    reviews_enabled=True,
                    trigger_mode="mention",
                    auto_merge_enabled=True,
                ),
            ]
        )
        db.commit()

    # 1. Ungated manual repo posts no check runs.
    gh1 = _CheckRunGH()
    with factory() as db:
        handle_github_webhook(db, settings, "pull_request", _pr_payload("manual"), gh_factory=lambda: gh1)  # type: ignore[arg-type,return-value]
        db.commit()
    assert gh1.check_runs == []

    # 2. Push-gated repo: normal PR -> queued; dependabot -> skipped; draft -> skipped.
    gh2 = _CheckRunGH()
    with factory() as db:
        res_open = handle_github_webhook(
            db, settings, "pull_request", _pr_payload("push-gated", pr_num=1), gh_factory=lambda: gh2  # type: ignore[arg-type,return-value]
        )
        handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_payload("push-gated", pr_num=2, sha="b" * 40, author="dependabot[bot]"),
            gh_factory=lambda: gh2,  # type: ignore[arg-type,return-value]
        )
        handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_payload("push-gated", pr_num=3, sha="c" * 40, draft=True),
            gh_factory=lambda: gh2,  # type: ignore[arg-type,return-value]
        )
        db.commit()
        job = db.get(ReviewJob, res_open["queued_job_id"])
        assert job is not None and job.check_run_id == 301
    assert [(c["status"], c.get("conclusion")) for c in gh2.check_runs] == [
        ("queued", None),
        ("completed", "skipped"),
        ("completed", "skipped"),
    ]

    # 3. Mention + Auto-merge 5/5 repo: PR open posts action_required, then @bisect posts queued.
    gh3 = _CheckRunGH()
    with factory() as db:
        handle_github_webhook(
            db,
            settings,
            "pull_request",
            _pr_payload("mention-automerge", pr_num=7, sha="d" * 40),
            gh_factory=lambda: gh3,  # type: ignore[arg-type,return-value]
        )
        res_comment = handle_github_webhook(
            db,
            settings,
            "issue_comment",
            {
                "action": "created",
                "repository": {
                    "id": 12,
                    "full_name": "roe-ai/mention-automerge",
                    "name": "mention-automerge",
                    "owner": {"login": "roe-ai"},
                },
                "issue": {"number": 7, "pull_request": {}, "user": {"login": "alice"}},
                "comment": {"id": 55, "body": "@bisect please review", "user": {"login": "alice"}},
            },
            gh_factory=lambda: gh3,  # type: ignore[arg-type,return-value]
        )
        assert res_comment["status"] == "queued"
        db.commit()
    assert [(c["status"], c.get("conclusion")) for c in gh3.check_runs] == [
        ("completed", "action_required"),
        ("queued", None),
    ]


def test_worker_strict_5_check_conclusions_and_bundled_approve_automerge() -> None:
    factory = _make_session_factory()
    settings = Settings(
        _env_file=None, github_org="roe-ai", backend="gemini-api", auth_scope="org", require_auth=False
    )
    sha = "f" * 40

    class _WorkerGH:
        token = "test-token"

        def __init__(
            self,
            *,
            pr_github_id: int,
            allow_auto_merge_error: bool = False,
            prior_approval: bool = False,
        ) -> None:
            self.pr_github_id = pr_github_id
            self.allow_auto_merge_error = allow_auto_merge_error
            self.prior_approval = prior_approval
            self.check_runs: list[dict[str, Any]] = []
            self.reviews: list[dict[str, Any]] = []
            self.dismissed: list[int] = []
            self.auto_merges: list[tuple[str, str, str | None]] = []

        def close(self) -> None:
            pass

        def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
            return {
                "id": self.pr_github_id,
                "node_id": f"PR_node_{self.pr_github_id}",
                "number": number,
                "title": "Test PR",
                "state": "open",
                "draft": False,
                "author_association": "MEMBER",
                "user": {"login": "alice"},
                "base": {"ref": "main", "sha": "0" * 40},
                "head": {"ref": "feat", "sha": sha, "repo": {"full_name": f"{owner}/{repo}"}},
                "labels": [],
            }

        def list_pr_review_threads(self, *_a: Any) -> list[dict[str, Any]]:
            return []

        def list_pr_issue_comments(self, *_a: Any) -> list[dict[str, Any]]:
            return []

        def create_issue_comment(self, *_a: Any) -> dict[str, Any]:
            return {"id": 101}

        def create_pull_request_review(self, _o: str, _r: str, _n: int, **kwargs: Any) -> dict[str, Any]:
            self.reviews.append(kwargs)
            return {"id": 200 + len(self.reviews)}

        def list_pr_reviews(self, *_a: Any) -> list[dict[str, Any]]:
            if not self.prior_approval:
                return []
            return [
                {
                    "id": 888,
                    "state": "APPROVED",
                    "commit_id": sha,
                    "user": {"login": "roe-bisect[bot]"},
                }
            ]

        def dismiss_pull_request_review(self, _o: str, _r: str, _n: int, review_id: int, **_kw: Any) -> dict[str, Any]:
            self.dismissed.append(review_id)
            return {}

        def list_pr_review_comments(self, *_a: Any) -> list[dict[str, Any]]:
            return []

        def create_check_run(self, _o: str, _r: str, **kwargs: Any) -> dict[str, Any]:
            self.check_runs.append({"op": "create", **kwargs})
            return {"id": 500}

        def update_check_run(self, _o: str, _r: str, check_run_id: int, **kwargs: Any) -> dict[str, Any]:
            self.check_runs.append({"op": "update", "id": check_run_id, **kwargs})
            return {"id": check_run_id}

        def enable_auto_merge(
            self, pull_request_node_id: str, merge_method: str = "SQUASH", expected_head_oid: str | None = None
        ) -> dict[str, Any]:
            if self.allow_auto_merge_error:
                raise RuntimeError("Pull request Auto merge is not allowed for this repository")
            self.auto_merges.append((pull_request_node_id, merge_method, expected_head_oid))
            return {"ok": True}

    class _Mirrors:
        @contextmanager
        def checkout_worktree(self, *_a: Any, **_kw: Any) -> Generator[object, None, None]:
            yield object()

    class _Rev:
        def __init__(self, res: ReviewResult) -> None:
            self._res = res

        def review(self, *_a: Any, **_kw: Any) -> ReviewResult:
            return self._res

    def _run_case(
        *,
        repo_name: str,
        trigger_mode: str,
        auto_merge_enabled: bool,
        score: int,
        prior_check_run_id: int | None = None,
        allow_auto_merge_error: bool = False,
        prior_approval: bool = False,
    ) -> _WorkerGH:
        with factory() as db:
            repo = Repo(
                full_name=f"roe-ai/{repo_name}",
                name=repo_name,
                reviews_enabled=True,
                trigger_mode=trigger_mode,
                auto_merge_enabled=auto_merge_enabled,
                merge_method="SQUASH",
            )
            db.add(repo)
            db.flush()
            job = ReviewJob(
                repo_id=repo.id,
                pr_number=5,
                head_sha=sha,
                triggered_by="alice",
                status="queued",
                check_run_id=prior_check_run_id,
            )
            db.add(job)
            db.commit()
            jid = job.id
        findings = (
            [
                CandidateFinding(
                    path="app.py",
                    start_line=1,
                    end_line=2,
                    severity="P2",
                    title="Minor issue",
                    body="details",
                    verification_note="verified",
                )
            ]
            if score < 5
            else []
        )
        res = ReviewResult(
            repo_full_name=f"roe-ai/{repo_name}",
            pr_number=5,
            base_sha="0" * 40,
            head_sha=sha,
            model="gemini-4-neon",
            thinking_level="low",
            confidence_score=score,
            verifier_completed=True,
            findings=findings,
        )
        gh = _WorkerGH(
            pr_github_id=1000 + jid,
            allow_auto_merge_error=allow_auto_merge_error,
            prior_approval=prior_approval,
        )
        status = process_review_job(
            factory,
            settings,
            jid,
            gh_factory=lambda: gh,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _Mirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _Rev(res),
        )
        assert status == "completed"
        return gh

    # 1. Ungated manual repo (< 5/5) -> neutral (non-blocking).
    gh_manual = _run_case(repo_name="manual-r", trigger_mode="mention", auto_merge_enabled=False, score=4)
    assert gh_manual.check_runs[-1]["conclusion"] == "neutral"

    # 2. Push-gated repo without auto-merge (< 5/5) -> failure (blocks merge), transitions queued -> in_progress -> completed.
    gh_push_fail = _run_case(
        repo_name="push-r",
        trigger_mode="push",
        auto_merge_enabled=False,
        score=4,
        prior_check_run_id=777,
    )
    assert gh_push_fail.check_runs[0]["op"] == "update" and gh_push_fail.check_runs[0]["id"] == 777
    assert gh_push_fail.check_runs[0]["status"] == "in_progress"
    assert gh_push_fail.check_runs[-1]["conclusion"] == "failure"
    assert not any(r.get("event") == "APPROVE" for r in gh_push_fail.reviews)

    # 3. Auto-merge 5/5 on < 5/5 -> failure + dismisses stale Bisect approval.
    gh_am_fail = _run_case(
        repo_name="am-fail-r",
        trigger_mode="push",
        auto_merge_enabled=True,
        score=4,
        prior_approval=True,
    )
    assert gh_am_fail.check_runs[-1]["conclusion"] == "failure"
    assert gh_am_fail.dismissed == [888]
    assert gh_am_fail.auto_merges == []

    # 4. Auto-merge 5/5 on clean 5/5 when GitHub repo has allow_auto_merge=False:
    # still posts APPROVE, logs AutoMergeEvent(action='error'), and STILL passes check run as success!
    gh_am_ok = _run_case(
        repo_name="am-ok-r",
        trigger_mode="push",
        auto_merge_enabled=True,
        score=5,
        allow_auto_merge_error=True,
    )
    assert any(r.get("event") == "APPROVE" for r in gh_am_ok.reviews)
    assert gh_am_ok.check_runs[-1]["conclusion"] == "success"
    with factory() as db:
        events = db.scalars(select(AutoMergeEvent)).all()
        assert any(ev.action == "error" for ev in events)

    # 5. Early exit (unauthorized triggerer) still resolves a webhook-queued check run instead of hanging.
    with factory() as db:
        repo_u = Repo(
            full_name="roe-ai/unauth-r",
            name="unauth-r",
            reviews_enabled=True,
            trigger_mode="push",
            auto_merge_enabled=False,
        )
        db.add(repo_u)
        db.flush()
        job_u = ReviewJob(
            repo_id=repo_u.id,
            pr_number=9,
            head_sha=sha,
            triggered_by="outsider",
            status="queued",
            check_run_id=612,
        )
        db.add(job_u)
        db.commit()
        jid_u = job_u.id
    gh_u = _WorkerGH(pr_github_id=9009)
    personal_settings = Settings(
        _env_file=None,
        github_org="roe-ai",
        backend="agy",
        auth_scope="personal",
        allowed_triggers="jordan",
        require_auth=False,
    )
    res_u = process_review_job(
        factory,
        personal_settings,
        jid_u,
        gh_factory=lambda: gh_u,  # type: ignore[arg-type,return-value]
        mirror_factory=lambda _t: _Mirrors(),  # type: ignore[arg-type,return-value]
        reviewer_factory=lambda _s: _Rev(
            ReviewResult(
                repo_full_name="roe-ai/unauth-r",
                pr_number=9,
                base_sha="0" * 40,
                head_sha=sha,
                model="gemini-4-neon",
                thinking_level="low",
                confidence_score=5,
                verifier_completed=True,
            )
        ),
    )
    assert res_u == "failed"
    assert gh_u.check_runs[-1]["op"] == "update"
    assert gh_u.check_runs[-1]["id"] == 612
    assert gh_u.check_runs[-1]["conclusion"] == "action_required"

    # 6. If head_sha advances after a queued check run, worker cancels old check run and creates a new one on live SHA.
    old_sha = "1" * 40
    with factory() as db:
        repo_adv = Repo(
            full_name="roe-ai/adv-r",
            name="adv-r",
            reviews_enabled=True,
            trigger_mode="push",
            auto_merge_enabled=False,
        )
        db.add(repo_adv)
        db.flush()
        job_adv = ReviewJob(
            repo_id=repo_adv.id,
            pr_number=11,
            head_sha=old_sha,
            triggered_by="alice",
            status="queued",
            check_run_id=613,
        )
        db.add(job_adv)
        db.commit()
        jid_adv = job_adv.id
    gh_adv = _WorkerGH(pr_github_id=9011)
    res_adv = process_review_job(
        factory,
        settings,
        jid_adv,
        gh_factory=lambda: gh_adv,  # type: ignore[arg-type,return-value]
        mirror_factory=lambda _t: _Mirrors(),  # type: ignore[arg-type,return-value]
        reviewer_factory=lambda _s: _Rev(
            ReviewResult(
                repo_full_name="roe-ai/adv-r",
                pr_number=11,
                base_sha="0" * 40,
                head_sha=sha,
                model="gemini-4-neon",
                thinking_level="low",
                confidence_score=5,
                verifier_completed=True,
            )
        ),
    )
    assert res_adv == "completed"
    assert gh_adv.check_runs[0]["op"] == "update" and gh_adv.check_runs[0]["id"] == 613
    assert gh_adv.check_runs[0]["conclusion"] == "cancelled"
    assert gh_adv.check_runs[1]["op"] == "create" and gh_adv.check_runs[1]["head_sha"] == sha
    assert gh_adv.check_runs[-1]["id"] == 500 and gh_adv.check_runs[-1]["conclusion"] == "success"


def test_approve_on_5_without_auto_merge_end_to_end() -> None:
    factory = _make_session_factory()
    settings = Settings(
        _env_file=None, github_org="roe-ai", backend="gemini-api", auth_scope="org", require_auth=False
    )
    sha = "e" * 40

    class _ApproveOnlyGH:
        token = "test-token"

        def __init__(
            self,
            *,
            pr_github_id: int,
            labels: list[str] | None = None,
            prior_approval: bool = False,
            fail_approve: bool = False,
        ) -> None:
            self.pr_github_id = pr_github_id
            self.labels = list(labels or [])
            self.prior_approval = prior_approval
            self.fail_approve = fail_approve
            self.check_runs: list[dict[str, Any]] = []
            self.reviews: list[dict[str, Any]] = []
            self.dismissed: list[int] = []
            self.auto_merges: list[tuple[str, str, str | None]] = []

        def __enter__(self) -> _ApproveOnlyGH:
            return self

        def __exit__(self, *_a: object) -> None:
            pass

        def close(self) -> None:
            pass

        def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
            return {
                "id": self.pr_github_id,
                "node_id": f"PR_node_{self.pr_github_id}",
                "number": number,
                "title": "Dependent PR",
                "state": "open",
                "draft": False,
                "author_association": "MEMBER",
                "user": {"login": "alice"},
                "base": {"ref": "main", "sha": "0" * 40},
                "head": {"ref": "feat", "sha": sha, "repo": {"full_name": f"{owner}/{repo}"}},
                "labels": [{"name": lbl} for lbl in self.labels],
            }

        def list_pr_review_threads(self, *_a: Any) -> list[dict[str, Any]]:
            return []

        def list_pr_issue_comments(self, *_a: Any) -> list[dict[str, Any]]:
            return []

        def create_issue_comment(self, *_a: Any) -> dict[str, Any]:
            return {"id": 101}

        def create_pull_request_review(self, _o: str, _r: str, _n: int, **kwargs: Any) -> dict[str, Any]:
            if self.fail_approve and kwargs.get("event") == "APPROVE":
                raise RuntimeError("Review submission forbidden")
            self.reviews.append(kwargs)
            return {"id": 200 + len(self.reviews)}

        def list_pr_reviews(self, *_a: Any) -> list[dict[str, Any]]:
            if not self.prior_approval:
                return []
            return [
                {
                    "id": 888,
                    "state": "APPROVED",
                    "commit_id": sha,
                    "user": {"login": "roe-bisect[bot]"},
                }
            ]

        def dismiss_pull_request_review(
            self, _o: str, _r: str, _n: int, review_id: int, **_kw: Any
        ) -> dict[str, Any]:
            self.dismissed.append(review_id)
            return {}

        def list_pr_review_comments(self, *_a: Any) -> list[dict[str, Any]]:
            return []

        def create_check_run(self, _o: str, _r: str, **kwargs: Any) -> dict[str, Any]:
            self.check_runs.append({"op": "create", **kwargs})
            return {"id": 500 + len(self.check_runs)}

        def update_check_run(self, _o: str, _r: str, check_run_id: int, **kwargs: Any) -> dict[str, Any]:
            self.check_runs.append({"op": "update", "id": check_run_id, **kwargs})
            return {"id": check_run_id}

        def enable_auto_merge(
            self, pull_request_node_id: str, merge_method: str = "SQUASH", expected_head_oid: str | None = None
        ) -> dict[str, Any]:
            self.auto_merges.append((pull_request_node_id, merge_method, expected_head_oid))
            return {"ok": True}

    class _Mirrors:
        @contextmanager
        def checkout_worktree(self, *_a: Any, **_kw: Any) -> Generator[object, None, None]:
            yield object()

    class _Rev:
        def __init__(self, res: ReviewResult) -> None:
            self._res = res

        def review(self, *_a: Any, **_kw: Any) -> ReviewResult:
            return self._res

    def _run_approve_case(
        *,
        repo_name: str,
        score: int,
        labels: list[str] | None = None,
        prior_approval: bool = False,
        fail_approve: bool = False,
    ) -> tuple[_ApproveOnlyGH, int]:
        with factory() as db:
            repo = Repo(
                full_name=f"roe-ai/{repo_name}",
                name=repo_name,
                reviews_enabled=True,
                trigger_mode="mention",
                auto_merge_enabled=False,
                auto_approve_on_5=True,
                merge_method="SQUASH",
            )
            db.add(repo)
            db.flush()
            job = ReviewJob(
                repo_id=repo.id,
                pr_number=14,
                head_sha=sha,
                triggered_by="alice",
                status="queued",
            )
            db.add(job)
            db.commit()
            jid = job.id
            rid = repo.id
        findings = (
            [
                CandidateFinding(
                    path="app.py",
                    start_line=1,
                    end_line=2,
                    severity="P1",
                    title="Needs fix",
                    body="details",
                    verification_note="verified",
                )
            ]
            if score < 5
            else []
        )
        res = ReviewResult(
            repo_full_name=f"roe-ai/{repo_name}",
            pr_number=14,
            base_sha="0" * 40,
            head_sha=sha,
            model="gemini-4-neon",
            thinking_level="low",
            confidence_score=score,
            verifier_completed=True,
            findings=findings,
        )
        gh = _ApproveOnlyGH(
            pr_github_id=2000 + jid,
            labels=labels,
            prior_approval=prior_approval,
            fail_approve=fail_approve,
        )
        status = process_review_job(
            factory,
            settings,
            jid,
            gh_factory=lambda: gh,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _Mirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _Rev(res),
        )
        assert status == "completed"
        return gh, rid

    # 1. Clean 5/5 with Approve 5/5 only -> posts APPROVE, does NOT enable auto-merge, logs 'approved'.
    gh_ok, rid_ok = _run_approve_case(repo_name="app-only-ok", score=5)
    approve_reviews = [r for r in gh_ok.reviews if r.get("event") == "APPROVE"]
    assert len(approve_reviews) == 1
    assert "ready for manual merge" in str(approve_reviews[0].get("body") or "")
    assert gh_ok.auto_merges == []
    assert gh_ok.check_runs[-1]["conclusion"] == "success"
    assert "Auto-approved for manual merge" in str(gh_ok.check_runs[-1].get("summary") or "")
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_ok))
        assert ev is not None and ev.action == "approved" and ev.reasons == []

    # 2. < 5/5 with Approve 5/5 -> strict 5/5 gate fails check run, dismisses prior Bisect approval, logs 'blocked'.
    gh_fail, rid_fail = _run_approve_case(repo_name="app-only-fail", score=4, prior_approval=True)
    assert not any(r.get("event") == "APPROVE" for r in gh_fail.reviews)
    assert gh_fail.auto_merges == []
    assert gh_fail.dismissed == [888]
    assert gh_fail.check_runs[-1]["conclusion"] == "failure"
    assert "Auto-approve held:" in str(gh_fail.check_runs[-1].get("summary") or "")
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_fail))
        assert ev is not None and ev.action == "blocked"

    # 3. Clean 5/5 held by opt-out label ('hold') -> does not approve or auto-merge, dismisses prior approval.
    gh_hold, rid_hold = _run_approve_case(
        repo_name="app-only-hold", score=5, labels=["hold"], prior_approval=True
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_hold.reviews)
    assert gh_hold.auto_merges == []
    assert gh_hold.dismissed == [888]
    assert gh_hold.check_runs[-1]["conclusion"] == "success"
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_hold))
        assert ev is not None and ev.action == "blocked" and "opt_out_labels:hold" in ev.reasons

    # 4. GitHub review API failure on clean 5/5 -> logs 'error' and still concludes check run as 'success'.
    gh_err, rid_err = _run_approve_case(repo_name="app-only-err", score=5, fail_approve=True)
    assert gh_err.auto_merges == []
    assert gh_err.check_runs[-1]["conclusion"] == "success"
    assert "Auto-approve failed:" in str(gh_err.check_runs[-1].get("summary") or "")
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_err))
        assert ev is not None and ev.action == "error"

    # 5. Webhook on @mention + Approve 5/5 repo posts action_required on PR open and dismisses stale approval on sync.
    gh_wh = _ApproveOnlyGH(pr_github_id=7777, prior_approval=True)
    with factory() as db:
        db.add(
            Repo(
                github_id=8801,
                full_name="roe-ai/mention-approve",
                name="mention-approve",
                reviews_enabled=True,
                trigger_mode="mention",
                auto_merge_enabled=False,
                auto_approve_on_5=True,
            )
        )
        db.commit()
    pr_open_payload = {
        "action": "opened",
        "repository": {
            "id": 8801,
            "full_name": "roe-ai/mention-approve",
            "name": "mention-approve",
            "default_branch": "main",
            "owner": {"login": "roe-ai"},
        },
        "sender": {"login": "alice"},
        "pull_request": {
            "id": 8801001,
            "number": 1,
            "title": "PR",
            "state": "open",
            "draft": False,
            "user": {"login": "alice"},
            "base": {"ref": "main", "sha": "0" * 40},
            "head": {"ref": "feat", "sha": sha, "repo": {"full_name": "roe-ai/mention-approve"}},
        },
    }
    pr_sync_payload = {
        **pr_open_payload,
        "action": "synchronize",
        "pull_request": {
            **pr_open_payload["pull_request"],
            "head": {"ref": "feat", "sha": "9" * 40, "repo": {"full_name": "roe-ai/mention-approve"}},
        },
    }
    with factory() as db:
        handle_github_webhook(db, settings, "pull_request", pr_open_payload, gh_factory=lambda: gh_wh)  # type: ignore[arg-type,return-value]
        handle_github_webhook(db, settings, "pull_request", pr_sync_payload, gh_factory=lambda: gh_wh)  # type: ignore[arg-type,return-value]
        db.commit()
    assert [(c["status"], c.get("conclusion")) for c in gh_wh.check_runs] == [
        ("completed", "action_required"),
        ("completed", "action_required"),
    ]
    assert gh_wh.dismissed == [888]


def test_github_client_interactive_policy_fails_fast_without_retries() -> None:
    import httpx
    import pytest

    from roe_bisect.github_client import GitHubClient

    attempts = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(503, json={"message": "upstream unavailable"}, request=request)

    gh = GitHubClient(token="ghp_test", timeout=60.0, max_retries=5)
    gh._client = httpx.Client(transport=httpx.MockTransport(_handler))
    gh.set_request_policy(timeout=5.0, max_retries=0)
    try:
        assert gh.max_retries == 0
        assert gh._client.timeout.read == 5.0
        with pytest.raises(httpx.HTTPStatusError):
            gh.rest_get("repos/roe-ai/bisect/rulesets")
        assert attempts == 1
    finally:
        gh.close()


def test_github_client_get_collaborator_permission_levels_and_fail_closed() -> None:
    import httpx

    from roe_bisect.github_client import GitHubClient

    seen_paths: list[str] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        raw_path = request.url.raw_path.decode("ascii")
        seen_paths.append(raw_path)
        if raw_path.endswith("/collaborators/example-dev/permission"):
            return httpx.Response(
                200,
                json={"permission": "admin", "role_name": "admin", "user": {"login": "example-dev"}},
                request=request,
            )
        if raw_path.endswith("/collaborators/alice/permission"):
            return httpx.Response(
                200,
                json={"permission": "write", "role_name": "write", "user": {"login": "alice"}},
                request=request,
            )
        if raw_path.endswith("/collaborators/spoof/permission"):
            return httpx.Response(
                200,
                json={"permission": "admin", "role_name": "admin", "user": {"login": "other-admin"}},
                request=request,
            )
        if raw_path.endswith("/collaborators/outside/permission"):
            return httpx.Response(404, json={"message": "Not Found"}, request=request)
        if raw_path.endswith("/collaborators/forbidden/permission"):
            return httpx.Response(403, json={"message": "Forbidden"}, request=request)
        return httpx.Response(200, json={"permission": "none"}, request=request)

    gh = GitHubClient(token="ghp_test", timeout=10.0, max_retries=0)
    gh._client = httpx.Client(transport=httpx.MockTransport(_handler))
    try:
        assert gh.get_collaborator_permission("roe-ai", "bisect", "example-dev") == "admin"
        assert gh.get_collaborator_permission("roe-ai", "bisect", "alice") == "write"
        assert gh.get_collaborator_permission("roe-ai", "bisect", "spoof") is None
        assert gh.get_collaborator_permission("roe-ai", "bisect", "outside") is None
        assert gh.get_collaborator_permission("roe-ai", "bisect", "forbidden") is None
        assert gh.get_collaborator_permission("roe-ai", "bisect", "") is None
        assert gh.get_collaborator_permission("roe-ai", "bisect", "..") is None
        assert gh.get_collaborator_permission("roe-ai", "bisect", ".") is None
        assert gh.get_collaborator_permission("roe-ai", "bisect", "a/b") == "none"
        assert any("/collaborators/a%2Fb/permission" in p for p in seen_paths)
    finally:
        gh.close()


def test_auto_approve_admins_only_worker_and_settings_flow(tmp_path: Path) -> None:
    import importlib.util

    from alembic.config import Config as AlembicConfig
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from alembic.script import ScriptDirectory
    from sqlalchemy import inspect, text

    from roe_bisect.d1_schema import generate_d1_schema_sql
    from roe_bisect.mcp_server import call_server_mcp_tool

    factory = _make_session_factory()
    settings = Settings(
        _env_file=None,
        github_org="roe-ai",
        backend="gemini-api",
        auth_scope="org",
        require_auth=False,
        shadow_mode=False,
    )
    sha = "b" * 40

    class _AdminGateGH:
        token = "test-token"

        def __init__(
            self,
            *,
            pr_github_id: int,
            author_login: str,
            author_type: str = "User",
            collaborator_permissions: dict[str, str | None] | None = None,
            commits: list[dict[str, Any]] | None = None,
            pr_commit_count: int | None = None,
            raise_perm_error: bool = False,
            raise_commits_error: bool = False,
            prior_approval: bool = False,
        ) -> None:
            self.pr_github_id = pr_github_id
            self.author_login = author_login
            self.author_type = author_type
            self.collaborator_permissions = dict(collaborator_permissions or {})
            self.commits = (
                commits
                if commits is not None
                else [
                    {
                        "sha": sha,
                        "author": {"login": author_login, "type": author_type},
                        "committer": {"login": author_login, "type": author_type},
                        "commit": {"verification": {"verified": False}},
                    }
                ]
            )
            self.pr_commit_count = (
                pr_commit_count if pr_commit_count is not None else len(self.commits)
            )
            self.raise_perm_error = raise_perm_error
            self.raise_commits_error = raise_commits_error
            self.prior_approval = prior_approval
            self.perm_calls: list[tuple[str, str, str]] = []
            self.check_runs: list[dict[str, Any]] = []
            self.reviews: list[dict[str, Any]] = []
            self.dismissed: list[int] = []
            self.auto_merges: list[tuple[str, str, str | None]] = []

        def __enter__(self) -> _AdminGateGH:
            return self

        def __exit__(self, *_a: object) -> None:
            pass

        def close(self) -> None:
            pass

        def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
            return {
                "id": self.pr_github_id,
                "node_id": f"PR_node_{self.pr_github_id}",
                "number": number,
                "title": "Admin-gated PR",
                "state": "open",
                "draft": False,
                "commits": self.pr_commit_count,
                "author_association": "MEMBER",
                "user": {"login": self.author_login, "type": self.author_type},
                "base": {"ref": "main", "sha": "0" * 40},
                "head": {"ref": "feat", "sha": sha, "repo": {"full_name": f"{owner}/{repo}"}},
                "labels": [],
            }

        def get_collaborator_permission(self, owner: str, repo: str, username: str) -> str | None:
            self.perm_calls.append((owner, repo, username))
            if self.raise_perm_error:
                raise RuntimeError("GitHub permission endpoint unavailable")
            return self.collaborator_permissions.get(username.lower())

        def list_pull_request_commits(self, *_a: Any, **_kw: Any) -> list[dict[str, Any]]:
            if self.raise_commits_error:
                raise RuntimeError("GitHub commits endpoint unavailable")
            return list(self.commits)

        def list_pr_review_threads(self, *_a: Any) -> list[dict[str, Any]]:
            return []

        def list_pr_issue_comments(self, *_a: Any) -> list[dict[str, Any]]:
            return []

        def create_issue_comment(self, *_a: Any) -> dict[str, Any]:
            return {"id": 101}

        def create_pull_request_review(self, _o: str, _r: str, _n: int, **kwargs: Any) -> dict[str, Any]:
            self.reviews.append(kwargs)
            return {"id": 200 + len(self.reviews)}

        def list_pr_reviews(self, *_a: Any) -> list[dict[str, Any]]:
            if not self.prior_approval:
                return []
            return [
                {
                    "id": 888,
                    "state": "APPROVED",
                    "commit_id": sha,
                    "user": {"login": "roe-bisect[bot]"},
                }
            ]

        def dismiss_pull_request_review(
            self, _o: str, _r: str, _n: int, review_id: int, **_kw: Any
        ) -> dict[str, Any]:
            self.dismissed.append(review_id)
            return {}

        def list_pr_review_comments(self, *_a: Any) -> list[dict[str, Any]]:
            return []

        def create_check_run(self, _o: str, _r: str, **kwargs: Any) -> dict[str, Any]:
            self.check_runs.append({"op": "create", **kwargs})
            return {"id": 500 + len(self.check_runs)}

        def update_check_run(self, _o: str, _r: str, check_run_id: int, **kwargs: Any) -> dict[str, Any]:
            self.check_runs.append({"op": "update", "id": check_run_id, **kwargs})
            return {"id": check_run_id}

        def enable_auto_merge(
            self, pull_request_node_id: str, merge_method: str = "SQUASH", expected_head_oid: str | None = None
        ) -> dict[str, Any]:
            self.auto_merges.append((pull_request_node_id, merge_method, expected_head_oid))
            return {"ok": True}

    class _Mirrors:
        @contextmanager
        def checkout_worktree(self, *_a: Any, **_kw: Any) -> Generator[object, None, None]:
            yield object()

    class _Rev:
        def __init__(self, res: ReviewResult) -> None:
            self._res = res

        def review(self, *_a: Any, **_kw: Any) -> ReviewResult:
            return self._res

    def _run_case(
        *,
        repo_name: str,
        author_login: str,
        author_type: str = "User",
        trigger_type: str = "pr_synchronize",
        triggered_by: str | None = None,
        collaborator_permissions: dict[str, str | None] | None = None,
        commits: list[dict[str, Any]] | None = None,
        pr_commit_count: int | None = None,
        push_actors: dict[str, str] | None = None,
        raise_perm_error: bool = False,
        raise_commits_error: bool = False,
        prior_approval: bool = False,
    ) -> tuple[_AdminGateGH, int]:
        from roe_bisect.models import CommitPushProvenance

        with factory() as db:
            repo = Repo(
                full_name=f"roe-ai/{repo_name}",
                name=repo_name,
                reviews_enabled=True,
                trigger_mode="push",
                auto_merge_enabled=False,
                auto_approve_on_5=True,
                auto_approve_admins_only=True,
                merge_method="SQUASH",
            )
            db.add(repo)
            db.flush()
            eff_push_actors = (
                dict(push_actors)
                if push_actors is not None
                else ({sha: triggered_by or author_login} if trigger_type in ("pr_opened", "pr_synchronize") else {})
            )
            for p_sha, p_actor in eff_push_actors.items():
                db.add(
                    CommitPushProvenance(
                        repo_id=repo.id,
                        commit_sha=p_sha,
                        pushed_by=p_actor,
                    )
                )
            job = ReviewJob(
                repo_id=repo.id,
                pr_number=21,
                head_sha=sha,
                trigger_type=trigger_type,
                triggered_by=triggered_by if triggered_by is not None else author_login,
                status="queued",
            )
            db.add(job)
            db.commit()
            jid = job.id
            rid = repo.id
        res = ReviewResult(
            repo_full_name=f"roe-ai/{repo_name}",
            pr_number=21,
            base_sha="0" * 40,
            head_sha=sha,
            model="gemini-4-neon",
            thinking_level="low",
            confidence_score=5,
            verifier_completed=True,
            findings=[],
        )
        gh = _AdminGateGH(
            pr_github_id=3000 + jid,
            author_login=author_login,
            author_type=author_type,
            collaborator_permissions=collaborator_permissions,
            commits=commits,
            pr_commit_count=pr_commit_count,
            raise_perm_error=raise_perm_error,
            raise_commits_error=raise_commits_error,
            prior_approval=prior_approval,
        )
        status = process_review_job(
            factory,
            settings,
            jid,
            gh_factory=lambda: gh,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _Mirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _Rev(res),
        )
        assert status == "completed"
        return gh, rid

    # 1. Repo admin on clean 5/5 -> approves for manual merge only (never calls enable_auto_merge).
    gh_admin, rid_admin = _run_case(
        repo_name="admin-ok",
        author_login="example-dev",
        collaborator_permissions={"example-dev": "admin"},
    )
    # Per-call cache avoids redundant permission lookups when author/pusher/committer match.
    assert gh_admin.perm_calls == [("roe-ai", "admin-ok", "example-dev")]
    approve_reviews = [r for r in gh_admin.reviews if r.get("event") == "APPROVE"]
    assert len(approve_reviews) == 1
    assert "repo admin manual merge" in str(approve_reviews[0].get("body") or "")
    assert gh_admin.auto_merges == []
    assert "Auto-approved for repo admin manual merge" in str(gh_admin.check_runs[-1].get("summary") or "")
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_admin))
        assert ev is not None and ev.action == "approved" and ev.reasons == []

    # 1b. Repo admin commit signed by GitHub UI (`web-flow`, verified=True) -> approves.
    gh_webflow, _ = _run_case(
        repo_name="admin-webflow-ok",
        author_login="example-dev",
        collaborator_permissions={"example-dev": "admin"},
        commits=[
            {
                "sha": sha,
                "author": {"login": "example-dev", "type": "User"},
                "committer": {"login": "web-flow", "type": "User"},
                "commit": {"verification": {"verified": True}},
            }
        ],
    )
    assert len([r for r in gh_webflow.reviews if r.get("event") == "APPROVE"]) == 1

    # 1c. Unverified `web-flow` committer -> fails closed.
    gh_webflow_unverified, rid_wf_bad = _run_case(
        repo_name="admin-webflow-unverified",
        author_login="example-dev",
        collaborator_permissions={"example-dev": "admin"},
        commits=[
            {
                "sha": sha,
                "author": {"login": "example-dev", "type": "User"},
                "committer": {"login": "web-flow", "type": "User"},
                "commit": {"verification": {"verified": False}},
            }
        ],
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_webflow_unverified.reviews)
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_wf_bad))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 1d. Non-admin commit pushed onto a repo admin's PR -> blocks and dismisses prior approval.
    gh_mixed, rid_mixed = _run_case(
        repo_name="admin-pr-non-admin-commit",
        author_login="example-dev",
        collaborator_permissions={"example-dev": "admin", "alice": "write"},
        commits=[
            {
                "sha": "1" * 40,
                "author": {"login": "example-dev", "type": "User"},
                "committer": {"login": "example-dev", "type": "User"},
                "commit": {"verification": {"verified": False}},
            },
            {
                "sha": sha,
                "author": {"login": "alice", "type": "User"},
                "committer": {"login": "alice", "type": "User"},
                "commit": {"verification": {"verified": False}},
            },
        ],
        prior_approval=True,
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_mixed.reviews)
    assert gh_mixed.dismissed == [888]
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_mixed))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 1e. Non-admin pusher (`triggered_by`) on pr_synchronize -> blocks even if commit author looks like admin.
    gh_pusher, rid_pusher = _run_case(
        repo_name="admin-pr-non-admin-pusher",
        author_login="example-dev",
        trigger_type="pr_synchronize",
        triggered_by="alice",
        collaborator_permissions={"example-dev": "admin", "alice": "write"},
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_pusher.reviews)
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_pusher))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 1e-ii. Non-admin @bisect mention trigger -> blocked even when commit email matches admin.
    gh_mention_non_admin, rid_mna = _run_case(
        repo_name="admin-pr-mention-by-non-admin",
        author_login="example-dev",
        trigger_type="mention",
        triggered_by="alice",
        collaborator_permissions={"example-dev": "admin", "alice": "write"},
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_mention_non_admin.reviews)
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_mna))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 1e-iii. Spoofed unsigned commit pushed by non-admin (recorded by webhook push_actors),
    # then re-triggered via @bisect by a repo admin -> STILL blocked!
    gh_spoof_webhook = _AdminGateGH(
        pr_github_id=9001,
        author_login="example-dev",
        collaborator_permissions={"example-dev": "admin", "alice": "write"},
    )
    with factory() as db:
        spoof_repo = Repo(
            github_id=9901,
            full_name="roe-ai/admin-pr-spoofed-mention",
            name="admin-pr-spoofed-mention",
            reviews_enabled=True,
            trigger_mode="mention",
            auto_merge_enabled=False,
            auto_approve_on_5=True,
            auto_approve_admins_only=True,
            merge_method="SQUASH",
        )
        db.add(spoof_repo)
        db.commit()
        spoof_rid = spoof_repo.id
    spoof_sync_payload = {
        "action": "synchronize",
        "repository": {
            "id": 9901,
            "full_name": "roe-ai/admin-pr-spoofed-mention",
            "name": "admin-pr-spoofed-mention",
            "default_branch": "main",
            "owner": {"login": "roe-ai"},
        },
        "sender": {"login": "alice"},
        "pull_request": {
            "id": 9001,
            "number": 21,
            "title": "Admin PR",
            "state": "open",
            "draft": False,
            "user": {"login": "example-dev"},
            "base": {"ref": "main", "sha": "0" * 40},
            "head": {"ref": "feat", "sha": sha, "repo": {"full_name": "roe-ai/admin-pr-spoofed-mention"}},
        },
    }
    with factory() as db:
        handle_github_webhook(
            db, settings, "pull_request", spoof_sync_payload, gh_factory=lambda: gh_spoof_webhook  # type: ignore[arg-type,return-value]
        )
        mention_job = ReviewJob(
            repo_id=spoof_rid,
            pr_number=21,
            head_sha=sha,
            trigger_type="mention",
            triggered_by="example-dev",
            status="queued",
        )
        db.add(mention_job)
        db.commit()
        spoof_jid = mention_job.id
    spoof_res = ReviewResult(
        repo_full_name="roe-ai/admin-pr-spoofed-mention",
        pr_number=21,
        base_sha="0" * 40,
        head_sha=sha,
        model="gemini-4-neon",
        thinking_level="low",
        confidence_score=5,
        verifier_completed=True,
        findings=[],
    )
    assert (
        process_review_job(
            factory,
            settings,
            spoof_jid,
            gh_factory=lambda: gh_spoof_webhook,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _Mirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _Rev(spoof_res),
        )
        == "completed"
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_spoof_webhook.reviews)
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == spoof_rid))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 1e-iv. Unsigned commit with NO webhook push provenance triggered by admin mention -> fails closed.
    gh_no_prov, rid_no_prov = _run_case(
        repo_name="admin-pr-unsigned-no-provenance",
        author_login="example-dev",
        trigger_type="mention",
        triggered_by="example-dev",
        collaborator_permissions={"example-dev": "admin"},
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_no_prov.reviews)
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_no_prov))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 1e-v. Signed commit triggered by admin mention (even without webhook push provenance) -> approves.
    gh_signed_mention, _ = _run_case(
        repo_name="admin-pr-signed-mention",
        author_login="example-dev",
        trigger_type="mention",
        triggered_by="example-dev",
        collaborator_permissions={"example-dev": "admin"},
        commits=[
            {
                "sha": sha,
                "author": {"login": "example-dev", "type": "User"},
                "committer": {"login": "example-dev", "type": "User"},
                "commit": {"verification": {"verified": True}},
            }
        ],
    )
    assert len([r for r in gh_signed_mention.reviews if r.get("event") == "APPROVE"]) == 1

    # 1e-vi. Unsigned non-head intermediate commit missing push provenance -> blocks even if head has admin provenance!
    gh_unrec_mid, rid_unrec_mid = _run_case(
        repo_name="admin-pr-unrecorded-mid-commit",
        author_login="example-dev",
        trigger_type="pr_synchronize",
        triggered_by="example-dev",
        collaborator_permissions={"example-dev": "admin"},
        push_actors={sha: "example-dev"},
        commits=[
            {
                "sha": "c" * 40,
                "author": {"login": "example-dev", "type": "User"},
                "committer": {"login": "example-dev", "type": "User"},
                "commit": {"verification": {"verified": False}},
            },
            {
                "sha": sha,
                "author": {"login": "example-dev", "type": "User"},
                "committer": {"login": "example-dev", "type": "User"},
                "commit": {"verification": {"verified": False}},
            },
        ],
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_unrec_mid.reviews)
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_unrec_mid))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 1e-vii. Pre-PR multi-commit push webhook records every commit SHA BEFORE PR creation,
    # concurrent synchronize never clobbers earlier SHAs, and admin PR with all 2 unsigned commits approves!
    from roe_bisect.models import CommitPushProvenance

    pre_sha1 = "d" * 40
    pre_sha2 = sha
    gh_pre = _AdminGateGH(
        pr_github_id=9002,
        author_login="example-dev",
        collaborator_permissions={"example-dev": "admin"},
        commits=[
            {
                "sha": pre_sha1,
                "author": {"login": "example-dev", "type": "User"},
                "committer": {"login": "example-dev", "type": "User"},
                "commit": {"verification": {"verified": False}},
            },
            {
                "sha": pre_sha2,
                "author": {"login": "example-dev", "type": "User"},
                "committer": {"login": "example-dev", "type": "User"},
                "commit": {"verification": {"verified": False}},
            },
        ],
    )
    with factory() as db:
        pre_repo = Repo(
            github_id=9902,
            full_name="roe-ai/pre-pr-multi-commit",
            name="pre-pr-multi-commit",
            reviews_enabled=True,
            trigger_mode="push",
            auto_merge_enabled=False,
            auto_approve_on_5=True,
            auto_approve_admins_only=True,
        )
        db.add(pre_repo)
        db.commit()
        pre_rid = pre_repo.id

    pre_push_payload = {
        "ref": "refs/heads/feat-multi",
        "after": pre_sha2,
        "sender": {"login": "example-dev"},
        "commits": [{"id": pre_sha1}, {"id": pre_sha2}],
        "repository": {
            "id": 9902,
            "full_name": "roe-ai/pre-pr-multi-commit",
            "name": "pre-pr-multi-commit",
            "default_branch": "main",
            "owner": {"login": "roe-ai"},
        },
    }
    pre_open_payload = {
        "action": "opened",
        "sender": {"login": "example-dev"},
        "repository": pre_push_payload["repository"],
        "pull_request": {
            "id": 9002,
            "number": 21,
            "title": "Multi-commit admin PR",
            "state": "open",
            "draft": False,
            "user": {"login": "example-dev"},
            "base": {"ref": "main", "sha": "0" * 40},
            "head": {"ref": "feat-multi", "sha": pre_sha2, "repo": {"full_name": "roe-ai/pre-pr-multi-commit"}},
        },
    }
    with factory() as db:
        # Push arrives BEFORE PR exists, then PR opened arrives (append-only, never clobbers pre_sha1).
        handle_github_webhook(db, settings, "push", pre_push_payload)
        open_res = handle_github_webhook(
            db, settings, "pull_request", pre_open_payload, gh_factory=lambda: gh_pre  # type: ignore[arg-type,return-value]
        )
        db.commit()
        pre_jid = open_res["queued_job_id"]
        assert pre_jid is not None
        prov_rows = db.scalars(
            select(CommitPushProvenance.commit_sha).where(CommitPushProvenance.repo_id == pre_rid)
        ).all()
        assert {pre_sha1, pre_sha2}.issubset(set(prov_rows))

    pre_res = ReviewResult(
        repo_full_name="roe-ai/pre-pr-multi-commit",
        pr_number=21,
        base_sha="0" * 40,
        head_sha=pre_sha2,
        model="gemini-4-neon",
        thinking_level="low",
        confidence_score=5,
        verifier_completed=True,
        findings=[],
    )
    assert (
        process_review_job(
            factory,
            settings,
            pre_jid,
            gh_factory=lambda: gh_pre,  # type: ignore[arg-type,return-value]
            mirror_factory=lambda _t: _Mirrors(),  # type: ignore[arg-type,return-value]
            reviewer_factory=lambda _s: _Rev(pre_res),
        )
        == "completed"
    )
    assert len([r for r in gh_pre.reviews if r.get("event") == "APPROVE"]) == 1

    # 1e-viii. Pre-PR push by non-admin alice, then repo admin opens PR from that branch -> STILL blocked!
    alice_pre_push = {
        "ref": "refs/heads/feat-tainted",
        "after": "e" * 40,
        "sender": {"login": "alice"},
        "commits": [{"id": "e" * 40}],
        "repository": pre_push_payload["repository"],
    }
    with factory() as db:
        handle_github_webhook(db, settings, "push", alice_pre_push)
        db.commit()
        tainted_actors = db.scalars(
            select(CommitPushProvenance.pushed_by).where(
                CommitPushProvenance.repo_id == pre_rid,
                CommitPushProvenance.commit_sha == "e" * 40,
            )
        ).all()
        assert tainted_actors == ["alice"]

    # 1e-ix. Duplicate IntegrityError inside _record_commit_push_provenance must NOT roll back
    # unflushed outer-transaction PullRequest.head_sha updates when autoflush=False.
    from unittest.mock import patch

    from roe_bisect.models import PullRequest
    from roe_bisect.server.webhooks import _record_commit_push_provenance

    with factory() as db:
        pr_race = db.scalar(
            select(PullRequest).where(PullRequest.repo_id == pre_rid, PullRequest.number == 21)
        )
        assert pr_race is not None
        new_sha_race = "f" * 40
        with factory() as other_db:
            other_db.add(
                CommitPushProvenance(
                    repo_id=pre_rid, commit_sha=new_sha_race, pushed_by="example-dev"
                )
            )
            other_db.commit()
        pr_race.head_sha = new_sha_race
        # Simulate a concurrent insert landing between the pre-check SELECT and savepoint INSERT.
        with patch.object(db, "scalars") as mock_scalars:
            mock_scalars.return_value.all.return_value = []
            _record_commit_push_provenance(db, pre_rid, [new_sha_race], "example-dev")
        db.commit()
        db.refresh(pr_race)
        assert pr_race.head_sha == new_sha_race

    # 1f. Truncated commit list (PR has more commits than fetched) or commit API error -> fails closed.
    gh_trunc, rid_trunc = _run_case(
        repo_name="admin-pr-truncated",
        author_login="example-dev",
        collaborator_permissions={"example-dev": "admin"},
        pr_commit_count=300,
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_trunc.reviews)
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_trunc))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    gh_cerr, rid_cerr = _run_case(
        repo_name="admin-pr-commits-err",
        author_login="example-dev",
        collaborator_permissions={"example-dev": "admin"},
        raise_commits_error=True,
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_cerr.reviews)
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_cerr))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 2. Non-admin org member with write permission -> held, no APPROVE, dismisses stale approval.
    gh_member, rid_member = _run_case(
        repo_name="member-blocked",
        author_login="alice",
        collaborator_permissions={"alice": "write"},
        prior_approval=True,
    )
    assert gh_member.perm_calls == [("roe-ai", "member-blocked", "alice")]
    assert not any(r.get("event") == "APPROVE" for r in gh_member.reviews)
    assert gh_member.auto_merges == []
    assert gh_member.dismissed == [888]
    assert "author_not_repo_admin" in str(gh_member.check_runs[-1].get("summary") or "")
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_member))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 3. Bot PR author -> fail closed without even trusting collaborator permission.
    gh_bot, rid_bot = _run_case(
        repo_name="bot-blocked",
        author_login="cursor[bot]",
        author_type="Bot",
        collaborator_permissions={"cursor[bot]": "admin"},
    )
    assert gh_bot.perm_calls == []
    assert not any(r.get("event") == "APPROVE" for r in gh_bot.reviews)
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_bot))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 4. Permission API error -> fail closed, does not approve.
    gh_err, rid_err = _run_case(
        repo_name="perm-err",
        author_login="example-dev",
        raise_perm_error=True,
    )
    assert not any(r.get("event") == "APPROVE" for r in gh_err.reviews)
    with factory() as db:
        ev = db.scalar(select(AutoMergeEvent).where(AutoMergeEvent.repo_id == rid_err))
        assert ev is not None and ev.action == "blocked" and "author_not_repo_admin" in ev.reasons

    # 5. Settings API (GET, PATCH, bulk PATCH, org defaults) & MCP list_repositories round-trip.
    app = create_app(settings_override=settings)

    def _override_db() -> Generator[Session, None, None]:
        with factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)
    r_patch = client.patch(
        f"/api/settings/repos/{rid_admin}",
        json={"auto_approve_admins_only": False},
    )
    assert r_patch.status_code == 200
    assert r_patch.json()["auto_approve_admins_only"] is False

    r_bulk = client.patch(
        "/api/settings/repos/bulk",
        json={"repo_ids": [rid_admin], "patch": {"auto_approve_admins_only": True}},
    )
    assert r_bulk.status_code == 200
    r_list = client.get("/api/settings/repos")
    assert r_list.status_code == 200
    by_id = {item["id"]: item for item in r_list.json()["items"]}
    assert by_id[rid_admin]["auto_approve_admins_only"] is True

    with factory() as db:
        mcp_repos = call_server_mcp_tool(
            db, settings, user=None, name="list_repositories", args={"search": "admin-ok"}
        )
        assert mcp_repos["repositories"][0]["auto_approve_admins_only"] is True

    r_def = client.put(
        "/api/settings/defaults",
        json={"auto_approve_on_5": True, "auto_approve_admins_only": True, "auto_merge_enabled": False},
    )
    assert r_def.status_code == 200
    assert r_def.json()["auto_approve_admins_only"] is True
    assert r_def.json()["auto_approve_on_5"] is True
    assert r_def.json()["auto_merge_enabled"] is False

    # 6. Alembic 0031 single head, upgrade/downgrade, and D1 SQL parity.
    repo_root = Path(__file__).resolve().parents[2]
    api_root = repo_root / "api"
    cfg = AlembicConfig(str(api_root / "alembic.ini"))
    cfg.set_main_option("script_location", str(api_root / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert len(heads) == 1
    assert "0031_auto_approve_admins_only" in {rev.revision for rev in script.walk_revisions()}

    mig_path = api_root / "alembic" / "versions" / "0031_auto_approve_admins_only.py"
    spec = importlib.util.spec_from_file_location("mig_0031", mig_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    mig_eng = create_engine(f"sqlite:///{tmp_path / 'mig_0031.db'}")
    with mig_eng.begin() as conn:
        conn.execute(text("CREATE TABLE repos (id INTEGER PRIMARY KEY, full_name VARCHAR(255))"))
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mod.upgrade()
            mod.upgrade()  # idempotent
    insp_up = inspect(mig_eng)
    assert "auto_approve_admins_only" in {c["name"] for c in insp_up.get_columns("repos")}
    assert "commit_push_provenance" in set(insp_up.get_table_names())
    assert "ix_commit_push_repo_sha" in {
        ix["name"] for ix in insp_up.get_indexes("commit_push_provenance")
    }
    with mig_eng.begin() as conn:
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mod.downgrade()
    insp_down = inspect(mig_eng)
    assert "auto_approve_admins_only" not in {c["name"] for c in insp_down.get_columns("repos")}
    assert "commit_push_provenance" not in set(insp_down.get_table_names())
    mig_eng.dispose()

    d1_mig = repo_root / "cloud" / "migrations" / "0007_auto_approve_admins_only.sql"
    assert d1_mig.is_file()
    d1_sql = d1_mig.read_text(encoding="utf-8")
    assert "auto_approve_admins_only" in d1_sql
    assert "commit_push_provenance" in d1_sql
    assert "ix_commit_push_repo_sha" in d1_sql
    full_d1_sql = generate_d1_schema_sql()
    assert "auto_approve_admins_only" in full_d1_sql
    assert "commit_push_provenance" in full_d1_sql


def test_github_client_get_commit_check_runs_passes_check_name_param(monkeypatch: Any) -> None:
    from roe_bisect.github_client import GitHubClient

    calls: list[tuple[str, dict[str, Any] | None]] = []

    def _fake_rest_get(path: str, params: dict[str, Any] | None = None) -> Any:
        calls.append((path, dict(params) if params is not None else None))
        return {"check_runs": [{"id": 1, "name": CHECK_RUN_NAME}, "ignored-non-dict"]}

    gh = GitHubClient(token="ghp_test")
    try:
        monkeypatch.setattr(gh, "rest_get", _fake_rest_get)

        runs_default = gh.get_commit_check_runs("roe-ai", "roe-main", "a" * 40)
        assert runs_default == [{"id": 1, "name": CHECK_RUN_NAME}]
        assert calls[-1] == (
            f"repos/roe-ai/roe-main/commits/{'a' * 40}/check-runs",
            {"per_page": 100},
        )

        runs_filtered = gh.get_commit_check_runs(
            "roe-ai", "roe-main", "a" * 40, check_name=CHECK_RUN_NAME
        )
        assert runs_filtered == [{"id": 1, "name": CHECK_RUN_NAME}]
        assert calls[-1] == (
            f"repos/roe-ai/roe-main/commits/{'a' * 40}/check-runs",
            {"per_page": 100, "check_name": CHECK_RUN_NAME},
        )

        # Whitespace-only check_name is omitted cleanly.
        gh.get_commit_check_runs("roe-ai", "roe-main", "a" * 40, check_name="   ")
        assert calls[-1] == (
            f"repos/roe-ai/roe-main/commits/{'a' * 40}/check-runs",
            {"per_page": 100},
        )
    finally:
        gh.close()


class _MergeGroupGH:
    def __init__(
        self,
        pr_head_sha: str,
        runs: list[dict[str, Any]],
        *,
        pr_draft: bool = False,
        raise_on_get_pr: Exception | None = None,
        raise_on_get_runs: Exception | None = None,
        raise_on_create_check: Exception | None = None,
    ) -> None:
        self.pr_head_sha = pr_head_sha
        self.runs = runs
        self.pr_draft = pr_draft
        self.raise_on_get_pr = raise_on_get_pr
        self.raise_on_get_runs = raise_on_get_runs
        self.raise_on_create_check = raise_on_create_check
        self.pr_calls: list[tuple[str, str, int]] = []
        self.check_run_queries: list[tuple[str, str, str, str | None]] = []
        self.created: list[dict[str, Any]] = []
        self.policies: list[tuple[float | None, int | None]] = []

    def __enter__(self) -> _MergeGroupGH:
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def set_request_policy(
        self, *, timeout: float | None = None, max_retries: int | None = None
    ) -> None:
        self.policies.append((timeout, max_retries))

    def get_pull_request(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        self.pr_calls.append((owner, repo, number))
        if self.raise_on_get_pr is not None:
            raise self.raise_on_get_pr
        return {
            "number": number,
            "draft": self.pr_draft,
            "head": {"sha": self.pr_head_sha},
        }

    def get_commit_check_runs(
        self,
        owner: str,
        repo: str,
        ref: str,
        check_name: str | None = None,
    ) -> list[dict[str, Any]]:
        self.check_run_queries.append((owner, repo, ref, check_name))
        if self.raise_on_get_runs is not None:
            raise self.raise_on_get_runs
        return list(self.runs) if ref == self.pr_head_sha else []

    def create_check_run(self, owner: str, repo: str, **kwargs: Any) -> dict[str, Any]:
        if self.raise_on_create_check is not None:
            raise self.raise_on_create_check
        self.created.append({"owner": owner, "repo": repo, **kwargs})
        return {"id": 500 + len(self.created)}


def test_merge_group_webhook_strict_5_gating_and_edge_cases() -> None:
    from roe_bisect.models import Organization, PlatformGitHubApp

    factory = _make_session_factory()
    settings = Settings(
        _env_file=None,
        github_org="roe-ai",
        github_app_id="123",
        auth_scope="org",
        require_auth=False,
    )
    pr_sha = "d" * 40
    group_sha = "e" * 40
    base_sha = "1" * 40
    default_head_ref = f"refs/heads/gh-readonly-queue/main/pr-4908-{'f' * 40}"
    repo_payload = {
        "id": 77,
        "full_name": "roe-ai/roe-main",
        "name": "roe-main",
        "default_branch": "main",
        "owner": {"login": "roe-ai"},
    }

    def _run_entry(
        conclusion: str | None,
        *,
        run_id: int = 10,
        status: str = "completed",
        app_id: int = 123,
        name: str = CHECK_RUN_NAME,
        title: str | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "id": run_id,
            "name": name,
            "status": status,
            "conclusion": conclusion,
            "app": {"id": app_id},
        }
        if title is not None:
            entry["output"] = {"title": title}
        return entry

    def _payload(
        *,
        action: str = "checks_requested",
        head_sha: str | None = group_sha,
        head_ref: str = default_head_ref,
        repo: dict[str, Any] | None = None,
        installation_id: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "action": action,
            "repository": repo if repo is not None else dict(repo_payload),
            "merge_group": {
                "head_sha": head_sha,
                "base_sha": base_sha,
                "head_ref": head_ref,
                "base_ref": "refs/heads/main",
            },
        }
        if installation_id is not None:
            body["installation"] = {"id": installation_id}
        return body

    # 1. Unknown repo (not yet in DB) is ignored cleanly and does not insert a phantom Repo row.
    gh_unknown = _MergeGroupGH(pr_sha, [_run_entry("success")])
    with factory() as db:
        res_unknown = handle_github_webhook(
            db, settings, "merge_group", _payload(), gh_factory=lambda: gh_unknown  # type: ignore[arg-type,return-value]
        )
        db.commit()
        assert db.scalar(select(Repo)) is None
    assert res_unknown["status"] == "ignored"
    assert res_unknown["reason"] == "unknown_repo"
    assert gh_unknown.pr_calls == [] and gh_unknown.created == []

    # Seed roe-ai/roe-main as strict 5/5 gated (trigger_mode="push").
    with factory() as db:
        repo_row = Repo(
            github_id=77,
            full_name="roe-ai/roe-main",
            name="roe-main",
            reviews_enabled=True,
            trigger_mode="push",
            auto_merge_enabled=False,
            auto_approve_on_5=False,
        )
        db.add(repo_row)
        db.commit()
        repo_id = repo_row.id

    def _send(
        gh: _MergeGroupGH,
        *,
        payload: dict[str, Any] | None = None,
        custom_settings: Settings | None = None,
    ) -> dict[str, Any]:
        with factory() as db:
            out = handle_github_webhook(
                db,
                custom_settings or settings,
                "merge_group",
                payload or _payload(),
                gh_factory=lambda: gh,  # type: ignore[arg-type,return-value]
            )
            db.commit()
            return out

    # 2. Passing PR (`success`) -> posts `success` on merge_group.head_sha & passes check_name filter.
    gh_ok = _MergeGroupGH(pr_sha, [_run_entry("success")])
    res_ok = _send(gh_ok)
    assert res_ok["status"] == "ok"
    assert res_ok["conclusion"] == "success"
    assert res_ok["check_run_posted"] is True
    assert gh_ok.pr_calls == [("roe-ai", "roe-main", 4908)]
    assert gh_ok.check_run_queries == [("roe-ai", "roe-main", pr_sha, CHECK_RUN_NAME)]
    assert gh_ok.policies == [(5.0, 1)]
    assert len(gh_ok.created) == 1
    assert gh_ok.created[0]["name"] == CHECK_RUN_NAME
    assert gh_ok.created[0]["head_sha"] == group_sha
    assert gh_ok.created[0]["status"] == "completed"
    assert gh_ok.created[0]["conclusion"] == "success"

    # 3. Excluded author PR (`skipped`, non-draft) -> posts `success` on merge_group.head_sha.
    gh_skip = _MergeGroupGH(
        pr_sha,
        [_run_entry("skipped", title="Skipped (excluded author `dependabot[bot]`)")],
    )
    res_skip = _send(gh_skip)
    assert res_skip["conclusion"] == "success"
    assert gh_skip.created[-1]["conclusion"] == "success"
    assert "skipped" in gh_skip.created[-1]["summary"]

    # 4. Nested base branch in head_ref (e.g. `release/v2`) resolves PR number cleanly.
    gh_nested = _MergeGroupGH(pr_sha, [_run_entry("success")])
    res_nested = _send(
        gh_nested,
        payload=_payload(head_ref=f"refs/heads/gh-readonly-queue/release/v2/pr-4908-{'f' * 40}"),
    )
    assert res_nested["conclusion"] == "success"
    assert gh_nested.pr_calls == [("roe-ai", "roe-main", 4908)]

    # 5. Latest check run wins by ID (older failure + newer success -> success; reverse -> failure).
    gh_newer_ok = _MergeGroupGH(
        pr_sha,
        [_run_entry("failure", run_id=10), _run_entry("success", run_id=20)],
    )
    assert _send(gh_newer_ok)["conclusion"] == "success"
    gh_newer_fail = _MergeGroupGH(
        pr_sha,
        [_run_entry("success", run_id=10), _run_entry("failure", run_id=20)],
    )
    assert _send(gh_newer_fail)["conclusion"] == "failure"

    # 6. Failing, action_required, neutral (strict 5/5 rejects neutral!), in_progress, or missing -> failure.
    for case_runs in (
        [_run_entry("failure")],
        [_run_entry("action_required")],
        [_run_entry("neutral")],
        [_run_entry(None, status="in_progress")],
        [_run_entry(None, status="queued")],
        [],
    ):
        gh_bad = _MergeGroupGH(pr_sha, case_runs)
        res_bad = _send(gh_bad)
        assert res_bad["status"] == "ok"
        assert res_bad["conclusion"] == "failure"
        assert gh_bad.created[-1]["head_sha"] == group_sha
        assert gh_bad.created[-1]["conclusion"] == "failure"

    # 7. Spoofed check run from a different GitHub App cannot pass (or DoS) our app's verdict.
    gh_spoof = _MergeGroupGH(pr_sha, [_run_entry("success", app_id=999)])
    assert _send(gh_spoof)["conclusion"] == "failure"
    gh_other_fail = _MergeGroupGH(
        pr_sha,
        [_run_entry("success", run_id=10, app_id=123), _run_entry("failure", run_id=99, app_id=999)],
    )
    assert _send(gh_other_fail)["conclusion"] == "success"

    # 8. Non-excluded-author `skipped` runs (draft skip, superseded mid-run review, blank title,
    # or live draft=True) MUST fail closed, while excluded-author skips (including usernames
    # containing "draft") pass.
    gh_draft_title = _MergeGroupGH(
        pr_sha,
        [_run_entry("skipped", title="Skipped (draft PR)")],
    )
    assert _send(gh_draft_title)["conclusion"] == "failure"
    gh_superseded = _MergeGroupGH(
        pr_sha,
        [_run_entry("skipped", title="Superseded by newer review")],
    )
    assert _send(gh_superseded)["conclusion"] == "failure"
    gh_generic_skip = _MergeGroupGH(pr_sha, [_run_entry("skipped")])
    assert _send(gh_generic_skip)["conclusion"] == "failure"
    gh_draft_flag = _MergeGroupGH(
        pr_sha,
        [_run_entry("skipped", title="Skipped (excluded author `dependabot[bot]`)")],
        pr_draft=True,
    )
    assert _send(gh_draft_flag)["conclusion"] == "failure"
    gh_draft_author = _MergeGroupGH(
        pr_sha,
        [_run_entry("skipped", title="Skipped (excluded author `draft-bot[bot]`)")],
    )
    assert _send(gh_draft_author)["conclusion"] == "success"

    # 9. Active non-shadow review ReviewJob on same PR+SHA blocks; non-review job does not.
    with factory() as db:
        non_rev_job = ReviewJob(
            repo_id=repo_id,
            pr_number=4908,
            head_sha=pr_sha,
            trigger_type="thread_reply",
            status="queued",
            shadow_mode=False,
        )
        db.add(non_rev_job)
        db.commit()
    assert _send(_MergeGroupGH(pr_sha, [_run_entry("success")]))["conclusion"] == "success"

    with factory() as db:
        active_job = ReviewJob(
            repo_id=repo_id,
            pr_number=4908,
            head_sha=pr_sha,
            trigger_type="mention",
            status="running",
            shadow_mode=False,
        )
        db.add(active_job)
        db.commit()
        active_job_id = active_job.id
    assert _send(_MergeGroupGH(pr_sha, [_run_entry("success")]))["conclusion"] == "failure"
    with factory() as db:
        job_row = db.get(ReviewJob, active_job_id)
        assert job_row is not None
        job_row.status = "completed"
        db.commit()

    # 10. Unparseable head_ref fails closed safely without crashing.
    gh_bad_ref = _MergeGroupGH(pr_sha, [_run_entry("success")])
    res_bad_ref = _send(gh_bad_ref, payload=_payload(head_ref="refs/heads/main"))
    assert res_bad_ref["conclusion"] == "failure"
    assert gh_bad_ref.pr_calls == []
    assert gh_bad_ref.created[-1]["conclusion"] == "failure"

    # 11. GitHub API errors: lookup errors fail closed without leaking exception text;
    # transient check-run/client errors raise HTTP 503 so WebhookDelivery rolls back and retries;
    # permanent 4xx check-run errors (e.g. destroyed merge-group 404/422) return cleanly without retry loops.
    import pytest
    from fastapi import HTTPException

    gh_lookup_err = _MergeGroupGH(
        pr_sha,
        [],
        raise_on_get_runs=RuntimeError("SECRET_UPSTREAM_TOKEN_DETAIL"),
    )
    res_lookup_err = _send(gh_lookup_err)
    assert res_lookup_err["status"] == "ok"
    assert res_lookup_err["conclusion"] == "failure"
    assert res_lookup_err["check_run_posted"] is True
    assert "SECRET_UPSTREAM_TOKEN_DETAIL" not in gh_lookup_err.created[-1]["summary"]

    gh_post_502 = _MergeGroupGH(
        pr_sha,
        [_run_entry("success")],
        raise_on_create_check=httpx.HTTPStatusError(
            "502 Bad Gateway",
            request=httpx.Request("POST", "https://api.github.com/repos/roe-ai/roe-main/check-runs"),
            response=httpx.Response(502),
        ),
    )
    with pytest.raises(HTTPException) as exc_post_502:
        _send(gh_post_502)
    assert exc_post_502.value.status_code == 503

    gh_post_429 = _MergeGroupGH(
        pr_sha,
        [_run_entry("success")],
        raise_on_create_check=httpx.HTTPStatusError(
            "429 Too Many Requests",
            request=httpx.Request("POST", "https://api.github.com/repos/roe-ai/roe-main/check-runs"),
            response=httpx.Response(429),
        ),
    )
    with pytest.raises(HTTPException) as exc_post_429:
        _send(gh_post_429)
    assert exc_post_429.value.status_code == 503

    gh_post_404 = _MergeGroupGH(
        pr_sha,
        [_run_entry("success")],
        raise_on_create_check=httpx.HTTPStatusError(
            "404 Not Found",
            request=httpx.Request("POST", "https://api.github.com/repos/roe-ai/roe-main/check-runs"),
            response=httpx.Response(404),
        ),
    )
    res_post_404 = _send(gh_post_404)
    assert res_post_404["status"] == "ok"
    assert res_post_404["conclusion"] == "success"
    assert res_post_404["check_run_posted"] is False
    assert res_post_404["check_run_id"] is None

    def _broken_factory() -> Any:
        raise RuntimeError("token mint timeout")

    with factory() as db, pytest.raises(HTTPException) as exc_factory:
        handle_github_webhook(
            db, settings, "merge_group", _payload(), gh_factory=_broken_factory
        )
    assert exc_factory.value.status_code == 503

    # 12. Non-`checks_requested` actions (`destroyed`) and malformed payloads are ignored cleanly.
    gh_destroyed = _MergeGroupGH(pr_sha, [_run_entry("success")])
    res_destroyed = _send(gh_destroyed, payload=_payload(action="destroyed"))
    assert res_destroyed["status"] == "ignored"
    assert res_destroyed["action"] == "destroyed"
    assert res_destroyed["reason"] == "not_checks_requested"
    assert gh_destroyed.pr_calls == [] and gh_destroyed.created == []

    gh_zero_sha = _MergeGroupGH(pr_sha, [_run_entry("success")])
    res_zero_sha = _send(gh_zero_sha, payload=_payload(head_sha="0" * 40))
    assert res_zero_sha["status"] == "ignored"
    assert res_zero_sha["reason"] == "missing_head_sha"
    assert gh_zero_sha.created == []

    # 13. Non-strict manual repo, disabled repo, and archived repo are ignored cleanly.
    with factory() as db:
        r = db.get(Repo, repo_id)
        assert r is not None
        r.trigger_mode = "mention"
        r.auto_merge_enabled = False
        r.auto_approve_on_5 = False
        db.commit()
    gh_manual = _MergeGroupGH(pr_sha, [_run_entry("success")])
    res_manual = _send(gh_manual)
    assert res_manual["status"] == "ignored"
    assert res_manual["reason"] == "not_strict_5_gated"
    assert gh_manual.created == []

    # Mention + auto_approve_on_5=True IS strict 5/5 gated and gets evaluated.
    with factory() as db:
        r = db.get(Repo, repo_id)
        assert r is not None
        r.auto_approve_on_5 = True
        db.commit()
    gh_approve_5 = _MergeGroupGH(pr_sha, [_run_entry("success")])
    assert _send(gh_approve_5)["conclusion"] == "success"

    # reviews_enabled=False -> ignored cleanly.
    with factory() as db:
        r = db.get(Repo, repo_id)
        assert r is not None
        r.reviews_enabled = False
        db.commit()
    gh_disabled = _MergeGroupGH(pr_sha, [_run_entry("success")])
    res_disabled = _send(gh_disabled)
    assert res_disabled["status"] == "ignored"
    assert res_disabled["reason"] == "reviews_disabled"
    assert gh_disabled.created == []

    # Archived repo -> ignored cleanly.
    with factory() as db:
        r = db.get(Repo, repo_id)
        assert r is not None
        r.reviews_enabled = True
        r.is_archived = True
        db.commit()
    gh_archived = _MergeGroupGH(pr_sha, [_run_entry("success")])
    res_archived = _send(gh_archived)
    assert res_archived["status"] == "ignored"
    assert res_archived["reason"] == "reviews_disabled"
    assert gh_archived.created == []

    # 14. DB-backed PlatformGitHubApp app_id is resolved and enforced when env github_app_id is unset.
    with factory() as db:
        r = db.get(Repo, repo_id)
        assert r is not None
        r.is_archived = False
        r.trigger_mode = "push"
        db.add(
            PlatformGitHubApp(
                id=1,
                app_id=456,
                app_slug="bisect-cloud",
                client_id="Iv1.test",
                client_secret_ciphertext="enc",
                pem_ciphertext="enc",
                webhook_secret_ciphertext="enc",
            )
        )
        db.commit()
    db_app_settings = Settings(
        _env_file=None,
        github_org="roe-ai",
        github_app_id=None,
        auth_scope="org",
        require_auth=False,
    )
    assert (
        _send(
            _MergeGroupGH(pr_sha, [_run_entry("success", app_id=999)]),
            custom_settings=db_app_settings,
        )["conclusion"]
        == "failure"
    )
    assert (
        _send(
            _MergeGroupGH(pr_sha, [_run_entry("success", app_id=456)]),
            custom_settings=db_app_settings,
        )["conclusion"]
        == "success"
    )

    # 15. Cross-org tenant isolation: org B installation cannot match org A's repo by github_id.
    with factory() as db:
        org_a = Organization(
            github_account_id=1001,
            github_login="org-a",
            installation_id=5001,
            installation_status="active",
        )
        org_b = Organization(
            github_account_id=1002,
            github_login="org-b",
            installation_id=5002,
            installation_status="active",
        )
        db.add_all([org_a, org_b])
        db.flush()
        r = db.get(Repo, repo_id)
        assert r is not None
        r.org_id = org_a.id
        db.commit()
    saas_settings = Settings(
        _env_file=None,
        deployment_mode="saas",
        github_app_id="456",
        require_auth=False,
    )
    gh_xorg = _MergeGroupGH(pr_sha, [_run_entry("success", app_id=456)])
    res_xorg = _send(
        gh_xorg,
        payload=_payload(
            repo={
                "id": 77,
                "full_name": "org-b/roe-main",
                "name": "roe-main",
                "default_branch": "main",
                "owner": {"id": 1002, "login": "org-b"},
            },
            installation_id=5002,
        ),
        custom_settings=saas_settings,
    )
    assert res_xorg["status"] == "ignored"
    assert res_xorg["reason"] == "unknown_repo"
    assert gh_xorg.created == []


def test_merge_group_webhook_http_503_rolls_back_delivery_for_retry(monkeypatch: Any) -> None:
    import hashlib
    import hmac
    import json

    from roe_bisect.models import WebhookDelivery

    factory = _make_session_factory()
    secret = "test-merge-group-secret"
    settings = Settings(
        _env_file=None,
        github_org="roe-ai",
        github_app_id="123",
        github_token="ghp_test",
        github_webhook_secret=secret,
        auth_scope="org",
        require_auth=False,
    )
    pr_sha = "a" * 40
    group_sha = "b" * 40
    with factory() as db:
        db.add(
            Repo(
                github_id=88,
                full_name="roe-ai/roe-main",
                name="roe-main",
                reviews_enabled=True,
                trigger_mode="push",
            )
        )
        db.commit()

    app = create_app(settings_override=settings)

    def _override_db() -> Generator[Session, None, None]:
        with factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db

    gh_fail = _MergeGroupGH(
        pr_sha,
        [{"id": 10, "name": CHECK_RUN_NAME, "status": "completed", "conclusion": "success", "app": {"id": 123}}],
        raise_on_create_check=RuntimeError("transient 502"),
    )
    gh_ok = _MergeGroupGH(
        pr_sha,
        [{"id": 10, "name": CHECK_RUN_NAME, "status": "completed", "conclusion": "success", "app": {"id": 123}}],
    )
    clients = iter([gh_fail, gh_ok])
    monkeypatch.setattr("roe_bisect.server.app.create_github_client", lambda *_a, **_kw: next(clients))

    body_bytes = json.dumps(
        {
            "action": "checks_requested",
            "repository": {
                "id": 88,
                "full_name": "roe-ai/roe-main",
                "name": "roe-main",
                "default_branch": "main",
                "owner": {"login": "roe-ai"},
            },
            "merge_group": {
                "head_sha": group_sha,
                "base_sha": "1" * 40,
                "head_ref": f"refs/heads/gh-readonly-queue/main/pr-4908-{'c' * 40}",
            },
        }
    ).encode("utf-8")
    sig = "sha256=" + hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    headers = {
        "Content-Type": "application/json",
        "X-GitHub-Event": "merge_group",
        "X-GitHub-Delivery": "delivery-merge-group-retry-1",
        "X-Hub-Signature-256": sig,
    }
    client = TestClient(app)

    # First delivery hits transient GitHub error -> HTTP 503 and WebhookDelivery is rolled back.
    r1 = client.post("/webhooks/github", content=body_bytes, headers=headers)
    assert r1.status_code == 503
    with factory() as db:
        assert db.get(WebhookDelivery, "delivery-merge-group-retry-1") is None

    # Queue retry with the exact same delivery ID now succeeds and posts the check run!
    r2 = client.post("/webhooks/github", content=body_bytes, headers=headers)
    assert r2.status_code == 200
    assert r2.json()["conclusion"] == "success"
    assert r2.json()["check_run_posted"] is True
    assert len(gh_ok.created) == 1
    assert gh_ok.created[0]["head_sha"] == group_sha
    with factory() as db:
        assert db.get(WebhookDelivery, "delivery-merge-group-retry-1") is not None
