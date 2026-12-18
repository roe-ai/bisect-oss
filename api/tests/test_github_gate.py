from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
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
