from __future__ import annotations

import json
from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from roe_bisect.config import Settings
from roe_bisect.db import get_db
from roe_bisect.models import Base, EvalCase, EvalRun, PullRequest, Repo
from roe_bisect.reviewer.context import LocalKbReader, assemble_static_context
from roe_bisect.reviewer.schemas import ABLATION_PRESETS
from roe_bisect.reviewer.stacked import format_stacked_prs_block, resolve_stacked_pull_requests
from roe_bisect.server.app import create_app


def _make_factory() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def test_specificity_ranks_narrow_kb_doc_ahead_of_umbrella_and_supports_on_demand(
    tmp_path: Path,
) -> None:
    repo_kb = tmp_path / "roe-atlas"
    (repo_kb / "docs").mkdir(parents=True)
    (repo_kb / "index.md").write_text("# roe-atlas knowledge base\nOverview.", encoding="utf-8")
    (repo_kb / "docs" / "umbrella.md").write_text("# Umbrella\nHuge doc.", encoding="utf-8")
    (repo_kb / "docs" / "registries.md").write_text("# Registries\nSpecific rules.", encoding="utf-8")
    (repo_kb / "manifest.json").write_text(
        json.dumps(
            {
                "tracked_file_count": 1000,
                "domains": [
                    {
                        "path": "docs/umbrella.md",
                        "title": "Backend platform",
                        "summary": "Broad umbrella",
                        "globs": ["backend/**"],
                        "file_count": 740,
                    },
                    {
                        "path": "docs/registries.md",
                        "title": "Registries",
                        "summary": "Registry research rules",
                        "globs": ["backend/research/**"],
                        "file_count": 25,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    reader = LocalKbReader(tmp_path, "roe-ai/roe-atlas")
    ranked, _ = reader.recommend_for_files(["backend/research/registries.py"])
    assert [d["path"] for d in ranked] == ["docs/registries.md", "docs/umbrella.md"]

    ctx = assemble_static_context(
        worktree_root=tmp_path,
        changed_files=["backend/research/registries.py"],
        custom_rules=[],
        kb_reader=reader,
        ablation=ABLATION_PRESETS["A4"],
        inline_kb_docs=False,
        kb_mount_dir=repo_kb,
    )
    assert ctx.kb_docs_loaded == ["index.md"]
    assert "<recommended_knowledge_base_docs" in ctx.static_prefix
    assert f"{repo_kb.resolve()}/docs/registries.md" in ctx.static_prefix
    assert "Specific rules." not in ctx.static_prefix


def test_transitive_stacked_pr_lookup_respects_as_of_cutoff() -> None:
    factory = _make_factory()
    t0 = datetime(2026, 12, 9, 20, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 9, 21, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 9, 22, 0, tzinfo=UTC)
    t_future = datetime(2026, 12, 10, 5, 0, tzinfo=UTC)
    as_of = datetime(2026, 12, 10, 1, 0, tzinfo=UTC)

    with factory() as db:
        repo = Repo(full_name="roe-ai/roe-main", name="roe-main", default_branch="main")
        db.add(repo)
        db.flush()
        db.add_all(
            [
                PullRequest(
                    repo_id=repo.id,
                    number=4897,
                    title="Base lesson tables",
                    state="OPEN",
                    author_login="josh",
                    base_ref="main",
                    head_ref="feat/step-1",
                    created_at_github=t0,
                    updated_at_github=t0,
                ),
                PullRequest(
                    repo_id=repo.id,
                    number=4902,
                    title="Index lessons",
                    state="OPEN",
                    author_login="conrad",
                    base_ref="feat/step-1",
                    head_ref="feat/step-2",
                    created_at_github=t1,
                    updated_at_github=t1,
                ),
                PullRequest(
                    repo_id=repo.id,
                    number=4903,
                    title="Lesson weights",
                    state="OPEN",
                    author_login="conrad",
                    base_ref="feat/step-2",
                    head_ref="feat/step-3",
                    created_at_github=t2,
                    updated_at_github=t2,
                ),
                PullRequest(
                    repo_id=repo.id,
                    number=4904,
                    title="Created after review",
                    state="OPEN",
                    author_login="josh",
                    base_ref="feat/step-3",
                    head_ref="feat/step-4",
                    created_at_github=t_future,
                    updated_at_github=t_future,
                ),
            ]
        )
        db.commit()

        stacked = resolve_stacked_pull_requests(
            repo_full_name="roe-ai/roe-main",
            pr_number=4897,
            base_ref="main",
            head_ref="feat/step-1",
            session=db,
            as_of=as_of,
        )
        assert [(s.number, s.relation) for s in stacked] == [
            (4902, "child"),
            (4903, "descendant_depth_2"),
        ]
        rendered = format_stacked_prs_block(stacked)
        assert "#4903 (descendant_depth_2)" in rendered
        assert "#4904" not in rendered


def test_eval_comparison_cases_endpoint() -> None:
    factory = _make_factory()
    with factory() as db:
        case = EvalCase(
            dataset_name="v1-60pr",
            bucket="A_confirmed_catch",
            repo_full_name="roe-ai/roe-atlas",
            pr_number=463,
            pr_title="Fix research matching",
            base_sha="1111111",
            head_sha="2222222",
            greptile_baseline_json={
                "confidence_score": 3,
                "findings": [
                    {"severity": "P1", "path": "registries.py", "start_line": 10, "title": "Missed ID", "body": "Details"}
                ],
            },
            ground_truth_json=[{"severity": "P1", "path": "registries.py", "title": "Missed ID"}],
        )
        db.add(case)
        db.flush()
        db.add(
            EvalRun(
                experiment_name="exp-v2",
                ablation="A4",
                case_id=case.id,
                confidence_score=3,
                findings_json=[{"severity": "P1", "path": "item_store.py", "start_line": 119, "title": "Placeholder drop", "body": "Body"}],
                prompt_tokens=100_000,
                cached_tokens=90_000,
                cost_usd=0.45,
                latency_ms=95_000,
                recall_score=0.5,
                false_positive_hits=0,
                judge_result_json={
                    "candidate_vs_baseline": "tie",
                    "summary": "Both caught real P1 bugs.",
                    "extra_likely_real_bugs": 1,
                    "extra_likely_noise": 0,
                    "_kb_docs_loaded": ["index.md", "docs/registries.md"],
                    "_stacked_prs": [{"number": 4903, "relation": "descendant_depth_2", "title": "Weights"}],
                    "_dropped_findings": [],
                },
            )
        )
        db.commit()

    app = create_app(settings_override=Settings(_env_file=None, require_auth=False))

    def override_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)

    exps = client.get("/api/evals/experiments").json()["items"]
    assert exps[0]["judge_ties"] == 1
    assert exps[0]["extra_real_bugs"] == 1
    assert exps[0]["avg_cache_hit_pct"] == 90.0

    detail = client.get("/api/evals/experiments/exp-v2/cases").json()
    assert detail["total"] == 1
    row = detail["items"][0]
    assert row["greptile_findings"][0]["title"] == "Missed ID"
    assert row["bisect_findings"][0]["title"] == "Placeholder drop"
    assert row["kb_docs_loaded"] == ["index.md", "docs/registries.md"]
    assert row["stacked_prs"][0]["number"] == 4903


def test_dynamic_thinking_level_router() -> None:
    from roe_bisect.reviewer.routing import choose_thinking_level

    assert choose_thinking_level(mode="low", changed_files=["backend/auth.py"], adds=500, dels=100).level == "low"
    assert choose_thinking_level(mode="auto", changed_files=["tests/test_x.py", "README.md"], adds=200, dels=10).level == "low"
    assert choose_thinking_level(mode="auto", changed_files=["frontend/src/Button.tsx"], adds=12, dels=4).level == "low"
    assert choose_thinking_level(mode="auto", changed_files=["frontend/src/Button/index.tsx"], adds=90, dels=20).level == "medium"
    assert choose_thinking_level(mode="auto", changed_files=["backend/auth/login.py"], adds=12, dels=3).level == "medium"
    assert choose_thinking_level(mode="auto", changed_files=["backend/auth/login.py"], adds=40, dels=5).level == "high"
    assert choose_thinking_level(
        mode="auto", changed_files=["backend/auth/login.py"], adds=120, dels=40, is_incremental=True
    ).level == "medium"
    assert choose_thinking_level(
        mode="auto", changed_files=["frontend/a.ts", "frontend/b.ts"], adds=320, dels=40
    ).level == "medium"
    assert choose_thinking_level(
        mode="auto", changed_files=["frontend/a.ts", "frontend/b.ts"], adds=480, dels=60
    ).level == "high"


def test_on_demand_kb_pointer_table_for_read_kb_doc(tmp_path: Path) -> None:
    repo_kb = tmp_path / "roe-main"
    (repo_kb / "docs").mkdir(parents=True)
    (repo_kb / "index.md").write_text("# index", encoding="utf-8")
    (repo_kb / "docs" / "billing.md").write_text("# billing", encoding="utf-8")
    (repo_kb / "manifest.json").write_text(
        json.dumps(
            {
                "tracked_file_count": 200,
                "domains": [
                    {
                        "path": "docs/billing.md",
                        "title": "Billing",
                        "summary": "Stripe invoices",
                        "globs": ["backend/billing/**"],
                        "file_count": 12,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    reader = LocalKbReader(tmp_path, "roe-ai/roe-main")
    ctx = assemble_static_context(
        worktree_root=tmp_path,
        changed_files=["backend/billing/webhooks.py"],
        custom_rules=[],
        kb_reader=reader,
        ablation=ABLATION_PRESETS["A5-auto"],
        inline_kb_docs=False,
        kb_tool_name="read_kb_doc",
        require_kb_read=True,
    )
    assert "read_kb_doc" in ctx.static_prefix
    assert "`docs/billing.md`" in ctx.static_prefix
    assert ctx.required_kb_paths == ["docs/billing.md"]
    assert ctx.kb_docs_loaded == ["index.md"]


def test_required_kb_read_and_adaptive_tree_summary(tmp_path: Path) -> None:
    from roe_bisect.kb.pipeline import _summarize_tree

    repo_kb = tmp_path / "roe-atlas"
    (repo_kb / "docs").mkdir(parents=True)
    (repo_kb / "index.md").write_text("# index", encoding="utf-8")
    (repo_kb / "docs" / "narrow.md").write_text("# narrow", encoding="utf-8")
    (repo_kb / "docs" / "umbrella.md").write_text("# umbrella", encoding="utf-8")
    (repo_kb / "manifest.json").write_text(
        json.dumps(
            {
                "tracked_file_count": 500,
                "domains": [
                    {"path": "docs/narrow.md", "title": "Narrow", "summary": "s", "globs": ["backend/sub/**"], "file_count": 20},
                    {"path": "docs/umbrella.md", "title": "Umbrella", "summary": "u", "globs": ["backend/**"], "file_count": 400},
                ],
            }
        ),
        encoding="utf-8",
    )
    reader = LocalKbReader(tmp_path, "roe-ai/roe-atlas")
    ctx = assemble_static_context(
        worktree_root=tmp_path,
        changed_files=["backend/sub/a.py", "backend/sub/b.py"],
        custom_rules=[],
        kb_reader=reader,
        ablation=ABLATION_PRESETS["A5-auto"],
        inline_kb_docs=False,
        kb_mount_dir=repo_kb,
        require_kb_read=True,
    )
    assert ctx.required_kb_paths == [f"{repo_kb.resolve()}/docs/narrow.md"]
    assert "**REQUIRED**" in ctx.static_prefix

    files = [f"backend/knowledge/types/merchant_kb/research/f{i}.py" for i in range(40)] + [
        f"backend/knowledge/types/item_kb/research/g{i}.py" for i in range(30)
    ]
    summary = _summarize_tree(files, depth=3, max_bucket_files=60, max_depth=5)
    assert "backend/knowledge/types/merchant_kb: 40 files" in summary
    assert "backend/knowledge/types/item_kb: 30 files" in summary


def test_prefix_order_kb_pagination_diff_excludes_and_rg_path(tmp_path: Path) -> None:
    import subprocess

    from roe_bisect.reviewer.routing import choose_thinking_level
    from roe_bisect.reviewer.worktree import WorktreeSandbox

    # Stacked threshold: 200L stays medium, 320L escalates to high.
    assert choose_thinking_level(
        mode="auto", changed_files=["frontend/a.ts"], adds=160, dels=40, stacked_pr_count=1
    ).level == "medium"
    assert choose_thinking_level(
        mode="auto", changed_files=["frontend/a.ts"], adds=260, dels=60, stacked_pr_count=1
    ).level == "high"

    # Repo-wide instruction + index.md must precede nested subdir rules and reverts; pagination works.
    wt = tmp_path / "repo"
    (wt / "backend" / "sub").mkdir(parents=True)
    (wt / "AGENTS.md").write_text("root rules", encoding="utf-8")
    (wt / "backend" / "CLAUDE.md").write_text("nested rules", encoding="utf-8")
    kb_root = tmp_path / "kb"
    repo_kb = kb_root / "demo"
    (repo_kb / "docs").mkdir(parents=True)
    (repo_kb / "reverts").mkdir(parents=True)
    (repo_kb / "index.md").write_text("# Overview", encoding="utf-8")
    (repo_kb / "docs" / "big.md").write_text("\n".join(f"line {i}" for i in range(1, 21)), encoding="utf-8")
    (repo_kb / "reverts" / "r1.md").write_text(
        "---\naffected_globs: ['backend/**']\n---\nRevert body", encoding="utf-8"
    )
    reader = LocalKbReader(kb_root, "roe-ai/demo")
    paged = reader.read_doc("docs/big.md", start_line=5, end_line=8)
    assert "5: line 5" in paged and "8: line 8" in paged and "9: line 9" not in paged

    ctx = assemble_static_context(
        worktree_root=wt,
        changed_files=["backend/sub/x.py"],
        custom_rules=[],
        kb_reader=reader,
        ablation=ABLATION_PRESETS["A5-auto"],
        inline_kb_docs=False,
        kb_tool_name="read_kb_doc",
    )
    assert ctx.static_prefix.index("root rules") < ctx.static_prefix.index("# Overview")
    assert ctx.static_prefix.index("# Overview") < ctx.static_prefix.index("nested rules")
    assert ctx.static_prefix.index("nested rules") < ctx.static_prefix.index("Revert body")

    # Nested rules still included when no KB exists.
    ctx_nokb = assemble_static_context(
        worktree_root=wt,
        changed_files=["backend/sub/x.py"],
        custom_rules=[],
        kb_reader=None,
        ablation=ABLATION_PRESETS["A5-auto"],
    )
    assert "nested rules" in ctx_nokb.static_prefix

    # Worktree get_diff excludes uv.lock by default and rg_search scopes to path.
    (wt / "a").mkdir()
    (wt / "b").mkdir()
    (wt / "a" / "mod.py").write_text("NEEDLE = 1\n", encoding="utf-8")
    (wt / "b" / "mod.py").write_text("NEEDLE = 2\n", encoding="utf-8")
    (wt / "uv.lock").write_text("v1\n", encoding="utf-8")
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    subprocess.run(["git", "init", "-q"], cwd=wt, check=True)
    subprocess.run(["git", "add", "."], cwd=wt, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=wt, env=env, check=True)
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=wt, text=True).strip()
    (wt / "a" / "mod.py").write_text("NEEDLE = 99\n", encoding="utf-8")
    (wt / "uv.lock").write_text("v2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=wt, check=True)
    subprocess.run(["git", "commit", "-qm", "upd"], cwd=wt, env=env, check=True)
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=wt, text=True).strip()

    sb = WorktreeSandbox(wt, base_sha=base, head_sha=head)
    default_diff = sb.get_diff()
    assert "a/mod.py" in default_diff and "uv.lock" not in default_diff
    assert "uv.lock" in sb.get_diff(paths=["uv.lock"])
    scoped_rg = sb.rg_search("NEEDLE", path="a")
    assert "99" in scoped_rg and "NEEDLE = 2" not in scoped_rg


def test_rebase_safe_incremental_scope_and_open_thread_floor() -> None:
    from roe_bisect.reviewer.agent import resolve_incremental_scope
    from roe_bisect.reviewer.routing import choose_thinking_level

    class _FakeSandbox:
        def __init__(self, incr_files: list[str], incr_adds: int, incr_dels: int) -> None:
            self._incr_files = incr_files
            self._incr_adds = incr_adds
            self._incr_dels = incr_dels

        def list_changed_files(self, *, since_sha: str | None = None) -> list[str]:
            assert since_sha is not None
            return self._incr_files

        def diff_stat(
            self, *, since_sha: str | None = None, paths: list[str] | None = None
        ) -> tuple[int, int, str]:
            assert since_sha is not None and paths is not None
            return self._incr_adds, self._incr_dels, f"{len(paths)} files"

    # Drops 66 unrelated base-branch files pulled in by merging main.
    unrelated = [f"other/f{i}.py" for i in range(66)]
    since, scope, rfiles, radds, rdels, stat = resolve_incremental_scope(
        _FakeSandbox(["pr/a.py", *unrelated], 12, 3),  # type: ignore[arg-type]
        full_files=["pr/a.py", "pr/b.py"],
        full_adds=200,
        full_dels=50,
        full_stat="2 files",
        prev_reviewed_sha="1" * 40,
    )
    assert since == "1" * 40
    assert scope == ["pr/a.py"]
    assert rfiles == ["pr/a.py"] and (radds, rdels) == (12, 3)
    assert "66 unrelated" in stat

    # Incremental tiny fix still holds at medium when unresolved prior threads exist.
    assert choose_thinking_level(
        mode="auto",
        changed_files=["pr/a.py"],
        adds=5,
        dels=2,
        is_incremental=True,
        has_open_threads=True,
    ).level == "medium"
    assert choose_thinking_level(
        mode="auto",
        changed_files=["pr/a.py"],
        adds=5,
        dels=2,
        is_incremental=True,
        has_open_threads=False,
    ).level == "low"


def test_collect_repo_rule_files_skips_near_duplicate_mirrors(tmp_path: Path) -> None:
    from roe_bisect.reviewer.context import collect_repo_rule_files

    shared = "\n".join(f"- Shared repository engineering guideline number {i}." for i in range(1, 21))
    (tmp_path / "AGENTS.md").write_text(f"# Codex\n{shared}\n- Extra codex note here.\n", encoding="utf-8")
    (tmp_path / "CLAUDE.md").write_text(f"# Claude\n{shared}\n- Extra claude note here.\n", encoding="utf-8")
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "AGENTS.md").write_text(
        "- Distinct frontend Codex formatting instruction alpha.", encoding="utf-8"
    )
    (tmp_path / "frontend" / "CLAUDE.md").write_text(
        "- Distinct frontend Claude testing instruction omega.", encoding="utf-8"
    )
    loaded = [rel for rel, _ in collect_repo_rule_files(tmp_path, ["frontend/App.tsx"])]
    assert loaded == ["AGENTS.md", "frontend/AGENTS.md", "frontend/CLAUDE.md"]
