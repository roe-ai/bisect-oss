from pathlib import Path

import pytest

from roe_bisect.kb.mcp_server import RoeKbService
from roe_bisect.kb.verifier import (
    extract_human_blocks,
    merge_human_blocks,
    verify_and_sanitize_citations,
)


def test_citation_verifier_checks_files_and_line_bounds(tmp_path: Path) -> None:
    src = tmp_path / "backend" / "app.py"
    src.parent.mkdir(parents=True)
    src.write_text("a\nb\nc\nd\ne\n")
    md = (
        "Valid: [backend/app.py#L1-L5](https://github.com/roe-ai/roe-main/blob/abcdef1/backend/app.py#L1-L5)\n"
        "Bad lines: [backend/app.py#L2-L99](https://github.com/roe-ai/roe-main/blob/abcdef1/backend/app.py#L2-L99)\n"
        "Missing: [backend/nope.py#L1](https://github.com/roe-ai/roe-main/blob/abcdef1/backend/nope.py#L1)\n"
    )
    rep = verify_and_sanitize_citations(tmp_path, md)
    assert rep.total_links == 3
    assert rep.valid_links == 1
    assert rep.stripped_line_ranges == 1
    assert rep.broken_paths == ["backend/nope.py"]
    assert "#L1-L5" in rep.sanitized_markdown
    assert "#L2-L99" not in rep.sanitized_markdown
    assert "blob/abcdef1/backend/app.py)" in rep.sanitized_markdown
    assert "`backend/nope.py`" in rep.sanitized_markdown


def test_human_blocks_preserved_across_regen() -> None:
    old = "# Title\n\nAuto text\n\n<!-- human:start id=notes -->\nKeep me.\n<!-- human:end -->\n"
    blocks = extract_human_blocks(old)
    merged = merge_human_blocks("# Title\n\nFresh text\n", blocks)
    assert "Keep me." in merged
    # Idempotent when already included
    assert merge_human_blocks(merged, blocks).count("Keep me.") == 1


def test_roe_kb_mcp_service_serves_docs_and_reverts(tmp_path: Path) -> None:
    repo = tmp_path / "roe-main"
    (repo / "docs").mkdir(parents=True)
    (repo / "reverts").mkdir(parents=True)
    (repo / "learnings").mkdir(parents=True)
    (repo / "index.md").write_text("# Roe KB\nOverview")
    (repo / "docs" / "billing.md").write_text("# Billing\nStripe webhook idempotency guard.")
    (repo / "reverts" / "incident-mitigation_4817-20261206-social-7cd5506.md").write_text(
        "# BrightData\nUse NO_RETRY_ERROR_TYPE for HTTP 400."
    )
    (repo / "secret.txt").write_text("do not serve")

    svc = RoeKbService(tmp_path, org="roe-ai")
    kbs = svc.list_knowledge_bases()
    assert kbs["repositories"] == [{"namespaceId": "roe-main", "repoName": "roe-ai/roe-main"}]

    docs = svc.list_documents("roe-ai/roe-main")
    assert "reverts/incident-mitigation_4817-20261206-social-7cd5506.md" in docs["documentPaths"]

    hits = svc.search("roe-main", "NO_RETRY_ERROR_TYPE")
    assert hits["total"] == 1
    assert hits["results"][0]["section"] == "reverts"
    assert hits["untrustedContent"] is True

    with pytest.raises(ValueError):
        svc.get_document("roe-main", "secret.txt")
    with pytest.raises(ValueError):
        svc.get_document("roe-main", "docs/../../etc/passwd.md")


def test_taxonomy_path_normalization_aliases_and_resolution() -> None:
    from roe_bisect.kb.taxonomy import merge_path_aliases, normalize_kb_rel_path, resolve_doc_path

    assert normalize_kb_rel_path("index.md") == "index.md"
    assert normalize_kb_rel_path("./docs/backend/auth.md") == "docs/backend/auth.md"
    assert normalize_kb_rel_path("/docs/auth.md") == "docs/auth.md"
    assert normalize_kb_rel_path("docs/../secret.md") is None
    assert normalize_kb_rel_path("docs\\auth.md") is None
    assert normalize_kb_rel_path("secret.txt") is None
    assert normalize_kb_rel_path("other/file.md") is None

    merged = merge_path_aliases(
        {"docs/auth.md": "docs/core/auth.md", "docs/stale.md": "docs/removed.md"},
        {"docs/core/auth.md": "docs/platform/auth.md", "docs/a.md": "docs/a.md"},
        {"docs/platform/auth.md", "docs/a.md"},
    )
    assert merged == {
        "docs/auth.md": "docs/platform/auth.md",
        "docs/core/auth.md": "docs/platform/auth.md",
    }

    avail = ["index.md", "docs/platform/auth.md", "docs/a/shared.md", "docs/b/shared.md"]
    manifest = {"path_aliases": {"docs/legacy-auth.md": "docs/platform/auth.md"}}
    assert resolve_doc_path("docs/platform/auth.md", avail, manifest) == "docs/platform/auth.md"
    assert resolve_doc_path("docs/legacy-auth.md", avail, manifest) == "docs/platform/auth.md"
    # Unambiguous legacy flat-slug fallback
    assert resolve_doc_path("docs/auth.md", avail, {}) == "docs/platform/auth.md"
    # Ambiguous stem returns None instead of guessing
    assert resolve_doc_path("docs/shared.md", avail, {}) is None


def test_taxonomy_link_and_index_routing_rewrites() -> None:
    from roe_bisect.kb.taxonomy import rewrite_index_routing_table, rewrite_relative_kb_links

    path_map = {
        "docs/auth.md": "docs/platform/auth.md",
        "docs/ui.md": "docs/frontend/ui.md",
    }
    raw_doc = (
        "See [UI](./ui.md#routing) and [Overview](../index.md).\n"
        "Inline code `[UI](./ui.md)` stays verbatim.\n"
        "```md\n[UI](./ui.md)\n```\n"
        "External [code](https://github.com/roe-ai/roe-main/blob/abcdef1/docs/ui.md) stays verbatim.\n"
    )
    rewritten = rewrite_relative_kb_links(
        raw_doc,
        old_doc_path="docs/auth.md",
        new_doc_path="docs/platform/auth.md",
        path_map=path_map,
    )
    assert "[UI](../frontend/ui.md#routing)" in rewritten
    assert "[Overview](../../index.md)" in rewritten
    assert "Inline code `[UI](./ui.md)` stays verbatim." in rewritten
    assert "```md\n[UI](./ui.md)\n```" in rewritten
    assert "https://github.com/roe-ai/roe-main/blob/abcdef1/docs/ui.md" in rewritten

    raw_index = (
        "# repo knowledge base\n\n"
        "Jump to [Auth](./docs/auth.md).\n\n"
        "## Routing table\n\n"
        "- `backend/auth/**` -> [Auth](./docs/auth.md)\n"
        "- `web/**` -> [UI](./docs/ui.md)\n\n"
        "## Appendix\n\nKeep trailing section.\n"
    )
    categories = [
        {"slug": "platform", "title": "Platform", "summary": "Auth and core APIs.", "order": 0},
        {"slug": "frontend", "title": "Frontend", "summary": "Web surfaces.", "order": 1},
    ]
    domains = [
        {"slug": "auth", "title": "Auth", "category": "platform", "order": 0, "path": "docs/platform/auth.md", "globs": ["backend/auth/**"]},
        {"slug": "ui", "title": "UI", "category": "frontend", "order": 0, "path": "docs/frontend/ui.md", "globs": ["web/**"]},
    ]
    new_index = rewrite_index_routing_table(raw_index, categories, domains, path_map)
    assert "Jump to [Auth](./docs/platform/auth.md)." in new_index
    assert "### Platform\n\nAuth and core APIs.\n\n- `backend/auth/**` -> [Auth](./docs/platform/auth.md)" in new_index
    assert "### Frontend\n\nWeb surfaces.\n\n- `web/**` -> [UI](./docs/frontend/ui.md)" in new_index
    assert "## Appendix\n\nKeep trailing section." in new_index


def test_organize_kb_taxonomy_moves_files_preserves_snapshots_and_is_idempotent(tmp_path: Path) -> None:
    import json

    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session

    from roe_bisect.config import Settings
    from roe_bisect.kb.pipeline import organize_kb_taxonomy, sync_kb_dir_to_db
    from roe_bisect.kb.taxonomy import CategorySpec, DomainAssignment, TaxonomyPlan
    from roe_bisect.models import Base, KbDoc, KbSnapshot, Repo
    from roe_bisect.reviewer.context import LocalKbReader

    kb_root = tmp_path / "roe-kb"
    repo_dir = kb_root / "demo"
    (repo_dir / "docs").mkdir(parents=True)
    (repo_dir / "reverts").mkdir(parents=True)
    (repo_dir / "docs" / "auth.md").write_text("# Auth\nCalls [Web](./web.md#login).\n")
    (repo_dir / "docs" / "web.md").write_text("# Web\nUses [Auth](./auth.md).\n")
    (repo_dir / "reverts" / "incident_20261201-fix.md").write_text("# Fix\nSee [Auth](../docs/auth.md).\n")
    (repo_dir / "index.md").write_text(
        "# demo knowledge base\n\n## Routing table\n\n"
        "- `api/**` -> [Auth](./docs/auth.md)\n"
        "- `web/**` -> [Web](./docs/web.md)\n"
    )
    manifest = {
        "repository": "roe-ai/demo",
        "version_id": "2026-12-10-1234567",
        "last_indexed_sha": "1234567890abcdef",
        "tier": "standard",
        "tracked_file_count": 20,
        "domains": [
            {"slug": "auth", "title": "Auth", "summary": "Auth flows", "path": "docs/auth.md", "globs": ["api/**"], "file_count": 10},
            {"slug": "web", "title": "Web", "summary": "Web app", "path": "docs/web.md", "globs": ["web/**"], "file_count": 10},
        ],
    }
    (repo_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    settings = Settings(kb_dir=kb_root)
    plan = TaxonomyPlan(
        categories=[
            CategorySpec(slug="backend", title="Backend", summary="Server subsystems."),
            CategorySpec(slug="frontend", title="Frontend", summary="Browser app."),
        ],
        assignments=[
            DomainAssignment(slug="auth", category="backend", order=0),
            DomainAssignment(slug="web", category="frontend", order=0),
        ],
    )

    with Session(engine) as session:
        repo = Repo(full_name="roe-ai/demo", name="demo")
        session.add(repo)
        session.flush()
        initial_snap = sync_kb_dir_to_db(session, repo, repo_dir)
        assert initial_snap is not None

        preview = organize_kb_taxonomy(
            settings, repo_full_name="roe-ai/demo", kb_root=kb_root, plan=plan, dry_run=True, session=session
        )
        assert preview["changed"] is True
        assert preview["moved"] == 2
        assert (repo_dir / "docs" / "auth.md").is_file()

        result = organize_kb_taxonomy(
            settings, repo_full_name="roe-ai/demo", kb_root=kb_root, plan=plan, dry_run=False, session=session
        )
        assert result["changed"] is True
        assert result["moved"] == 2
        assert not (repo_dir / "docs" / "auth.md").exists()
        assert (repo_dir / "docs" / "backend" / "auth.md").is_file()
        assert "../frontend/web.md#login" in (repo_dir / "docs" / "backend" / "auth.md").read_text()
        assert "../docs/backend/auth.md" in (repo_dir / "reverts" / "incident_20261201-fix.md").read_text()
        assert "### Backend" in (repo_dir / "index.md").read_text()

        updated_manifest = json.loads((repo_dir / "manifest.json").read_text())
        assert updated_manifest["last_indexed_sha"] == "1234567890abcdef"
        assert updated_manifest["path_aliases"]["docs/auth.md"] == "docs/backend/auth.md"

        snaps = session.scalars(select(KbSnapshot).where(KbSnapshot.repo_id == repo.id).order_by(KbSnapshot.id)).all()
        assert len(snaps) == 2
        assert snaps[0].is_current is False
        assert snaps[1].is_current is True
        current_paths = set(session.scalars(select(KbDoc.path).where(KbDoc.snapshot_id == snaps[1].id)).all())
        assert "docs/backend/auth.md" in current_paths
        assert "docs/auth.md" not in current_paths

        again = organize_kb_taxonomy(
            settings, repo_full_name="roe-ai/demo", kb_root=kb_root, plan=plan, dry_run=False, session=session
        )
        assert again["changed"] is False
        assert again["moved"] == 0
        assert len(session.scalars(select(KbSnapshot).where(KbSnapshot.repo_id == repo.id)).all()) == 2

    svc = RoeKbService(kb_root, org="roe-ai")
    listing = svc.list_documents("demo")
    assert [c["slug"] for c in listing["categories"]] == ["backend", "frontend"]
    assert listing["documentPaths"][:3] == ["index.md", "docs/backend/auth.md", "docs/frontend/web.md"]
    redirected = svc.get_document("demo", "docs/auth.md")
    assert redirected["document"]["path"] == "docs/backend/auth.md"
    assert redirected["document"]["resolvedFrom"] == "docs/auth.md"
    assert redirected["document"]["category"] == "backend"

    reader = LocalKbReader(kb_root, "roe-ai/demo")
    assert "Calls [Web]" in reader.read_doc("docs/auth.md")
    ranked, _ = reader.recommend_for_files(["api/login.py"])
    assert ranked[0]["category"] == "backend"


def test_kb_http_endpoints_expose_taxonomy_and_resolve_aliases(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from roe_bisect.config import Settings
    from roe_bisect.db import get_db
    from roe_bisect.models import Base, KbDoc, KbSnapshot, Repo
    from roe_bisect.server.app import create_app

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    with SessionLocal() as db:
        repo = Repo(full_name="roe-ai/demo", name="demo", kb_tier="standard")
        db.add(repo)
        db.flush()
        snap = KbSnapshot(
            repo_id=repo.id,
            version_id="2026-12-11-abcdef1",
            commit_sha="abcdef123456",
            is_current=True,
            manifest_json={
                "categories": [
                    {"slug": "core", "title": "Core Platform", "summary": "Core APIs.", "order": 0},
                    {"slug": "web", "title": "Web App", "summary": "UI routes.", "order": 1},
                ],
                "domains": [
                    {
                        "slug": "auth",
                        "title": "Auth Service",
                        "summary": "Handles JWT sessions.",
                        "category": "core",
                        "order": 0,
                        "path": "docs/core/auth.md",
                        "globs": ["api/auth/**"],
                        "file_count": 7,
                    },
                    {
                        "slug": "routes",
                        "title": "App Routes",
                        "summary": "Next.js pages.",
                        "category": "web",
                        "order": 0,
                        "path": "docs/web/routes.md",
                        "globs": ["web/app/**"],
                        "file_count": 12,
                    },
                ],
                "path_aliases": {"docs/auth.md": "docs/core/auth.md"},
            },
        )
        db.add(snap)
        db.flush()
        db.add_all(
            [
                KbDoc(snapshot_id=snap.id, repo_id=repo.id, section="overview", path="index.md", title="demo knowledge base", globs=[], content="# demo\n", character_count=7),
                KbDoc(snapshot_id=snap.id, repo_id=repo.id, section="docs", path="docs/web/routes.md", title="App Routes", globs=["web/app/**"], content="# App Routes\nPages.\n", character_count=20),
                KbDoc(snapshot_id=snap.id, repo_id=repo.id, section="docs", path="docs/core/auth.md", title="Auth Service", globs=["api/auth/**"], content="# Auth Service\nJWT tokens.\n", character_count=27),
            ]
        )
        db.commit()

    app = create_app(
        Settings(_env_file=None, backend="gemini-api", kb_dir=tmp_path / "empty-kb", require_auth=False)
    )

    def _override_db():
        with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    client = TestClient(app)

    tree = client.get("/api/kb/demo/tree")
    assert tree.status_code == 200
    tree_json = tree.json()
    assert [c["slug"] for c in tree_json["categories"]] == ["core", "web"]
    assert tree_json["categories"][0]["file_count"] == 7
    assert [i["path"] for i in tree_json["items"]] == [
        "index.md",
        "docs/core/auth.md",
        "docs/web/routes.md",
    ]
    assert tree_json["items"][1]["category_title"] == "Core Platform"
    assert tree_json["items"][1]["summary"] == "Handles JWT sessions."

    doc_resp = client.get("/api/kb/demo/doc", params={"path": "docs/auth.md"})
    assert doc_resp.status_code == 200
    doc_json = doc_resp.json()
    assert doc_json["path"] == "docs/core/auth.md"
    assert doc_json["resolved_from"] == "docs/auth.md"
    assert doc_json["category"] == "core"
    assert doc_json["summary"] == "Handles JWT sessions."

    bad_resp = client.get("/api/kb/demo/doc", params={"path": "docs/../secret.md"})
    assert bad_resp.status_code == 404

    search_resp = client.get("/api/kb/demo/search", params={"q": "JWT"})
    assert search_resp.status_code == 200
    hit = search_resp.json()["results"][0]
    assert hit["path"] == "docs/core/auth.md"
    assert hit["category_title"] == "Core Platform"


def test_bootstrap_kb_writes_nested_paths_migrates_human_block_and_prunes_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    import subprocess

    from roe_bisect.config import Settings
    from roe_bisect.kb import pipeline
    from roe_bisect.kb.taxonomy import CategorySpec

    worktree = tmp_path / "repo"
    (worktree / "api").mkdir(parents=True)
    (worktree / "api" / "app.py").write_text("x = 1\n")
    (worktree / "web").mkdir(parents=True)
    (worktree / "web" / "page.tsx").write_text("export default 1;\n")
    subprocess.run(["git", "init"], cwd=worktree, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=worktree, check=True, capture_output=True)

    kb_root = tmp_path / "roe-kb"
    legacy_docs = kb_root / "demo" / "docs"
    legacy_docs.mkdir(parents=True)
    (legacy_docs / "api-core.md").write_text(
        "# API Core\nOld\n\n<!-- human:start id=tip -->\nPreserve note.\n<!-- human:end -->\n"
    )
    (legacy_docs / "obsolete.md").write_text("# Obsolete\nShould be pruned.\n")

    def _fake_llm(*_args, schema_model, **_kwargs):
        if schema_model is pipeline.PartitionPlan:
            return pipeline.PartitionPlan(
                categories=[
                    CategorySpec(slug="backend", title="Backend", summary="API services."),
                    CategorySpec(slug="frontend", title="Frontend", summary="Web client."),
                ],
                domains=[
                    pipeline.DomainSpec(slug="api-core", title="API Core", summary="Core API", category="backend", globs=["api/**"]),
                    pipeline.DomainSpec(slug="web-ui", title="Web UI", summary="Web client", category="frontend", globs=["web/**"]),
                ],
            )
        return pipeline.SynthesizedDoc(title="Doc", markdown="# Doc\nBody.\n")

    monkeypatch.setattr(pipeline, "_run_structured_llm", _fake_llm)
    res = pipeline.bootstrap_kb(
        Settings(kb_dir=kb_root),
        repo_full_name="roe-ai/demo",
        commit_sha="abcdef1234567890",
        worktree_root=worktree,
        kb_root=kb_root,
        tier_override="standard",
        concurrency=1,
        resume=False,
    )
    assert res.docs_written == 3
    api_doc = (kb_root / "demo" / "docs" / "backend" / "api-core.md").read_text()
    assert "Preserve note." in api_doc
    assert (kb_root / "demo" / "docs" / "frontend" / "web-ui.md").is_file()
    assert not (legacy_docs / "api-core.md").exists()
    assert not (legacy_docs / "obsolete.md").exists()
    manifest = json.loads((kb_root / "demo" / "manifest.json").read_text())
    assert [c["slug"] for c in manifest["categories"]] == ["backend", "frontend"]
    assert manifest["path_aliases"] == {"docs/api-core.md": "docs/backend/api-core.md"}


def test_citation_verifier_skips_fenced_code_blocks(tmp_path: Path) -> None:
    md = (
        "Outside: [missing.py#L1](https://github.com/roe-ai/demo/blob/abcdef1/missing.py#L1)\n"
        "```markdown\n"
        "[example.py#L1](https://github.com/roe-ai/demo/blob/abcdef1/example.py#L1)\n"
        "```\n"
    )
    rep = verify_and_sanitize_citations(tmp_path, md)
    assert rep.broken_paths == ["missing.py"]
    assert "[example.py#L1](https://github.com/roe-ai/demo/blob/abcdef1/example.py#L1)" in rep.sanitized_markdown


def test_mermaid_sanitizer_fixes_all_v11_failure_patterns_and_preserves_quoted_pipes() -> None:
    from roe_bisect.kb.quality import sanitize_mermaid_code, validate_mermaid_blocks

    samples = [
        # Unquoted route paths starting with `/` + unquoted `<br/>` / special chars
        """flowchart LR
    Browser[Web Dashboard / Browser] -->|Cookie: bisect_session| MW[require_org_session Middleware]
    GH[GitHub Webhooks] -->|X-Hub-Signature-256| WH[/webhooks/github]
    MW -->|Verified org user| API[/api/* Handlers & SSE]
    MW -->|Streamable HTTP JSON-RPC| MCPRoute[/api/mcp]
    API -->|Admin mutations| AdminGate[require_org_admin<br/>Cookie-only + Live GH Check]
    AuthRouter --> DB[(PostgreSQL / SQLite<br/>SQLAlchemy + Alembic)]""",
        # Unquoted parentheses inside pipe edge label + `<id>` placeholder
        """flowchart LR
    API["Admin API / UI"] -->|create/update/delete| TS["Temporal Schedule scraper-<id>"]
    WF -->|5b. complete_write (record_writer)| SRC[("Source-owned tables")]""",
        # Unquoted parentheses + `\n` inside pipe edge label
        """flowchart LR
    EJ -->|CostedJobs.select / SpendSums\\n(single UNION ALL SQL)| JOBS["backend/costs/jobs.py"]""",
        # Semicolon in sequenceDiagram message + `<tenant>` / `<access_token>` placeholders
        """sequenceDiagram
    participant Client as MCP Client
    participant MCP as roe-mcp-public
    participant Tenant as Tenant (app.<tenant>)
    Client->>MCP: POST /mcp (Bearer <access_token>)
    MCP->>MCP: Verify RS256 JWT via cached JWKS; check Redis rate limit
    MCP->>Tenant: /v1/*""",
        # Semicolon before `<br/>` and inline in sequenceDiagram Note
        """sequenceDiagram
    participant Helpers
    Note over Helpers: Converts files;<br/>UUID strings & scalars to form_data; sets x-roe-skip-retry: 1""",
        # Quoted pipe inside edge label must NOT be broken
        """flowchart LR
    AuthDoor -->|"User | None"| AdminSurfaces["Admin / Review APIs"]
    PIPE --> DISK["roe-kb/<repo_short>/ (manifest.json)"]""",
    ]

    for idx, raw in enumerate(samples):
        sanitized = sanitize_mermaid_code(raw)
        md = f"# Diagram {idx}\n\n```mermaid\n{sanitized}\n```\n"
        checks, parser = validate_mermaid_blocks(md)
        assert len(checks) == 1
        assert checks[0].ok, f"Sample #{idx} failed {parser}: {checks[0].error}\n{sanitized}"

    # Verify `<placeholder>` normalization and quoted-pipe preservation explicitly.
    san_last = sanitize_mermaid_code(samples[-1])
    assert '-->|"User | None"|' in san_last
    assert "{repo_short}" in san_last
    assert "<repo_short>" not in san_last


def test_validate_kb_doc_markdown_catches_structural_shrink_and_mermaid_defects() -> None:
    from roe_bisect.kb.quality import validate_kb_doc_markdown

    assert not validate_kb_doc_markdown("\n").ok
    assert not validate_kb_doc_markdown("No heading body only.\n").ok
    assert not validate_kb_doc_markdown("# Only Heading\n").ok
    assert not validate_kb_doc_markdown("# Doc\n\n```python\nx = 1\n").ok  # unclosed fence
    assert not validate_kb_doc_markdown("# Doc\n\nShort body.\n", min_chars=300, require_h2=True).ok

    big_existing = "# Web Dashboard\n\n## Overview\n\n" + ("Detailed architecture prose. " * 120)
    shrank = validate_kb_doc_markdown(
        "# Web Dashboard\n\n## Overview\n\nTiny summary.\n",
        existing_markdown=big_existing,
    )
    assert not shrank.ok
    assert any("shrank catastrophically" in err for err in shrank.errors)

    bad_mmd = "# Broken\n\n## Arch\n\n```mermaid\nnotADiagramType\n  A --> B\n```\n"
    mmd_rep = validate_kb_doc_markdown(bad_mmd)
    assert not mmd_rep.ok
    assert any("Mermaid diagram #1" in err for err in mmd_rep.errors)

    idx_missing_routing = "# demo knowledge base\n\n## System architecture\n\n" + ("Text. " * 80)
    idx_rep = validate_kb_doc_markdown(idx_missing_routing, require_routing_table=True)
    assert not idx_rep.ok
    assert any("Routing table" in err for err in idx_rep.errors)


def test_synthesize_domain_doc_auto_repairs_broken_mermaid_and_empty_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pydantic import ValidationError

    from roe_bisect.config import Settings
    from roe_bisect.kb import pipeline
    from roe_bisect.pricing import TokenUsage

    (tmp_path / "app.py").write_text("x = 1\n")
    domain = pipeline.DomainSpec(
        slug="core", title="Core", summary="Core service", category="backend", globs=["*.py"]
    )

    # Case 1: Initial synthesis returns unfixable Mermaid; repair attempt fixes it with disable_tools_hint=True.
    calls: list[dict[str, object]] = []

    def _fake_repair_mermaid(*_args, prompt: str, disable_tools_hint: bool = False, **_kwargs):
        calls.append({"prompt": prompt, "disable_tools_hint": disable_tools_hint})
        if len(calls) == 1:
            return pipeline.SynthesizedDoc(
                title="Core",
                markdown=(
                    "# Core\n\n## Architecture\n\n"
                    "Detailed overview of the core service.\n\n"
                    "```mermaid\ninvalidHeader\n  A --> B\n```\n"
                ),
            )
        return pipeline.SynthesizedDoc(
            title="Core",
            markdown=(
                "# Core\n\n## Architecture\n\n"
                "Detailed overview of the core service.\n\n"
                '```mermaid\nflowchart LR\n  A["Client"] --> B["Core"]\n```\n'
            ),
        )

    monkeypatch.setattr(pipeline, "_run_structured_llm", _fake_repair_mermaid)
    md, _ = pipeline._synthesize_domain_doc(
        Settings(),
        backend="gemini-api",
        repo_full_name="roe-ai/demo",
        commit_sha="abcdef1234567",
        root=tmp_path,
        domain=domain,
        matched_files=["app.py"],
        existing_markdown=None,
        diff_excerpt=None,
        usage=TokenUsage(),
        rel_path="docs/backend/core.md",
    )
    assert len(calls) == 2
    assert calls[1]["disable_tools_hint"] is True
    assert "Mermaid diagram #1" in str(calls[1]["prompt"])
    assert "flowchart LR" in md

    # Case 2: Initial synthesis raises ValidationError (empty markdown=""); full retry succeeds.
    empty_attempts = 0

    def _fake_empty_then_valid(*_args, **_kwargs):
        nonlocal empty_attempts
        empty_attempts += 1
        if empty_attempts == 1:
            return pipeline.SynthesizedDoc.model_validate({"title": "Core", "markdown": ""})
        return pipeline.SynthesizedDoc(title="Core", markdown="# Core\n\n## Overview\n\nRecovered doc.\n")

    monkeypatch.setattr(pipeline, "_run_structured_llm", _fake_empty_then_valid)
    md2, _ = pipeline._synthesize_domain_doc(
        Settings(),
        backend="gemini-api",
        repo_full_name="roe-ai/demo",
        commit_sha="abcdef1234567",
        root=tmp_path,
        domain=domain,
        matched_files=["app.py"],
        existing_markdown=None,
        diff_excerpt=None,
        usage=TokenUsage(),
        rel_path="docs/backend/core.md",
    )
    assert empty_attempts == 2
    assert "Recovered doc." in md2

    # Case 3: Persistent invalid output raises ValueError instead of writing garbage.
    def _always_empty(*_args, **_kwargs):
        raise ValidationError.from_exception_data("SynthesizedDoc", [])

    monkeypatch.setattr(pipeline, "_run_structured_llm", _always_empty)
    with pytest.raises(ValueError, match="failed quality validation"):
        pipeline._synthesize_domain_doc(
            Settings(),
            backend="gemini-api",
            repo_full_name="roe-ai/demo",
            commit_sha="abcdef1234567",
            root=tmp_path,
            domain=domain,
            matched_files=["app.py"],
            existing_markdown=None,
            diff_excerpt=None,
            usage=TokenUsage(),
            rel_path="docs/backend/core.md",
        )


def test_refresh_dirty_kb_docs_preserves_valid_doc_on_failure_and_heals_broken_docs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    import subprocess

    from roe_bisect.config import Settings
    from roe_bisect.kb import pipeline
    from roe_bisect.kb.quality import validate_kb_repo_dir

    repo = tmp_path / "repo"
    (repo / "api").mkdir(parents=True)
    (repo / "web").mkdir(parents=True)
    (repo / "ops").mkdir(parents=True)
    (repo / "api" / "a.py").write_text("v = 1\n")
    (repo / "web" / "w.tsx").write_text("export const w = 1;\n")
    (repo / "ops" / "d.sh").write_text("echo ok\n")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    sha1 = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

    # Commit 2 only modifies api/a.py
    (repo / "api" / "a.py").write_text("v = 2\n")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "update api"], cwd=repo, check=True, capture_output=True)
    sha2 = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

    kb_root = tmp_path / "roe-kb"
    kb_dir = kb_root / "demo"
    (kb_dir / "docs" / "backend").mkdir(parents=True)
    (kb_dir / "docs" / "frontend").mkdir(parents=True)
    (kb_dir / "docs" / "ops").mkdir(parents=True)

    original_api_doc = "# API\n\n## Overview\n\n" + ("Solid existing API documentation. " * 20) + "\n"
    (kb_dir / "docs" / "backend" / "api.md").write_text(original_api_doc)
    # Corrupted 1-byte doc (like web-dashboard.md incident)
    (kb_dir / "docs" / "frontend" / "web.md").write_text("\n")
    # Untouched doc with deterministically fixable Mermaid syntax error
    (kb_dir / "docs" / "ops" / "deploy.md").write_text(
        "# Ops\n\n## Architecture\n\n"
        + ("Deployment details. " * 20)
        + "\n\n```mermaid\nflowchart LR\n  GH[Webhook] --> WH[/webhooks/github]\n```\n"
    )
    (kb_dir / "index.md").write_text(
        "# demo knowledge base\n\n## Overview\n\n"
        + ("Overview prose. " * 20)
        + "\n\n## Routing table\n\n- `api/**` -> [API](./docs/backend/api.md)\n"
    )
    manifest = {
        "repository": "roe-ai/demo",
        "version_id": f"2026-12-12-{sha1[:7]}",
        "last_indexed_sha": sha1,
        "tier": "standard",
        "tracked_file_count": 30,
        "categories": [
            {"slug": "backend", "title": "Backend", "summary": "", "order": 0},
            {"slug": "frontend", "title": "Frontend", "summary": "", "order": 1},
            {"slug": "ops", "title": "Ops", "summary": "", "order": 2},
        ],
        "domains": [
            {"slug": "api", "title": "API", "summary": "API", "category": "backend", "order": 0, "path": "docs/backend/api.md", "globs": ["api/**"]},
            {"slug": "web", "title": "Web", "summary": "Web", "category": "frontend", "order": 0, "path": "docs/frontend/web.md", "globs": ["web/**"]},
            {"slug": "deploy", "title": "Ops", "summary": "Ops", "category": "ops", "order": 0, "path": "docs/ops/deploy.md", "globs": ["ops/**"]},
        ],
    }
    (kb_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))

    # Run 1: API doc fails quality checks (returns empty/bad markdown), Web doc heals cleanly,
    # Ops doc is deterministically repaired without an LLM call!
    llm_domains: list[str] = []

    def _fake_llm(*_args, prompt: str, **_kwargs):
        if "docs/backend/api.md" in prompt or "subsystem `API`" in prompt:
            llm_domains.append("api")
            return pipeline.SynthesizedDoc(title="API", markdown="too short no h1")
        llm_domains.append("web")
        return pipeline.SynthesizedDoc(
            title="Web",
            markdown="# Web\n\n## Overview\n\n" + ("Freshly regenerated Web dashboard docs. " * 20) + "\n",
        )

    monkeypatch.setattr(pipeline, "_run_structured_llm", _fake_llm)
    with pytest.raises(RuntimeError, match="docs/backend/api.md"):
        pipeline.refresh_dirty_kb_docs(
            Settings(kb_dir=kb_root),
            repo_full_name="roe-ai/demo",
            head_sha=sha2,
            worktree_root=repo,
            kb_root=kb_root,
        )

    # Prior valid API doc MUST be preserved untouched and last_indexed_sha must NOT advance!
    assert (kb_dir / "docs" / "backend" / "api.md").read_text() == original_api_doc
    # Empty Web doc was healed!
    assert "Freshly regenerated Web dashboard docs." in (kb_dir / "docs" / "frontend" / "web.md").read_text()
    # Ops doc was repaired deterministically with zero LLM call!
    assert 'WH["/webhooks/github"]' in (kb_dir / "docs" / "ops" / "deploy.md").read_text()
    assert "ops" not in llm_domains
    assert json.loads((kb_dir / "manifest.json").read_text())["last_indexed_sha"] == sha1

    # Full repo validation now passes 100%!
    health = validate_kb_repo_dir(kb_dir)
    assert health["ok"] is True, health


def test_process_next_kb_refresh_job_incremental_uses_effective_backend_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from contextlib import contextmanager

    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from roe_bisect import scheduler as sched_mod
    from roe_bisect.backend_settings import REVIEW_BACKEND_KEY
    from roe_bisect.config import Settings
    from roe_bisect.kb.pipeline import KbBuildResult
    from roe_bisect.models import AppSetting, Base, KbRefreshJob, Repo

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    class FakeSandbox:
        def __init__(self, root: Path) -> None:
            self.root = root

    class FakeMirrorManager:
        def __init__(self, *_a, **_kw) -> None:
            pass

        @contextmanager
        def checkout_worktree(self, _repo: str, **_kw):
            yield FakeSandbox(tmp_path)

    class FakeGh:
        token = "ghp_test"

        def get_branch_head_sha(self, _o: str, _n: str, _b: str) -> str:
            return "b" * 40

    seen_backends: list[str] = []

    def _fake_refresh(run_settings: Settings, **_kw) -> KbBuildResult:
        seen_backends.append(run_settings.backend)
        return KbBuildResult("roe-ai/bisect", "v2", "b" * 40, "standard", 1, 0, 0.0, str(tmp_path))

    monkeypatch.setattr(sched_mod, "MirrorManager", FakeMirrorManager)
    monkeypatch.setattr(sched_mod, "refresh_dirty_kb_docs", _fake_refresh)

    with Session(engine) as db:
        repo = Repo(full_name="roe-ai/bisect", name="bisect", kb_tier="standard")
        db.add(repo)
        db.flush()
        db.add(AppSetting(key=REVIEW_BACKEND_KEY, value_json={"backend": "agy"}))
        db.add(KbRefreshJob(repo_id=repo.id, mode="incremental", status="queued", requested_by="alice"))
        db.commit()

        res = sched_mod.process_next_kb_refresh_job(
            db, Settings(backend="gemini-api", enable_agy=True, kb_dir=tmp_path), FakeGh()  # type: ignore[arg-type]
        )
        assert res is not None and res["status"] == "completed"
        assert seen_backends == ["agy"]


