"""Two-level Knowledge Base taxonomy normalization, path aliasing, and link rewriting."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

VALID_KB_SECTIONS: tuple[str, ...] = ("docs", "reverts", "learnings")
SECTION_SORT_ORDER: dict[str, int] = {
    "overview": 0,
    "docs": 1,
    "reverts": 2,
    "learnings": 3,
}

_SLUG_RE = re.compile(r"[^a-z0-9]+")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)\n]+)\)")
_INLINE_CODE_RE = re.compile(r"(`+)(?:(?!\1).)+\1")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_ROUTING_HEADING_RE = re.compile(r"^##\s+Routing table\s*$", re.IGNORECASE)
_H2_HEADING_RE = re.compile(r"^##\s+")

_ACRONYMS: dict[str, str] = {
    "ai": "AI",
    "api": "API",
    "apis": "APIs",
    "auth": "Auth",
    "cd": "CD",
    "ci": "CI",
    "cli": "CLI",
    "db": "DB",
    "devops": "DevOps",
    "e2e": "E2E",
    "etl": "ETL",
    "infra": "Infrastructure",
    "ios": "iOS",
    "k8s": "K8s",
    "kb": "KB",
    "llm": "LLM",
    "llms": "LLMs",
    "mcp": "MCP",
    "ml": "ML",
    "oauth": "OAuth",
    "qa": "QA",
    "rag": "RAG",
    "sdk": "SDK",
    "sdks": "SDKs",
    "sql": "SQL",
    "sso": "SSO",
    "ui": "UI",
}
_MINOR_WORDS: frozenset[str] = frozenset({"and", "or", "of", "for", "to", "in"})

_HEURISTIC_RULES: tuple[tuple[frozenset[str], str, str, int], ...] = (
    (
        frozenset({"frontend", "web", "ui", "client", "mobile", "ios", "android"}),
        "frontend",
        "Frontend",
        2,
    ),
    (
        frozenset(
            {
                "ci",
                "cd",
                "devops",
                "terraform",
                "kubernetes",
                "k8s",
                "helm",
                "docker",
                "deploy",
                "infra",
                "infrastructure",
                "tooling",
                "scripts",
                "github",
                "e2e",
                "test",
                "tests",
            }
        ),
        "infrastructure",
        "Infrastructure and Tooling",
        7,
    ),
    (
        frozenset({"agent", "agents", "workflow", "workflows", "temporal", "worker", "workers"}),
        "agents-and-workflows",
        "Agents and Workflows",
        3,
    ),
    (
        frozenset({"ingestion", "ingest", "connector", "connectors", "pipeline", "pipelines", "etl"}),
        "ingestion",
        "Ingestion",
        1,
    ),
    (
        frozenset({"knowledge", "kb", "search", "index", "indexing", "retrieval", "rag"}),
        "knowledge",
        "Knowledge",
        0,
    ),
    (
        frozenset({"extraction", "extract", "research", "eval", "evals", "model", "models", "training"}),
        "intelligence",
        "Intelligence and Evals",
        4,
    ),
    (
        frozenset({"sdk", "mcp", "common", "shared", "llm", "packages", "libs", "lib"}),
        "packages-and-interfaces",
        "Packages and Interfaces",
        5,
    ),
    (
        frozenset({"backend", "api", "server", "platform", "accounts", "auth", "database", "migrations"}),
        "backend",
        "Backend",
        0,
    ),
)


class CategorySpec(BaseModel):
    slug: str = Field(description="Lowercase kebab-case category directory name without slashes")
    title: str = Field(description="Concise human-readable category title (2-4 words)")
    summary: str = Field(default="", description="One-sentence responsibility overview for this category")


class DomainAssignment(BaseModel):
    slug: str = Field(description="Existing domain slug from the input list")
    category: str = Field(description="Category slug matching one entry in `categories`")
    order: int = Field(default=0, ge=0, description="Zero-based display order within the category")


class TaxonomyPlan(BaseModel):
    categories: list[CategorySpec] = Field(min_length=1, max_length=12)
    assignments: list[DomainAssignment] = Field(default_factory=list)


def slugify_segment(value: str, *, fallback: str = "general") -> str:
    """Return a safe single POSIX lowercase kebab-case path segment."""
    cleaned = _SLUG_RE.sub("-", value.lower()).strip("-")[:64].strip("-")
    if not cleaned or cleaned in (".", ".."):
        return fallback
    return cleaned


def humanize_slug(slug: str) -> str:
    """Convert a kebab-case or snake_case category slug into display title case."""
    tokens = [tok for tok in re.split(r"[-_]+", slug.strip()) if tok]
    if not tokens:
        return "General"
    words: list[str] = []
    for idx, tok in enumerate(tokens):
        low = tok.lower()
        if low in _ACRONYMS:
            words.append(_ACRONYMS[low])
        elif idx > 0 and low in _MINOR_WORDS:
            words.append(low)
        else:
            words.append(low.capitalize())
    return " ".join(words)


def category_count_guidance(tier: str, domain_count: int | None = None) -> str:
    """Prompt guidance for choosing the number of top-level KB doc categories."""
    if tier == "micro":
        return "Return 1 category (`general`) covering the whole repository."
    if tier == "standard" or (domain_count is not None and domain_count <= 9):
        return (
            "Group domains into 2 to 3 cohesive top-level categories "
            "(or 1 to 2 when there are 3 or fewer domains)."
        )
    return (
        "Group domains into 4 to 7 cohesive top-level categories ordered logically from core "
        "platform/product layers down to shared libraries and infrastructure/testing. Aim for "
        "2 to 7 domains per category and avoid single-doc catch-all buckets unless genuinely standalone."
    )


def normalize_kb_rel_path(raw: str) -> str | None:
    """Normalize and validate a repo-KB-relative Markdown path without allowing traversal."""
    text = raw.strip()
    if not text or "\\" in text or "\x00" in text:
        return None
    stripped = text.lstrip("/")
    while stripped.startswith("./"):
        stripped = stripped[2:]
    if not stripped:
        return None
    parts = stripped.split("/")
    clean_parts: list[str] = []
    for part in parts:
        if part in ("", "."):
            return None
        if part == "..":
            return None
        clean_parts.append(part)
    joined = "/".join(clean_parts)
    if joined == "index.md":
        return joined
    if len(clean_parts) >= 2 and clean_parts[0] in VALID_KB_SECTIONS and joined.endswith(".md"):
        return joined
    return None


def extract_path_category(rel_path: str) -> str | None:
    """Return the first subdirectory under `docs/` when a path is nested (`docs/<cat>/<file>.md`)."""
    cleaned = normalize_kb_rel_path(rel_path)
    if not cleaned:
        return None
    parts = cleaned.split("/")
    if parts[0] == "docs" and len(parts) >= 3:
        return parts[1]
    return None


def infer_category_for_domain(path: str, globs: list[str] | None = None) -> tuple[str, str, int]:
    """Deterministically infer `(slug, title, order)` when explicit manifest categories are absent."""
    nested = extract_path_category(path)
    if nested:
        return nested, humanize_slug(nested), 100

    stem = path.rsplit("/", 1)[-1].removesuffix(".md").lower()
    stem_tokens = [tok for tok in _SLUG_RE.split(stem) if tok]
    if stem_tokens:
        first = stem_tokens[0]
        for keywords, slug, title, order in _HEURISTIC_RULES:
            if first in keywords:
                return slug, title, order

    stem_set = set(stem_tokens)
    for keywords, slug, title, order in _HEURISTIC_RULES:
        if stem_set & keywords:
            return slug, title, order

    glob_tokens: set[str] = set()
    for pattern in globs or []:
        head = pattern.lstrip("./").split("/", 1)[0].lstrip(".").lower()
        if head and "*" not in head:
            glob_tokens.update(tok for tok in _SLUG_RE.split(head) if tok)
    for keywords, slug, title, order in _HEURISTIC_RULES:
        if glob_tokens & keywords:
            return slug, title, order

    return "general", "General", 999


def build_heuristic_taxonomy(domains: list[dict[str, Any]]) -> TaxonomyPlan:
    """Group existing domain entries deterministically using nested paths, slugs, and globs."""
    cat_records: dict[str, tuple[int, CategorySpec]] = {}
    grouped_slugs: dict[str, list[str]] = {}
    for dom in domains:
        raw_path = str(dom.get("path") or "")
        dom_slug = slugify_segment(
            str(dom.get("slug") or raw_path.rsplit("/", 1)[-1].removesuffix(".md")),
            fallback="subsystem",
        )
        cat_slug, cat_title, cat_order = infer_category_for_domain(raw_path, dom.get("globs") or [])
        if cat_slug not in cat_records:
            cat_records[cat_slug] = (
                cat_order,
                CategorySpec(slug=cat_slug, title=cat_title, summary=""),
            )
        grouped_slugs.setdefault(cat_slug, []).append(dom_slug)

    ordered_cats = [
        spec
        for _, spec in sorted(
            cat_records.values(), key=lambda pair: (pair[0], pair[1].title.lower(), pair[1].slug)
        )
    ]
    if not ordered_cats:
        ordered_cats = [CategorySpec(slug="general", title="General", summary="")]

    assignments: list[DomainAssignment] = []
    for cat in ordered_cats:
        for idx, dom_slug in enumerate(sorted(grouped_slugs.get(cat.slug, []))):
            assignments.append(DomainAssignment(slug=dom_slug, category=cat.slug, order=idx))
    return TaxonomyPlan(categories=ordered_cats, assignments=assignments)


def normalize_taxonomy_plan(
    domains: list[dict[str, Any]],
    plan: TaxonomyPlan,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate and apply `plan` to `domains`, emitting canonical nested `docs/<cat>/<slug>.md` paths."""
    cat_map: dict[str, dict[str, Any]] = {}
    for idx, cat in enumerate(plan.categories):
        slug = slugify_segment(cat.slug or cat.title, fallback="general")
        if slug in cat_map:
            continue
        title = cat.title.strip()[:80] or humanize_slug(slug)
        cat_map[slug] = {
            "slug": slug,
            "title": title,
            "summary": cat.summary.strip()[:240],
            "order": idx,
        }

    assignment_by_slug: dict[str, tuple[str, int]] = {}
    for pos, item in enumerate(plan.assignments):
        dom_slug = slugify_segment(item.slug, fallback="")
        cat_slug = slugify_segment(item.category, fallback="general")
        if dom_slug and dom_slug not in assignment_by_slug:
            assignment_by_slug[dom_slug] = (cat_slug, item.order if item.order >= 0 else pos)

    updated: list[dict[str, Any]] = []
    used_cats: set[str] = set()
    used_paths: set[str] = set()
    for idx, dom in enumerate(domains):
        old_path = str(dom.get("path") or "")
        base_slug = slugify_segment(
            str(dom.get("slug") or old_path.rsplit("/", 1)[-1].removesuffix(".md")),
            fallback=f"subsystem-{idx + 1}",
        )
        assigned = assignment_by_slug.get(base_slug)
        if assigned is not None and assigned[0] in cat_map:
            cat_slug, dom_order = assigned
        else:
            inf_slug, inf_title, inf_order = infer_category_for_domain(old_path, dom.get("globs") or [])
            cat_slug = inf_slug
            dom_order = idx
            if cat_slug not in cat_map:
                cat_map[cat_slug] = {
                    "slug": cat_slug,
                    "title": inf_title,
                    "summary": "",
                    "order": 1000 + inf_order,
                }
        used_cats.add(cat_slug)
        doc_slug = base_slug
        new_path = f"docs/{cat_slug}/{doc_slug}.md"
        suffix = 2
        while new_path in used_paths:
            doc_slug = f"{base_slug[:58]}-{suffix}"
            new_path = f"docs/{cat_slug}/{doc_slug}.md"
            suffix += 1
        used_paths.add(new_path)

        entry = dict(dom)
        entry["slug"] = doc_slug
        entry["category"] = cat_slug
        entry["order"] = dom_order
        entry["path"] = new_path
        updated.append(entry)

    active_cats = sorted(
        (c for slug, c in cat_map.items() if slug in used_cats),
        key=lambda c: (int(c["order"]), str(c["title"]).lower(), str(c["slug"])),
    )
    cat_rank: dict[str, int] = {}
    for new_order, cat in enumerate(active_cats):
        cat["order"] = new_order
        cat_rank[str(cat["slug"])] = new_order

    updated.sort(
        key=lambda d: (
            cat_rank[str(d["category"])],
            int(d.get("order") or 0),
            str(d.get("title") or d["slug"]).lower(),
            str(d["path"]),
        )
    )
    per_cat_counter: dict[str, int] = {}
    for entry in updated:
        cslug = str(entry["category"])
        entry["order"] = per_cat_counter.get(cslug, 0)
        per_cat_counter[cslug] = entry["order"] + 1

    return active_cats, updated


def merge_path_aliases(
    existing_aliases: dict[str, Any] | None,
    new_moves: dict[str, str],
    current_paths: set[str],
) -> dict[str, str]:
    """Merge historical `old_path -> new_path` KB moves transitively without dangling targets."""
    clean_moves: dict[str, str] = {}
    for old_raw, new_raw in new_moves.items():
        old_p = normalize_kb_rel_path(str(old_raw))
        new_p = normalize_kb_rel_path(str(new_raw))
        if old_p and new_p and old_p != new_p:
            clean_moves[old_p] = new_p

    merged: dict[str, str] = {}
    if isinstance(existing_aliases, dict):
        for old_raw, target_raw in existing_aliases.items():
            old_p = normalize_kb_rel_path(str(old_raw))
            target_p = normalize_kb_rel_path(str(target_raw))
            if not old_p or not target_p:
                continue
            resolved = clean_moves.get(target_p, target_p)
            merged[old_p] = resolved

    merged.update(clean_moves)
    pruned: dict[str, str] = {}
    for old_p, target_p in sorted(merged.items()):
        cur = target_p
        seen = {old_p}
        while cur in merged and cur not in seen and len(seen) < 8:
            seen.add(cur)
            cur = merged[cur]
        if old_p != cur and old_p not in current_paths and cur in current_paths:
            pruned[old_p] = cur
    return pruned


def resolve_doc_path(
    requested_path: str,
    available_paths: Iterable[str],
    manifest: dict[str, Any] | None = None,
) -> str | None:
    """Resolve an exact KB path, a `manifest.path_aliases` entry, or an unambiguous legacy flat slug."""
    cleaned = normalize_kb_rel_path(requested_path)
    if cleaned is None:
        return None
    avail = {p for p in available_paths if p}
    if cleaned in avail:
        return cleaned

    aliases = manifest.get("path_aliases") if isinstance(manifest, dict) else None
    if isinstance(aliases, dict):
        cur: str | None = cleaned
        visited: set[str] = set()
        for _ in range(8):
            if not cur or cur in visited:
                break
            visited.add(cur)
            raw_next = aliases.get(cur)
            if not isinstance(raw_next, str):
                break
            nxt = normalize_kb_rel_path(raw_next)
            if nxt is None:
                break
            if nxt in avail:
                return nxt
            cur = nxt

    if cleaned.startswith("docs/") and cleaned.count("/") == 1:
        filename = cleaned.split("/", 1)[1]
        matches = sorted(
            p
            for p in avail
            if p.startswith("docs/") and p.count("/") >= 2 and p.rsplit("/", 1)[-1] == filename
        )
        if len(matches) == 1:
            return matches[0]
    return None


def load_manifest_dict(repo_dir: Path) -> dict[str, Any]:
    """Best-effort JSON load for `<kb_repo_dir>/manifest.json`."""
    manifest_file = repo_dir / "manifest.json"
    if not manifest_file.is_file():
        return {}
    try:
        import json

        data = json.loads(manifest_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def build_taxonomy_view(
    docs: list[dict[str, Any]],
    manifest: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Attach category, summary, file_count, and display order metadata to KB document entries."""
    mf = manifest if isinstance(manifest, dict) else {}
    cat_meta: dict[str, dict[str, Any]] = {}
    for idx, raw_cat in enumerate(mf.get("categories") or []):
        if not isinstance(raw_cat, dict):
            continue
        raw_slug = str(raw_cat.get("slug") or "").strip()
        if not raw_slug or raw_slug in cat_meta:
            continue
        raw_order = raw_cat.get("order")
        order_val = int(raw_order) if isinstance(raw_order, int) and not isinstance(raw_order, bool) else idx
        cat_meta[raw_slug] = {
            "slug": raw_slug,
            "title": str(raw_cat.get("title") or "").strip() or humanize_slug(raw_slug),
            "summary": str(raw_cat.get("summary") or "").strip(),
            "order": order_val,
            "doc_count": 0,
            "file_count": 0,
        }

    dom_by_path: dict[str, tuple[int, dict[str, Any]]] = {}
    for idx, raw_dom in enumerate(mf.get("domains") or []):
        if not isinstance(raw_dom, dict):
            continue
        dpath = normalize_kb_rel_path(str(raw_dom.get("path") or ""))
        if dpath:
            dom_by_path[dpath] = (idx, raw_dom)

    enriched: list[dict[str, Any]] = []
    for doc in docs:
        item = dict(doc)
        section = str(item.get("section") or "docs")
        path = str(item.get("path") or "")
        if section == "docs":
            dom_pair = dom_by_path.get(path)
            dom_idx, dom_entry = dom_pair if dom_pair is not None else (10_000, {})
            explicit_cat = str(dom_entry.get("category") or "").strip()
            nested_cat = extract_path_category(path)
            if explicit_cat:
                cat_slug = explicit_cat
                cat_default_title = humanize_slug(explicit_cat)
                cat_default_order = 1000 + len(cat_meta)
            elif nested_cat:
                cat_slug = nested_cat
                cat_default_title = humanize_slug(nested_cat)
                cat_default_order = 1000 + len(cat_meta)
            else:
                cat_slug, cat_default_title, inf_order = infer_category_for_domain(
                    path, item.get("globs") or []
                )
                cat_default_order = 1000 + inf_order
            if cat_slug not in cat_meta:
                cat_meta[cat_slug] = {
                    "slug": cat_slug,
                    "title": cat_default_title,
                    "summary": "",
                    "order": cat_default_order,
                    "doc_count": 0,
                    "file_count": 0,
                }
            meta = cat_meta[cat_slug]
            meta["doc_count"] += 1
            raw_fc = dom_entry.get("file_count")
            file_count = int(raw_fc) if isinstance(raw_fc, int) and not isinstance(raw_fc, bool) else None
            if file_count is not None:
                meta["file_count"] += file_count
            raw_order = dom_entry.get("order")
            doc_order = (
                int(raw_order)
                if isinstance(raw_order, int) and not isinstance(raw_order, bool)
                else dom_idx
            )
            item["category"] = cat_slug
            item["category_title"] = meta["title"]
            item["summary"] = str(dom_entry.get("summary") or "").strip()
            item["file_count"] = file_count
            item["order"] = doc_order
        else:
            item["category"] = None
            item["category_title"] = None
            item["summary"] = ""
            item["file_count"] = None
            item["order"] = 0
        enriched.append(item)

    categories = sorted(
        (c for c in cat_meta.values() if c["doc_count"] > 0),
        key=lambda c: (int(c["order"]), str(c["title"]).lower(), str(c["slug"])),
    )
    cat_rank: dict[str, int] = {}
    for idx, cat in enumerate(categories):
        cat["order"] = idx
        cat_rank[str(cat["slug"])] = idx

    def _sort_key(entry: dict[str, Any]) -> tuple[Any, ...]:
        sec = str(entry.get("section") or "docs")
        sec_rank = SECTION_SORT_ORDER.get(sec, 99)
        if sec == "docs":
            return (
                sec_rank,
                cat_rank.get(str(entry.get("category") or ""), 999),
                int(entry.get("order") or 0),
                str(entry.get("title") or "").lower(),
                str(entry.get("path") or ""),
            )
        return (sec_rank, 0, 0, str(entry.get("path") or ""), "")

    enriched.sort(key=_sort_key)
    return categories, enriched


def format_grouped_routing_lines(
    categories: list[dict[str, Any]],
    domains: list[dict[str, Any]],
) -> str:
    """Format category-grouped Markdown routing bullets for `index.md`."""
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for dom in domains:
        cslug = str(dom.get("category") or extract_path_category(str(dom.get("path") or "")) or "general")
        by_cat.setdefault(cslug, []).append(dom)

    ordered_cats = list(
        sorted(
            categories,
            key=lambda c: (int(c.get("order") or 0), str(c.get("title") or c.get("slug") or "").lower()),
        )
    )
    seen = {str(c.get("slug") or "") for c in ordered_cats}
    for extra_slug in sorted(by_cat):
        if extra_slug not in seen:
            ordered_cats.append({"slug": extra_slug, "title": humanize_slug(extra_slug), "summary": ""})

    blocks: list[str] = []
    for cat in ordered_cats:
        cslug = str(cat.get("slug") or "")
        members = by_cat.get(cslug) or []
        if not members:
            continue
        members = sorted(
            members,
            key=lambda d: (int(d.get("order") or 0), str(d.get("title") or d.get("path") or "").lower()),
        )
        title = str(cat.get("title") or humanize_slug(cslug)).strip()
        summary = str(cat.get("summary") or "").strip()
        lines = [f"### {title}"]
        if summary:
            lines.extend(["", summary])
        lines.append("")
        for d in members:
            globs = ", ".join(f"`{g}`" for g in (d.get("globs") or []))
            dtitle = str(d.get("title") or d.get("path") or "")
            dpath = str(d.get("path") or "").lstrip("./")
            lines.append(f"- {globs} -> [{dtitle}](./{dpath})")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def _resolve_relative_kb_target(base_doc_path: str, href_path: str) -> str | None:
    if not href_path or href_path.startswith(("/", "\\")) or _SCHEME_RE.match(href_path):
        return None
    base_dir = posixpath.dirname(base_doc_path)
    joined = posixpath.join(base_dir, href_path) if base_dir else href_path
    normalized = posixpath.normpath(joined)
    if normalized == ".." or normalized.startswith("../"):
        return None
    return normalize_kb_rel_path(normalized)


def _format_relative_kb_href(from_doc_path: str, to_doc_path: str) -> str:
    from_dir = posixpath.dirname(from_doc_path) or "."
    rel = posixpath.relpath(to_doc_path, start=from_dir)
    if not rel.startswith(("./", "../")):
        rel = f"./{rel}"
    return rel


def _rewrite_links_in_segment(
    segment: str,
    *,
    old_doc_path: str,
    new_doc_path: str,
    path_map: dict[str, str],
    moved_dir: bool,
) -> str:
    known_targets = set(path_map.values())

    def _replace(match: re.Match[str]) -> str:
        label, raw_dest = match.group(1), match.group(2)
        stripped = raw_dest.strip()
        title_suffix = ""
        url_token = stripped
        if stripped.startswith("<") and ">" in stripped:
            end_idx = stripped.index(">")
            url_token = stripped[1:end_idx]
            title_suffix = stripped[end_idx + 1 :]
        else:
            split_ws = re.split(r"(\s+)", stripped, maxsplit=1)
            if len(split_ws) == 3:
                url_token, title_suffix = split_ws[0], split_ws[1] + split_ws[2]
        if not url_token or url_token.startswith("#") or _SCHEME_RE.match(url_token):
            return match.group(0)
        href_path, hash_sep, fragment = url_token.partition("#")
        if not href_path.endswith(".md"):
            return match.group(0)
        resolved_old = _resolve_relative_kb_target(old_doc_path, href_path)
        if resolved_old is None:
            return match.group(0)
        resolved_new = path_map.get(resolved_old, resolved_old)
        if not moved_dir and resolved_old not in path_map and resolved_new not in known_targets:
            return match.group(0)
        new_href = _format_relative_kb_href(new_doc_path, resolved_new)
        rebuilt = f"{new_href}{hash_sep}{fragment}" if hash_sep else new_href
        if rebuilt == url_token:
            return match.group(0)
        return f"[{label}]({rebuilt}{title_suffix})"

    return _MD_LINK_RE.sub(_replace, segment)


def rewrite_relative_kb_links(
    markdown: str,
    *,
    old_doc_path: str,
    new_doc_path: str,
    path_map: dict[str, str],
) -> str:
    """Rewrite relative `.md` links across KB docs after moving files into category folders."""
    moved_dir = posixpath.dirname(old_doc_path) != posixpath.dirname(new_doc_path)
    if not path_map and not moved_dir:
        return markdown
    out_lines: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    for line in markdown.splitlines(keepends=True):
        fence_match = _FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                fence_char, fence_len = None, 0
            out_lines.append(line)
            continue
        if fence_char is not None:
            out_lines.append(line)
            continue
        parts: list[str] = []
        cursor = 0
        for code_match in _INLINE_CODE_RE.finditer(line):
            if code_match.start() > cursor:
                parts.append(
                    _rewrite_links_in_segment(
                        line[cursor : code_match.start()],
                        old_doc_path=old_doc_path,
                        new_doc_path=new_doc_path,
                        path_map=path_map,
                        moved_dir=moved_dir,
                    )
                )
            parts.append(code_match.group(0))
            cursor = code_match.end()
        if cursor < len(line):
            parts.append(
                _rewrite_links_in_segment(
                    line[cursor:],
                    old_doc_path=old_doc_path,
                    new_doc_path=new_doc_path,
                    path_map=path_map,
                    moved_dir=moved_dir,
                )
            )
        out_lines.append("".join(parts))
    return "".join(out_lines)


def rewrite_index_routing_table(
    index_md: str,
    categories: list[dict[str, Any]],
    domains: list[dict[str, Any]],
    path_map: dict[str, str],
) -> str:
    """Rewrite inline links in `index.md` and replace `## Routing table` with category groupings."""
    rewritten = rewrite_relative_kb_links(
        index_md,
        old_doc_path="index.md",
        new_doc_path="index.md",
        path_map=path_map,
    )
    grouped = format_grouped_routing_lines(categories, domains)
    if not grouped:
        return rewritten

    lines = rewritten.splitlines()
    start_idx: int | None = None
    end_idx = len(lines)
    fence_char: str | None = None
    fence_len = 0
    for idx, line in enumerate(lines):
        fence_match = _FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if fence_char is None:
                fence_char, fence_len = marker[0], len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                fence_char, fence_len = None, 0
            continue
        if fence_char is not None:
            continue
        if start_idx is None:
            if _ROUTING_HEADING_RE.match(line):
                start_idx = idx
        elif _H2_HEADING_RE.match(line):
            end_idx = idx
            break

    section_lines = ["## Routing table", "", *grouped.splitlines()]
    if start_idx is None:
        return rewritten.rstrip() + "\n\n" + "\n".join(section_lines) + "\n"
    tail = lines[end_idx:]
    combined = [*lines[:start_idx], *section_lines]
    if tail:
        combined.extend(["", *tail])
    return "\n".join(combined).rstrip() + "\n"
