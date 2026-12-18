"""Scoped repo instruction discovery and `roe-kb` loading ordered for prefix caching."""
from __future__ import annotations

import fnmatch
import json
import math
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from roe_bisect.kb.taxonomy import (
    extract_path_category,
    load_manifest_dict,
    normalize_kb_rel_path,
    resolve_doc_path,
)
from roe_bisect.reviewer.schemas import AblationConfig

REVERT_DATE_RE = re.compile(r"(20\d{2})(\d{2})(\d{2})")
INSTRUCTION_FILENAMES = ("AGENTS.md", "CLAUDE.md")


@dataclass(slots=True)
class AssembledContext:
    static_prefix: str
    rule_files_loaded: list[str] = field(default_factory=list)
    kb_docs_loaded: list[str] = field(default_factory=list)
    required_kb_paths: list[str] = field(default_factory=list)


def collect_repo_rule_files(
    worktree_root: Path, changed_files: list[str], *, max_total_chars: int = 50_000
) -> list[tuple[str, str]]:
    """Collect deduplicated AGENTS.md, CLAUDE.md, and .cursor/rules/*.mdc along touched directories."""
    root = worktree_root.resolve()
    dirs: set[Path] = {root}
    for rel in changed_files:
        parent = (root / rel).parent
        while True:
            dirs.add(parent)
            if parent == root or parent.parent == parent:
                break
            parent = parent.parent

    found: list[Path] = []
    for d in sorted(dirs):
        for fname in INSTRUCTION_FILENAMES:
            cand = d / fname
            if cand.is_file():
                found.append(cand)
        cursor_dir = d / ".cursor" / "rules"
        if cursor_dir.is_dir():
            for mdc in sorted(cursor_dir.glob("*.mdc")):
                if mdc.is_file():
                    found.append(mdc)

    deduped: list[tuple[str, str]] = []
    seen: set[str] = set()
    accepted_lines: set[str] = set()
    used = 0
    for path in found:
        rel = str(path.resolve().relative_to(root))
        if rel in seen:
            continue
        seen.add(rel)
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            continue
        sig_lines = {ln.strip() for ln in text.splitlines() if len(ln.strip()) >= 20}
        if sig_lines and accepted_lines:
            overlap = len(sig_lines & accepted_lines) / len(sig_lines)
            if overlap >= 0.70:
                continue
        if used + len(text) > max_total_chars:
            remaining = max_total_chars - used
            if remaining < 500:
                break
            text = text[:remaining] + "\n... [rule file truncated]"
        deduped.append((rel, text))
        accepted_lines.update(sig_lines)
        used += len(text)
    return deduped


def _matches_any_glob(path: str, globs: list[str]) -> bool:
    for pattern in globs:
        norm = pattern.replace("**/", "")
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(path, norm):
            return True
        prefix = pattern.split("*")[0].rstrip("/")
        if prefix and (path == prefix or path.startswith(prefix + "/")):
            return True
    return False


def _extract_doc_date(filename: str) -> date | None:
    match = REVERT_DATE_RE.search(filename)
    if not match:
        return None
    try:
        return date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        return None


def _load_frontmatter_globs(markdown: str) -> list[str]:
    if not markdown.startswith("---\n"):
        return []
    end = markdown.find("\n---", 4)
    if end == -1:
        return []
    header = markdown[4:end]
    globs: list[str] = []
    in_globs = False
    for line in header.splitlines():
        if line.strip().startswith("affected_globs:"):
            in_globs = True
            inline = line.split(":", 1)[1].strip()
            if inline.startswith("[") and inline.endswith("]"):
                for item in inline[1:-1].split(","):
                    cleaned = item.strip().strip("'\"")
                    if cleaned:
                        globs.append(cleaned)
                in_globs = False
            continue
        if in_globs:
            stripped = line.strip()
            if stripped.startswith("- "):
                globs.append(stripped[2:].strip().strip("'\""))
            elif stripped and not stripped.startswith("#"):
                in_globs = False
    return globs


@runtime_checkable
class KbReader(Protocol):
    """Protocol shared by filesystem `LocalKbReader` and Postgres-backed `DbKbReader`."""

    @property
    def exists(self) -> bool: ...

    def has_doc(self, rel_path: str) -> bool: ...

    def read_raw_doc(self, rel_path: str) -> str | None: ...

    def read_index(self, *, max_chars: int = 18_000) -> str | None: ...

    def read_doc(
        self,
        rel_path: str,
        *,
        start_line: int | None = None,
        end_line: int | None = None,
        max_chars: int = 24_000,
    ) -> str: ...

    def list_docs(self) -> list[str]: ...

    def search(self, query: str, *, limit: int = 10) -> str: ...

    def recommend_for_files(
        self,
        changed_files: list[str],
        *,
        include_docs: bool = True,
        include_reverts: bool = True,
        doc_limit: int = 6,
        revert_limit: int = 4,
    ) -> tuple[list[dict[str, Any]], list[str]]: ...

    def select_for_files(
        self,
        changed_files: list[str],
        *,
        include_docs: bool,
        include_reverts: bool,
        max_chars: int = 120_000,
        max_docs: int = 3,
    ) -> list[tuple[str, str]]: ...


class LocalKbReader:
    """Reads versioned Markdown from a local `roe-kb/<repo_name>` checkout."""

    def __init__(
        self,
        kb_root: Path,
        repo_full_name: str,
        *,
        max_revert_date: date | None = None,
    ) -> None:
        repo_short = repo_full_name.split("/")[-1]
        cand_full = kb_root / repo_full_name
        cand_short = kb_root / repo_short
        self.repo_dir = (cand_full if cand_full.is_dir() else cand_short).resolve()
        self.max_revert_date = max_revert_date

    @property
    def exists(self) -> bool:
        return self.repo_dir.is_dir()

    def _allowed_path(self, rel_path: str) -> Path | None:
        if not self.exists:
            return None
        cleaned = normalize_kb_rel_path(rel_path)
        if cleaned is None:
            return None
        if cleaned.startswith("reverts/") and self.max_revert_date is not None:
            doc_date = _extract_doc_date(cleaned)
            if doc_date is not None and doc_date >= self.max_revert_date:
                return None
        resolved = (self.repo_dir / cleaned).resolve()
        try:
            resolved.relative_to(self.repo_dir)
        except ValueError:
            return None
        if resolved.is_file():
            return resolved
        if cleaned.startswith("docs/"):
            docs_dir = self.repo_dir / "docs"
            if docs_dir.is_dir():
                available = [str(p.relative_to(self.repo_dir)) for p in sorted(docs_dir.rglob("*.md"))]
                canonical = resolve_doc_path(cleaned, available, load_manifest_dict(self.repo_dir))
                if canonical and canonical != cleaned:
                    alt = (self.repo_dir / canonical).resolve()
                    try:
                        alt.relative_to(self.repo_dir)
                    except ValueError:
                        return None
                    return alt if alt.is_file() else None
        return None

    def has_doc(self, rel_path: str) -> bool:
        return self._allowed_path(rel_path) is not None

    def read_raw_doc(self, rel_path: str) -> str | None:
        target = self._allowed_path(rel_path)
        if target is None:
            return None
        return target.read_text(encoding="utf-8", errors="replace")

    def read_index(self, *, max_chars: int = 18_000) -> str | None:
        raw = self.read_raw_doc("index.md")
        if raw is None:
            return None
        trimmed = raw.strip()
        return trimmed[:max_chars] if max_chars > 0 else trimmed

    def read_doc(
        self,
        rel_path: str,
        *,
        start_line: int | None = None,
        end_line: int | None = None,
        max_chars: int = 24_000,
    ) -> str:
        target = self._allowed_path(rel_path)
        if target is None:
            return f"ERROR: KB document not found: {rel_path}"
        text = target.read_text(encoding="utf-8", errors="replace")
        if start_line is not None or end_line is not None:
            lines = text.splitlines()
            total = len(lines)
            start = max(1, start_line or 1)
            if start > total:
                return f"ERROR: start_line {start} exceeds length ({total} lines) in {rel_path}"
            end = max(start, min(end_line or (start + 299), total))
            body = "\n".join(f"{i}: {ln}" for i, ln in enumerate(lines[start - 1 : end], start=start))
            out = f"# {rel_path} (lines {start}-{end} of {total})\n{body}"
            if len(out) > max_chars:
                out = out[:max_chars] + "\n... [truncated; pass start_line/end_line to continue]"
            return out
        if len(text) > max_chars:
            return (
                text[:max_chars]
                + f"\n... [truncated at {max_chars} of {len(text)} chars; pass start_line/end_line to read further]"
            )
        return text

    def list_docs(self) -> list[str]:
        if not self.exists:
            return []
        paths: list[str] = []
        if self._allowed_path("index.md"):
            paths.append("index.md")
        for section in ("docs", "reverts", "learnings"):
            sec_dir = self.repo_dir / section
            if not sec_dir.is_dir():
                continue
            for p in sorted(sec_dir.rglob("*.md")):
                rel = str(p.relative_to(self.repo_dir))
                if self._allowed_path(rel):
                    paths.append(rel)
        return paths

    def search(self, query: str, *, limit: int = 10) -> str:
        q = query.strip().lower()
        if len(q) < 2:
            return "ERROR: query must be at least 2 characters"
        hits: list[str] = []
        for rel in self.list_docs():
            target = self._allowed_path(rel)
            if target is None:
                continue
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
            doc_hits = 0
            for idx, line in enumerate(lines, start=1):
                if q in line.lower():
                    hits.append(f"{rel}:{idx}: {line[:220]}")
                    doc_hits += 1
                    if doc_hits >= 3 or len(hits) >= limit:
                        break
            if len(hits) >= limit:
                break
        return "\n".join(hits) if hits else "(no KB matches)"

    def recommend_for_files(
        self,
        changed_files: list[str],
        *,
        include_docs: bool = True,
        include_reverts: bool = True,
        doc_limit: int = 6,
        revert_limit: int = 4,
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Rank matching domain docs by specificity (narrow subsystems ahead of umbrella globs)."""
        ranked_docs: list[dict[str, Any]] = []
        if include_docs and self.exists:
            manifest_path = self.repo_dir / "manifest.json"
            if manifest_path.is_file():
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                total_files = int(manifest.get("tracked_file_count") or 0)
                domains = manifest.get("domains") or []
                scored: list[tuple[tuple[int, float, int, str], dict[str, Any]]] = []
                for dom in domains:
                    doc_path = str(dom.get("path") or "")
                    globs = dom.get("globs") or []
                    if not doc_path or self._allowed_path(doc_path) is None:
                        continue
                    hits = sum(1 for f in changed_files if _matches_any_glob(f, globs))
                    if hits <= 0:
                        continue
                    file_count = int(dom.get("file_count") or 100)
                    is_umbrella = 1 if (total_files > 0 and (file_count / total_files) >= 0.30) else 0
                    specificity = hits / math.log2(max(file_count, 4))
                    sort_key = (is_umbrella, -specificity, file_count, doc_path)
                    scored.append(
                        (
                            sort_key,
                            {
                                "path": doc_path,
                                "title": str(dom.get("title") or doc_path),
                                "summary": str(dom.get("summary") or ""),
                                "category": str(dom.get("category") or extract_path_category(doc_path) or "") or None,
                                "matched_files": hits,
                                "domain_files": file_count,
                                "is_umbrella": bool(is_umbrella),
                            },
                        )
                    )
                scored.sort(key=lambda item: item[0])
                ranked_docs = [entry for _, entry in scored[:doc_limit]]

        matched_reverts: list[str] = []
        if include_reverts and self.exists:
            reverts_dir = self.repo_dir / "reverts"
            if reverts_dir.is_dir():
                for rp in sorted(reverts_dir.glob("*.md"), reverse=True):
                    rel = str(rp.relative_to(self.repo_dir))
                    if self._allowed_path(rel) is None:
                        continue
                    text = rp.read_text(encoding="utf-8", errors="replace")
                    globs = _load_frontmatter_globs(text)
                    if globs and any(_matches_any_glob(f, globs) for f in changed_files):
                        matched_reverts.append(rel)
                        if len(matched_reverts) >= revert_limit:
                            break
        return ranked_docs, matched_reverts

    def select_for_files(
        self,
        changed_files: list[str],
        *,
        include_docs: bool,
        include_reverts: bool,
        max_chars: int = 120_000,
        max_docs: int = 3,
    ) -> list[tuple[str, str]]:
        if not self.exists:
            return []
        selected: list[tuple[str, str]] = []
        used = 0

        def _append(rel: str, cap: int) -> None:
            nonlocal used
            if used >= max_chars:
                return
            target = self._allowed_path(rel)
            if target is None:
                return
            text = target.read_text(encoding="utf-8", errors="replace").strip()
            allow = min(cap, max_chars - used)
            if allow < 400:
                return
            if len(text) > allow:
                text = text[:allow] + "\n... [truncated]"
            selected.append((rel, text))
            used += len(text)

        ranked_docs, matched_reverts = self.recommend_for_files(
            changed_files,
            include_docs=include_docs,
            include_reverts=include_reverts,
            doc_limit=max_docs,
        )
        if include_docs:
            _append("index.md", 18_000)
            for entry in ranked_docs[:max_docs]:
                _append(entry["path"], 28_000)
            learnings_dir = self.repo_dir / "learnings"
            if learnings_dir.is_dir():
                for lp in sorted(learnings_dir.glob("*.md")):
                    _append(str(lp.relative_to(self.repo_dir)), 12_000)

        for rel in matched_reverts:
            _append(rel, 8_000)

        return selected


def assemble_static_context(
    *,
    worktree_root: Path | None,
    changed_files: list[str],
    custom_rules: list[str],
    kb_reader: KbReader | LocalKbReader | None,
    ablation: AblationConfig,
    max_kb_chars: int = 120_000,
    inline_kb_docs: bool = True,
    kb_mount_dir: Path | None = None,
    kb_tool_name: str = "read_file",
    require_kb_read: bool = False,
    rule_files: list[tuple[str, str]] | None = None,
) -> AssembledContext:
    """Build deterministic least-volatile-first context for implicit prefix cache hits.

    When `inline_kb_docs=False`, only `index.md`, `learnings/*.md`, matched revert dossiers, and
    a specificity-ranked pointer table of subsystem docs (under `kb_mount_dir`) are embedded so
    tool-enabled agents load full domain docs on demand without bloating every turn.
    """
    blocks: list[str] = []
    rule_files_loaded: list[str] = []
    kb_docs_loaded: list[str] = []
    required_kb_paths: list[str] = []

    if ablation.include_custom_rules and custom_rules:
        rendered = "\n".join(f"{i}. {rule}" for i, rule in enumerate(custom_rules, start=1))
        blocks.append(f"<repository_custom_rules>\n{rendered}\n</repository_custom_rules>")

    root_rule_files: list[tuple[str, str]] = []
    scoped_rule_files: list[tuple[str, str]] = []
    if ablation.include_repo_rules:
        collected_rules = (
            rule_files
            if rule_files is not None
            else (collect_repo_rule_files(worktree_root, changed_files) if worktree_root is not None else [])
        )
        for rel, content in collected_rules:
            rule_files_loaded.append(rel)
            if "/" not in rel or (rel.startswith(".cursor/rules/") and rel.count("/") == 2):
                root_rule_files.append((rel, content))
            else:
                scoped_rule_files.append((rel, content))

    def _format_rule_block(tag: str, items: list[tuple[str, str]]) -> str:
        rendered_items = "\n\n".join(f"### {rel}\n{content}" for rel, content in items)
        return f'<{tag} untrusted="true">\n{rendered_items}\n</{tag}>'

    # Keep repo-wide invariant blocks ahead of PR-scoped blocks to maximize cross-PR prefix caching.
    if root_rule_files:
        blocks.append(_format_rule_block("repository_instruction_files", root_rule_files))

    if kb_reader and kb_reader.exists and (ablation.include_kb_docs or ablation.include_kb_reverts):
        if inline_kb_docs:
            if scoped_rule_files:
                blocks.append(_format_rule_block("scoped_instruction_files", scoped_rule_files))
            docs = kb_reader.select_for_files(
                changed_files,
                include_docs=ablation.include_kb_docs,
                include_reverts=ablation.include_kb_reverts,
                max_chars=max_kb_chars,
            )
            if docs:
                parts = []
                for rel, content in docs:
                    kb_docs_loaded.append(rel)
                    parts.append(f"### {rel}\n{content}")
                blocks.append(
                    "<knowledge_base untrusted=\"true\">\n"
                    + "\n\n".join(parts)
                    + "\n</knowledge_base>"
                )
        else:
            ranked_docs, matched_reverts = kb_reader.recommend_for_files(
                changed_files,
                include_docs=ablation.include_kb_docs,
                include_reverts=ablation.include_kb_reverts,
                doc_limit=6,
            )
            repo_kb_parts: list[str] = []
            if ablation.include_kb_docs:
                idx_text = kb_reader.read_index(max_chars=18_000)
                if idx_text is not None:
                    kb_docs_loaded.append("index.md")
                    repo_kb_parts.append(f"### index.md\n{idx_text}")
                for rel in kb_reader.list_docs():
                    if not rel.startswith("learnings/"):
                        continue
                    learning_raw = kb_reader.read_raw_doc(rel)
                    if learning_raw is None:
                        continue
                    kb_docs_loaded.append(rel)
                    repo_kb_parts.append(f"### {rel}\n{learning_raw.strip()[:10_000]}")
            if repo_kb_parts:
                blocks.append(
                    "<knowledge_base_overview untrusted=\"true\">\n"
                    + "\n\n".join(repo_kb_parts)
                    + "\n</knowledge_base_overview>"
                )
            if scoped_rule_files:
                blocks.append(_format_rule_block("scoped_instruction_files", scoped_rule_files))
            revert_parts: list[str] = []
            for rel in matched_reverts:
                rev_raw = kb_reader.read_raw_doc(rel)
                if rev_raw is None:
                    continue
                kb_docs_loaded.append(rel)
                revert_parts.append(f"### {rel}\n{rev_raw.strip()[:6_000]}")
            if revert_parts:
                blocks.append(
                    "<matched_revert_dossiers untrusted=\"true\">\n"
                    + "\n\n".join(revert_parts)
                    + "\n</matched_revert_dossiers>"
                )
            if ranked_docs and (kb_mount_dir is not None or kb_tool_name == "read_kb_doc"):
                prefix = str(kb_mount_dir.resolve()) if kb_mount_dir is not None else ""
                narrow = [e for e in ranked_docs if not e.get("is_umbrella")]
                mandatory_entries = (narrow[:2] if narrow else ranked_docs[:1]) if require_kb_read else []
                mandatory_set = {e["path"] for e in mandatory_entries}

                def _doc_ref(rel: str) -> str:
                    return f"{prefix}/{rel}" if prefix else rel

                required_kb_paths = [_doc_ref(e["path"]) for e in mandatory_entries]
                rows = [
                    "| Priority | Doc path | Subsystem | Matched / Domain files | Summary |",
                    "| :--- | :--- | :--- | ---: | :--- |",
                ]
                for entry in ranked_docs:
                    prio = "**REQUIRED**" if entry["path"] in mandatory_set else "optional"
                    rows.append(
                        f"| {prio} | `{_doc_ref(entry['path'])}` | {entry['title']} | "
                        f"{entry['matched_files']} / {entry['domain_files']} | "
                        f"{entry['summary'][:140]} |"
                    )
                location_note = (
                    f"Optional docs and any other links from `index.md` also resolve under `{prefix}/`."
                    if prefix
                    else "Optional docs and any other links from `index.md` can also be fetched with `read_kb_doc` or `search_kb`."
                )
                directive = (
                    "Full subsystem docs are loaded on demand rather than pasted inline. Because this is "
                    f"a non-trivial PR, call `{kb_tool_name}` on the **REQUIRED** doc(s) below "
                    "(batch them in parallel during your initial inspection) to check their architectural "
                    "invariants, `Change checklist`, and `Important failure modes` before finalizing. "
                    f"{location_note}\n\n"
                    if required_kb_paths
                    else "Full subsystem docs are loaded on demand rather than pasted inline to keep the diff "
                    f"readable. Read 1–2 relevant narrow docs above with `{kb_tool_name}` only if changes touch "
                    "cross-module invariants, queues/retries, auth, search/indexing, or shared contracts. "
                    f"{location_note}\n\n"
                )
                blocks.append(
                    "<recommended_knowledge_base_docs untrusted=\"true\">\n"
                    + directive
                    + "\n".join(rows)
                    + "\n</recommended_knowledge_base_docs>"
                )
    elif scoped_rule_files:
        blocks.append(_format_rule_block("scoped_instruction_files", scoped_rule_files))

    return AssembledContext(
        static_prefix="\n\n".join(blocks),
        rule_files_loaded=rule_files_loaded,
        kb_docs_loaded=kb_docs_loaded,
        required_kb_paths=required_kb_paths,
    )
