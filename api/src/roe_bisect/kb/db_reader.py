"""Postgres-backed Knowledge Base reader with zero disk coupling during reviews."""
from __future__ import annotations

import logging
import math
import shutil
import tempfile
import weakref
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from roe_bisect.config import Settings
from roe_bisect.kb.taxonomy import (
    extract_path_category,
    normalize_kb_rel_path,
    resolve_doc_path,
)
from roe_bisect.models import KbDoc, KbSnapshot, Repo
from roe_bisect.reviewer.context import (
    LocalKbReader,
    _extract_doc_date,
    _load_frontmatter_globs,
    _matches_any_glob,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class KbDocMeta:
    """Compact metadata for a single DB-backed KB document."""

    path: str
    section: str
    title: str
    globs: tuple[str, ...]
    character_count: int
    updated_at: datetime | None = None


def _cleanup_dir(path: str) -> None:
    shutil.rmtree(path, ignore_errors=True)


class DbKbReader:
    """In-memory KB reader hydrated from a single Postgres `KbSnapshot` + `KbDoc` query.

    Implements the same public interface as `LocalKbReader` (`exists`, `read_doc`,
    `read_raw_doc`, `read_index`, `has_doc`, `list_docs`, `search`,
    `recommend_for_files`, `select_for_files`) with zero DB or filesystem coupling
    once constructed.
    """

    def __init__(
        self,
        repo_full_name: str,
        *,
        docs: dict[str, str] | None = None,
        manifest: dict[str, Any] | None = None,
        globs_by_path: dict[str, list[str]] | None = None,
        doc_meta: dict[str, KbDocMeta] | None = None,
        snapshot_id: int | None = None,
        version_id: str | None = None,
        commit_sha: str | None = None,
        snapshot_created_at: datetime | None = None,
        max_revert_date: date | None = None,
    ) -> None:
        self.repo_full_name = repo_full_name
        self.snapshot_id = snapshot_id
        self.version_id = version_id
        self.commit_sha = commit_sha
        self.snapshot_created_at = snapshot_created_at
        self.max_revert_date = max_revert_date
        self._manifest: dict[str, Any] = dict(manifest or {})
        self._docs: dict[str, str] = {}
        self._globs: dict[str, list[str]] = {}
        self._doc_meta: dict[str, KbDocMeta] = {}
        self._materialized_dir: Path | None = None
        self._materialized_finalizer: weakref.finalize | None = None

        raw_globs = globs_by_path or {}
        raw_meta = doc_meta or {}
        for raw_path, content in (docs or {}).items():
            cleaned = normalize_kb_rel_path(raw_path)
            if cleaned is None:
                continue
            self._docs[cleaned] = content
            if cleaned in raw_globs:
                self._globs[cleaned] = list(raw_globs[cleaned])
            elif raw_path in raw_globs:
                self._globs[cleaned] = list(raw_globs[raw_path])
            if cleaned in raw_meta:
                self._doc_meta[cleaned] = raw_meta[cleaned]
            elif raw_path in raw_meta:
                self._doc_meta[cleaned] = raw_meta[raw_path]

    @classmethod
    def from_session(
        cls,
        session: Session,
        *,
        repo_id: int | None = None,
        repo_full_name: str | None = None,
        max_revert_date: date | None = None,
    ) -> DbKbReader:
        """Load the latest `KbSnapshot` and all its `KbDoc` rows into memory in one short query."""
        resolved_repo: Repo | None = None
        if repo_id is not None:
            resolved_repo = session.get(Repo, repo_id)
        elif repo_full_name:
            key = repo_full_name.strip()
            resolved_repo = session.scalar(
                select(Repo).where((Repo.full_name == key) | (Repo.name == key))
            )

        effective_name = (
            resolved_repo.full_name
            if resolved_repo is not None
            else (repo_full_name or "")
        )
        if resolved_repo is None:
            return cls(effective_name, docs={}, max_revert_date=max_revert_date)

        snap = session.scalar(
            select(KbSnapshot)
            .where(KbSnapshot.repo_id == resolved_repo.id, KbSnapshot.is_current.is_(True))
            .order_by(KbSnapshot.id.desc())
            .limit(1)
        )
        if snap is None:
            snap = session.scalar(
                select(KbSnapshot)
                .where(KbSnapshot.repo_id == resolved_repo.id)
                .order_by(KbSnapshot.id.desc())
                .limit(1)
            )
        if snap is None:
            return cls(effective_name, docs={}, max_revert_date=max_revert_date)

        rows = session.execute(
            select(
                KbDoc.path,
                KbDoc.section,
                KbDoc.title,
                KbDoc.globs,
                KbDoc.content,
                KbDoc.character_count,
                KbDoc.updated_at,
            )
            .where(KbDoc.snapshot_id == snap.id)
            .order_by(KbDoc.path.asc())
        ).all()

        docs: dict[str, str] = {}
        globs_by_path: dict[str, list[str]] = {}
        doc_meta: dict[str, KbDocMeta] = {}
        for path, section, title, globs, content, char_count, updated_at in rows:
            cleaned = normalize_kb_rel_path(str(path))
            if cleaned is None:
                continue
            text = str(content or "")
            glob_list = [str(g) for g in (globs or []) if isinstance(g, str) and g.strip()]
            docs[cleaned] = text
            globs_by_path[cleaned] = glob_list
            doc_meta[cleaned] = KbDocMeta(
                path=cleaned,
                section=str(section or ("overview" if cleaned == "index.md" else cleaned.split("/", 1)[0])),
                title=str(title or cleaned),
                globs=tuple(glob_list),
                character_count=int(char_count if char_count is not None else len(text)),
                updated_at=updated_at,
            )

        manifest = snap.manifest_json if isinstance(snap.manifest_json, dict) else {}
        return cls(
            effective_name,
            docs=docs,
            manifest=manifest,
            globs_by_path=globs_by_path,
            doc_meta=doc_meta,
            snapshot_id=snap.id,
            version_id=snap.version_id,
            commit_sha=snap.commit_sha,
            snapshot_created_at=snap.created_at,
            max_revert_date=max_revert_date,
        )

    @classmethod
    def from_session_factory(
        cls,
        session_factory: sessionmaker[Session],
        *,
        repo_id: int | None = None,
        repo_full_name: str | None = None,
        max_revert_date: date | None = None,
    ) -> DbKbReader:
        with session_factory() as session:
            return cls.from_session(
                session,
                repo_id=repo_id,
                repo_full_name=repo_full_name,
                max_revert_date=max_revert_date,
            )

    @property
    def exists(self) -> bool:
        return bool(self._docs)

    @property
    def manifest(self) -> dict[str, Any]:
        return self._manifest

    def get_doc_meta(self, rel_path: str) -> KbDocMeta | None:
        resolved = self.resolve_path(rel_path)
        if resolved is None:
            return None
        return self._doc_meta.get(resolved)

    def resolve_path(self, rel_path: str) -> str | None:
        if not self.exists:
            return None
        cleaned = normalize_kb_rel_path(rel_path)
        if cleaned is None:
            return None
        if cleaned.startswith("reverts/") and self.max_revert_date is not None:
            doc_date = _extract_doc_date(cleaned)
            if doc_date is not None and doc_date >= self.max_revert_date:
                return None
        if cleaned in self._docs:
            return cleaned
        if cleaned.startswith("docs/"):
            available = sorted(p for p in self._docs if p.startswith("docs/"))
            canonical = resolve_doc_path(cleaned, available, self._manifest)
            if canonical and canonical in self._docs:
                return canonical
        return None

    def has_doc(self, rel_path: str) -> bool:
        return self.resolve_path(rel_path) is not None

    def read_raw_doc(self, rel_path: str) -> str | None:
        resolved = self.resolve_path(rel_path)
        if resolved is None:
            return None
        return self._docs.get(resolved)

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
        text = self.read_raw_doc(rel_path)
        if text is None:
            return f"ERROR: KB document not found: {rel_path}"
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
        if self.resolve_path("index.md"):
            paths.append("index.md")
        for section in ("docs", "reverts", "learnings"):
            prefix = f"{section}/"
            for rel in sorted(p for p in self._docs if p.startswith(prefix)):
                if self.resolve_path(rel):
                    paths.append(rel)
        return paths

    def search(self, query: str, *, limit: int = 10) -> str:
        q = query.strip().lower()
        if len(q) < 2:
            return "ERROR: query must be at least 2 characters"
        hits: list[str] = []
        for rel in self.list_docs():
            text = self.read_raw_doc(rel)
            if text is None:
                continue
            doc_hits = 0
            for idx, line in enumerate(text.splitlines(), start=1):
                if q in line.lower():
                    hits.append(f"{rel}:{idx}: {line[:220]}")
                    doc_hits += 1
                    if doc_hits >= 3 or len(hits) >= limit:
                        break
            if len(hits) >= limit:
                break
        return "\n".join(hits) if hits else "(no KB matches)"

    def search_structured(self, query: str, *, limit: int = 30) -> list[dict[str, Any]]:
        """Return structured per-document matches suitable for HTTP search endpoints."""
        needle = query.strip().lower()
        if len(needle) < 2 or not self.exists:
            return []
        results: list[dict[str, Any]] = []
        for rel in self.list_docs():
            text = self.read_raw_doc(rel)
            if text is None:
                continue
            matches: list[dict[str, Any]] = []
            for idx, line in enumerate(text.splitlines(), start=1):
                if needle in line.lower():
                    matches.append({"lineNumber": idx, "snippet": line[:320]})
                    if len(matches) >= 3:
                        break
            if matches:
                meta = self._doc_meta.get(rel)
                results.append(
                    {
                        "path": rel,
                        "section": meta.section if meta else ("overview" if rel == "index.md" else rel.split("/", 1)[0]),
                        "title": meta.title if meta else rel,
                        "matches": matches,
                    }
                )
                if len(results) >= limit:
                    break
        return results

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
            total_files = int(self._manifest.get("tracked_file_count") or 0)
            domains = self._manifest.get("domains") or []
            scored: list[tuple[tuple[int, float, int, str], dict[str, Any]]] = []
            if domains:
                for dom in domains:
                    if not isinstance(dom, dict):
                        continue
                    doc_path = str(dom.get("path") or "")
                    globs = dom.get("globs") or []
                    resolved_doc = self.resolve_path(doc_path) if doc_path else None
                    if not doc_path or resolved_doc is None:
                        continue
                    hits = sum(1 for f in changed_files if _matches_any_glob(f, globs))
                    if hits <= 0:
                        continue
                    file_count = int(dom.get("file_count") or 100)
                    is_umbrella = 1 if (total_files > 0 and (file_count / total_files) >= 0.30) else 0
                    specificity = hits / math.log2(max(file_count, 4))
                    sort_key = (is_umbrella, -specificity, file_count, resolved_doc)
                    scored.append(
                        (
                            sort_key,
                            {
                                "path": resolved_doc,
                                "title": str(dom.get("title") or resolved_doc),
                                "summary": str(dom.get("summary") or ""),
                                "category": str(dom.get("category") or extract_path_category(resolved_doc) or "")
                                or None,
                                "matched_files": hits,
                                "domain_files": file_count,
                                "is_umbrella": bool(is_umbrella),
                            },
                        )
                    )
            else:
                # Fallback when snapshot manifest omitted `domains` but KbDoc rows carry globs.
                for rel in sorted(p for p in self._docs if p.startswith("docs/")):
                    globs = self._globs.get(rel) or []
                    if not globs:
                        continue
                    hits = sum(1 for f in changed_files if _matches_any_glob(f, globs))
                    if hits <= 0:
                        continue
                    meta = self._doc_meta.get(rel)
                    specificity = hits / math.log2(100)
                    scored.append(
                        (
                            (0, -specificity, 100, rel),
                            {
                                "path": rel,
                                "title": meta.title if meta else rel,
                                "summary": "",
                                "category": extract_path_category(rel),
                                "matched_files": hits,
                                "domain_files": 100,
                                "is_umbrella": False,
                            },
                        )
                    )
            scored.sort(key=lambda item: item[0])
            ranked_docs = [entry for _, entry in scored[:doc_limit]]

        matched_reverts: list[str] = []
        if include_reverts and self.exists:
            revert_paths = sorted(
                (p for p in self._docs if p.startswith("reverts/")),
                reverse=True,
            )
            for rel in revert_paths:
                if self.resolve_path(rel) is None:
                    continue
                text = self._docs[rel]
                globs = self._globs.get(rel) or _load_frontmatter_globs(text)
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
            raw = self.read_raw_doc(rel)
            if raw is None:
                return
            text = raw.strip()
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
            for rel in sorted(p for p in self._docs if p.startswith("learnings/")):
                _append(rel, 12_000)

        for rel in matched_reverts:
            _append(rel, 8_000)

        return selected

    def _ensure_materialized_dir(self) -> Path:
        """Lazily stage in-memory docs to a temp dir ONLY for legacy disk-based callers (e.g. `agy`)."""
        if self._materialized_dir is not None and self._materialized_dir.is_dir():
            return self._materialized_dir
        stage = Path(tempfile.mkdtemp(prefix="bisect-dbkb-")).resolve()
        for rel in self.list_docs():
            raw = self._docs.get(rel)
            if raw is None:
                continue
            target = (stage / rel).resolve()
            try:
                target.relative_to(stage)
            except ValueError:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(raw, encoding="utf-8")
        self._materialized_dir = stage
        self._materialized_finalizer = weakref.finalize(self, _cleanup_dir, str(stage))
        return stage

    @property
    def repo_dir(self) -> Path:
        """Legacy disk-path compatibility for callers inspecting `kb_reader.repo_dir / 'reverts'`."""
        if not self.exists:
            return Path("/nonexistent/bisect-dbkb-empty")
        return self._ensure_materialized_dir()

    def _allowed_path(self, rel_path: str) -> Path | None:
        """Legacy file-path compatibility for `agy` CLI staging without touching disk in API mode."""
        resolved = self.resolve_path(rel_path)
        if resolved is None:
            return None
        stage = self._ensure_materialized_dir()
        target = (stage / resolved).resolve()
        try:
            target.relative_to(stage)
        except ValueError:
            return None
        return target if target.is_file() else None

    def close(self) -> None:
        if self._materialized_finalizer is not None:
            self._materialized_finalizer()
            self._materialized_finalizer = None
        self._materialized_dir = None

    def __enter__(self) -> DbKbReader:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def load_kb_reader(
    session_or_factory: Session | sessionmaker[Session],
    settings: Settings,
    *,
    repo_id: int | None = None,
    repo_full_name: str,
    max_revert_date: date | None = None,
) -> DbKbReader | LocalKbReader | None:
    """Prefer Postgres `DbKbReader`; fall back to `LocalKbReader` only when no DB snapshot exists."""
    try:
        if isinstance(session_or_factory, Session):
            db_reader = DbKbReader.from_session(
                session_or_factory,
                repo_id=repo_id,
                repo_full_name=repo_full_name,
                max_revert_date=max_revert_date,
            )
        else:
            db_reader = DbKbReader.from_session_factory(
                session_or_factory,
                repo_id=repo_id,
                repo_full_name=repo_full_name,
                max_revert_date=max_revert_date,
            )
        if db_reader.exists:
            return db_reader
    except Exception as exc:
        logger.debug("DbKbReader lookup failed for %s; falling back to local KB: %s", repo_full_name, exc)

    if settings.kb_dir.is_dir():
        local_reader = LocalKbReader(
            settings.kb_dir,
            repo_full_name,
            max_revert_date=max_revert_date,
        )
        if local_reader.exists:
            return local_reader
    return None
