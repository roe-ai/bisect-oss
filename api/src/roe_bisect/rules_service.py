"""Scoped custom-rule matching, prompt formatting, repo instruction discovery, and GitHub teach policy."""
from __future__ import annotations

import json
import logging
import re
import subprocess
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from roe_bisect.config import Settings
from roe_bisect.models import (
    AppSetting,
    BotFinding,
    BotReviewRun,
    KbDoc,
    KbSnapshot,
    Organization,
    OrgSetting,
    Repo,
    Rule,
)
from roe_bisect.reviewer.context import INSTRUCTION_FILENAMES
from roe_bisect.reviewer.worktree import _sanitized_env

logger = logging.getLogger(__name__)

RULE_CREATION_POLICY_KEY = "github_rule_creation_policy_v1"
RuleCreationPolicy = Literal["admins", "org_members"]
VALID_RULE_CREATION_POLICIES: frozenset[str] = frozenset({"admins", "org_members"})
VALID_RULE_KINDS: frozenset[str] = frozenset({"custom", "taught", "promoted"})

_RULE_ID_REF_RE = re.compile(r"(?:rule\s*[:#-]?\s*#?(\d+))", re.IGNORECASE)
_REPO_FILES_CACHE_TTL_SECONDS = 120.0
_REPO_FILES_CACHE_LOCK = threading.Lock()
_REPO_FILES_CACHE: dict[tuple[int, int | None], tuple[float, list[dict[str, Any]]]] = {}


def normalize_file_globs(raw: Sequence[str] | str | None) -> list[str]:
    """Normalize user-provided glob patterns into a deduplicated, bounded list."""
    if raw is None:
        return []
    if isinstance(raw, str):
        parts = re.split(r"[\n,]+", raw)
    else:
        parts = [str(item) for item in raw]
    cleaned: list[str] = []
    seen: set[str] = set()
    for part in parts:
        val = part.strip().lstrip("./")
        if not val or len(val) > 200:
            continue
        if val in seen:
            continue
        seen.add(val)
        cleaned.append(val)
        if len(cleaned) >= 30:
            break
    return cleaned


def _compile_rule_glob(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX-style recursive path glob (supporting `**`, `*`, `?`, and bare `dir/`)."""
    pat = pattern.strip().lstrip("./")
    if pat.endswith("/"):
        return re.compile(rf"^{re.escape(pat.rstrip('/'))}/.*$")
    out: list[str] = ["^"]
    i = 0
    n = len(pat)
    while i < n:
        ch = pat[i]
        if ch == "*":
            if i + 1 < n and pat[i + 1] == "*":
                if i + 2 < n and pat[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _path_matches_rule_glob(path: str, pattern: str) -> bool:
    norm_path = path.strip().lstrip("./")
    norm_pat = pattern.strip().lstrip("./")
    if not norm_path or not norm_pat:
        return False
    if "*" not in norm_pat and "?" not in norm_pat:
        trimmed = norm_pat.rstrip("/")
        return norm_path == trimmed or norm_path.startswith(trimmed + "/")
    return bool(_compile_rule_glob(norm_pat).match(norm_path))


def rule_matches_files(
    file_globs: Sequence[str] | None, changed_files: Sequence[str] | None
) -> bool:
    """Return True when a rule applies to `changed_files` (empty globs match everything)."""
    globs = [str(g).strip() for g in (file_globs or ()) if str(g).strip()]
    if not globs or changed_files is None:
        return True
    if not changed_files:
        return False
    return any(_path_matches_rule_glob(f, g) for f in changed_files for g in globs)


def load_matching_rules(
    session: Session,
    repo_id: int | None,
    *,
    changed_files: Sequence[str] | None = None,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> list[Rule]:
    """Load enabled org + repo rules filtered by `org_id` and `file_globs`.

    In multi-org / `saas` mode, rules are strictly scoped to the repository's `org_id`
    so org-wide rules (`repo_id IS NULL`) from one tenant can never inject into another
    tenant's PR reviews. In legacy single-org `self_hosted` mode, `Rule.org_id IS NULL`
    rows remain eligible.
    """
    resolved_org_id = org_id
    if resolved_org_id is None and repo_id is not None:
        repo = session.get(Repo, repo_id)
        if repo is not None:
            resolved_org_id = repo.org_id

    strict = False
    if settings is not None and settings.deployment_mode == "saas":
        strict = True
    else:
        org_count = session.scalar(select(func.count(Organization.id))) or 0
        strict = int(org_count) > 1

    if strict:
        if resolved_org_id is None:
            return []
        org_filter = Rule.org_id == resolved_org_id
    elif resolved_org_id is not None:
        org_filter = or_(Rule.org_id == resolved_org_id, Rule.org_id.is_(None))
    else:
        org_filter = None

    if repo_id is not None:
        stmt = (
            select(Rule)
            .where(
                Rule.enabled.is_(True),
                or_(Rule.repo_id == repo_id, Rule.repo_id.is_(None)),
            )
            .order_by(Rule.scope.asc(), Rule.id.asc())
        )
    else:
        stmt = (
            select(Rule)
            .where(Rule.enabled.is_(True), Rule.repo_id.is_(None))
            .order_by(Rule.id.asc())
        )
    if org_filter is not None:
        stmt = stmt.where(org_filter)
    rows = session.scalars(stmt).all()
    return [
        r
        for r in rows
        if r.body.strip() and rule_matches_files(r.file_globs, changed_files)
    ]


def format_rule_for_prompt(rule: Rule) -> str:
    """Render a `Rule` with its stable ID and glob scope so findings can cite `rule:#<id>`."""
    globs = normalize_file_globs(rule.file_globs)
    scope_note = f" [paths: {', '.join(globs[:6])}]" if globs else ""
    title = rule.title.strip()
    body = rule.body.strip()
    return f"[rule:#{rule.id} — {title}]{scope_note} {body}"


def resolve_rule_id_from_ref(rule_ref: str | None, rules: Sequence[Rule]) -> int | None:
    """Map a reviewer's `rule_ref` back to a matching active `Rule.id`, if any."""
    if not rule_ref or not rules:
        return None
    cleaned = rule_ref.strip()
    if not cleaned:
        return None
    by_id = {r.id: r for r in rules}
    match = _RULE_ID_REF_RE.search(cleaned)
    if match:
        rid = int(match.group(1))
        if rid in by_id:
            return rid
    low = cleaned.lower()
    for r in rules:
        title_low = r.title.strip().lower()
        if title_low and (low == title_low or title_low in low):
            return r.id
    return None


def derive_rule_title(body: str, *, max_len: int = 96) -> str:
    """Synthesize a clean, concise rule title from natural-language rule text."""
    single = " ".join(body.strip().split())
    if not single:
        return "Custom rule"
    first_clause = re.split(r"(?<=[.!?])\s+|\n", single, maxsplit=1)[0].strip().rstrip(".!?:;")
    if len(first_clause) <= max_len:
        return first_clause
    truncated = first_clause[: max_len - 1].rsplit(" ", 1)[0].strip()
    return f"{truncated or first_clause[: max_len - 1]}…"


def load_github_rule_creation_policy(
    session: Session,
    *,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> RuleCreationPolicy:
    """Return who can create repository-scoped rules via GitHub `@bisect remember`."""
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, RULE_CREATION_POLICY_KEY))
        if org_row is not None and isinstance(org_row.value_json, dict):
            raw = str(org_row.value_json.get("policy") or "").strip().lower()
            if raw in VALID_RULE_CREATION_POLICIES:
                return raw  # type: ignore[return-value]
        if not allow_app_fallback:
            return "org_members"
    if allow_app_fallback:
        row = session.get(AppSetting, RULE_CREATION_POLICY_KEY)
        if row is not None and isinstance(row.value_json, dict):
            raw = str(row.value_json.get("policy") or "").strip().lower()
            if raw in VALID_RULE_CREATION_POLICIES:
                return raw  # type: ignore[return-value]
    return "org_members"


def save_github_rule_creation_policy(
    session: Session,
    policy: RuleCreationPolicy,
    *,
    updated_by: str,
    org_id: int | None = None,
    allow_app_fallback: bool = True,
) -> RuleCreationPolicy:
    if policy not in VALID_RULE_CREATION_POLICIES:
        raise ValueError(f"Unsupported rule creation policy: {policy!r}")
    now = datetime.now(UTC)
    payload = {
        "policy": policy,
        "updated_by": updated_by,
        "updated_at": now.isoformat(),
    }
    if not allow_app_fallback:
        if org_id is None:
            raise ValueError("An active organization is required to save rule creation policy.")
        org_row = session.get(OrgSetting, (org_id, RULE_CREATION_POLICY_KEY))
        if org_row is None:
            session.add(
                OrgSetting(
                    org_id=org_id,
                    key=RULE_CREATION_POLICY_KEY,
                    value_json=payload,
                    updated_at=now,
                )
            )
        else:
            org_row.value_json = payload
            org_row.updated_at = now
        session.flush()
        return policy

    row = session.get(AppSetting, RULE_CREATION_POLICY_KEY)
    if row is None:
        session.add(AppSetting(key=RULE_CREATION_POLICY_KEY, value_json=payload))
    else:
        row.value_json = payload
    return policy


def serialize_rule(
    rule: Rule,
    *,
    repo_full_name: str | None,
    uses: int = 0,
    addressed: int = 0,
) -> dict[str, Any]:
    return {
        "id": rule.id,
        "repo_id": rule.repo_id,
        "repository": repo_full_name if repo_full_name else "All repositories",
        "scope": rule.scope,
        "kind": rule.kind,
        "title": rule.title,
        "body": rule.body,
        "file_globs": normalize_file_globs(rule.file_globs),
        "source_path": rule.source_path,
        "source_url": rule.source_url,
        "created_by": rule.created_by,
        "enabled": rule.enabled,
        "uses": uses,
        "addressed_rate_pct": round((addressed / uses) * 100.0, 1) if uses > 0 else None,
        "updated_at": rule.updated_at.isoformat() if rule.updated_at else None,
    }


def load_rule_usage_counts(
    session: Session, rule_ids: Sequence[int]
) -> tuple[dict[int, int], dict[int, int]]:
    if not rule_ids:
        return {}, {}
    totals: dict[int, int] = {}
    addressed: dict[int, int] = {}
    unique_ids = list(dict.fromkeys(int(rid) for rid in rule_ids))
    for i in range(0, len(unique_ids), 80):
        chunk = unique_ids[i : i + 80]
        rows = session.execute(
            select(BotFinding.rule_id, BotFinding.status, func.count(BotFinding.id))
            .where(BotFinding.rule_id.in_(chunk))
            .group_by(BotFinding.rule_id, BotFinding.status)
        ).all()
        for rid, st, cnt in rows:
            if rid is None:
                continue
            totals[rid] = totals.get(rid, 0) + int(cnt)
            if st == "addressed":
                addressed[rid] = addressed.get(rid, 0) + int(cnt)
    return totals, addressed


def _is_instruction_file(rel_path: str) -> bool:
    name = Path(rel_path).name
    if name in INSTRUCTION_FILENAMES:
        return True
    parts = Path(rel_path).parts
    if len(parts) >= 3 and parts[-2] == "rules" and parts[-3] == ".cursor" and rel_path.endswith(".mdc"):
        return True
    return False


def _instruction_kind(rel_path: str) -> str:
    name = Path(rel_path).name
    if name == "CLAUDE.md":
        return "CLAUDE.md"
    if name == "AGENTS.md":
        return "AGENTS.md"
    if rel_path.endswith(".mdc"):
        return "Cursor rule"
    return "Instruction file"


def _list_mirror_instruction_files(mirror_path: Path) -> list[str]:
    if not mirror_path.is_dir():
        return []
    try:
        proc = subprocess.run(
            ["git", "--git-dir", str(mirror_path), "ls-tree", "-r", "--name-only", "HEAD"],
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            timeout=4.0,
            check=False,
        )
    except Exception:
        return []
    if proc.returncode != 0:
        return []
    return sorted(
        ln.strip()
        for ln in proc.stdout.splitlines()
        if ln.strip() and _is_instruction_file(ln.strip())
    )


def discover_repo_instruction_files(
    session: Session,
    settings: Settings,
    *,
    org_id: int | None = None,
    org_clause: Any | None = None,
    use_cache: bool = True,
) -> list[dict[str, Any]]:
    """Return auto-discovered AGENTS.md, CLAUDE.md, and .cursor/rules/*.mdc across active repos."""
    from roe_bisect.server.auth import is_multi_org_strict

    try:
        bind_id = id(session.get_bind())
    except Exception:
        bind_id = 0
    strict_multi = is_multi_org_strict(session, settings)
    cache_key = (bind_id, org_id, strict_multi, org_clause is not None)
    now_mono = time.monotonic()
    if use_cache:
        with _REPO_FILES_CACHE_LOCK:
            cached_entry = _REPO_FILES_CACHE.get(cache_key)
            if cached_entry is not None:
                ts, cached = cached_entry
                if (now_mono - ts) < _REPO_FILES_CACHE_TTL_SECONDS:
                    return list(cached)

    repo_stmt = (
        select(Repo.id, Repo.full_name, Repo.default_branch)
        .where(Repo.is_archived.is_(False))
        .order_by(Repo.full_name.asc())
    )
    if org_clause is not None:
        repo_stmt = repo_stmt.where(org_clause)
    repo_rows = session.execute(repo_stmt).all()
    repo_by_id = {
        int(rid): (str(fname), str(branch or "main"))
        for rid, fname, branch in repo_rows
    }
    if not repo_by_id:
        if use_cache:
            with _REPO_FILES_CACHE_LOCK:
                if len(_REPO_FILES_CACHE) >= 64:
                    _REPO_FILES_CACHE.clear()
                _REPO_FILES_CACHE[cache_key] = (now_mono, [])
        return []

    found_by_repo: dict[int, set[str]] = {}

    mirrors_dir = settings.mirrors_dir
    if settings.deployment_mode != "saas" and mirrors_dir.is_dir():
        for rid, (full_name, _branch) in repo_by_id.items():
            mirror_slug = full_name.replace("/", "__") + ".git"
            cand = mirrors_dir / mirror_slug
            if cand.is_dir():
                files = _list_mirror_instruction_files(cand)
                if files:
                    found_by_repo.setdefault(rid, set()).update(files)

    # Extract only `rule_files_loaded` via JSON path so full `trace_json` blobs never cross D1,
    # joining `Repo` directly instead of binding an org-wide `IN (...)` list (D1 100-param safe).
    recent_runs_stmt = (
        select(
            BotReviewRun.repo_id,
            BotReviewRun.trace_json["rule_files_loaded"],
        )
        .join(Repo, Repo.id == BotReviewRun.repo_id)
        .where(
            Repo.is_archived.is_(False),
            BotReviewRun.source == "bisect",
            BotReviewRun.trace_json.is_not(None),
        )
        .order_by(BotReviewRun.id.desc())
        .limit(200)
    )
    if org_clause is not None:
        recent_runs_stmt = recent_runs_stmt.where(org_clause)
    recent_runs = session.execute(recent_runs_stmt).all()
    for rid, raw_loaded in recent_runs:
        if rid not in repo_by_id or raw_loaded is None:
            continue
        loaded = raw_loaded
        if isinstance(loaded, str):
            try:
                loaded = json.loads(loaded)
            except Exception:
                continue
        if not isinstance(loaded, list):
            continue
        for rel in loaded:
            if isinstance(rel, str) and rel.strip():
                found_by_repo.setdefault(int(rid), set()).add(rel.strip())

    items: list[dict[str, Any]] = []
    for rid, paths in sorted(
        found_by_repo.items(), key=lambda pair: repo_by_id[pair[0]][0]
    ):
        full_name, default_branch = repo_by_id[rid]
        for rel in sorted(paths):
            items.append(
                {
                    "repo_id": rid,
                    "repository": full_name,
                    "path": rel,
                    "kind": _instruction_kind(rel),
                    "default_branch": default_branch,
                    "github_url": f"https://github.com/{full_name}/blob/{default_branch}/{rel}",
                }
            )

    if use_cache:
        with _REPO_FILES_CACHE_LOCK:
            if len(_REPO_FILES_CACHE) >= 64:
                _REPO_FILES_CACHE.clear()
            _REPO_FILES_CACHE[cache_key] = (now_mono, items)
    return items


def clear_repo_instruction_files_cache() -> None:
    with _REPO_FILES_CACHE_LOCK:
        _REPO_FILES_CACHE.clear()


def list_kb_learnings(
    session: Session, *, org_clause: Any | None = None
) -> list[dict[str, Any]]:
    """Return auto-compiled weekly `learnings/*.md` documents and extracted bullet items."""
    stmt = (
        select(
            Repo.id,
            Repo.full_name,
            KbDoc.path,
            KbDoc.title,
            KbDoc.updated_at,
            KbDoc.content,
        )
        .join(KbSnapshot, KbSnapshot.id == KbDoc.snapshot_id)
        .join(Repo, Repo.id == KbDoc.repo_id)
        .where(KbSnapshot.is_current.is_(True), KbDoc.section == "learnings")
        .order_by(Repo.full_name.asc(), KbDoc.path.asc())
    )
    if org_clause is not None:
        stmt = stmt.where(org_clause)
    rows = session.execute(stmt).all()
    items: list[dict[str, Any]] = []
    for rid, full_name, doc_path, doc_title, doc_updated_at, doc_content in rows:
        section_kind = "pushback"
        entries: list[dict[str, str]] = []
        for raw_line in str(doc_content or "").splitlines():
            line = raw_line.strip()
            low = line.lower()
            if line.startswith("## "):
                if "confirmed" in low or "defect" in low or "enforc" in low:
                    section_kind = "confirmed"
                else:
                    section_kind = "pushback"
                continue
            if line.startswith("- "):
                text = line[2:].strip()
                if text and not text.startswith("_None"):
                    entries.append({"category": section_kind, "text": text})
        items.append(
            {
                "repo_id": int(rid),
                "repository": str(full_name),
                "path": str(doc_path),
                "title": str(doc_title),
                "updated_at": doc_updated_at.isoformat() if doc_updated_at else None,
                "entries": entries[:40],
            }
        )
    return items
