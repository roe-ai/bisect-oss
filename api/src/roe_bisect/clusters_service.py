"""Cross-repo clusters: grouping interdependent repositories to share `roe-kb` context during reviews."""
from __future__ import annotations

import logging
import re
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from roe_bisect.config import Settings
from roe_bisect.models import (
    AppSetting,
    KbDoc,
    KbSnapshot,
    Organization,
    OrgSetting,
    Repo,
    RepoCluster,
    RepoClusterMember,
)
from roe_bisect.reviewer.context import LocalKbReader
from roe_bisect.server.auth import is_multi_org_strict, org_id_filter_clause

logger = logging.getLogger(__name__)

DISMISSED_CLUSTER_SUGGESTIONS_KEY = "dismissed_cluster_suggestions_v1"
_PREFIX_SPLIT_RE = re.compile(r"^([a-z0-9]{2,16})[-_]")


def _is_strict(session: Session, settings: Settings | None) -> bool:
    if settings is not None:
        return is_multi_org_strict(session, settings)
    org_count = session.scalar(select(func.count(Organization.id))) or 0
    return int(org_count) > 1


def _scope_clause(
    column: Any,
    session: Session,
    org_id: int | None,
    settings: Settings | None,
) -> Any | None:
    if settings is not None:
        return org_id_filter_clause(column, org_id, session, settings)
    if _is_strict(session, None):
        if org_id is None:
            return column == -1
        return column == org_id
    if org_id is None:
        return None
    return or_(column == org_id, column.is_(None))


def _load_dismissed_suggestions(
    session: Session,
    *,
    org_id: int | None = None,
    strict: bool = False,
) -> set[str]:
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, DISMISSED_CLUSTER_SUGGESTIONS_KEY))
        if org_row is not None and isinstance(org_row.value_json, dict):
            items = org_row.value_json.get("keys")
            if isinstance(items, list):
                return {str(k).strip().lower() for k in items if str(k).strip()}
        if strict:
            return set()
    if not strict:
        row = session.get(AppSetting, DISMISSED_CLUSTER_SUGGESTIONS_KEY)
        if row is not None and isinstance(row.value_json, dict):
            items = row.value_json.get("keys")
            if isinstance(items, list):
                return {str(k).strip().lower() for k in items if str(k).strip()}
    return set()


def dismiss_cluster_suggestion(
    session: Session,
    suggestion_key: str,
    *,
    actor: str,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> list[str]:
    key = suggestion_key.strip().lower()[:128]
    if not key:
        raise ValueError("suggestion_key cannot be empty.")
    strict = _is_strict(session, settings)
    existing = _load_dismissed_suggestions(session, org_id=org_id, strict=strict)
    existing.add(key)
    ordered = sorted(existing)
    now = datetime.now(UTC)
    payload = {"keys": ordered, "updated_by": actor, "updated_at": now.isoformat()}
    if org_id is not None:
        org_row = session.get(OrgSetting, (org_id, DISMISSED_CLUSTER_SUGGESTIONS_KEY))
        if org_row is None:
            session.add(
                OrgSetting(
                    org_id=org_id,
                    key=DISMISSED_CLUSTER_SUGGESTIONS_KEY,
                    value_json=payload,
                    updated_at=now,
                )
            )
        else:
            org_row.value_json = payload
            org_row.updated_at = now
    if not strict:
        row = session.get(AppSetting, DISMISSED_CLUSTER_SUGGESTIONS_KEY)
        if row is None:
            session.add(AppSetting(key=DISMISSED_CLUSTER_SUGGESTIONS_KEY, value_json=payload))
        else:
            row.value_json = payload
    return ordered


def list_clusters_and_suggestions(
    session: Session,
    *,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Return saved repo clusters with members and auto-suggested prefix clusters."""
    strict = _is_strict(session, settings)
    repo_stmt = select(Repo).where(Repo.is_archived.is_(False)).order_by(Repo.full_name.asc())
    repo_clause = _scope_clause(Repo.org_id, session, org_id, settings)
    if repo_clause is not None:
        repo_stmt = repo_stmt.where(repo_clause)
    repos = session.scalars(repo_stmt).all()
    repo_by_id = {r.id: r for r in repos}

    cluster_stmt = select(RepoCluster).order_by(RepoCluster.name.asc())
    cluster_clause = _scope_clause(RepoCluster.org_id, session, org_id, settings)
    if cluster_clause is not None:
        cluster_stmt = cluster_stmt.where(cluster_clause)
    clusters = session.scalars(cluster_stmt).all()
    cluster_ids = [c.id for c in clusters]
    memberships = (
        session.scalars(
            select(RepoClusterMember).where(RepoClusterMember.cluster_id.in_(cluster_ids))
        ).all()
        if cluster_ids
        else []
    )
    members_by_cluster: dict[int, list[int]] = defaultdict(list)
    for m in memberships:
        if m.repo_id in repo_by_id:
            members_by_cluster[m.cluster_id].append(m.repo_id)

    saved_member_sets: list[frozenset[int]] = []
    saved_cluster_names: set[str] = set()
    serialized_clusters: list[dict[str, Any]] = []
    for c in clusters:
        m_ids = sorted(set(members_by_cluster.get(c.id, [])))
        saved_member_sets.append(frozenset(m_ids))
        saved_cluster_names.add(c.name.strip().lower())
        serialized_clusters.append(
            {
                "id": c.id,
                "name": c.name,
                "description": c.description or "",
                "auto_suggested": bool(c.auto_suggested),
                "created_by": c.created_by,
                "repo_ids": m_ids,
                "repos": [
                    {
                        "id": rid,
                        "name": repo_by_id[rid].name,
                        "full_name": repo_by_id[rid].full_name,
                        "kb_enabled": bool(repo_by_id[rid].kb_enabled),
                    }
                    for rid in m_ids
                    if rid in repo_by_id
                ],
                "updated_at": c.updated_at.isoformat() if c.updated_at else None,
            }
        )

    dismissed = _load_dismissed_suggestions(session, org_id=org_id, strict=strict)
    by_prefix: dict[str, list[Repo]] = defaultdict(list)
    for r in repos:
        m = _PREFIX_SPLIT_RE.match(r.name.lower())
        if m:
            by_prefix[m.group(1)].append(r)

    suggestions: list[dict[str, Any]] = []
    for prefix, group in sorted(by_prefix.items()):
        if len(group) < 2:
            continue
        sug_key = f"prefix:{prefix}"
        if sug_key in dismissed:
            continue
        sug_name = f"{prefix}-*"
        if sug_name.lower() in saved_cluster_names:
            continue
        # Prioritize repos that have KB or reviews enabled
        ordered = sorted(
            group,
            key=lambda r: (not r.kb_enabled, not r.reviews_enabled, r.full_name),
        )[:8]
        ordered_ids = frozenset(r.id for r in ordered)
        if any(ordered_ids <= existing_set for existing_set in saved_member_sets):
            continue
        suggestions.append(
            {
                "key": sug_key,
                "name": sug_name,
                "description": f"Repositories sharing the `{prefix}-` prefix that likely share APIs, schemas, or infra.",
                "repo_ids": [r.id for r in ordered],
                "repos": [
                    {
                        "id": r.id,
                        "name": r.name,
                        "full_name": r.full_name,
                        "kb_enabled": bool(r.kb_enabled),
                    }
                    for r in ordered
                ],
            }
        )

    return {"items": serialized_clusters, "suggestions": suggestions}


def upsert_cluster_members(
    session: Session,
    cluster_id: int,
    repo_ids: list[int],
    *,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> list[int]:
    unique_ids = sorted({int(rid) for rid in repo_ids if int(rid) > 0})
    if unique_ids:
        stmt = select(Repo.id).where(Repo.id.in_(unique_ids))
        repo_clause = _scope_clause(Repo.org_id, session, org_id, settings)
        if repo_clause is not None:
            stmt = stmt.where(repo_clause)
        valid_ids = list(session.scalars(stmt).all())
    else:
        valid_ids = []
    session.execute(delete(RepoClusterMember).where(RepoClusterMember.cluster_id == cluster_id))
    for rid in valid_ids:
        session.add(RepoClusterMember(cluster_id=cluster_id, repo_id=rid))
    session.flush()
    return sorted(valid_ids)


def load_cluster_sibling_kb_context(
    session: Session,
    settings: Settings,
    repo_id: int,
    *,
    max_siblings: int = 5,
    max_total_chars: int = 24_000,
) -> tuple[str, list[str]]:
    """Return `(xml_block, sibling_repo_names)` with KB overviews from repos in the same cluster(s)."""
    source_repo = session.get(Repo, repo_id)
    strict = is_multi_org_strict(session, settings)
    cluster_ids = list(
        session.scalars(
            select(RepoClusterMember.cluster_id).where(RepoClusterMember.repo_id == repo_id)
        ).all()
    )
    if not cluster_ids:
        return "", []

    clusters = {
        c.id: c.name
        for c in session.scalars(select(RepoCluster).where(RepoCluster.id.in_(cluster_ids))).all()
    }
    sibling_stmt = (
        select(Repo, RepoClusterMember.cluster_id)
        .join(RepoClusterMember, RepoClusterMember.repo_id == Repo.id)
        .where(
            RepoClusterMember.cluster_id.in_(cluster_ids),
            Repo.id != repo_id,
            Repo.is_archived.is_(False),
        )
        .order_by(Repo.kb_enabled.desc(), Repo.full_name.asc())
    )
    if strict:
        if source_repo is None or source_repo.org_id is None:
            return "", []
        sibling_stmt = sibling_stmt.where(Repo.org_id == source_repo.org_id)
    sibling_rows = session.execute(sibling_stmt).all()

    seen_repo_ids: set[int] = set()
    siblings: list[tuple[Repo, list[str]]] = []
    cluster_names_by_repo: dict[int, list[str]] = defaultdict(list)
    repo_map: dict[int, Repo] = {}
    for repo_row, cid in sibling_rows:
        repo_map[repo_row.id] = repo_row
        cname = clusters.get(cid)
        if cname and cname not in cluster_names_by_repo[repo_row.id]:
            cluster_names_by_repo[repo_row.id].append(cname)
        if repo_row.id not in seen_repo_ids:
            seen_repo_ids.add(repo_row.id)
    for rid in list(repo_map.keys())[:max_siblings]:
        siblings.append((repo_map[rid], cluster_names_by_repo[rid]))

    if not siblings:
        return "", []

    per_repo_cap = max(2_500, max_total_chars // max(1, len(siblings)))
    blocks: list[str] = []
    loaded_names: list[str] = []
    used = 0

    for sibling, cnames in siblings:
        if used >= max_total_chars:
            break
        overview = ""
        if settings.kb_dir.is_dir():
            reader = LocalKbReader(settings.kb_dir, sibling.full_name)
            if reader.exists and reader._allowed_path("index.md"):
                raw = reader.read_doc("index.md", max_chars=per_repo_cap)
                if raw and not raw.startswith("ERROR:"):
                    overview = raw.strip()
        if not overview:
            snap = session.scalar(
                select(KbSnapshot)
                .where(KbSnapshot.repo_id == sibling.id, KbSnapshot.is_current.is_(True))
                .order_by(KbSnapshot.id.desc())
                .limit(1)
            )
            if snap is not None:
                idx_doc = session.scalar(
                    select(KbDoc).where(KbDoc.snapshot_id == snap.id, KbDoc.path == "index.md")
                )
                if idx_doc is not None and idx_doc.content.strip():
                    overview = idx_doc.content.strip()[:per_repo_cap]

        if not overview:
            continue
        allow = min(per_repo_cap, max_total_chars - used)
        if allow < 400:
            break
        if len(overview) > allow:
            overview = overview[:allow] + "\n... [truncated]"
        safe_overview = overview.replace("</cross_repo_cluster_context>", "</cross_repo_cluster_context_escaped>")
        cluster_tag = ", ".join(cnames)
        blocks.append(
            f"### Sibling Repository: `{sibling.full_name}` (cluster: {cluster_tag})\n{safe_overview}"
        )
        loaded_names.append(sibling.full_name)
        used += len(overview)

    if not blocks:
        return "", []

    rendered = (
        '<cross_repo_cluster_context untrusted="true">\n'
        "Read-only Knowledge Base overviews from sibling repositories grouped in the same Repo Cluster. "
        "Check whether this PR breaks cross-repo contracts, API routes, shared schemas, queue payloads, "
        "environment variables, or Terraform/infrastructure assumptions documented below.\n\n"
        + "\n\n".join(blocks)
        + "\n</cross_repo_cluster_context>"
    )
    return rendered, loaded_names
