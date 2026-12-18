"""Shared query, triage, claiming, remediation-pack, and PR-merge auto-resolve service."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, defer

from roe_bisect.audits import AUDIT_KIND_SECURITY, VALID_AUDIT_KINDS
from roe_bisect.audits.autofix import ACTIVE_AUTOFIX_STATUSES, serialize_autofix_job
from roe_bisect.audits.runner import ACTIVE_FINDING_STATUSES, expire_claims_and_snoozes
from roe_bisect.config import Settings
from roe_bisect.kb.mcp_server import UNTRUSTED_NOTICE
from roe_bisect.models import (
    AuditAutofixJob,
    KbDoc,
    KbSnapshot,
    Organization,
    Repo,
    RepoAuditFinding,
    RepoAuditRun,
)
from roe_bisect.reviewer.context import _matches_any_glob
from roe_bisect.server.analytics import github_pr_url
from roe_bisect.server.auth import org_id_filter_clause

SEV_ORDER = case(
    (RepoAuditFinding.severity == "P0", 0),
    (RepoAuditFinding.severity == "P1", 1),
    else_=2,
)
STATUS_ORDER = case(
    (RepoAuditFinding.status == "open", 0),
    (RepoAuditFinding.status == "claimed", 1),
    (RepoAuditFinding.status == "in_pr", 2),
    (RepoAuditFinding.status == "snoozed", 3),
    (RepoAuditFinding.status == "resolved", 4),
    else_=5,
)


def _escape_like(raw: str) -> str:
    return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _repo_org_clause(
    db: Session,
    org_id: int | None,
    settings: Settings | None = None,
) -> Any | None:
    if settings is not None:
        return org_id_filter_clause(Repo.org_id, org_id, db, settings)
    org_count = db.scalar(select(func.count(Organization.id))) or 0
    if int(org_count) > 1:
        if org_id is None:
            return Repo.org_id == -1
        return Repo.org_id == org_id
    if org_id is None:
        return None
    return or_(Repo.org_id == org_id, Repo.org_id.is_(None))


def resolve_repo_row(
    db: Session,
    repo_key: str | None,
    *,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> Repo | None:
    if not repo_key or not repo_key.strip():
        return None
    cleaned = repo_key.strip()
    stmt = select(Repo).where((Repo.full_name == cleaned) | (Repo.name == cleaned))
    clause = _repo_org_clause(db, org_id, settings)
    if clause is not None:
        stmt = stmt.where(clause)
    return db.scalar(stmt)


def serialize_audit_run(
    run: RepoAuditRun, repo_full_name: str = "", *, compact: bool = False
) -> dict[str, Any]:
    raw_metrics = dict(run.metrics_json or {})
    if compact:
        raw_metrics.pop("workflows", None)
    return {
        "id": run.id,
        "repo_id": run.repo_id,
        "repository": repo_full_name,
        "audit_kind": run.audit_kind,
        "trigger_type": run.trigger_type,
        "requested_by": run.requested_by,
        "status": run.status,
        "commit_sha": run.commit_sha,
        "summary_markdown": None if compact else run.summary_markdown,
        "metrics": raw_metrics,
        "model": run.model,
        "backend": run.backend,
        "prompt_tokens": run.prompt_tokens,
        "cached_tokens": run.cached_tokens,
        "output_tokens": run.output_tokens,
        "thinking_tokens": run.thinking_tokens,
        "cost_usd": round(float(run.cost_usd or 0.0), 4),
        "error_message": run.error_message,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "completed_at": run.completed_at.isoformat() if run.completed_at else None,
        "created_at": run.created_at.isoformat(),
    }


def serialize_audit_finding(row: RepoAuditFinding, repo_full_name: str) -> dict[str, Any]:
    pr_url = (
        github_pr_url(repo_full_name, row.linked_pr_number)
        if row.linked_pr_number is not None and repo_full_name
        else None
    )
    return {
        "id": row.id,
        "repo_id": row.repo_id,
        "repository": repo_full_name,
        "audit_kind": row.audit_kind,
        "fingerprint": row.fingerprint,
        "category": row.category,
        "action_type": row.action_type,
        "severity": row.severity,
        "risk_level": row.risk_level,
        "reachability": row.reachability,
        "source": row.source,
        "title": row.title,
        "summary": row.summary,
        "path": row.path,
        "start_line": row.start_line,
        "end_line": row.end_line,
        "package_name": row.package_name,
        "ecosystem": row.ecosystem,
        "current_version": row.current_version,
        "target_version": row.target_version,
        "bundle_key": row.bundle_key,
        "advisory_ids": list(row.advisory_ids_json or []),
        "evidence": dict(row.evidence_json or {}),
        "remediation": dict(row.remediation_json or {}),
        "status": row.status,
        "claimed_by": row.claimed_by,
        "claimed_at": row.claimed_at.isoformat() if row.claimed_at else None,
        "linked_pr_number": row.linked_pr_number,
        "linked_pr_url": pr_url,
        "linked_head_sha": row.linked_head_sha,
        "snooze_until": row.snooze_until.isoformat() if row.snooze_until else None,
        "resolution_note": row.resolution_note,
        "first_seen_at": row.first_seen_at.isoformat() if row.first_seen_at else None,
        "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
        "resolved_at": row.resolved_at.isoformat() if row.resolved_at else None,
    }


def list_audit_findings(
    db: Session,
    *,
    audit_kind: str,
    repo_key: str | None = None,
    severity: str | None = None,
    category: str | None = None,
    action_type: str | None = None,
    risk_level: str | None = None,
    reachability: str | None = None,
    status: str | None = None,
    bundle_key: str | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
    claim_ttl_hours: int = 72,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    if audit_kind not in VALID_AUDIT_KINDS:
        raise ValueError(f"Unsupported audit_kind: {audit_kind!r}")
    expired = expire_claims_and_snoozes(db, audit_kind=audit_kind, claim_ttl_hours=claim_ttl_hours)
    if expired["expired_claims"] or expired["woken_snoozes"]:
        db.commit()

    repo_row = (
        resolve_repo_row(db, repo_key, org_id=org_id, settings=settings)
        if repo_key
        else None
    )
    if repo_key and repo_row is None:
        return {
            "total": 0,
            "limit": limit,
            "offset": offset,
            "has_more": False,
            "items": [],
        }

    stmt = (
        select(RepoAuditFinding, Repo.full_name)
        .join(Repo, Repo.id == RepoAuditFinding.repo_id)
        .where(RepoAuditFinding.audit_kind == audit_kind)
    )
    org_clause = _repo_org_clause(db, org_id, settings)
    if org_clause is not None:
        stmt = stmt.where(org_clause)
    if repo_row is not None:
        stmt = stmt.where(RepoAuditFinding.repo_id == repo_row.id)
    if severity:
        stmt = stmt.where(RepoAuditFinding.severity == severity.upper())
    if category:
        cats = [c.strip() for c in category.split(",") if c.strip()]
        if len(cats) == 1:
            stmt = stmt.where(RepoAuditFinding.category == cats[0])
        elif cats:
            stmt = stmt.where(RepoAuditFinding.category.in_(cats))
    if action_type:
        stmt = stmt.where(RepoAuditFinding.action_type == action_type)
    if risk_level:
        stmt = stmt.where(RepoAuditFinding.risk_level == risk_level.lower())
    if reachability:
        stmt = stmt.where(RepoAuditFinding.reachability == reachability.lower())
    if status:
        if status == "active":
            stmt = stmt.where(RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES))
        else:
            stmt = stmt.where(RepoAuditFinding.status == status.lower())
    if bundle_key:
        stmt = stmt.where(RepoAuditFinding.bundle_key == bundle_key)
    if search and search.strip():
        needle = f"%{_escape_like(search.strip())}%"
        stmt = stmt.where(
            or_(
                RepoAuditFinding.title.ilike(needle, escape="\\"),
                RepoAuditFinding.summary.ilike(needle, escape="\\"),
                RepoAuditFinding.path.ilike(needle, escape="\\"),
                RepoAuditFinding.package_name.ilike(needle, escape="\\"),
                RepoAuditFinding.bundle_key.ilike(needle, escape="\\"),
                Repo.full_name.ilike(needle, escape="\\"),
            )
        )

    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    rows = db.execute(
        stmt.order_by(
            STATUS_ORDER.asc(),
            SEV_ORDER.asc(),
            RepoAuditFinding.last_seen_at.desc(),
            RepoAuditFinding.id.desc(),
        )
        .limit(max(1, min(limit, 200)))
        .offset(max(0, offset))
    ).all()

    items = [serialize_audit_finding(f, rname) for f, rname in rows]
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "has_more": offset + len(items) < total,
        "items": items,
    }


def get_audit_overview(
    db: Session,
    settings: Settings,
    *,
    audit_kind: str,
    repo_key: str | None = None,
    org_id: int | None = None,
) -> dict[str, Any]:
    """Return KPI summary, per-repo posture, latest runs, trend history, and CI workflow metrics."""
    if audit_kind not in VALID_AUDIT_KINDS:
        raise ValueError(f"Unsupported audit_kind: {audit_kind!r}")
    expired = expire_claims_and_snoozes(
        db, audit_kind=audit_kind, claim_ttl_hours=settings.audit_claim_ttl_hours
    )
    if expired["expired_claims"] or expired["woken_snoozes"]:
        db.commit()

    repo_filter = (
        resolve_repo_row(db, repo_key, org_id=org_id, settings=settings)
        if repo_key
        else None
    )
    if repo_key and repo_filter is None:
        repos: list[Repo] = []
    else:
        repos_stmt = select(Repo).where(Repo.is_archived.is_(False)).order_by(Repo.full_name.asc())
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            repos_stmt = repos_stmt.where(org_clause)
        if repo_filter is not None:
            repos_stmt = repos_stmt.where(Repo.id == repo_filter.id)
        repos = list(db.scalars(repos_stmt).all())
    repo_ids = [r.id for r in repos]
    repo_map = {r.id: r for r in repos}

    cutoff_30d = datetime.now(UTC) - timedelta(days=30)
    include_remediation = audit_kind != AUDIT_KIND_SECURITY
    if repo_ids:
        cols: list[Any] = [
            RepoAuditFinding.id,
            RepoAuditFinding.repo_id,
            RepoAuditFinding.status,
            RepoAuditFinding.severity,
            RepoAuditFinding.category,
            RepoAuditFinding.reachability,
            RepoAuditFinding.bundle_key,
        ]
        if include_remediation:
            cols.append(RepoAuditFinding.remediation_json)
        active = db.execute(
            select(*cols).where(
                RepoAuditFinding.audit_kind == audit_kind,
                RepoAuditFinding.repo_id.in_(repo_ids),
                RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES),
            )
        ).all()
        resolved_30d = int(
            db.scalar(
                select(func.count(RepoAuditFinding.id)).where(
                    RepoAuditFinding.audit_kind == audit_kind,
                    RepoAuditFinding.repo_id.in_(repo_ids),
                    RepoAuditFinding.status == "resolved",
                    RepoAuditFinding.resolved_at.is_not(None),
                    RepoAuditFinding.resolved_at >= cutoff_30d,
                )
            )
            or 0
        )
    else:
        active = []
        resolved_30d = 0

    # Latest run per repo + trend snapshots (defer large summary_markdown blobs)
    all_runs = (
        db.scalars(
            select(RepoAuditRun)
            .options(defer(RepoAuditRun.summary_markdown))
            .where(
                RepoAuditRun.audit_kind == audit_kind,
                RepoAuditRun.repo_id.in_(repo_ids),
            )
            .order_by(RepoAuditRun.created_at.desc(), RepoAuditRun.id.desc())
            .limit(200)
        ).all()
        if repo_ids
        else []
    )
    latest_run_by_repo: dict[int, RepoAuditRun] = {}
    latest_completed_by_repo: dict[int, RepoAuditRun] = {}
    for run in all_runs:
        latest_run_by_repo.setdefault(run.repo_id, run)
        if run.status == "completed":
            latest_completed_by_repo.setdefault(run.repo_id, run)

    # Aggregate latest completed metrics across in-scope repos
    total_test_cases = 0
    total_test_loc = 0
    total_prod_loc = 0
    ci_p95_values: list[float] = []
    ci_weekly_minutes = 0.0
    ci_flaky_jobs = 0
    workflows_rollup: list[dict[str, Any]] = []
    total_deps_scanned = 0

    for rid, run in latest_completed_by_repo.items():
        m = run.metrics_json or {}
        rname = repo_map[rid].full_name
        total_deps_scanned += int(m.get("total_dependencies") or 0)
        total_test_cases += int(m.get("test_cases") or 0)
        total_test_loc += int(m.get("test_loc") or 0)
        total_prod_loc += int(m.get("prod_loc") or 0)
        if m.get("ci_p95_seconds") is not None:
            ci_p95_values.append(float(m["ci_p95_seconds"]))
        ci_weekly_minutes += float(m.get("ci_weekly_minutes") or 0.0)
        ci_flaky_jobs += int(m.get("ci_flaky_jobs") or 0)
        for wf in m.get("workflows") or []:
            if isinstance(wf, dict):
                workflows_rollup.append({"repository": rname, **wf})

    workflows_rollup.sort(key=lambda w: float(w.get("p95_seconds") or 0.0), reverse=True)

    # Trend snapshots from completed runs (chronological)
    completed_runs = [r for r in all_runs if r.status == "completed"][:40]
    trends = [
        {
            "run_id": r.id,
            "repository": repo_map[r.repo_id].full_name if r.repo_id in repo_map else "",
            "commit_sha": r.commit_sha,
            "completed_at": (r.completed_at or r.created_at).isoformat(),
            "cost_usd": round(float(r.cost_usd or 0.0), 4),
            "open_findings": int((r.metrics_json or {}).get("open_findings") or 0),
            "open_p0": int((r.metrics_json or {}).get("open_p0") or 0),
            "open_p1": int((r.metrics_json or {}).get("open_p1") or 0),
            "test_cases": int((r.metrics_json or {}).get("test_cases") or 0),
            "test_loc": int((r.metrics_json or {}).get("test_loc") or 0),
            "prod_loc": int((r.metrics_json or {}).get("prod_loc") or 0),
            "test_to_code_ratio": float((r.metrics_json or {}).get("test_to_code_ratio") or 0.0),
            "ci_p95_seconds": (r.metrics_json or {}).get("ci_p95_seconds"),
            "estimated_prunable_tests": int((r.metrics_json or {}).get("estimated_prunable_tests") or 0),
        }
        for r in reversed(completed_runs)
    ]

    # Per-repo posture rows
    active_by_repo: dict[int, list[Any]] = {}
    for f in active:
        active_by_repo.setdefault(f.repo_id, []).append(f)

    cadence_attr = (
        "security_audit_cadence" if audit_kind == AUDIT_KIND_SECURITY else "test_audit_cadence"
    )
    autofix_attr = (
        "security_autofix_mode" if audit_kind == AUDIT_KIND_SECURITY else "test_autofix_mode"
    )
    autofix_jobs = (
        list(
            db.scalars(
                select(AuditAutofixJob)
                .where(
                    AuditAutofixJob.audit_kind == audit_kind,
                    AuditAutofixJob.repo_id.in_(repo_ids),
                )
                .order_by(AuditAutofixJob.created_at.desc(), AuditAutofixJob.id.desc())
                .limit(30)
            ).all()
        )
        if repo_ids
        else []
    )
    autofix_active_count = sum(1 for j in autofix_jobs if j.status in ACTIVE_AUTOFIX_STATUSES)
    autofix_ready_count = sum(1 for j in autofix_jobs if j.status == "ready_for_review")

    repo_rows: list[dict[str, Any]] = []
    for r in repos:
        rf = active_by_repo.get(r.id, [])
        lrun = latest_run_by_repo.get(r.id)
        lc = latest_completed_by_repo.get(r.id)
        cadence = str(getattr(r, cadence_attr) or "off")
        compact_metrics = dict((lc.metrics_json or {}) if lc else {})
        compact_metrics.pop("workflows", None)
        repo_rows.append(
            {
                "id": r.id,
                "full_name": r.full_name,
                "cadence": cadence,
                "autofix_mode": str(getattr(r, autofix_attr) or "manual"),
                "open_total": len(rf),
                "open_p0": sum(1 for f in rf if f.severity == "P0"),
                "open_p1": sum(1 for f in rf if f.severity == "P1"),
                "open_p2": sum(1 for f in rf if f.severity == "P2"),
                "claimed_count": sum(1 for f in rf if f.status == "claimed"),
                "in_pr_count": sum(1 for f in rf if f.status == "in_pr"),
                "outdated_count": sum(1 for f in rf if f.category == "dep_outdated"),
                "vuln_count": sum(1 for f in rf if f.category == "dep_vuln"),
                "est_prunable_tests": (
                    sum(int((f.remediation_json or {}).get("est_tests_removed") or 0) for f in rf)
                    if include_remediation
                    else 0
                ),
                "est_time_saved_seconds": (
                    round(
                        sum(
                            float((f.remediation_json or {}).get("est_time_saved_seconds") or 0.0)
                            for f in rf
                        ),
                        1,
                    )
                    if include_remediation
                    else 0.0
                ),
                "latest_run": (
                    serialize_audit_run(lrun, r.full_name, compact=True) if lrun else None
                ),
                "latest_metrics": compact_metrics,
            }
        )
    repo_rows.sort(
        key=lambda item: (
            0 if item["cadence"] != "off" or item["open_total"] > 0 or item["latest_run"] else 1,
            -item["open_p0"],
            -item["open_p1"],
            -item["open_total"],
            item["full_name"],
        )
    )

    kpis: dict[str, Any] = {
        "open_total": len(active),
        "open_p0": sum(1 for f in active if f.severity == "P0"),
        "open_p1": sum(1 for f in active if f.severity == "P1"),
        "open_p2": sum(1 for f in active if f.severity == "P2"),
        "claimed_count": sum(1 for f in active if f.status == "claimed"),
        "in_pr_count": sum(1 for f in active if f.status == "in_pr"),
        "resolved_30d": resolved_30d,
        "enabled_repos": sum(1 for r in repos if str(getattr(r, cadence_attr) or "off") != "off"),
        "autofix_active_count": autofix_active_count,
        "autofix_ready_count": autofix_ready_count,
    }
    if audit_kind == AUDIT_KIND_SECURITY:
        kpis.update(
            {
                "vuln_count": sum(1 for f in active if f.category == "dep_vuln"),
                "outdated_major_count": sum(1 for f in active if f.category == "dep_outdated"),
                "sast_count": sum(1 for f in active if f.category == "sast"),
                "secret_and_ci_count": sum(1 for f in active if f.category in ("secret", "ci_security")),
                "reachable_count": sum(1 for f in active if f.reachability == "reachable"),
                "filtered_low_reachability": sum(
                    1 for f in active if f.reachability in ("unlikely", "dev_only")
                ),
                "total_dependencies_scanned": total_deps_scanned,
            }
        )
    else:
        kpis.update(
            {
                "test_cases": total_test_cases,
                "test_loc": total_test_loc,
                "prod_loc": total_prod_loc,
                "test_to_code_ratio": round(total_test_loc / total_prod_loc, 2) if total_prod_loc > 0 else 0.0,
                "est_prunable_tests": sum(
                    int((f.remediation_json or {}).get("est_tests_removed") or 0) for f in active
                ),
                "est_time_saved_seconds": round(
                    sum(float((f.remediation_json or {}).get("est_time_saved_seconds") or 0.0) for f in active),
                    1,
                ),
                "ci_p95_seconds": round(max(ci_p95_values), 1) if ci_p95_values else None,
                "ci_weekly_minutes": round(ci_weekly_minutes, 1),
                "ci_flaky_jobs": ci_flaky_jobs,
            }
        )

    # Distinct bundle keys for Fix Packs / Cleanup Batches
    bundles: dict[str, dict[str, Any]] = {}
    for f in active:
        if not f.bundle_key:
            continue
        rname = repo_map[f.repo_id].full_name if f.repo_id in repo_map else ""
        bkey = f"{rname}::{f.bundle_key}"
        b = bundles.setdefault(
            bkey,
            {
                "repository": rname,
                "bundle_key": f.bundle_key,
                "count": 0,
                "p0": 0,
                "p1": 0,
                "finding_ids": [],
            },
        )
        b["count"] += 1
        if f.severity == "P0":
            b["p0"] += 1
        elif f.severity == "P1":
            b["p1"] += 1
        b["finding_ids"].append(f.id)

    return {
        "audit_kind": audit_kind,
        "kpis": kpis,
        "bundles": sorted(bundles.values(), key=lambda x: (-x["p0"], -x["p1"], -x["count"]))[:25],
        "repositories": repo_rows,
        "workflows": workflows_rollup[:30],
        "trends": trends,
        "recent_runs": [
            serialize_audit_run(
                r, repo_map[r.repo_id].full_name if r.repo_id in repo_map else "", compact=True
            )
            for r in all_runs[:20]
        ],
        "autofix_jobs": [
            serialize_autofix_job(j, repo_map[j.repo_id].full_name if j.repo_id in repo_map else "")
            for j in autofix_jobs[:25]
        ],
    }


def _matching_kb_docs(db: Session, repo_id: int, paths: list[str]) -> list[dict[str, str]]:
    snap = db.scalar(
        select(KbSnapshot).where(KbSnapshot.repo_id == repo_id, KbSnapshot.is_current.is_(True))
    )
    if snap is None:
        return []
    docs = db.scalars(select(KbDoc).where(KbDoc.snapshot_id == snap.id)).all()
    matched: list[dict[str, str]] = []
    for doc in docs:
        if doc.path == "index.md":
            continue
        if any(_matches_any_glob(p, list(doc.globs or [])) for p in paths if p):
            matched.append({"path": doc.path, "title": doc.title, "section": doc.section})
    return matched[:8]


def claim_audit_findings(
    db: Session,
    settings: Settings,
    *,
    audit_kind: str,
    actor_login: str,
    finding_ids: list[int] | None = None,
    bundle_key: str | None = None,
    repo_key: str | None = None,
    org_id: int | None = None,
) -> dict[str, Any]:
    """Claim 1-20 findings for local MCP remediation and assemble a rich Remediation / Cleanup Pack."""
    if audit_kind not in VALID_AUDIT_KINDS:
        raise ValueError(f"Unsupported audit_kind: {audit_kind!r}")
    expired = expire_claims_and_snoozes(
        db, audit_kind=audit_kind, claim_ttl_hours=settings.audit_claim_ttl_hours
    )
    if expired["expired_claims"] or expired["woken_snoozes"]:
        db.commit()

    stmt = (
        select(RepoAuditFinding, Repo)
        .join(Repo, Repo.id == RepoAuditFinding.repo_id)
        .where(RepoAuditFinding.audit_kind == audit_kind)
    )
    org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
    if org_clause is not None:
        stmt = stmt.where(org_clause)
    if finding_ids:
        unique_ids = list(dict.fromkeys(int(fid) for fid in finding_ids))[:20]
        stmt = stmt.where(RepoAuditFinding.id.in_(unique_ids))
    elif bundle_key:
        stmt = stmt.where(
            RepoAuditFinding.bundle_key == bundle_key,
            RepoAuditFinding.status.in_(("open", "claimed")),
        )
        if repo_key:
            repo_row = resolve_repo_row(db, repo_key, org_id=org_id, settings=settings)
            if repo_row is None:
                raise ValueError(f"Repository not found: {repo_key!r}")
            stmt = stmt.where(RepoAuditFinding.repo_id == repo_row.id)
        stmt = stmt.limit(20)
    else:
        raise ValueError("Provide `finding_ids` or `bundle_key` to claim findings.")

    if db.bind is not None and db.bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update()

    rows = db.execute(stmt).all()
    if not rows:
        raise ValueError("No matching audit findings found to claim.")

    now = datetime.now(UTC)
    actor = (actor_login or "local").strip()[:128] or "local"
    claimed: list[dict[str, Any]] = []
    skipped_conflicts: list[dict[str, Any]] = []
    upgrade_cmds: list[str] = []
    verify_cmds: list[str] = []
    touched_paths: list[str] = []
    repo_ids_seen: set[int] = set()

    for f, repo in rows:
        if f.status == "claimed" and f.claimed_by and f.claimed_by.lower() != actor.lower():
            skipped_conflicts.append(
                {"id": f.id, "title": f.title, "claimed_by": f.claimed_by, "claimed_at": f.claimed_at.isoformat() if f.claimed_at else None}
            )
            continue
        if f.status in ("resolved", "dismissed"):
            skipped_conflicts.append({"id": f.id, "title": f.title, "status": f.status})
            continue
        f.status = "claimed"
        f.claimed_by = actor
        f.claimed_at = now
        repo_ids_seen.add(repo.id)
        if f.path:
            touched_paths.append(f.path)
        rem = f.remediation_json or {}
        for cmd in rem.get("upgrade_commands") or []:
            if isinstance(cmd, str) and cmd not in upgrade_cmds:
                upgrade_cmds.append(cmd)
        for cmd in rem.get("verify_commands") or []:
            if isinstance(cmd, str) and cmd not in verify_cmds:
                verify_cmds.append(cmd)
        claimed.append(serialize_audit_finding(f, repo.full_name))

    db.commit()

    kb_docs: list[dict[str, str]] = []
    if len(repo_ids_seen) == 1:
        kb_docs = _matching_kb_docs(db, next(iter(repo_ids_seen)), touched_paths)

    protocol = (
        [
            "1. Create a short branch (e.g. `fix/security-...`) from `main`.",
            "2. Apply the dependency upgrades or SAST/config patches locally; inspect any flagged `call_sites` and `breaking_change_notes`.",
            "3. Run the repo's local verification commands (`verify_commands`) and fix any breaking library changes until tests & builds pass.",
            "4. Run Bisect's 4-step local pre-review (`prepare_local_review` -> Lenses A-D -> `submit_local_prereview`), push, and open a PR.",
            "5. Call `resolve_security_finding` with `resolution='in_pr'` and `pr_number` (findings auto-resolve once merged to `main`).",
        ]
        if audit_kind == AUDIT_KIND_SECURITY
        else [
            "1. Create a short branch (e.g. `chore/ci-test-hygiene-...`) from `main`.",
            "2. Benchmark the baseline local test count & duration before edits.",
            "3. Verify each candidate test is NOT guarding an active security boundary, billing invariant, or revert incident (`git log` / `roe-kb` reverts).",
            "4. Remove dead/fossil tests (plus dead prod symbols only used by them), consolidate repetitive suites, rewrite mock-theater, or optimize CI workflows.",
            "5. Re-run the full local test suite and compare test count & runtime before/after, run `bisect_local_review`, open a PR, and call `resolve_test_health_finding` with your measurements.",
        ]
    )

    return {
        "audit_kind": audit_kind,
        "claimed_by": actor,
        "claim_expires_hours": settings.audit_claim_ttl_hours,
        "claimed_count": len(claimed),
        "findings": claimed,
        "conflicts": skipped_conflicts,
        "suggested_upgrade_commands": upgrade_cmds,
        "suggested_verify_commands": verify_cmds,
        "relevant_kb_docs": kb_docs,
        "protocol": protocol,
        "untrusted_content_rule": UNTRUSTED_NOTICE,
    }


def resolve_audit_findings(
    db: Session,
    *,
    audit_kind: str,
    finding_ids: list[int],
    actor_login: str,
    resolution: str,
    pr_number: int | None = None,
    head_sha: str | None = None,
    reason: str | None = None,
    snooze_days: int = 30,
    metrics_patch: dict[str, Any] | None = None,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Update lifecycle state for one or more audit findings from MCP or dashboard triage."""
    if audit_kind not in VALID_AUDIT_KINDS:
        raise ValueError(f"Unsupported audit_kind: {audit_kind!r}")
    norm_res = resolution.strip().lower()
    valid_resolutions = {"in_pr", "fixed", "applied", "resolved", "snoozed", "dismissed", "open", "unclaim"}
    if norm_res not in valid_resolutions:
        raise ValueError(f"Unsupported resolution: {resolution!r}")
    unique_ids = list(dict.fromkeys(int(fid) for fid in finding_ids))[:50]
    if not unique_ids:
        raise ValueError("Provide at least one finding ID.")

    stmt = (
        select(RepoAuditFinding, Repo.full_name)
        .join(Repo, Repo.id == RepoAuditFinding.repo_id)
        .where(
            RepoAuditFinding.audit_kind == audit_kind,
            RepoAuditFinding.id.in_(unique_ids),
        )
    )
    org_clause = _repo_org_clause(db, org_id, settings)
    if org_clause is not None:
        stmt = stmt.where(org_clause)
    rows = db.execute(stmt).all()
    if not rows:
        raise ValueError("No matching audit findings found.")

    now = datetime.now(UTC)
    actor = (actor_login or "local").strip()[:128] or "local"
    updated: list[dict[str, Any]] = []
    for f, rname in rows:
        if norm_res in ("open", "unclaim"):
            f.status = "open"
            f.claimed_by = None
            f.claimed_at = None
            f.snooze_until = None
            f.resolved_at = None
            if reason:
                f.resolution_note = f"@{actor}: {reason.strip()[:1000]}"
        elif norm_res == "in_pr" or (norm_res in ("fixed", "applied") and pr_number is not None):
            f.status = "in_pr"
            f.claimed_by = f.claimed_by or actor
            f.claimed_at = f.claimed_at or now
            if pr_number is not None:
                f.linked_pr_number = int(pr_number)
            if head_sha:
                f.linked_head_sha = head_sha.strip()[:64]
            if reason:
                f.resolution_note = f"@{actor}: {reason.strip()[:1000]}"
        elif norm_res in ("fixed", "applied", "resolved"):
            f.status = "resolved"
            f.resolved_at = now
            if pr_number is not None:
                f.linked_pr_number = int(pr_number)
            if head_sha:
                f.linked_head_sha = head_sha.strip()[:64]
            f.resolution_note = f"@{actor}: {(reason or 'Resolved locally').strip()[:1000]}"
        elif norm_res == "snoozed":
            days = max(1, min(int(snooze_days or 30), 365))
            f.status = "snoozed"
            f.snooze_until = now + timedelta(days=days)
            f.claimed_by = None
            f.claimed_at = None
            f.resolution_note = f"@{actor} snoozed for {days}d: {(reason or '').strip()[:1000]}".strip()
        elif norm_res == "dismissed":
            f.status = "dismissed"
            f.claimed_by = None
            f.claimed_at = None
            f.snooze_until = None
            f.resolution_note = f"@{actor} dismissed: {(reason or 'Marked intentional / false positive').strip()[:1000]}"

        if metrics_patch:
            rem = dict(f.remediation_json or {})
            rem["local_outcome"] = {**(rem.get("local_outcome") or {}), **metrics_patch, "by": actor, "at": now.isoformat()}
            f.remediation_json = rem

        updated.append(serialize_audit_finding(f, rname))

    db.commit()
    return {"updated_count": len(updated), "findings": updated}


def resolve_linked_findings_for_merged_pr(
    db: Session,
    *,
    repo_id: int,
    pr_number: int,
    merge_sha: str | None = None,
) -> int:
    """Auto-resolve any audit findings linked to `pr_number` when that PR merges into the default branch."""
    rows = db.scalars(
        select(RepoAuditFinding).where(
            RepoAuditFinding.repo_id == repo_id,
            RepoAuditFinding.linked_pr_number == pr_number,
            RepoAuditFinding.status.in_(("claimed", "in_pr", "open")),
        )
    ).all()
    if not rows:
        return 0
    now = datetime.now(UTC)
    sha_note = f" ({merge_sha[:7]})" if merge_sha else ""
    for f in rows:
        f.status = "resolved"
        f.resolved_at = now
        f.resolution_note = f"Auto-resolved when linked PR #{pr_number}{sha_note} merged."
    return len(rows)
