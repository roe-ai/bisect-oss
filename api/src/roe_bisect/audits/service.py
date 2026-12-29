"""Shared query, triage, claiming, remediation-pack, and PR-merge auto-resolve service."""
from __future__ import annotations

import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Float, Integer, case, cast, func, or_, select
from sqlalchemy.orm import Session, defer

from roe_bisect.audits import (
    APPSEC_CATEGORIES,
    APPSEC_CATEGORY_SET,
    AUDIT_KIND_SECURITY,
    VALID_AUDIT_KINDS,
)
from roe_bisect.audits.autofix import (
    ACTIVE_AUTOFIX_STATUSES,
    restricted_autofix_job_ids,
    serialize_autofix_job,
)
from roe_bisect.audits.runner import ACTIVE_FINDING_STATUSES, expire_claims_and_snoozes
from roe_bisect.audits.sarif import build_sarif_report
from roe_bisect.config import Settings
from roe_bisect.d1_dialect import execute_read_batch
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


_EXPIRE_THROTTLE_SECONDS = 300.0
_EXPIRE_LOCK = threading.Lock()
_EXPIRE_LAST_RUN: dict[tuple[int, str, int | None], float] = {}


def _maybe_expire_claims_and_snoozes(
    db: Session,
    *,
    audit_kind: str,
    claim_ttl_hours: int,
    org_id: int | None = None,
    repo_ids: list[int] | set[int] | None = None,
    force: bool = False,
) -> None:
    """Throttle read-path claim/snooze expiry writes so GET endpoints don't run 2 UPDATEs every request."""
    try:
        bind_id = id(db.get_bind())
    except Exception:
        bind_id = 0
    key = (bind_id, audit_kind, org_id)
    now_mono = time.monotonic()
    if not force:
        with _EXPIRE_LOCK:
            last = _EXPIRE_LAST_RUN.get(key)
            if last is not None and (now_mono - last) < _EXPIRE_THROTTLE_SECONDS:
                return
    expired = expire_claims_and_snoozes(
        db,
        repo_ids=repo_ids,
        audit_kind=audit_kind,
        claim_ttl_hours=claim_ttl_hours,
    )
    if expired["expired_claims"] or expired["woken_snoozes"]:
        db.commit()
    with _EXPIRE_LOCK:
        if len(_EXPIRE_LAST_RUN) >= 256:
            _EXPIRE_LAST_RUN.clear()
        _EXPIRE_LAST_RUN[key] = now_mono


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
    run: RepoAuditRun,
    repo_full_name: str = "",
    *,
    compact: bool = False,
    is_admin: bool = True,
) -> dict[str, Any]:
    raw_metrics = dict(run.metrics_json or {})
    if compact:
        raw_metrics.pop("workflows", None)
    if compact or not is_admin:
        raw_surface = raw_metrics.get("attack_surface")
        if isinstance(raw_surface, dict):
            compact_surface = dict(raw_surface)
            compact_surface.pop("samples_by_playbook", None)
            raw_metrics["attack_surface"] = compact_surface
    if not is_admin:
        raw_metrics.pop("repo_security_spec", None)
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


def serialize_audit_finding(
    row: RepoAuditFinding,
    repo_full_name: str,
    *,
    is_admin: bool = True,
) -> dict[str, Any]:
    pr_url = (
        github_pr_url(repo_full_name, row.linked_pr_number)
        if row.linked_pr_number is not None and repo_full_name
        else None
    )
    sensitivity = str(getattr(row, "sensitivity", None) or "standard")
    verification_status = getattr(row, "verification_status", None)
    asvs_id = getattr(row, "asvs_id", None)
    redacted = sensitivity == "restricted" and not is_admin

    if redacted:
        cat_label = row.category.replace("_", " ")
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
            "sensitivity": sensitivity,
            "verification_status": verification_status,
            "asvs_id": asvs_id,
            "redacted": True,
            "source": row.source,
            "title": f"Restricted {cat_label} finding (#{row.id})",
            "summary": (
                "Full details, affected paths, and regression tests for restricted security "
                "findings are visible to organization admins only."
            ),
            "path": "",
            "start_line": None,
            "end_line": None,
            "package_name": None,
            "ecosystem": row.ecosystem,
            "current_version": None,
            "target_version": None,
            "bundle_key": None,
            "advisory_ids": [f"ASVS-{asvs_id}"] if asvs_id else [],
            "evidence": {"restricted": True, "playbook": (row.evidence_json or {}).get("playbook")},
            "remediation": {},
            "status": row.status,
            "claimed_by": row.claimed_by,
            "claimed_at": row.claimed_at.isoformat() if row.claimed_at else None,
            "linked_pr_number": row.linked_pr_number,
            "linked_pr_url": pr_url,
            "linked_head_sha": None,
            "snooze_until": row.snooze_until.isoformat() if row.snooze_until else None,
            "resolution_note": None,
            "first_seen_at": row.first_seen_at.isoformat() if row.first_seen_at else None,
            "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
            "resolved_at": row.resolved_at.isoformat() if row.resolved_at else None,
        }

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
        "sensitivity": sensitivity,
        "verification_status": verification_status,
        "asvs_id": asvs_id,
        "redacted": False,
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
    verification_status: str | None = None,
    asvs_id: str | None = None,
    sensitivity: str | None = None,
    status: str | None = None,
    bundle_key: str | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
    claim_ttl_hours: int = 72,
    org_id: int | None = None,
    settings: Settings | None = None,
    is_admin: bool = True,
) -> dict[str, Any]:
    if audit_kind not in VALID_AUDIT_KINDS:
        raise ValueError(f"Unsupported audit_kind: {audit_kind!r}")
    _maybe_expire_claims_and_snoozes(
        db,
        audit_kind=audit_kind,
        claim_ttl_hours=claim_ttl_hours,
        org_id=org_id,
    )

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
        raw_cats = [c.strip() for c in category.split(",") if c.strip()]
        cats: list[str] = []
        for c in raw_cats:
            if c.lower() == "appsec":
                cats.extend(APPSEC_CATEGORIES)
            else:
                cats.append(c)
        cats = list(dict.fromkeys(cats))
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
    if verification_status:
        stmt = stmt.where(RepoAuditFinding.verification_status == verification_status.lower())
    if asvs_id:
        stmt = stmt.where(RepoAuditFinding.asvs_id == asvs_id.strip())
    if sensitivity:
        stmt = stmt.where(RepoAuditFinding.sensitivity == sensitivity.lower())
    if status:
        if status == "active":
            stmt = stmt.where(RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES))
        else:
            stmt = stmt.where(RepoAuditFinding.status == status.lower())
    if bundle_key:
        if not is_admin:
            stmt = stmt.where(RepoAuditFinding.sensitivity != "restricted")
        stmt = stmt.where(RepoAuditFinding.bundle_key == bundle_key)
    if search and search.strip():
        needle = f"%{_escape_like(search.strip())}%"
        # Prevent search-oracle inference against redacted restricted finding fields for non-admins.
        if not is_admin:
            stmt = stmt.where(RepoAuditFinding.sensitivity != "restricted")
        stmt = stmt.where(
            or_(
                RepoAuditFinding.title.ilike(needle, escape="\\"),
                RepoAuditFinding.summary.ilike(needle, escape="\\"),
                RepoAuditFinding.path.ilike(needle, escape="\\"),
                RepoAuditFinding.package_name.ilike(needle, escape="\\"),
                RepoAuditFinding.bundle_key.ilike(needle, escape="\\"),
                RepoAuditFinding.asvs_id.ilike(needle, escape="\\"),
                Repo.full_name.ilike(needle, escape="\\"),
            )
        )

    count_stmt = select(func.count()).select_from(stmt.subquery())
    page_stmt = (
        stmt.order_by(
            STATUS_ORDER.asc(),
            SEV_ORDER.asc(),
            RepoAuditFinding.last_seen_at.desc(),
            RepoAuditFinding.id.desc(),
        )
        .limit(max(1, min(limit, 200)))
        .offset(max(0, offset))
    )
    r_total, r_rows = execute_read_batch(db, [count_stmt, page_stmt])
    total = int(r_total.scalar() or 0)
    rows = r_rows.all()

    items = [serialize_audit_finding(f, rname, is_admin=is_admin) for f, rname in rows]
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
    is_admin: bool = True,
) -> dict[str, Any]:
    """Return KPI summary, per-repo posture, latest runs, trend history, and CI workflow metrics."""
    if audit_kind not in VALID_AUDIT_KINDS:
        raise ValueError(f"Unsupported audit_kind: {audit_kind!r}")

    cadence_attr = (
        "security_audit_cadence" if audit_kind == AUDIT_KIND_SECURITY else "test_audit_cadence"
    )
    autofix_attr = (
        "security_autofix_mode" if audit_kind == AUDIT_KIND_SECURITY else "test_autofix_mode"
    )
    cadence_col = getattr(Repo, cadence_attr)
    autofix_col = getattr(Repo, autofix_attr)

    org_repos_stmt = (
        select(
            Repo.id,
            Repo.full_name,
            Repo.name,
            cadence_col,
            autofix_col,
            Repo.security_deep_audit_mode,
            Repo.security_sandbox_verify,
        )
        .where(Repo.is_archived.is_(False))
        .order_by(Repo.full_name.asc())
    )
    org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
    if org_clause is not None:
        org_repos_stmt = org_repos_stmt.where(org_clause)
    all_org_repos = [
        {
            "id": int(rid),
            "full_name": str(fname),
            "name": str(rname),
            "cadence": str(cad or "off"),
            "autofix_mode": str(af or "manual"),
            "deep_audit_mode": str(dmode or "off"),
            "sandbox_verify": bool(sverify),
        }
        for rid, fname, rname, cad, af, dmode, sverify in db.execute(org_repos_stmt).all()
    ]
    all_repositories = [{"id": r["id"], "full_name": r["full_name"]} for r in all_org_repos]

    if repo_key and repo_key.strip():
        cleaned_key = repo_key.strip()
        repos = [
            r
            for r in all_org_repos
            if r["full_name"] == cleaned_key or r["name"] == cleaned_key
        ]
    else:
        repos = all_org_repos

    repo_ids = [r["id"] for r in repos]
    repo_map = {r["id"]: r for r in repos}

    if repo_ids:
        _maybe_expire_claims_and_snoozes(
            db,
            audit_kind=audit_kind,
            claim_ttl_hours=settings.audit_claim_ttl_hours,
            org_id=org_id,
            repo_ids=[r["id"] for r in all_org_repos],
        )

    cutoff_30d = datetime.now(UTC) - timedelta(days=30)
    include_remediation = audit_kind != AUDIT_KIND_SECURITY
    dialect_name = ""
    try:
        dialect_name = getattr(getattr(db.get_bind(), "dialect", None), "name", "") or ""
    except Exception:
        dialect_name = ""

    per_repo_agg: dict[int, dict[str, Any]] = {}
    agg_open_total = 0
    agg_open_p0 = 0
    agg_open_p1 = 0
    agg_open_p2 = 0
    agg_claimed = 0
    agg_in_pr = 0
    agg_vuln = 0
    agg_outdated = 0
    agg_sast = 0
    agg_secret_ci = 0
    agg_appsec = 0
    agg_reproduced = 0
    agg_restricted = 0
    agg_reachable = 0
    agg_filtered_low = 0
    agg_prunable = 0
    agg_time_saved = 0.0
    bundles: dict[str, dict[str, Any]] = {}

    resolved_30d = 0
    latest_run_by_repo: dict[int, RepoAuditRun] = {}
    latest_completed_by_repo: dict[int, RepoAuditRun] = {}
    recent_runs_list: list[RepoAuditRun] = []
    completed_runs_for_trends: list[RepoAuditRun] = []
    autofix_jobs: list[AuditAutofixJob] = []

    if repo_ids:
        agg_cols: list[Any] = [
            RepoAuditFinding.repo_id,
            RepoAuditFinding.status,
            RepoAuditFinding.severity,
            RepoAuditFinding.category,
            RepoAuditFinding.reachability,
            RepoAuditFinding.verification_status,
            RepoAuditFinding.sensitivity,
            func.count(RepoAuditFinding.id),
        ]
        sql_remediation = include_remediation and dialect_name == "sqlite"
        if sql_remediation:
            agg_cols.append(
                func.coalesce(
                    func.sum(
                        cast(
                            RepoAuditFinding.remediation_json["est_tests_removed"].as_string(),
                            Integer,
                        )
                    ),
                    0,
                )
            )
            agg_cols.append(
                func.coalesce(
                    func.sum(
                        cast(
                            RepoAuditFinding.remediation_json["est_time_saved_seconds"].as_string(),
                            Float,
                        )
                    ),
                    0.0,
                )
            )

        # Batch ALL independent overview queries (findings agg, bundles, resolved_30d, latest
        # runs per repo, recent runs, trends, and autofix jobs) into ONE D1 /batch round-trip.
        ov_stmts: list[Any] = []
        agg_idxs: list[int] = []
        rem_idxs: list[int] = []
        bundle_idxs: list[int] = []
        resolved_idxs: list[int] = []
        latest_run_idxs: list[int] = []

        for i in range(0, len(repo_ids), 80):
            chunk_rids = repo_ids[i : i + 80]
            agg_idxs.append(len(ov_stmts))
            ov_stmts.append(
                select(*agg_cols)
                .where(
                    RepoAuditFinding.audit_kind == audit_kind,
                    RepoAuditFinding.repo_id.in_(chunk_rids),
                    RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES),
                )
                .group_by(
                    RepoAuditFinding.repo_id,
                    RepoAuditFinding.status,
                    RepoAuditFinding.severity,
                    RepoAuditFinding.category,
                    RepoAuditFinding.reachability,
                    RepoAuditFinding.verification_status,
                    RepoAuditFinding.sensitivity,
                )
            )
            if include_remediation and not sql_remediation:
                rem_idxs.append(len(ov_stmts))
                ov_stmts.append(
                    select(RepoAuditFinding.repo_id, RepoAuditFinding.remediation_json).where(
                        RepoAuditFinding.audit_kind == audit_kind,
                        RepoAuditFinding.repo_id.in_(chunk_rids),
                        RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES),
                        RepoAuditFinding.remediation_json.is_not(None),
                    )
                )
            bundle_idxs.append(len(ov_stmts))
            bundle_q = select(
                RepoAuditFinding.id,
                RepoAuditFinding.repo_id,
                RepoAuditFinding.bundle_key,
                RepoAuditFinding.severity,
            ).where(
                RepoAuditFinding.audit_kind == audit_kind,
                RepoAuditFinding.repo_id.in_(chunk_rids),
                RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES),
                RepoAuditFinding.bundle_key.is_not(None),
                RepoAuditFinding.bundle_key != "",
            )
            if not is_admin:
                bundle_q = bundle_q.where(RepoAuditFinding.sensitivity != "restricted")
            ov_stmts.append(bundle_q)
            resolved_idxs.append(len(ov_stmts))
            ov_stmts.append(
                select(func.count(RepoAuditFinding.id)).where(
                    RepoAuditFinding.audit_kind == audit_kind,
                    RepoAuditFinding.repo_id.in_(chunk_rids),
                    RepoAuditFinding.status == "resolved",
                    RepoAuditFinding.resolved_at.is_not(None),
                    RepoAuditFinding.resolved_at >= cutoff_30d,
                )
            )
            rn_latest = (
                func.row_number()
                .over(
                    partition_by=RepoAuditRun.repo_id,
                    order_by=(RepoAuditRun.created_at.desc(), RepoAuditRun.id.desc()),
                )
                .label("rn")
            )
            latest_ids_subq = (
                select(RepoAuditRun.id.label("id"), rn_latest)
                .where(
                    RepoAuditRun.audit_kind == audit_kind,
                    RepoAuditRun.repo_id.in_(chunk_rids),
                )
                .subquery()
            )
            latest_run_idxs.append(len(ov_stmts))
            ov_stmts.append(
                select(RepoAuditRun)
                .options(defer(RepoAuditRun.summary_markdown))
                .join(latest_ids_subq, RepoAuditRun.id == latest_ids_subq.c.id)
                .where(latest_ids_subq.c.rn == 1)
            )

        recent_runs_stmt = (
            select(RepoAuditRun)
            .options(defer(RepoAuditRun.summary_markdown))
            .join(Repo, Repo.id == RepoAuditRun.repo_id)
            .where(
                Repo.is_archived.is_(False),
                RepoAuditRun.audit_kind == audit_kind,
            )
            .order_by(RepoAuditRun.created_at.desc(), RepoAuditRun.id.desc())
            .limit(20)
        )
        trends_stmt = (
            select(RepoAuditRun)
            .options(defer(RepoAuditRun.summary_markdown))
            .join(Repo, Repo.id == RepoAuditRun.repo_id)
            .where(
                Repo.is_archived.is_(False),
                RepoAuditRun.audit_kind == audit_kind,
                RepoAuditRun.status == "completed",
            )
            .order_by(RepoAuditRun.created_at.desc(), RepoAuditRun.id.desc())
            .limit(40)
        )
        autofix_stmt = (
            select(AuditAutofixJob)
            .options(
                defer(AuditAutofixJob.summary_markdown),
                defer(AuditAutofixJob.last_feedback),
            )
            .join(Repo, Repo.id == AuditAutofixJob.repo_id)
            .where(
                Repo.is_archived.is_(False),
                AuditAutofixJob.audit_kind == audit_kind,
            )
            .order_by(AuditAutofixJob.created_at.desc(), AuditAutofixJob.id.desc())
            .limit(30)
        )
        if org_clause is not None:
            recent_runs_stmt = recent_runs_stmt.where(org_clause)
            trends_stmt = trends_stmt.where(org_clause)
            autofix_stmt = autofix_stmt.where(org_clause)
        if repo_key and repo_key.strip():
            recent_runs_stmt = recent_runs_stmt.where(RepoAuditRun.repo_id.in_(repo_ids[:80]))
            trends_stmt = trends_stmt.where(RepoAuditRun.repo_id.in_(repo_ids[:80]))
            autofix_stmt = autofix_stmt.where(AuditAutofixJob.repo_id.in_(repo_ids[:80]))

        idx_recent = len(ov_stmts)
        ov_stmts.append(recent_runs_stmt)
        idx_trends = len(ov_stmts)
        ov_stmts.append(trends_stmt)
        idx_autofix = len(ov_stmts)
        ov_stmts.append(autofix_stmt)

        ov_res = execute_read_batch(db, ov_stmts)

        for idx in agg_idxs:
            for row in ov_res[idx].all():
                rid = int(row[0])
                st = str(row[1] or "")
                sev = str(row[2] or "")
                cat = str(row[3] or "")
                reach = str(row[4] or "")
                ver_st = str(row[5] or "")
                sens = str(row[6] or "standard")
                cnt = int(row[7] or 0)
                prunable = int(row[8] or 0) if sql_remediation else 0
                tsaved = float(row[9] or 0.0) if sql_remediation else 0.0

                ra = per_repo_agg.setdefault(
                    rid,
                    {
                        "open_total": 0,
                        "open_p0": 0,
                        "open_p1": 0,
                        "open_p2": 0,
                        "claimed_count": 0,
                        "in_pr_count": 0,
                        "outdated_count": 0,
                        "vuln_count": 0,
                        "appsec_count": 0,
                        "reproduced_count": 0,
                        "est_prunable_tests": 0,
                        "est_time_saved_seconds": 0.0,
                    },
                )
                ra["open_total"] += cnt
                agg_open_total += cnt
                if sev == "P0":
                    ra["open_p0"] += cnt
                    agg_open_p0 += cnt
                elif sev == "P1":
                    ra["open_p1"] += cnt
                    agg_open_p1 += cnt
                elif sev == "P2":
                    ra["open_p2"] += cnt
                    agg_open_p2 += cnt
                if st == "claimed":
                    ra["claimed_count"] += cnt
                    agg_claimed += cnt
                elif st == "in_pr":
                    ra["in_pr_count"] += cnt
                    agg_in_pr += cnt
                if cat == "dep_outdated":
                    ra["outdated_count"] += cnt
                    agg_outdated += cnt
                elif cat == "dep_vuln":
                    ra["vuln_count"] += cnt
                    agg_vuln += cnt
                elif cat == "sast":
                    agg_sast += cnt
                elif cat in ("secret", "ci_security"):
                    agg_secret_ci += cnt
                elif cat in APPSEC_CATEGORY_SET:
                    ra["appsec_count"] += cnt
                    agg_appsec += cnt
                if ver_st == "reproduced_in_test":
                    ra["reproduced_count"] += cnt
                    agg_reproduced += cnt
                if sens == "restricted":
                    agg_restricted += cnt
                if reach == "reachable":
                    agg_reachable += cnt
                elif reach in ("unlikely", "dev_only"):
                    agg_filtered_low += cnt
                if sql_remediation:
                    ra["est_prunable_tests"] += prunable
                    ra["est_time_saved_seconds"] += tsaved
                    agg_prunable += prunable
                    agg_time_saved += tsaved

        for idx in rem_idxs:
            for rid_val, rem_json in ov_res[idx].all():
                if not isinstance(rem_json, dict):
                    continue
                pr_val = int(rem_json.get("est_tests_removed") or 0)
                ts_val = float(rem_json.get("est_time_saved_seconds") or 0.0)
                ra = per_repo_agg.setdefault(
                    int(rid_val),
                    {
                        "open_total": 0,
                        "open_p0": 0,
                        "open_p1": 0,
                        "open_p2": 0,
                        "claimed_count": 0,
                        "in_pr_count": 0,
                        "outdated_count": 0,
                        "vuln_count": 0,
                        "est_prunable_tests": 0,
                        "est_time_saved_seconds": 0.0,
                    },
                )
                ra["est_prunable_tests"] += pr_val
                ra["est_time_saved_seconds"] += ts_val
                agg_prunable += pr_val
                agg_time_saved += ts_val

        for idx in bundle_idxs:
            for fid, rid_val, bkey_raw, sev in ov_res[idx].all():
                rname = repo_map[int(rid_val)]["full_name"] if int(rid_val) in repo_map else ""
                bkey = f"{rname}::{bkey_raw}"
                b = bundles.setdefault(
                    bkey,
                    {
                        "repository": rname,
                        "bundle_key": bkey_raw,
                        "count": 0,
                        "p0": 0,
                        "p1": 0,
                        "finding_ids": [],
                    },
                )
                b["count"] += 1
                if sev == "P0":
                    b["p0"] += 1
                elif sev == "P1":
                    b["p1"] += 1
                b["finding_ids"].append(int(fid))

        for idx in resolved_idxs:
            resolved_30d += int(ov_res[idx].scalar() or 0)

        for idx in latest_run_idxs:
            for run in ov_res[idx].scalars().all():
                latest_run_by_repo[run.repo_id] = run
                if run.status == "completed":
                    latest_completed_by_repo[run.repo_id] = run

        recent_runs_list = list(ov_res[idx_recent].scalars().all())
        completed_runs_for_trends = list(ov_res[idx_trends].scalars().all())
        autofix_jobs = list(ov_res[idx_autofix].scalars().all())

        # Only fetch latest completed run separately for repos whose latest run is not completed.
        non_completed_rids = [
            rid
            for rid, r in latest_run_by_repo.items()
            if r.status != "completed"
        ]
        if non_completed_rids:
            nc_stmts: list[Any] = []
            for i in range(0, len(non_completed_rids), 80):
                chunk_nc = non_completed_rids[i : i + 80]
                rn_comp = (
                    func.row_number()
                    .over(
                        partition_by=RepoAuditRun.repo_id,
                        order_by=(RepoAuditRun.created_at.desc(), RepoAuditRun.id.desc()),
                    )
                    .label("rn")
                )
                comp_ids_subq = (
                    select(RepoAuditRun.id.label("id"), rn_comp)
                    .where(
                        RepoAuditRun.audit_kind == audit_kind,
                        RepoAuditRun.repo_id.in_(chunk_nc),
                        RepoAuditRun.status == "completed",
                    )
                    .subquery()
                )
                nc_stmts.append(
                    select(RepoAuditRun)
                    .options(defer(RepoAuditRun.summary_markdown))
                    .join(comp_ids_subq, RepoAuditRun.id == comp_ids_subq.c.id)
                    .where(comp_ids_subq.c.rn == 1)
                )
            for res_nc in execute_read_batch(db, nc_stmts):
                for run in res_nc.scalars().all():
                    latest_completed_by_repo[run.repo_id] = run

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
        rname = repo_map[rid]["full_name"]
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
    trends = [
        {
            "run_id": r.id,
            "repository": repo_map[r.repo_id]["full_name"] if r.repo_id in repo_map else "",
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
        for r in reversed(completed_runs_for_trends)
    ]

    autofix_active_count = sum(1 for j in autofix_jobs if j.status in ACTIVE_AUTOFIX_STATUSES)
    autofix_ready_count = sum(1 for j in autofix_jobs if j.status == "ready_for_review")
    restricted_af_ids = (
        set() if is_admin else restricted_autofix_job_ids(db, autofix_jobs[:25])
    )

    repo_rows: list[dict[str, Any]] = []
    for r in repos:
        rid = r["id"]
        ra = per_repo_agg.get(rid) or {}
        lrun = latest_run_by_repo.get(rid)
        lc = latest_completed_by_repo.get(rid)
        compact_metrics = dict((lc.metrics_json or {}) if lc else {})
        compact_metrics.pop("workflows", None)
        raw_surface = compact_metrics.get("attack_surface")
        surface_summary = (
            {
                "overall_hash": raw_surface.get("overall_hash"),
                "files_scanned": raw_surface.get("files_scanned", 0),
                "counts": raw_surface.get("counts") or {},
                "playbook_hashes": raw_surface.get("playbook_hashes") or {},
            }
            if isinstance(raw_surface, dict)
            else None
        )
        # Strip detailed sample snippets from overview payload (served via /attack-surface to admins)
        if isinstance(raw_surface, dict):
            compact_metrics["attack_surface"] = surface_summary
        if not is_admin:
            compact_metrics.pop("repo_security_spec", None)
        repo_rows.append(
            {
                "id": rid,
                "full_name": r["full_name"],
                "cadence": r["cadence"],
                "autofix_mode": r["autofix_mode"],
                "deep_audit_mode": r["deep_audit_mode"],
                "sandbox_verify": r["sandbox_verify"],
                "open_total": int(ra.get("open_total") or 0),
                "open_p0": int(ra.get("open_p0") or 0),
                "open_p1": int(ra.get("open_p1") or 0),
                "open_p2": int(ra.get("open_p2") or 0),
                "claimed_count": int(ra.get("claimed_count") or 0),
                "in_pr_count": int(ra.get("in_pr_count") or 0),
                "outdated_count": int(ra.get("outdated_count") or 0),
                "vuln_count": int(ra.get("vuln_count") or 0),
                "appsec_count": int(ra.get("appsec_count") or 0),
                "reproduced_count": int(ra.get("reproduced_count") or 0),
                "est_prunable_tests": int(ra.get("est_prunable_tests") or 0) if include_remediation else 0,
                "est_time_saved_seconds": (
                    round(float(ra.get("est_time_saved_seconds") or 0.0), 1)
                    if include_remediation
                    else 0.0
                ),
                "latest_run": (
                    serialize_audit_run(lrun, r["full_name"], compact=True, is_admin=is_admin)
                    if lrun
                    else None
                ),
                "latest_metrics": compact_metrics,
                "attack_surface_summary": surface_summary,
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
        "open_total": agg_open_total,
        "open_p0": agg_open_p0,
        "open_p1": agg_open_p1,
        "open_p2": agg_open_p2,
        "claimed_count": agg_claimed,
        "in_pr_count": agg_in_pr,
        "resolved_30d": resolved_30d,
        "enabled_repos": sum(1 for r in repos if r["cadence"] != "off"),
        "autofix_active_count": autofix_active_count,
        "autofix_ready_count": autofix_ready_count,
    }
    if audit_kind == AUDIT_KIND_SECURITY:
        kpis.update(
            {
                "vuln_count": agg_vuln,
                "outdated_major_count": agg_outdated,
                "sast_count": agg_sast,
                "secret_and_ci_count": agg_secret_ci,
                "appsec_count": agg_appsec,
                "reproduced_count": agg_reproduced,
                "restricted_count": agg_restricted,
                "deep_enabled_repos": sum(1 for r in repos if r["deep_audit_mode"] != "off"),
                "reachable_count": agg_reachable,
                "filtered_low_reachability": agg_filtered_low,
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
                "est_prunable_tests": agg_prunable,
                "est_time_saved_seconds": round(agg_time_saved, 1),
                "ci_p95_seconds": round(max(ci_p95_values), 1) if ci_p95_values else None,
                "ci_weekly_minutes": round(ci_weekly_minutes, 1),
                "ci_flaky_jobs": ci_flaky_jobs,
            }
        )

    return {
        "audit_kind": audit_kind,
        "kpis": kpis,
        "bundles": sorted(bundles.values(), key=lambda x: (-x["p0"], -x["p1"], -x["count"]))[:25],
        "repositories": repo_rows,
        "all_repositories": all_repositories,
        "workflows": workflows_rollup[:30],
        "trends": trends,
        "recent_runs": [
            serialize_audit_run(
                r,
                repo_map[r.repo_id]["full_name"] if r.repo_id in repo_map else "",
                compact=True,
                is_admin=is_admin,
            )
            for r in recent_runs_list
        ],
        "autofix_jobs": [
            serialize_autofix_job(
                j,
                repo_map[j.repo_id]["full_name"] if j.repo_id in repo_map else "",
                compact=True,
                redacted=(j.id in restricted_af_ids),
            )
            for j in autofix_jobs[:25]
        ],
    }


def _matching_kb_docs(db: Session, repo_id: int, paths: list[str]) -> list[dict[str, str]]:
    snap_id = db.scalar(
        select(KbSnapshot.id).where(KbSnapshot.repo_id == repo_id, KbSnapshot.is_current.is_(True))
    )
    if snap_id is None:
        return []
    docs = db.execute(
        select(KbDoc.path, KbDoc.title, KbDoc.section, KbDoc.globs).where(
            KbDoc.snapshot_id == snap_id
        )
    ).all()
    matched: list[dict[str, str]] = []
    for doc_path, doc_title, doc_section, doc_globs in docs:
        if doc_path == "index.md":
            continue
        if any(_matches_any_glob(p, list(doc_globs or [])) for p in paths if p):
            matched.append({"path": doc_path, "title": doc_title, "section": doc_section})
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
    is_admin: bool = True,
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
    if not is_admin and any(getattr(f, "sensitivity", "standard") == "restricted" for f, _ in rows):
        raise PermissionError(
            "Only organization admins can claim or inspect remediation packs for restricted security findings."
        )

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
        claimed.append(serialize_audit_finding(f, repo.full_name, is_admin=is_admin))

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
    is_admin: bool = True,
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
    if not is_admin and any(getattr(f, "sensitivity", "standard") == "restricted" for f, _ in rows):
        raise PermissionError(
            "Only organization admins can update or dismiss restricted security findings."
        )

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

        updated.append(serialize_audit_finding(f, rname, is_admin=is_admin))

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


def get_attack_surface_overview(
    db: Session,
    settings: Settings,
    *,
    repo_key: str | None = None,
    org_id: int | None = None,
    is_admin: bool = True,
) -> dict[str, Any]:
    """Return latest deterministic Attack-Surface Inventory and deep-audit posture per repo."""
    stmt = (
        select(
            Repo.id,
            Repo.full_name,
            Repo.name,
            Repo.security_deep_audit_mode,
            Repo.security_sandbox_verify,
        )
        .where(Repo.is_archived.is_(False))
        .order_by(Repo.full_name.asc())
    )
    org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
    if org_clause is not None:
        stmt = stmt.where(org_clause)
    repos = db.execute(stmt).all()
    if repo_key and repo_key.strip():
        cleaned = repo_key.strip()
        repos = [r for r in repos if r[1] == cleaned or r[2] == cleaned]

    items: list[dict[str, Any]] = []
    totals = {
        "files_scanned": 0,
        "routes": 0,
        "unauthenticated_routes": 0,
        "ssrf_sinks": 0,
        "tenant_sinks": 0,
        "auth_flows": 0,
        "data_exposure_sinks": 0,
        "iac_risks": 0,
        "appsec_open": 0,
    }
    # Batch-fetch latest completed security run + open attack-surface finding counts per repo
    # in D1-safe chunks of 80 (single execute_read_batch round-trip, zero N+1).
    latest_by_repo: dict[int, RepoAuditRun] = {}
    appsec_counts_by_repo: dict[int, dict[str, int]] = {}
    repo_ids = [int(r[0]) for r in repos]
    if repo_ids:
        batch_stmts: list[Any] = []
        run_stmt_count = 0
        for i in range(0, len(repo_ids), 80):
            chunk_rids = repo_ids[i : i + 80]
            rn = (
                func.row_number()
                .over(
                    partition_by=RepoAuditRun.repo_id,
                    order_by=(RepoAuditRun.completed_at.desc(), RepoAuditRun.id.desc()),
                )
                .label("rn")
            )
            subq = (
                select(RepoAuditRun.id.label("id"), rn)
                .where(
                    RepoAuditRun.audit_kind == AUDIT_KIND_SECURITY,
                    RepoAuditRun.status == "completed",
                    RepoAuditRun.repo_id.in_(chunk_rids),
                )
                .subquery()
            )
            batch_stmts.append(
                select(RepoAuditRun)
                .options(defer(RepoAuditRun.summary_markdown))
                .join(subq, RepoAuditRun.id == subq.c.id)
                .where(subq.c.rn == 1)
            )
            run_stmt_count += 1
        # Keep total SQL bind parameters strictly under Cloudflare D1's 100-variable cap.
        finding_chunk_size = max(1, 80 - len(ACTIVE_FINDING_STATUSES) - len(APPSEC_CATEGORY_SET))
        for i in range(0, len(repo_ids), finding_chunk_size):
            chunk_rids = repo_ids[i : i + finding_chunk_size]
            batch_stmts.append(
                select(
                    RepoAuditFinding.repo_id,
                    RepoAuditFinding.severity,
                    func.count(RepoAuditFinding.id),
                )
                .where(
                    RepoAuditFinding.audit_kind == AUDIT_KIND_SECURITY,
                    RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES),
                    RepoAuditFinding.category.in_(tuple(APPSEC_CATEGORY_SET)),
                    RepoAuditFinding.repo_id.in_(chunk_rids),
                )
                .group_by(RepoAuditFinding.repo_id, RepoAuditFinding.severity)
            )
        batch_results = execute_read_batch(db, batch_stmts)
        for res in batch_results[:run_stmt_count]:
            for run_row in res.scalars().all():
                latest_by_repo[run_row.repo_id] = run_row
        for res in batch_results[run_stmt_count:]:
            for rid_val, sev_val, cnt_val in res.all():
                bucket = appsec_counts_by_repo.setdefault(
                    int(rid_val), {"open": 0, "P0": 0, "P1": 0, "P2": 0}
                )
                c = int(cnt_val or 0)
                bucket["open"] += c
                if sev_val in ("P0", "P1", "P2"):
                    bucket[str(sev_val)] += c

    for rid, fname, _rname, dmode, sverify in repos:
        latest = latest_by_repo.get(int(rid))
        metrics = (latest.metrics_json or {}) if latest else {}
        surface = metrics.get("attack_surface") if isinstance(metrics.get("attack_surface"), dict) else None
        deep_info = metrics.get("deep_audit") if isinstance(metrics.get("deep_audit"), dict) else None
        counts = (surface.get("counts") or {}) if surface else {}
        ac = appsec_counts_by_repo.get(int(rid)) or {"open": 0, "P0": 0, "P1": 0, "P2": 0}
        totals["appsec_open"] += ac["open"]
        if surface:
            totals["files_scanned"] += int(surface.get("files_scanned") or 0)
            for k in ("routes", "unauthenticated_routes", "ssrf_sinks", "tenant_sinks", "auth_flows", "data_exposure_sinks", "iac_risks"):
                totals[k] += int(counts.get(k) or 0)
        entry: dict[str, Any] = {
            "repo_id": int(rid),
            "repository": str(fname),
            "deep_audit_mode": str(dmode or "off"),
            "sandbox_verify": bool(sverify),
            "commit_sha": latest.commit_sha if latest else None,
            "scanned_at": (latest.completed_at or latest.created_at).isoformat() if latest else None,
            "sast_engine": metrics.get("sast_engine"),
            "gitleaks_status": metrics.get("gitleaks_status"),
            "trivy_status": metrics.get("trivy_status"),
            "files_scanned": int(surface.get("files_scanned") or 0) if surface else 0,
            "overall_hash": surface.get("overall_hash") if surface else None,
            "counts": counts,
            "playbook_hashes": (surface.get("playbook_hashes") or {}) if surface else {},
            "deep_audit": deep_info,
            "sandbox_verify_stats": metrics.get("sandbox_verify"),
            "appsec_open": ac["open"],
            "appsec_p0": ac["P0"],
            "appsec_p1": ac["P1"],
            "appsec_p2": ac["P2"],
        }
        if is_admin:
            entry["samples_by_playbook"] = (
                surface.get("samples_by_playbook") or {} if surface else {}
            )
            entry["repo_security_spec"] = (
                metrics.get("repo_security_spec")
                if isinstance(metrics.get("repo_security_spec"), dict)
                else None
            )
        items.append(entry)

    items.sort(
        key=lambda x: (
            0 if x["appsec_open"] > 0 else (1 if x["files_scanned"] > 0 else 2),
            -int(x["appsec_p0"]),
            -int(x["appsec_open"]),
            -int(x["counts"].get("unauthenticated_routes") or 0),
            -int(x["counts"].get("total_items") or 0),
            x["repository"],
        )
    )
    return {
        "totals": totals,
        "repositories": items,
        "admin_view": is_admin,
    }


def export_security_sarif(
    db: Session,
    settings: Settings,
    *,
    repo_key: str | None = None,
    status: str = "active",
    org_id: int | None = None,
) -> dict[str, Any]:
    """Export org-scoped Bisect security findings as SARIF 2.1.0 (admin-only endpoint)."""
    stmt = (
        select(RepoAuditFinding, Repo.full_name)
        .join(Repo, Repo.id == RepoAuditFinding.repo_id)
        .where(RepoAuditFinding.audit_kind == AUDIT_KIND_SECURITY)
    )
    org_clause = _repo_org_clause(db, org_id, settings)
    if org_clause is not None:
        stmt = stmt.where(org_clause)
    if repo_key:
        repo_row = resolve_repo_row(db, repo_key, org_id=org_id, settings=settings)
        if repo_row is None:
            return build_sarif_report([])
        stmt = stmt.where(RepoAuditFinding.repo_id == repo_row.id)
    if status == "active":
        stmt = stmt.where(RepoAuditFinding.status.in_(ACTIVE_FINDING_STATUSES))
    elif status and status != "all":
        stmt = stmt.where(RepoAuditFinding.status == status.lower())
    rows = db.execute(
        stmt.order_by(SEV_ORDER.asc(), RepoAuditFinding.id.desc()).limit(500)
    ).all()
    return build_sarif_report([(f, rname) for f, rname in rows])
