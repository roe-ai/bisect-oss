"""Feed sanitized Attack-Surface maps and resolved security invariants into `roe-kb`.

This closes the loop between scheduled `/security` self-audits and PR-time Bisect reviews:
- `docs/security-attack-surface.md`: High-level trust-boundary inventory & Repo Security Spec
  (STRICTLY sanitized: zero unpatched exploit details or restricted finding payloads).
- `reverts/security-invariants.md`: Regression guardrails distilled from RESOLVED P0/P1
  AppSec findings so future PR reviews (`agent.py` Lens D) block re-introduction.
"""
from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from roe_bisect.audits import APPSEC_CATEGORY_SET, AUDIT_KIND_SECURITY
from roe_bisect.audits.schemas import AttackSurfaceInventory
from roe_bisect.models import KbDoc, KbSnapshot, Repo, RepoAuditFinding

logger = logging.getLogger(__name__)


def render_attack_surface_kb_doc(
    repo_full_name: str,
    commit_sha: str,
    inventory: AttackSurfaceInventory,
    security_spec: dict[str, Any] | None = None,
) -> str:
    """Render a sanitized Markdown trust-boundary map safe for PR review context."""
    spec = security_spec or {}
    c = inventory.counts
    lines = [
        f"# Security Attack Surface — {repo_full_name}",
        "",
        f"_Auto-generated from deterministic surface scan at `{commit_sha[:7]}` "
        f"({inventory.files_scanned} non-test files inspected)._",
        "",
        "## Trust-Boundary Summary",
        "",
        f"- **HTTP routes discovered:** {c.get('routes', 0)} (unauthenticated/AllowAny flagged: {c.get('unauthenticated_routes', 0)})",
        f"- **Outbound HTTP / proxy sinks:** {c.get('ssrf_sinks', 0)}",
        f"- **Tenant data-store & query sinks:** {c.get('tenant_sinks', 0)}",
        f"- **Auth / SSO / OTP flows:** {c.get('auth_flows', 0)}",
        f"- **Sensitive serializer / secret exposure points:** {c.get('data_exposure_sinks', 0)}",
        f"- **IaC / config boundary items:** {c.get('iac_risks', 0)}",
        "",
    ]
    if spec.get("framework_summary"):
        lines.extend(["## Stack & Security Primitives", "", str(spec["framework_summary"]), ""])
    for label, key in (
        ("Auth decorators / middleware", "auth_decorators"),
        ("Tenant isolation helpers", "tenant_scope_helpers"),
        ("SSRF / outbound URL guards", "ssrf_guards"),
        ("SQL / query sanitizers", "query_sanitizers"),
        ("Sensitive fields (must remain write-only / redacted)", "sensitive_model_fields"),
        ("High-risk trust boundaries", "high_risk_trust_boundaries"),
    ):
        vals = [str(v).strip() for v in (spec.get(key) or []) if str(v).strip()]
        if vals:
            lines.append(f"- **{label}:** {', '.join(f'`{v}`' for v in vals[:12])}")
    lines.extend(
        [
            "",
            "## PR Review Change Checklist",
            "",
            "- Every new or modified endpoint operating on tenant resources MUST enforce org/tenant ownership on ORM, SQL, object storage, and vector-store queries (ASVS V8.4.1).",
            "- Every outbound HTTP call accepting dynamic URLs MUST validate public IPs, disallow private/link-local CIDRs, and validate redirect hops (ASVS V1.3).",
            "- SSO/SAML/OIDC mutations MUST require org admin authorization, enforce IdP-to-org binding, and verify OAuth `audience` (ASVS V10.1.1).",
            "- OTP / password-reset / MFA verification flows MUST enforce attempt caps across re-issued codes (ASVS V6.3).",
            "- Read API serializers MUST NOT expose stored credentials/passwords, and client bundles MUST NOT embed live org API keys (ASVS V14.2).",
        ]
    )
    return "\n".join(lines).strip() + "\n"


def render_resolved_security_invariants_doc(
    repo_full_name: str,
    resolved_findings: list[RepoAuditFinding],
) -> str:
    """Render resolved P0/P1 AppSec findings as permanent PR-review regression invariants."""
    lines = [
        f"# Security Regression Invariants — {repo_full_name}",
        "",
        "_Distilled from resolved P0/P1 Bisect Security Audit findings. PR reviewers MUST flag any change that weakens these controls._",
        "",
    ]
    for f in resolved_findings[:40]:
        asvs_part = f" · ASVS `{f.asvs_id}`" if f.asvs_id else ""
        loc_part = f"`{f.path}`" if f.path else "repo-wide"
        lines.extend(
            [
                f"## [{f.severity}] {f.title}",
                f"- **Category:** `{f.category}`{asvs_part} · **Location:** {loc_part}",
                f"- **Invariant:** {f.summary[:400]}",
                "",
            ]
        )
    return "\n".join(lines).strip() + "\n"


def sync_security_kb_artifacts(
    session: Session,
    *,
    repo: Repo,
    commit_sha: str,
    inventory: AttackSurfaceInventory,
    security_spec: dict[str, Any] | None = None,
) -> int:
    """Upsert sanitized attack-surface & resolved-invariant docs into the repo's current `KbSnapshot`.

    Returns the number of `KbDoc` rows upserted (0 if repo has no active KB snapshot).
    """
    snap = session.scalar(
        select(KbSnapshot).where(KbSnapshot.repo_id == repo.id, KbSnapshot.is_current.is_(True))
    )
    if snap is None:
        return 0

    upserted = 0
    now = datetime.now(UTC)

    def _upsert_doc(path: str, title: str, section: str, content: str, globs: list[str]) -> None:
        nonlocal upserted
        existing = session.scalar(
            select(KbDoc).where(KbDoc.snapshot_id == snap.id, KbDoc.path == path)
        )
        if existing is None:
            session.add(
                KbDoc(
                    snapshot_id=snap.id,
                    repo_id=repo.id,
                    path=path,
                    title=title,
                    section=section,
                    globs=globs,
                    content=content,
                    character_count=len(content),
                    updated_at=now,
                )
            )
        else:
            existing.title = title
            existing.section = section
            existing.globs = globs
            existing.content = content
            existing.character_count = len(content)
            existing.updated_at = now
        upserted += 1

    # 1. Sanitized Attack-Surface map
    surface_paths = sorted({it.path for it in inventory.items[:50] if it.path})
    surface_globs = surface_paths[:15] or ["**/*.py", "**/*.ts", "**/*.tsx"]
    _upsert_doc(
        "docs/security-attack-surface.md",
        "Security Attack Surface",
        "docs",
        render_attack_surface_kb_doc(repo.full_name, commit_sha, inventory, security_spec),
        surface_globs,
    )

    # 2. Resolved P0/P1 AppSec invariants (never unpatched restricted findings!)
    resolved_rows = list(
        session.scalars(
            select(RepoAuditFinding)
            .where(
                RepoAuditFinding.repo_id == repo.id,
                RepoAuditFinding.audit_kind == AUDIT_KIND_SECURITY,
                RepoAuditFinding.status == "resolved",
                RepoAuditFinding.severity.in_(("P0", "P1")),
                RepoAuditFinding.category.in_(tuple(APPSEC_CATEGORY_SET)),
            )
            .order_by(RepoAuditFinding.resolved_at.desc(), RepoAuditFinding.id.desc())
            .limit(40)
        ).all()
    )
    if resolved_rows:
        inv_globs = sorted({r.path for r in resolved_rows if r.path})[:20] or ["**/*"]
        _upsert_doc(
            "reverts/security-invariants.md",
            "Security Regression Invariants",
            "reverts",
            render_resolved_security_invariants_doc(repo.full_name, resolved_rows),
            inv_globs,
        )

    return upserted
