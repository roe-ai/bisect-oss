"""Delta-gated LLM semantic triage for Security (reachability & Fix Packs) and CI/CD Test Hygiene."""
from __future__ import annotations

import json
import logging
import math
from pathlib import Path
from typing import Any

from roe_bisect.audits import APPSEC_CATEGORY_SET
from roe_bisect.audits.schemas import (
    AuditCandidate,
    CiTestScanBundle,
    SecurityScanBundle,
    SecurityTriagePayload,
    TestAuditDraftPayload,
    TestAuditVerifierPayload,
    TestFileMetrics,
    make_audit_fingerprint,
)
from roe_bisect.audits.security_scanner import is_version_only_outdated_candidate
from roe_bisect.config import Settings
from roe_bisect.kb.mcp_server import UNTRUSTED_NOTICE
from roe_bisect.kb.pipeline import _resolve_billed_cost, _run_structured_llm
from roe_bisect.pricing import TokenUsage
from roe_bisect.reviewer.context import LocalKbReader

logger = logging.getLogger(__name__)


def _read_excerpt(root: Path, rel_path: str, *, max_lines: int = 120) -> str:
    if not rel_path:
        return ""
    full = (root / rel_path).resolve()
    try:
        full.relative_to(root.resolve())
    except ValueError:
        return ""
    if not full.is_file() or full.stat().st_size > 512_000:
        return ""
    lines = full.read_text(encoding="utf-8", errors="replace").splitlines()[:max_lines]
    return "\n".join(f"{i}: {ln}" for i, ln in enumerate(lines, start=1))


def _load_kb_context(
    kb_reader: LocalKbReader | None, *, include_reverts: bool = False
) -> tuple[str, list[str]]:
    """Load compact roe-kb overview and revert dossier summaries for grounding."""
    if kb_reader is None or not kb_reader.exists:
        return "", []
    parts: list[str] = []
    revert_titles: list[str] = []
    idx_text = kb_reader.read_doc("index.md", max_chars=12_000)
    if idx_text and not idx_text.startswith("ERROR:"):
        parts.append(f"## roe-kb index.md\n{idx_text[:12_000]}")
    if include_reverts:
        reverts_dir = kb_reader.repo_dir / "reverts"
        if reverts_dir.is_dir():
            for md in sorted(reverts_dir.glob("*.md"))[:20]:
                content = md.read_text(encoding="utf-8", errors="replace")
                first_lines = "\n".join(content.splitlines()[:18])
                revert_titles.append(f"reverts/{md.name}")
                parts.append(f"### Revert Dossier: reverts/{md.name}\n{first_lines[:1500]}")
    return "\n\n".join(parts), revert_titles


def _load_repo_standards(root: Path) -> str:
    chunks: list[str] = []
    for fname in ("AGENTS.md", "CLAUDE.md"):
        p = root / fname
        if p.is_file():
            chunks.append(f"### {fname}\n{p.read_text(encoding='utf-8', errors='replace')[:6000]}")
    return "\n\n".join(chunks)


def triage_security_findings(
    settings: Settings,
    *,
    repo_full_name: str,
    commit_sha: str,
    worktree_root: Path,
    bundle: SecurityScanBundle,
    untriaged_fingerprints: set[str],
    dismissed_titles: list[str],
    kb_reader: LocalKbReader | None = None,
) -> tuple[list[AuditCandidate], str, TokenUsage, float, str]:
    """Run delta-only LLM reachability analysis, Fix Pack grouping, and breaking-change notes.

    Returns `(enriched_candidates, summary_markdown, usage, cost_usd, model_used)`.
    """
    usage = TokenUsage()
    used_backends: list[str] = []
    api_costs: list[float] = []
    target_model = (
        settings.review_model
        if settings.backend == "agy"
        else settings.resolve_fast_model()
    )
    to_triage = [c for c in bundle.candidates if c.fingerprint in untriaged_fingerprints]
    if not to_triage:
        p0 = sum(1 for c in bundle.candidates if c.severity == "P0")
        p1 = sum(1 for c in bundle.candidates if c.severity == "P1")
        summary = (
            f"Deterministic security scan completed at `{commit_sha[:7]}` across "
            f"{bundle.dependencies_scanned} dependencies ({p0} P0, {p1} P1, "
            f"{len(bundle.candidates)} total active items). No new findings required LLM triage."
        )
        return bundle.candidates, summary, usage, 0.0, target_model

    # Cap LLM triage batch to highest-priority 40 items so cost stays tightly bounded.
    sev_rank = {"P0": 0, "P1": 1, "P2": 2}
    to_triage.sort(key=lambda c: (sev_rank.get(c.severity, 3), c.category, c.title))
    batch = to_triage[:40]
    kb_context, _ = _load_kb_context(kb_reader, include_reverts=False)
    repo_standards = _load_repo_standards(worktree_root)

    serialized_items: list[dict[str, Any]] = []
    file_excerpts: list[str] = []
    seen_excerpt_paths: set[str] = set()
    for c in batch:
        serialized_items.append(
            {
                "fingerprint": c.fingerprint,
                "category": c.category,
                "severity": c.severity,
                "source": c.source,
                "title": c.title,
                "summary": c.summary[:600],
                "path": c.path,
                "start_line": c.start_line,
                "package_name": c.package_name,
                "ecosystem": c.ecosystem,
                "current_version": c.current_version,
                "target_version": c.target_version,
                "advisory_ids": c.advisory_ids,
                "evidence": c.evidence,
            }
        )
        if (
            settings.backend != "agy"
            and c.category in ("sast", "ci_security")
            and c.path
            and c.path not in seen_excerpt_paths
            and len(seen_excerpt_paths) < 8
        ):
            ex = _read_excerpt(worktree_root, c.path, max_lines=90)
            if ex:
                seen_excerpt_paths.add(c.path)
                file_excerpts.append(f"### {c.path}\n```\n{ex}\n```")

    def _load_security_excerpts() -> str:
        excerpts: list[str] = []
        seen: set[str] = set()
        for c in batch:
            if c.category in ("sast", "ci_security") and c.path and c.path not in seen and len(seen) < 8:
                ex = _read_excerpt(worktree_root, c.path, max_lines=90)
                if ex:
                    seen.add(c.path)
                    excerpts.append(f"### {c.path}\n```\n{ex}\n```")
        return "Relevant source excerpts:\n\n" + ("\n\n".join(excerpts) or "_None._")

    inspect_hint = (
        "You are running inside the checked-out repository worktree. Use fast targeted reads/ripgrep "
        "(up to ~6-10 lookups) to verify whether vulnerable packages/APIs or SAST lines are actually "
        "reachable in production code vs. dev/test-only."
        if settings.backend == "agy"
        else (
            "You have bounded read-only repository tools (`read_file`, `rg_search`, `list_files`, up to 8 turns). "
            "Use targeted ripgrep/file reads to verify whether vulnerable dependencies or SAST hits are "
            "reachable in production code vs. dev/test-only before returning your `SecurityTriagePayload` JSON.\n\n"
            "Initial source excerpts:\n\n"
            + ("\n\n".join(file_excerpts) or "_None._")
        )
    )
    dismissed_block = (
        "\n".join(f"- {t}" for t in dismissed_titles[:20])
        if dismissed_titles
        else "_None._"
    )

    def _build_security_prompt(hint_text: str) -> str:
        return f"""You are Bisect's Security Triage Auditor reviewing `{repo_full_name}` at commit `{commit_sha}`.
{UNTRUSTED_NOTICE}

Your job is to evaluate the newly discovered security and major-version dependency findings below:
1. Determine realistic **reachability** (`reachable`, `needs_review`, `unlikely`, `dev_only`) based on how the repo actually uses each package or code path.
2. Adjust `severity` (`P0`, `P1`, `P2`) and `risk_level` (`low`, `medium`, `high`). Only set `keep=false` for indisputable false positives (e.g. test fixtures, already-sanitized SAST hits). NEVER drop confirmed live CVEs or committed secrets — downgrade unreachable transitive CVEs to `P2` + `unlikely` or `dev_only` instead. NEVER escalate version-only outdated package findings (`category="dep_outdated"`, `source="registry"` with no CVE/`advisory_ids`) to `P0` or `P1`; cap them at `P2`.
3. Group related package upgrades into concise kebab-case `bundle_key` Fix Packs (e.g. `fastapi-stack`, `nextjs-runtime`) so engineers can upgrade related libraries together cleanly via MCP.
4. Provide concise, actionable `breaking_change_notes`, `upgrade_commands`, and `verify_commands` (default local test commands: {json.dumps(bundle.verify_commands)}).

{hint_text}

Repository standards:
{repo_standards or "_None._"}

Knowledge base overview:
{kb_context or "_None._"}

Previously dismissed findings (avoid re-escalating identical patterns unless genuinely new):
{dismissed_block}

Findings to triage (JSON):
```json
{json.dumps(serialized_items, indent=2)}
```

Return valid JSON matching the schema with one decision per input fingerprint.
"""

    prompt = _build_security_prompt(inspect_hint)
    try:
        parsed = _run_structured_llm(
            settings,
            backend=settings.backend,
            cwd=worktree_root,
            prompt=prompt,
            schema_model=SecurityTriagePayload,
            model=target_model,
            thinking_level="low",
            usage=usage,
            timeout="6m",
            fallback_prompt_factory=(lambda: _build_security_prompt(_load_security_excerpts()))
            if settings.backend == "agy"
            else None,
            feature_kind="security_audit",
            repo_full_name=repo_full_name,
            job_ref_id=f"{repo_full_name}:{commit_sha[:12]}",
            use_worktree_tools=True,
            commit_sha=commit_sha,
            max_tool_turns=8,
            used_backend_out=used_backends,
            api_cost_out=api_costs,
        )
        assert isinstance(parsed, SecurityTriagePayload)
    except Exception as exc:
        logger.warning("Security LLM triage failed for %s: %s", repo_full_name, exc)
        summary = (
            f"Deterministic security scan completed at `{commit_sha[:7]}` "
            f"({len(bundle.candidates)} active items). LLM triage unavailable: {str(exc)[:160]}"
        )
        cost = _resolve_billed_cost(settings.backend, target_model, usage, used_backends, api_costs)
        return bundle.candidates, summary, usage, cost, target_model

    decision_by_fp = {d.fingerprint: d for d in parsed.decisions[:60]}
    enriched: list[AuditCandidate] = []
    for cand in bundle.candidates:
        dec = decision_by_fp.get(cand.fingerprint)
        if dec is None:
            enriched.append(cand)
            continue
        # Never allow LLM triage to silently drop committed secrets, critical CVEs, or restricted AppSec findings.
        if (
            not dec.keep
            and cand.category not in ("secret", "dep_vuln")
            and cand.category not in APPSEC_CATEGORY_SET
            and cand.sensitivity != "restricted"
        ):
            continue
        if is_version_only_outdated_candidate(cand):
            # Version-only major lag without a CVE/advisory is strictly capped at P2.
            cand.severity = "P2"
            cand.risk_level = "medium" if dec.risk_level == "high" else dec.risk_level
        else:
            cand.severity = dec.severity
            cand.risk_level = dec.risk_level
        cand.reachability = dec.reachability
        if dec.bundle_key.strip():
            cand.bundle_key = dec.bundle_key.strip()[:120]
        if dec.summary_note.strip():
            cand.summary = f"{dec.summary_note.strip()}\n\n{cand.summary}".strip()[:2000]
        clean_call_sites = [s.strip() for s in dec.call_sites[:8] if s.strip()]
        if clean_call_sites:
            cand.evidence["call_sites"] = clean_call_sites
        if dec.breaking_change_notes.strip():
            cand.remediation["breaking_change_notes"] = dec.breaking_change_notes.strip()[:1500]
        clean_upgrade = [s.strip() for s in dec.upgrade_commands[:5] if s.strip()]
        if clean_upgrade:
            cand.remediation["upgrade_commands"] = clean_upgrade
        clean_verify = [s.strip() for s in dec.verify_commands[:5] if s.strip()]
        if clean_verify:
            cand.remediation["verify_commands"] = clean_verify
        cand.evidence["llm_triaged"] = True
        enriched.append(cand)

    cost = _resolve_billed_cost(settings.backend, target_model, usage, used_backends, api_costs)
    return enriched, parsed.executive_summary.strip(), usage, cost, target_model


def _format_hotspot_summary(hotspots: list[TestFileMetrics]) -> list[dict[str, Any]]:
    return [
        {
            "path": h.path,
            "language": h.language,
            "test_cases": h.test_cases,
            "loc": h.loc,
            "mock_calls": h.mock_calls,
            "mock_assertions": h.mock_assertions,
            "real_assertions": h.real_assertions,
            "zero_assertion_tests": h.zero_assertion_tests,
            "private_symbol_refs": h.private_symbol_refs[:8],
            "skipped_tests": h.skipped_tests,
            "sleep_calls": h.sleep_calls,
            "dead_only_prod_files": h.dead_only_prod_files[:6],
            "duplicate_blocks": h.duplicate_blocks,
            "last_modified_days": h.last_modified_days,
            "commits_90d": h.commits_90d,
            "has_burst_commit": h.has_burst_commit,
            "safety_commit_signals": h.safety_commit_signals,
            "hotspot_score": h.hotspot_score,
            "reasons": h.reasons,
        }
        for h in hotspots
    ]


def audit_ci_and_tests(
    settings: Settings,
    *,
    repo_full_name: str,
    commit_sha: str,
    worktree_root: Path,
    bundle: CiTestScanBundle,
    dismissed_titles: list[str],
    kb_reader: LocalKbReader | None = None,
) -> tuple[list[AuditCandidate], str, TokenUsage, float, str]:
    """Run semantic LLM CI/Test bloat audit + skeptical Revert-Dossier Safety Shield verifier."""
    usage = TokenUsage()
    draft_backends: list[str] = []
    draft_api_costs: list[float] = []
    investigator_model = settings.review_model
    verifier_model = (
        settings.review_model
        if settings.backend == "agy"
        else settings.resolve_fast_model()
    )

    if not bundle.hotspots and not bundle.candidates:
        summary = (
            f"CI/CD & Test scan at `{commit_sha[:7]}` analyzed {bundle.metrics.get('test_files', 0)} test files "
            f"({bundle.metrics.get('test_cases', 0)} tests, ratio {bundle.metrics.get('test_to_code_ratio', 0)}x) "
            "and found no major bloat or CI bottlenecks."
        )
        return [], summary, usage, 0.0, investigator_model

    if not bundle.hotspots:
        summary = (
            f"CI/CD & Test scan at `{commit_sha[:7]}` found {len(bundle.candidates)} deterministic CI/test "
            f"optimization(s) across {bundle.metrics.get('test_files', 0)} test files "
            f"({bundle.metrics.get('test_cases', 0)} tests)."
        )
        return bundle.candidates, summary, usage, 0.0, investigator_model

    kb_context, revert_paths = _load_kb_context(kb_reader, include_reverts=True)
    repo_standards = _load_repo_standards(worktree_root)
    top_hotspots = bundle.hotspots[:18]

    hotspot_excerpts: list[str] = []
    if settings.backend != "agy":
        for h in top_hotspots[:8]:
            ex = _read_excerpt(worktree_root, h.path, max_lines=100)
            if ex:
                hotspot_excerpts.append(f"### {h.path}\n```\n{ex}\n```")

    def _load_hotspot_excerpts() -> str:
        excerpts: list[str] = []
        for h in top_hotspots[:8]:
            ex = _read_excerpt(worktree_root, h.path, max_lines=100)
            if ex:
                excerpts.append(f"### {h.path}\n```\n{ex}\n```")
        return "Hotspot test excerpts:\n\n" + ("\n\n".join(excerpts) or "_None._")

    inspect_hint = (
        "You are inside the repository worktree. Inspect the top hotspot test files and their target "
        "production modules with targeted reads/ripgrep (up to ~10-14 lookups) BEFORE recommending removal "
        "or rewriting. Confirm via ripgrep that claimed 'dead' production code is not dynamically referenced "
        "(e.g. URLconf, FastAPI routes, Celery tasks, CLI commands, importlib)."
        if settings.backend == "agy"
        else (
            "You have bounded read-only repository tools (`read_file`, `rg_search`, `list_files`, up to 8 turns). "
            "Inspect hotspot test files and confirm via `rg_search` that claimed 'dead' production code is not "
            "dynamically referenced (routes, tasks, CLI, importlib) before recommending removal.\n\n"
            "Initial hotspot test excerpts:\n\n"
            + ("\n\n".join(hotspot_excerpts) or "_None._")
        )
    )
    dismissed_block = (
        "\n".join(f"- {t}" for t in dismissed_titles[:20])
        if dismissed_titles
        else "_None._"
    )

    def _build_draft_prompt(hint_text: str) -> str:
        return f"""You are Bisect's CI/CD & Test Hygiene Auditor reviewing `{repo_full_name}` at commit `{commit_sha}`.
{UNTRUSTED_NOTICE}

In the LLM era, test suites accumulate thousands of redundant, mock-heavy, or legacy-feature tests that slow down CI/CD and trick future coding agents into preserving obsolete contracts.
Your mission: produce HIGH-PRECISION, evidence-backed recommendations to keep CI/CD fast, accurate, and reliable WITHOUT sacrificing real bug-catching regression coverage.

STRICT SAFETY RULES:
- NEVER recommend deleting tests that guard past production incidents / reverts (check the Revert Dossiers below AND `safety_commit_signals`), security/auth/billing invariants, or core API contracts.
- Only flag legacy/dead-feature tests when you have verified the underlying feature/module is genuinely dead, deprecated, or superseded by current architecture in `roe-kb` / `AGENTS.md` / `CLAUDE.md`.
- Prefer `consolidate` (e.g. `@pytest.mark.parametrize` / `it.each`) or `rewrite` (replace mock-theater with behavioral tests) when behavior still matters; use `remove` only for genuinely dead, duplicate, or zero-value tests.
- Every recommendation must cite exact repo-relative `target_path`, realistic `est_tests_removed`, `est_time_saved_seconds`, `risk_level` (`low` / `medium` / `high`), and a concrete `patch_sketch`.

Repository test & CI summary:
```json
{json.dumps({k: v for k, v in bundle.metrics.items() if k != "workflows"}, indent=2)}
```

Workflow timings (if available):
```json
{json.dumps((bundle.metrics.get("workflows") or [])[:8], indent=2)}
```

Top ranked test hotspots (from static AST + import graph + git forensics):
```json
{json.dumps(_format_hotspot_summary(top_hotspots), indent=2)}
```

{hint_text}

Repository standards:
{repo_standards or "_None._"}

Knowledge base & Revert Dossiers (SAFETY SHIELD — do not delete tests guarding these incidents):
{kb_context or "_None._"}

Previously dismissed recommendations (DO NOT repeat these):
{dismissed_block}

Default local verification commands: {json.dumps(bundle.verify_commands)}

Produce at most 15 high-signal recommendations matching the JSON schema.
"""

    draft_prompt = _build_draft_prompt(inspect_hint)
    try:
        draft = _run_structured_llm(
            settings,
            backend=settings.backend,
            cwd=worktree_root,
            prompt=draft_prompt,
            schema_model=TestAuditDraftPayload,
            model=investigator_model,
            thinking_level="medium",
            usage=usage,
            timeout="8m",
            fallback_prompt_factory=(lambda: _build_draft_prompt(_load_hotspot_excerpts()))
            if settings.backend == "agy"
            else None,
            feature_kind="test_audit",
            repo_full_name=repo_full_name,
            job_ref_id=f"{repo_full_name}:{commit_sha[:12]}",
            use_worktree_tools=True,
            commit_sha=commit_sha,
            max_tool_turns=8,
            used_backend_out=draft_backends,
            api_cost_out=draft_api_costs,
        )
        assert isinstance(draft, TestAuditDraftPayload)
    except Exception as exc:
        logger.warning("CI/Test LLM audit failed for %s: %s", repo_full_name, exc)
        bundle.metrics.setdefault("incomplete_sources", [])
        if "llm_audit" not in bundle.metrics["incomplete_sources"]:
            bundle.metrics["incomplete_sources"].append("llm_audit")
        summary = (
            f"Deterministic CI/Test scan completed at `{commit_sha[:7]}` "
            f"({bundle.metrics.get('test_cases', 0)} tests, ratio {bundle.metrics.get('test_to_code_ratio', 0)}x). "
            f"LLM analysis unavailable: {str(exc)[:160]}"
        )
        cost = _resolve_billed_cost(
            settings.backend, investigator_model, usage, draft_backends, draft_api_costs
        )
        return bundle.candidates, summary, usage, cost, investigator_model

    kept_recs = list(draft.recommendations[:25])
    verifier_usage = TokenUsage()
    verifier_backends: list[str] = []
    verifier_api_costs: list[float] = []
    if kept_recs:
        # Second-pass Skeptical Verifier (Revert-Dossier Safety Shield)
        verify_prompt = f"""You are Bisect's SKEPTICAL VERIFIER for CI/CD & Test Hygiene recommendations on `{repo_full_name}`.
{UNTRUSTED_NOTICE}

Review each candidate recommendation below and DROP (`keep=false`) any item that:
1. Suggests deleting or weakening a test tied to a past revert/hotfix/CVE/security/auth/billing invariant (`safety_commit_signals` or Revert Dossiers: {json.dumps(revert_paths)}).
2. Claims a production module is "dead" without accounting for dynamic framework loading (routes, Celery tasks, CLI, migrations, entrypoints).
3. Is vague, stylistic, or lacks concrete test-count / CI-speed / maintenance impact.

If a `remove` suggestion is too aggressive because some behavior is still live, keep it but downgrade `adjusted_action="consolidate"` or `"rewrite"` and set `adjusted_risk="medium"`.

Hotspots with safety signals:
```json
{json.dumps([{"path": h.path, "safety_commit_signals": h.safety_commit_signals} for h in top_hotspots if h.safety_commit_signals], indent=2)}
```

Candidate recommendations (0-indexed):
```json
{json.dumps([{"index": i, **r.model_dump()} for i, r in enumerate(kept_recs)], indent=2)}
```

Return JSON matching the verifier schema.
"""
        try:
            verdict = _run_structured_llm(
                settings,
                backend=settings.backend,
                cwd=worktree_root,
                prompt=verify_prompt,
                schema_model=TestAuditVerifierPayload,
                model=verifier_model,
                thinking_level="low",
                usage=verifier_usage,
                timeout="4m",
                disable_tools_hint=True,
                feature_kind="test_audit",
                repo_full_name=repo_full_name,
                job_ref_id=f"{repo_full_name}:{commit_sha[:12]}:verifier",
                use_worktree_tools=False,
                used_backend_out=verifier_backends,
                api_cost_out=verifier_api_costs,
            )
            assert isinstance(verdict, TestAuditVerifierPayload)
            by_idx = {d.index: d for d in verdict.decisions}
            verified: list[Any] = []
            for idx, rec in enumerate(kept_recs):
                dec = by_idx.get(idx)
                if dec is not None and not dec.keep:
                    continue
                if dec is not None:
                    if dec.adjusted_risk != "unchanged":
                        rec.risk_level = dec.adjusted_risk
                    if dec.adjusted_action != "unchanged":
                        rec.action_type = dec.adjusted_action
                    if dec.reason and not rec.revert_safety_note:
                        rec.revert_safety_note = dec.reason
                verified.append(rec)
            kept_recs = verified
        except Exception as exc:
            logger.warning("CI/Test verifier pass failed for %s: %s", repo_full_name, exc)

    hotspot_by_path = {h.path: h for h in bundle.hotspots}
    llm_candidates: list[AuditCandidate] = []
    for rec in kept_recs:
        target = rec.target_path.strip()
        if not target:
            continue
        hm = hotspot_by_path.get(target)
        clean_title = rec.title.strip()[:240]
        if not clean_title:
            continue
        start_line = rec.start_line if rec.start_line >= 1 else None
        end_line = (
            (rec.end_line if rec.end_line >= start_line else start_line)
            if start_line is not None
            else None
        )
        est_removed = max(0, int(rec.est_tests_removed))
        raw_saved = float(rec.est_time_saved_seconds)
        est_saved = max(0.0, raw_saved) if math.isfinite(raw_saved) else 0.0
        dead_syms = [s.strip() for s in rec.dead_prod_symbols[:10] if s.strip()]
        kb_refs = [s.strip() for s in rec.kb_doc_refs[:5] if s.strip()]
        verify_cmds = [s.strip() for s in rec.verify_commands[:4] if s.strip()]
        fp = make_audit_fingerprint("ci_test_llm", rec.category, target, rec.action_type, clean_title[:60])
        evidence: dict[str, Any] = {
            "revert_safety_checked": True,
            "revert_safety_note": rec.revert_safety_note.strip()
            or "Verified not tied to known revert dossier or security boundary.",
            "kb_doc_refs": kb_refs,
            "dead_prod_symbols": dead_syms,
        }
        if hm is not None:
            evidence.update(
                {
                    "test_cases": hm.test_cases,
                    "loc": hm.loc,
                    "mock_calls": hm.mock_calls,
                    "mock_assertions": hm.mock_assertions,
                    "real_assertions": hm.real_assertions,
                    "dead_only_prod_files": hm.dead_only_prod_files,
                    "last_modified_days": hm.last_modified_days,
                    "hotspot_score": hm.hotspot_score,
                }
            )
        llm_candidates.append(
            AuditCandidate(
                audit_kind="ci_tests",
                fingerprint=fp,
                category=rec.category,
                action_type=rec.action_type,
                severity=rec.severity,
                risk_level=rec.risk_level,
                source="llm_audit",
                title=clean_title,
                summary=rec.summary.strip()[:2000],
                path=target,
                start_line=start_line,
                end_line=end_line,
                bundle_key=f"test-cleanup-{rec.action_type}",
                evidence=evidence,
                remediation={
                    "est_tests_removed": est_removed,
                    "est_time_saved_seconds": est_saved,
                    "dead_prod_symbols": dead_syms,
                    "patch_sketch": rec.patch_sketch.strip()[:2000],
                    "verify_commands": verify_cmds or bundle.verify_commands,
                },
            )
        )

    # Merge deterministic CI/skipped findings with LLM semantic recommendations (dedup by fingerprint)
    merged_by_fp: dict[str, AuditCandidate] = {c.fingerprint: c for c in bundle.candidates}
    for c in llm_candidates:
        merged_by_fp[c.fingerprint] = c

    total_cost = round(
        _resolve_billed_cost(
            settings.backend, investigator_model, usage, draft_backends, draft_api_costs
        )
        + _resolve_billed_cost(
            settings.backend,
            verifier_model,
            verifier_usage,
            verifier_backends,
            verifier_api_costs,
        ),
        6,
    )
    usage.merge(verifier_usage)
    return list(merged_by_fp.values()), draft.executive_summary.strip(), usage, total_cost, investigator_model
