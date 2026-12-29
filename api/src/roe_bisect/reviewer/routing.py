"""Deterministic per-PR reasoning-effort router (`auto` -> low | medium | high | xhigh)."""
from __future__ import annotations

import fnmatch
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from roe_bisect.config import ThinkingLevel, ThinkingMode
from roe_bisect.rules_service import _path_matches_rule_glob

REQUIRED_REVIEW_LENSES: frozenset[str] = frozenset({"A", "B", "C", "D"})

TEST_OR_DOC_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|docs?)/"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|_test\.(?:py|go)$"
    r"|\.(?:test|spec)\.(?:[jt]sx?|[cm][jt]s)$"
    r"|\.(?:md|mdx|txt|rst|lock)$",
    re.IGNORECASE,
)

HIGH_RISK_PATH_RE = re.compile(
    r"(?:^|[/_.-])("
    r"auth|oauth|rbac|acl|perm(?:ission)?s?|redact\w*|security|secret\w*|crypto|jwt|"
    r"billing|payment\w*|stripe|credit\w*|invoice\w*|subscription\w*|"
    r"migration\w*|alembic|"
    r"redis|queue\w*|celery|rabbit\w*|kafka|temporal|worker\w*|scheduler|webhook\w*|outbox|"
    r"lifecycle|state_?machine|websocket\w*|"
    r"index(?:er|ing)|search_index|vector_index|qdrant|vector"
    r")(?:[/_.-]|$)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class EffortDecision:
    level: ThinkingLevel
    reason: str


def is_non_test_code_path(path: str) -> bool:
    return not bool(TEST_OR_DOC_PATH_RE.search(path))


def has_high_risk_paths(changed_files: list[str]) -> bool:
    return any(is_non_test_code_path(f) and HIGH_RISK_PATH_RE.search(f) for f in changed_files)


def evaluate_local_prereview(
    receipt: dict[str, Any] | None,
    changed_files: list[str],
    *,
    expected_head_sha: str,
) -> tuple[bool, list[str], list[str]]:
    """Return `(qualifies_for_stepdown, reasons, uncovered_non_test_files)` for a local receipt."""
    if not receipt:
        return False, ["no_local_prereview"], []
    reasons: list[str] = []
    rec_sha = str(receipt.get("head_sha") or "").strip().lower()
    want_sha = expected_head_sha.strip().lower()
    if not rec_sha or not want_sha or rec_sha != want_sha:
        reasons.append("head_sha_mismatch")
    lenses = {str(x).strip().upper() for x in (receipt.get("lenses_completed") or [])}
    missing_lenses = sorted(REQUIRED_REVIEW_LENSES - lenses)
    if missing_lenses:
        reasons.append(f"missing_lenses:{','.join(missing_lenses)}")
    if not receipt.get("verifier_completed"):
        reasons.append("verifier_not_completed")
    if receipt.get("local_confidence_score") != 5:
        reasons.append(f"local_confidence_below_5:{receipt.get('local_confidence_score')}")
    if receipt.get("remaining_findings"):
        reasons.append(f"remaining_findings:{len(receipt['remaining_findings'])}")
    non_test = [f for f in changed_files if is_non_test_code_path(f)]
    reviewed = {
        str(f).strip().lstrip("./")
        for f in (receipt.get("files_reviewed") or [])
        if str(f).strip()
    }
    uncovered = [f for f in non_test if f.lstrip("./") not in reviewed]
    if non_test and uncovered:
        reasons.append(f"uncovered_files:{len(uncovered)}")
    return len(reasons) == 0, reasons, uncovered


def _apply_local_prereview_stepdown(
    base: EffortDecision, *, has_risk_hits: bool
) -> EffortDecision:
    if base.level == "xhigh":
        return EffortDecision(
            level="high",
            reason=f"auto:local_prereview_stepdown(xhigh->high,{base.reason})",
        )
    if base.level == "high":
        return EffortDecision(
            level="medium",
            reason=f"auto:local_prereview_stepdown(high->medium,{base.reason})",
        )
    if base.level == "medium":
        if has_risk_hits:
            return EffortDecision(
                level="medium",
                reason=f"auto:local_prereview_risk_floor({base.reason})",
            )
        return EffortDecision(
            level="low",
            reason=f"auto:local_prereview_stepdown(medium->low,{base.reason})",
        )
    return EffortDecision(level="low", reason=f"auto:local_prereview_kept_low({base.reason})")


def evaluate_routing_rules(
    routing_rules: Sequence[dict[str, Any]] | None,
    *,
    changed_files: Sequence[str],
    base_ref: str = "",
    head_ref: str = "",
    labels: Sequence[str] = (),
    author_login: str = "",
) -> EffortDecision | None:
    """Evaluate ordered per-repo effort routing rules (first match wins)."""
    if not routing_rules:
        return None
    for idx, rule in enumerate(routing_rules):
        if not isinstance(rule, dict):
            continue
        field = str(rule.get("field") or "").strip().lower()
        op = str(rule.get("operator") or "matches").strip().lower()
        val = str(rule.get("value") or "").strip()
        eff = str(rule.get("effort") or "").strip().lower()
        if not val or eff not in ("low", "medium", "high", "xhigh"):
            continue

        matched = False
        if field == "path":
            if op == "equals":
                matched = any(f.lstrip("./") == val.lstrip("./") for f in changed_files)
            elif op == "contains":
                matched = any(val.lower() in f.lower() for f in changed_files)
            else:
                matched = any(_path_matches_rule_glob(f, val) for f in changed_files)
        elif field == "branch":
            candidates = [b for b in (head_ref, base_ref) if b]
            if op == "equals":
                matched = any(b.lower() == val.lower() for b in candidates)
            elif op == "contains":
                matched = any(val.lower() in b.lower() for b in candidates)
            else:
                matched = any(fnmatch.fnmatch(b.lower(), val.lower()) for b in candidates)
        elif field == "label":
            if op == "equals":
                matched = any(lbl.lower() == val.lower() for lbl in labels)
            elif op == "contains":
                matched = any(val.lower() in lbl.lower() for lbl in labels)
            else:
                matched = any(fnmatch.fnmatch(lbl.lower(), val.lower()) for lbl in labels)
        elif field == "author":
            norm_author = author_login.strip().lower().lstrip("@")
            norm_val = val.lower().lstrip("@")
            if op == "equals":
                matched = bool(norm_author and norm_author == norm_val)
            elif op == "contains":
                matched = bool(norm_author and norm_val in norm_author)
            else:
                matched = bool(norm_author and fnmatch.fnmatch(norm_author, norm_val))

        if matched:
            return EffortDecision(
                level=eff,  # type: ignore[arg-type]
                reason=f"routing_rule[{idx}]:{field} {op} {val}",
            )
    return None


def should_run_swarm(
    swarm_mode: str,
    *,
    changed_files: Sequence[str],
    churn: int,
    is_nontrivial: bool,
    local_prereview_ok: bool,
    fallback_enabled: bool = False,
) -> bool:
    """Decide whether to launch the parallel generalist + specialist investigator swarm."""
    mode = (swarm_mode or "off").strip().lower()
    if not is_nontrivial:
        return False
    risk_hits = has_high_risk_paths(list(changed_files))
    if mode == "always":
        return True
    if mode == "auto":
        non_test = [f for f in changed_files if is_non_test_code_path(f)]
        if local_prereview_ok and not risk_hits:
            return False
        return bool(risk_hits or len(non_test) >= 6 or churn >= 350)
    return bool(fallback_enabled and (not local_prereview_ok or risk_hits))


def choose_thinking_level(
    *,
    mode: ThinkingMode,
    changed_files: list[str],
    adds: int,
    dels: int,
    is_incremental: bool = False,
    stacked_pr_count: int = 0,
    has_open_threads: bool = False,
    has_local_prereview: bool = False,
    routing_rules: Sequence[dict[str, Any]] | None = None,
    base_ref: str = "",
    head_ref: str = "",
    pr_labels: Sequence[str] = (),
    pr_author_login: str = "",
) -> EffortDecision:
    """Resolve `mode` (`auto` or explicit effort) and repo routing rules to a Gemini 4 reasoning level."""
    churn = max(0, adds) + max(0, dels)
    non_test = [f for f in changed_files if is_non_test_code_path(f)]
    risk_hits = [f for f in non_test if HIGH_RISK_PATH_RE.search(f)]

    routed = evaluate_routing_rules(
        routing_rules,
        changed_files=changed_files,
        base_ref=base_ref,
        head_ref=head_ref,
        labels=pr_labels,
        author_login=pr_author_login,
    )
    if routed is not None:
        if has_local_prereview:
            return _apply_local_prereview_stepdown(routed, has_risk_hits=bool(risk_hits))
        return routed

    if mode != "auto":
        return EffortDecision(level=mode, reason=f"pinned:{mode}")

    if not non_test:
        decision = (
            EffortDecision(level="medium", reason="auto:incremental_open_threads")
            if is_incremental and has_open_threads
            else EffortDecision(level="low", reason="auto:tests_or_docs_only")
        )
    elif churn <= 40 and len(non_test) <= 3 and not risk_hits and stacked_pr_count == 0:
        decision = (
            EffortDecision(level="medium", reason="auto:incremental_open_threads")
            if is_incremental and has_open_threads
            else EffortDecision(level="low", reason=f"auto:trivial_diff({churn}L)")
        )
    else:
        high_reasons: list[str] = []
        if churn >= 500:
            high_reasons.append(f"churn={churn}L")
        if len(non_test) >= 8:
            high_reasons.append(f"files={len(non_test)}")
        if risk_hits and churn >= 30:
            high_reasons.append(f"risk_paths={len(risk_hits)}")
        if stacked_pr_count >= 1 and churn >= 300:
            high_reasons.append(f"stacked={stacked_pr_count}")

        if high_reasons:
            if is_incremental and churn < 300 and len(non_test) <= 5:
                decision = EffortDecision(
                    level="medium",
                    reason=f"auto:incremental_stepdown({churn}L,{','.join(high_reasons)})",
                )
            else:
                decision = EffortDecision(level="high", reason=f"auto:{','.join(high_reasons)}")
        else:
            decision = EffortDecision(
                level="medium",
                reason=f"auto:standard_diff({churn}L,files={len(non_test)})",
            )

    if has_local_prereview:
        return _apply_local_prereview_stepdown(decision, has_risk_hits=bool(risk_hits))
    return decision
