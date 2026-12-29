"""SARIF 2.1.0 serializer for Bisect Security findings (OWASP ASVS 5.0 + CWE mapped)."""
from __future__ import annotations

from typing import Any

from roe_bisect.models import RepoAuditFinding

SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)


def _sarif_level(severity: str) -> str:
    sev = (severity or "").upper()
    if sev == "P0":
        return "error"
    if sev == "P1":
        return "warning"
    return "note"


def _sarif_security_score(severity: str) -> str:
    sev = (severity or "").upper()
    if sev == "P0":
        return "9.5"
    if sev == "P1":
        return "7.5"
    return "4.0"


def build_sarif_report(
    findings_with_repos: list[tuple[RepoAuditFinding, str]],
    *,
    tool_version: str = "1.0.0",
) -> dict[str, Any]:
    """Serialize active/selected Bisect security findings into a compliant SARIF 2.1.0 document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding, repo_full_name in findings_with_repos:
        ev = finding.evidence_json or {}
        rule_id = (
            str(ev.get("semgrep_rule") or "").strip()
            or (f"bisect.{finding.category}.{finding.asvs_id}" if finding.asvs_id else f"bisect.{finding.category}")
        )
        tags = ["security", f"category/{finding.category}"]
        if finding.asvs_id:
            tags.append(f"ASVS-5.0/{finding.asvs_id}")
        for adv in finding.advisory_ids_json or []:
            if isinstance(adv, str) and adv.strip():
                tags.append(adv.strip())

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": finding.category,
                "shortDescription": {"text": finding.title[:200]},
                "properties": {
                    "tags": list(dict.fromkeys(tags)),
                    "security-severity": _sarif_security_score(finding.severity),
                },
            }

        loc_uri = (finding.path or "").strip().lstrip("/") or "REPOSITORY"
        region: dict[str, Any] = {}
        if finding.start_line is not None and finding.start_line >= 1:
            region["startLine"] = int(finding.start_line)
            if finding.end_line is not None and finding.end_line >= finding.start_line:
                region["endLine"] = int(finding.end_line)

        phys_loc: dict[str, Any] = {"artifactLocation": {"uri": loc_uri}}
        if region:
            phys_loc["region"] = region

        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(finding.severity),
                "message": {"text": f"[{finding.severity}] {finding.title}\n\n{finding.summary}"[:4000]},
                "locations": [{"physicalLocation": phys_loc}],
                "partialFingerprints": {"bisectFingerprint/v1": finding.fingerprint},
                "properties": {
                    "bisectFindingId": finding.id,
                    "repository": repo_full_name,
                    "severity": finding.severity,
                    "category": finding.category,
                    "source": finding.source,
                    "reachability": finding.reachability,
                    "verificationStatus": finding.verification_status,
                    "sensitivity": finding.sensitivity,
                    "asvsId": finding.asvs_id,
                    "status": finding.status,
                    "advisoryIds": list(finding.advisory_ids_json or []),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Bisect Security",
                        "version": tool_version,
                        "informationUri": "https://bisect.example.com/security",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
