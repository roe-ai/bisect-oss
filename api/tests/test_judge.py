from roe_bisect.evals.judge import sanitize_finding_for_judge, strip_vendor_markers


def test_strip_vendor_markers_removes_kb_footer_and_greptile_links() -> None:
    raw = (
        "**Bug title**\n\nConcrete defect.\n"
        '<a href="https://app.greptile.com/ide/foo">Fix in IDE</a>\n\n'
        "**Knowledge Base Used:** [Auth](https://app.greptile.com/custom-context/auth.md)\n"
        "- [Other](https://app.greptile.com/custom-context/other.md)"
    )
    assert strip_vendor_markers(raw) == "**Bug title**\n\nConcrete defect."


def test_sanitize_finding_for_judge_drops_post_review_outcomes_and_aligns_schema() -> None:
    baseline = sanitize_finding_for_judge(
        {
            "path": "backend/zendesk.py",
            "start_line": 10,
            "end_line": 14,
            "severity": "P2",
            "is_security": False,
            "title": "Lookup failures lose send status",
            "body": "Misses ValueError.\n\n**Knowledge Base Used:** [Connectors](https://app.greptile.com/x)",
            "status": "addressed",
            "status_reason": "author_fixed_reply",
            "is_resolved": True,
            "replies": [{"author": "dev", "body": "Fixed!", "disposition": "fixed"}],
            "upvotes": 2,
            "downvotes": 0,
        },
        index=0,
    )
    candidate = sanitize_finding_for_judge(
        {
            "path": "backend/zendesk.py",
            "start_line": 20,
            "end_line": 22,
            "severity": "P2",
            "is_security": False,
            "title": "Mixed-case sender email",
            "body": "Not lowercased.",
            "verification_note": "Read zendesk.py:20-22.",
            "suggested_fix": "Call .lower().",
            "kb_doc_path": "docs/backend-connections.md",
            "rule_ref": "CLAUDE.md",
            "line_anchor_valid": True,
            "in_diff_hunk": True,
        },
        index=0,
    )
    assert set(baseline.keys()) == set(candidate.keys())
    for forbidden in ("replies", "status", "status_reason", "is_resolved", "upvotes", "kb_doc_path", "rule_ref"):
        assert forbidden not in baseline
        assert forbidden not in candidate
    assert "greptile.com" not in baseline["body"]
    assert "Knowledge Base Used" not in baseline["body"]
    assert "**How this was verified:** Read zendesk.py:20-22." in candidate["body"]
    assert "**Suggested fix:** Call .lower()." in candidate["body"]
