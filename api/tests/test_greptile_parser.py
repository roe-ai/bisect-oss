from roe_bisect.backfill.greptile import (
    classify_reply_disposition,
    derive_finding_status,
    extract_trigger_hint,
    parse_greptile_inline_comment,
    parse_greptile_summary,
)


def test_parse_greptile_summary_and_hint() -> None:
    body = """<!-- greptile_summary -->
<h2>Confidence Score: 5/5</h2>
**[High impact]** Safe to merge.
```mermaid
sequenceDiagram
    A->>B: ping
```
"""
    parsed = parse_greptile_summary(body)
    assert parsed.confidence_score == 5
    assert parsed.impact_level == "high"
    assert parsed.mermaid_diagram == "sequenceDiagram\n    A->>B: ping"
    assert extract_trigger_hint("@greptileai review\nStacked on #4900") == "Stacked on #4900"
    assert extract_trigger_hint("@greptile") is None


def test_parse_inline_comment_and_replies() -> None:
    comment = (
        '<a href=""><img alt="P1" src="https://greptile-static-assets.s3.amazonaws.com/badges/p1.svg?v=9"></a> '
        "**Short credentials remain visible**\n\n"
        "`used_secrets()` drops keys shorter than four chars.\n\n"
        "How this was verified: CustomAuthBase accepts keys with length 1.\n"
        "Knowledge Base Used: Agent workflow runtime\n"
        '<a href="https://app.greptile.com/ide/claude-code?prompt=foo">Fix</a>'
    )
    f = parse_greptile_inline_comment(comment)
    assert f.severity == "P1"
    assert f.title == "Short credentials remain visible"
    assert f.is_security is True
    assert f.verification_note == "CustomAuthBase accepts keys with length 1."
    assert f.kb_doc_path == "Agent workflow runtime"
    assert "claude-code" not in f.body

    assert classify_reply_disposition("Fixed in 9593d413a: added test coverage.") == "fixed"
    assert classify_reply_disposition("Keeping this synchronous: short lock only.") == "pushback"
    assert derive_finding_status(
        reply_dispositions=["pushback"],
        thread_resolved=True,
        is_outdated=False,
        upvotes=0,
        downvotes=0,
        pr_merged=True,
    ) == ("dismissed", "author_pushback_reply")
