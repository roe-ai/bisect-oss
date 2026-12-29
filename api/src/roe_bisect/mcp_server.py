"""Unified Bisect MCP server (local stdio client + remote Streamable HTTP dispatcher).

Exposes `roe-kb` knowledge bases, org/repo custom rules, the 4-step Bisect local code-review
workflow (so developers review diffs locally on their own IDE subscription), local pre-review
receipt submission (enabling a lighter verification pass on GitHub), PR retriggering, and
personal/org PR review analytics.
"""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from roe_bisect.audits import AUDIT_KIND_CI_TESTS, AUDIT_KIND_SECURITY
from roe_bisect.audits.autofix import (
    enqueue_autofix_job,
    restricted_autofix_job_ids,
    serialize_autofix_job,
)
from roe_bisect.audits.service import (
    claim_audit_findings,
    list_audit_findings,
    resolve_audit_findings,
    resolve_repo_row,
)
from roe_bisect.clusters_service import load_cluster_sibling_kb_context
from roe_bisect.config import Settings, check_trigger_authorized
from roe_bisect.github_app import create_github_client
from roe_bisect.kb.mcp_server import UNTRUSTED_NOTICE, VALID_SECTIONS, RoeKbService
from roe_bisect.kb.taxonomy import (
    build_taxonomy_view,
    normalize_kb_rel_path,
    resolve_doc_path,
)
from roe_bisect.models import (
    AuditAutofixJob,
    BotFinding,
    BotReviewRun,
    CiFailureAnalysis,
    KbDoc,
    KbSnapshot,
    LocalPrereview,
    Organization,
    Repo,
    RepoAuditFinding,
    Rule,
)
from roe_bisect.r2_storage import dispatch_cloudflare_job
from roe_bisect.repo_settings import (
    is_repo_strict_5_gated,
    normalize_trigger_mode,
    record_audit_log,
)
from roe_bisect.reviewer.agent import (
    INVESTIGATOR_SYSTEM_PROMPT,
    SPECIALIST_SECURITY_RELIABILITY_PROMPT,
    VERIFIER_SYSTEM_PROMPT,
)
from roe_bisect.reviewer.auto_merge import detect_prompt_injection
from roe_bisect.reviewer.context import LocalKbReader, _matches_any_glob, collect_repo_rule_files
from roe_bisect.reviewer.formatter import (
    render_finding_agent_prompt,
    render_pr_fix_all_agent_prompt,
)
from roe_bisect.reviewer.prechecks import run_prechecks
from roe_bisect.reviewer.routing import (
    choose_thinking_level,
    evaluate_local_prereview,
    has_high_risk_paths,
    is_non_test_code_path,
)
from roe_bisect.rules_service import (
    load_matching_rules,
    load_rule_usage_counts,
    normalize_file_globs,
    rule_matches_files,
    serialize_rule,
)
from roe_bisect.server.analytics import (
    AnalyticsFilters,
    get_analytics_overview,
    github_commit_url,
    github_pr_url,
    list_analytics_findings,
    list_user_analytics,
    resolve_range,
)
from roe_bisect.server.auth import (
    bind_user_to_org,
    effective_admin_teams_for_org,
    is_multi_org_strict,
    is_org_admin,
    org_id_filter_clause,
    resolve_effective_org_user,
)
from roe_bisect.server.webhooks import enqueue_review_job

DEFAULT_SERVER_URL = "http://localhost:8000"
DEFAULT_CREDENTIALS_PATH = Path.home() / ".config" / "bisect" / "credentials.json"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")
GITHUB_REMOTE_RE = re.compile(
    r"(?:git@github\.com:|ssh://git@github\.com/|https?://(?:[^@/]+@)?github\.com/)"
    r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
REF_SAFE_RE = re.compile(r"^[A-Za-z0-9_./~^@{}-]+$")
SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")

SCORING_RUBRIC = {
    "5": "Zero verified P0/P1/P2 findings remaining and self-verification pass completed.",
    "4": "Only P2 finding(s) remaining (or a degraded/unverified run with no findings).",
    "3": "1–2 verified P1 findings remaining (no P0).",
    "2": "3+ verified P1 findings or 1 verified P0 finding remaining.",
    "1": "2+ verified P0 findings remaining.",
}

TOOLS_MANIFEST: list[dict[str, Any]] = [
    {
        "name": "whoami",
        "description": "Show the authenticated GitHub user, org, role, and Bisect server URL.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "list_repositories",
        "description": "List org repositories tracked by Bisect, including review mode, KB tier, and auto-merge settings.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "reviews_enabled_only": {"type": "boolean"},
                "search": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
        },
    },
    {
        "name": "list_knowledge_bases",
        "description": "List repositories indexed in roe-kb (docs, revert dossiers, and learnings).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "offset": {"type": "integer", "minimum": 0},
            },
        },
    },
    {
        "name": "list_knowledge_base_documents",
        "description": "List index.md, docs/**.md, reverts/**.md, and learnings/**.md for one repository.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "required": ["namespaceId"],
            "properties": {
                "namespaceId": {"type": "string", "description": "Repo short name (e.g. roe-main) or owner/name."},
                "sections": {"type": "array", "items": {"type": "string", "enum": list(VALID_SECTIONS)}},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "offset": {"type": "integer", "minimum": 0},
            },
        },
    },
    {
        "name": "get_knowledge_base_document",
        "description": "Read a single roe-kb Markdown document by exact path (optional 1-based line slice).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "required": ["namespaceId", "path"],
            "properties": {
                "namespaceId": {"type": "string"},
                "path": {"type": "string"},
                "start_line": {"type": "integer", "minimum": 1},
                "end_line": {"type": "integer", "minimum": 1},
            },
        },
    },
    {
        "name": "search_knowledge_base",
        "description": "Search docs, reverts, and learnings inside one roe-kb repository.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "required": ["namespaceId", "query"],
            "properties": {
                "namespaceId": {"type": "string"},
                "query": {"type": "string", "minLength": 2, "maxLength": 200},
                "sections": {"type": "array", "items": {"type": "string", "enum": list(VALID_SECTIONS)}},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
        },
    },
    {
        "name": "list_custom_rules",
        "description": "List active organization-wide and repository-specific Bisect review rules (including file glob scopes and usage stats).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string", "description": "Optional repo slug or owner/name filter."},
                "changed_files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional changed file paths to filter glob-scoped rules.",
                },
                "include_disabled": {"type": "boolean"},
            },
        },
    },
    {
        "name": "create_custom_rule",
        "description": "Create a new organization-wide or repository-specific Bisect review rule (admin required when auth is enabled). Optionally restrict to specific file_globs.",
        "inputSchema": {
            "type": "object",
            "required": ["title", "body"],
            "properties": {
                "title": {"type": "string", "minLength": 1, "maxLength": 255},
                "body": {"type": "string", "minLength": 1, "maxLength": 4000},
                "scope": {"type": "string", "enum": ["repository", "organization"]},
                "repo": {"type": "string", "description": "Repository as owner/name or short name (required when scope='repository')."},
                "file_globs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional glob patterns limiting when this rule applies (e.g. ['api/alembic/**', '**/*.sql']).",
                },
                "enabled": {"type": "boolean"},
            },
        },
    },
    {
        "name": "update_custom_rule",
        "description": "Update an existing Bisect custom rule (title, body, scope, repo, file_globs, or enabled). Admin required when auth is enabled.",
        "inputSchema": {
            "type": "object",
            "required": ["rule_id"],
            "properties": {
                "rule_id": {"type": "integer", "minimum": 1},
                "title": {"type": "string", "minLength": 1, "maxLength": 255},
                "body": {"type": "string", "minLength": 1, "maxLength": 4000},
                "scope": {"type": "string", "enum": ["repository", "organization"]},
                "repo": {"type": "string"},
                "file_globs": {"type": "array", "items": {"type": "string"}},
                "enabled": {"type": "boolean"},
            },
        },
    },
    {
        "name": "delete_custom_rule",
        "description": "Delete a Bisect custom rule by ID (admin required when auth is enabled).",
        "inputSchema": {
            "type": "object",
            "required": ["rule_id"],
            "properties": {
                "rule_id": {"type": "integer", "minimum": 1},
            },
        },
    },
    {
        "name": "prepare_local_review",
        "description": (
            "Build the complete 4-step Bisect local code-review pack for a branch or PR using your "
            "own agent subscription: git diff metadata, scoped AGENTS.md/CLAUDE.md rules, zero-token "
            "deterministic pre-checks (and Semgrep when installed), org custom rules, specificity-ranked "
            "REQUIRED roe-kb docs, matched revert dossiers, open prior Bisect PR findings, and the "
            "verbatim 4-lens investigator + verifier review protocol."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {
                    "type": "string",
                    "description": "Absolute path to the local git checkout (stdio mode; auto-detects repo, SHAs, changed files, repo rules, and runs deterministic pre-checks).",
                },
                "repo": {
                    "type": "string",
                    "description": "Repository as owner/name or short name (auto-detected from origin when repo_path is given).",
                },
                "base_ref": {
                    "type": "string",
                    "description": "Git base branch/ref to diff against (defaults to origin/main -> main).",
                },
                "changed_files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Explicit repo-relative changed file list (required when no local repo_path is available).",
                },
                "lines_added": {"type": "integer", "minimum": 0},
                "lines_deleted": {"type": "integer", "minimum": 0},
                "pr_number": {"type": "integer", "minimum": 1},
                "head_sha": {"type": "string"},
                "include_uncommitted": {
                    "type": "boolean",
                    "description": "Include staged/unstaged/untracked changes in local diff inspection (default true).",
                },
                "include_semgrep": {
                    "type": "boolean",
                    "description": "Run Semgrep pre-checks locally if semgrep is installed (default true).",
                },
                "include_index": {
                    "type": "boolean",
                    "description": "Include truncated roe-kb index.md and learnings excerpts (default true).",
                },
            },
        },
    },
    {
        "name": "submit_local_prereview",
        "description": (
            "Record a completed local 4-lens Bisect pre-review receipt pinned to an exact git head_sha. "
            "When all 4 lenses (A, B, C, D) and self-verification finish clean at 5/5 covering every "
            "changed non-test file, GitHub Bisect automatically runs a lighter, lower-cost verification "
            "pass on that commit (while keeping a medium-effort floor on security/high-risk paths)."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["lenses_completed", "verifier_completed", "files_reviewed", "local_confidence_score"],
            "properties": {
                "repo_path": {
                    "type": "string",
                    "description": "Optional local git checkout to auto-fill repo, branch, base_sha, head_sha, and tree_sha.",
                },
                "repo": {"type": "string", "description": "Repository as owner/name or short name."},
                "pr_number": {"type": "integer", "minimum": 1},
                "branch": {"type": "string"},
                "base_sha": {"type": "string"},
                "head_sha": {"type": "string", "description": "Exact git commit SHA reviewed locally."},
                "tree_sha": {"type": "string"},
                "client_name": {"type": "string", "description": "Calling IDE/client name (e.g. antigravity, claude-code, cursor)."},
                "model_name": {"type": "string", "description": "Optional local model used for the review."},
                "lenses_completed": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["A", "B", "C", "D"]},
                },
                "verifier_completed": {"type": "boolean"},
                "prechecks_run": {"type": "boolean"},
                "precheck_warnings_count": {"type": "integer", "minimum": 0},
                "files_reviewed": {"type": "array", "items": {"type": "string"}},
                "kb_docs_read": {"type": "array", "items": {"type": "string"}},
                "issues_found_and_fixed": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "severity": {"type": "string", "enum": ["P0", "P1", "P2"]},
                            "title": {"type": "string"},
                            "resolution": {"type": "string"},
                        },
                    },
                },
                "remaining_findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {"type": "string"},
                            "start_line": {"type": "integer", "minimum": 1},
                            "severity": {"type": "string", "enum": ["P0", "P1", "P2"]},
                            "title": {"type": "string"},
                            "reason": {"type": "string"},
                        },
                    },
                },
                "local_confidence_score": {"type": "integer", "minimum": 1, "maximum": 5},
                "notes": {"type": "string", "maxLength": 4000},
            },
        },
    },
    {
        "name": "get_local_prereviews",
        "description": "List recorded local pre-review receipts for a repository, PR, head SHA, or reviewer.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "pr_number": {"type": "integer", "minimum": 1},
                "head_sha": {"type": "string"},
                "reviewer": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
        },
    },
    {
        "name": "trigger_pr_review",
        "description": "Queue a GitHub Bisect review job for an open PR (picks up any matching local pre-review receipt for the PR head SHA).",
        "inputSchema": {
            "type": "object",
            "required": ["repo", "pr_number"],
            "properties": {
                "repo": {"type": "string", "description": "Repository as owner/name or short name."},
                "pr_number": {"type": "integer", "minimum": 1},
                "hint": {"type": "string", "maxLength": 2000},
                "effort": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "xhigh"],
                    "description": "Optional reasoning-effort override for this run.",
                },
            },
        },
    },
    {
        "name": "get_my_stats",
        "description": "Get PR review stats and recent findings for the currently authenticated GitHub user.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "days": {"type": "integer", "minimum": 1, "maximum": 365},
                "source": {"type": "string", "enum": ["all", "bisect", "greptile"]},
            },
        },
    },
    {
        "name": "get_analytics_overview",
        "description": "Get org, team, repo, or author PR review analytics overview (volume, merge times, scores, addressed rates).",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "days": {"type": "integer", "minimum": 1, "maximum": 365},
                "repo": {"type": "array", "items": {"type": "string"}},
                "author": {"type": "array", "items": {"type": "string"}},
                "team": {"type": "array", "items": {"type": "string"}},
                "source": {"type": "string", "enum": ["all", "bisect", "greptile"]},
            },
        },
    },
    {
        "name": "get_user_stats",
        "description": "Get PR stats for one GitHub login (with recent findings) or the org contributor breakdown when login is omitted.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "login": {"type": "string"},
                "days": {"type": "integer", "minimum": 1, "maximum": 365},
                "repo": {"type": "array", "items": {"type": "string"}},
                "team": {"type": "array", "items": {"type": "string"}},
                "source": {"type": "string", "enum": ["all", "bisect", "greptile"]},
            },
        },
    },
    {
        "name": "list_pr_reviews",
        "description": "List recent PR review runs across repositories or for a single pull request.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "pr_number": {"type": "integer", "minimum": 1},
                "source": {"type": "string", "enum": ["all", "bisect", "greptile"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "offset": {"type": "integer", "minimum": 0},
            },
        },
    },
    {
        "name": "get_pr_review",
        "description": "Fetch detailed findings, summary markdown, cost, and trace metadata for one review run ID.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "required": ["run_id"],
            "properties": {"run_id": {"type": "integer", "minimum": 1}},
        },
    },
    {
        "name": "get_pr_fix_plan",
        "description": (
            "Fetch all open Bisect review findings and recent CI failure diagnoses for a pull request, "
            "plus a copy-ready agent remediation prompt."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "required": ["repo", "pr_number"],
            "properties": {
                "repo": {"type": "string", "description": "Repository as owner/name or short name."},
                "pr_number": {"type": "integer", "minimum": 1},
                "include_ci_failures": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "list_findings",
        "description": "Search and filter historical Bisect/Greptile review findings by repo, author, severity, status, or keyword.",
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "days": {"type": "integer", "minimum": 1, "maximum": 365},
                "repo": {"type": "array", "items": {"type": "string"}},
                "author": {"type": "array", "items": {"type": "string"}},
                "severity": {"type": "array", "items": {"type": "string", "enum": ["P0", "P1", "P2"]}},
                "status": {"type": "array", "items": {"type": "string"}},
                "security": {"type": "boolean"},
                "search": {"type": "string"},
                "source": {"type": "string", "enum": ["all", "bisect", "greptile"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "offset": {"type": "integer", "minimum": 0},
            },
        },
    },
    {
        "name": "list_security_findings",
        "description": (
            "List open or active scheduled Security audit findings (CVEs/Dependabot alerts, major-version "
            "outdated dependencies, whole-repo Semgrep SAST, secrets, and CI security issues) for a repository or org."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Optional local git checkout to auto-detect repo."},
                "repo": {"type": "string", "description": "Repository as owner/name or short name."},
                "severity": {"type": "string", "enum": ["P0", "P1", "P2"]},
                "category": {
                    "type": "string",
                    "enum": [
                        "appsec",
                        "authz_idor",
                        "auth_sso",
                        "ssrf_proxy",
                        "query_sandbox",
                        "data_exposure",
                        "iac_misconfig",
                        "dep_vuln",
                        "dep_outdated",
                        "sast",
                        "secret",
                        "ci_security",
                    ],
                },
                "verification_status": {
                    "type": "string",
                    "enum": ["static_only", "code_verified", "reproduced_in_test"],
                },
                "reachability": {
                    "type": "string",
                    "enum": ["reachable", "needs_review", "unlikely", "dev_only"],
                },
                "status": {
                    "type": "string",
                    "enum": ["active", "open", "claimed", "in_pr", "snoozed", "resolved", "dismissed"],
                },
                "bundle_key": {"type": "string"},
                "search": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
        },
    },
    {
        "name": "claim_security_finding",
        "description": (
            "Claim one or more security findings (or an entire Fix Pack bundle_key) to prevent teammate collisions "
            "and return a full local Remediation Pack (advisories, reachability call sites, upgrade commands, "
            "local test/build commands, and relevant roe-kb docs)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "finding_ids": {
                    "type": "array",
                    "items": {"type": "integer", "minimum": 1},
                    "description": "List of security finding IDs to claim (up to 20).",
                },
                "bundle_key": {
                    "type": "string",
                    "description": "Optional Fix Pack bundle_key to claim all open items in that group.",
                },
                "repo": {"type": "string", "description": "Optional repo filter when claiming by bundle_key."},
                "repo_path": {"type": "string", "description": "Optional local git checkout to auto-detect repo."},
            },
        },
    },
    {
        "name": "resolve_security_finding",
        "description": (
            "Update security finding status after upgrading libraries, patching code, and verifying local tests "
            "(link to an open PR as `in_pr`, mark `resolved`, `snoozed`, `dismissed`, or `unclaim`)."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["finding_ids", "resolution"],
            "properties": {
                "finding_ids": {"type": "array", "items": {"type": "integer", "minimum": 1}},
                "resolution": {
                    "type": "string",
                    "enum": ["in_pr", "fixed", "resolved", "snoozed", "dismissed", "open", "unclaim"],
                },
                "pr_number": {"type": "integer", "minimum": 1},
                "head_sha": {"type": "string"},
                "reason": {"type": "string", "maxLength": 1000},
                "snooze_days": {"type": "integer", "minimum": 1, "maximum": 365},
            },
        },
    },
    {
        "name": "list_test_health_findings",
        "description": (
            "List scheduled CI/CD & Test Hygiene recommendations (legacy/dead-feature tests, dead prod code kept "
            "alive only by tests, mock theater, redundant LLM test bloat, slow/flaky CI workflows)."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Optional local git checkout to auto-detect repo."},
                "repo": {"type": "string", "description": "Repository as owner/name or short name."},
                "action_type": {
                    "type": "string",
                    "enum": ["remove", "consolidate", "rewrite", "speed_up", "optimize_ci"],
                },
                "category": {
                    "type": "string",
                    "enum": [
                        "legacy_test",
                        "dead_code_test",
                        "mock_theater",
                        "redundant_test",
                        "slow_test",
                        "skipped_test",
                        "ci_workflow",
                        "flaky_ci",
                    ],
                },
                "risk_level": {"type": "string", "enum": ["low", "medium", "high"]},
                "status": {
                    "type": "string",
                    "enum": ["active", "open", "claimed", "in_pr", "snoozed", "resolved", "dismissed"],
                },
                "search": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
        },
    },
    {
        "name": "claim_test_health_finding",
        "description": (
            "Claim one or more CI/Test hygiene recommendations and return a local Cleanup Pack with target files, "
            "dead production symbols, revert-dossier safety notes, patch sketches, and before/after benchmark commands."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "finding_ids": {
                    "type": "array",
                    "items": {"type": "integer", "minimum": 1},
                    "description": "List of test health finding IDs to claim (up to 20).",
                },
                "bundle_key": {"type": "string"},
                "repo": {"type": "string"},
                "repo_path": {"type": "string"},
            },
        },
    },
    {
        "name": "resolve_test_health_finding",
        "description": (
            "Record the outcome of CI/Test cleanup (PR number, tests removed, before/after test runtime, or "
            "dismissal/snooze rationale so Bisect remembers protected tests)."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["finding_ids", "resolution"],
            "properties": {
                "finding_ids": {"type": "array", "items": {"type": "integer", "minimum": 1}},
                "resolution": {
                    "type": "string",
                    "enum": ["in_pr", "applied", "resolved", "snoozed", "dismissed", "open", "unclaim"],
                },
                "pr_number": {"type": "integer", "minimum": 1},
                "head_sha": {"type": "string"},
                "tests_removed": {"type": "integer", "minimum": 0},
                "duration_before_s": {"type": "number", "minimum": 0},
                "duration_after_s": {"type": "number", "minimum": 0},
                "reason": {"type": "string", "maxLength": 1000},
                "snooze_days": {"type": "integer", "minimum": 1, "maximum": 365},
            },
        },
    },
    {
        "name": "trigger_audit_autofix",
        "description": (
            "Queue an automated Bisect Auto-PR job for one or more Security or CI/CD & Test Hygiene findings "
            "(or a Fix Pack / Cleanup bundle). Bisect opens a Draft PR, validates locally + waits for GitHub "
            "Actions CI and a 5/5 Bisect PR review (self-healing up to 3 rounds), and marks it Ready for Review "
            "only when both pass. Never auto-merges."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["audit_kind"],
            "properties": {
                "audit_kind": {
                    "type": "string",
                    "enum": ["security", "ci_tests"],
                    "description": "Audit domain: 'security' or 'ci_tests'.",
                },
                "finding_ids": {
                    "type": "array",
                    "items": {"type": "integer", "minimum": 1},
                    "description": "Specific finding IDs to include in the Auto-PR (up to 15).",
                },
                "bundle_key": {
                    "type": "string",
                    "description": "Optional Fix Pack or Cleanup Bundle key.",
                },
                "repo": {"type": "string", "description": "Repository as owner/name or short name."},
                "repo_path": {"type": "string", "description": "Optional local git checkout to auto-detect repo."},
            },
        },
    },
    {
        "name": "list_audit_autofix_jobs",
        "description": (
            "List Bisect Auto-PR jobs for Security or CI/CD & Test Hygiene audits, including Draft/Ready PR "
            "links, iteration progress, CI status, and Bisect review confidence score."
        ),
        "annotations": {"readOnlyHint": True},
        "inputSchema": {
            "type": "object",
            "required": ["audit_kind"],
            "properties": {
                "audit_kind": {
                    "type": "string",
                    "enum": ["security", "ci_tests"],
                    "description": "Audit domain: 'security' or 'ci_tests'.",
                },
                "repo": {"type": "string", "description": "Repository as owner/name or short name."},
                "repo_path": {"type": "string", "description": "Optional local git checkout to auto-detect repo."},
                "status": {
                    "type": "string",
                    "enum": [
                        "queued",
                        "running",
                        "awaiting_gates",
                        "ready_for_review",
                        "needs_human",
                        "handed_off",
                        "merged",
                        "closed",
                        "failed",
                    ],
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
        },
    },
]

PROMPTS_MANIFEST: list[dict[str, Any]] = [
    {
        "name": "bisect_local_review",
        "description": "Run Bisect's full 4-step code review locally on the current branch before opening or re-reviewing a PR.",
        "arguments": [
            {"name": "repo_path", "description": "Absolute path to the local git repository.", "required": False},
            {"name": "base_ref", "description": "Git base ref (defaults to origin/main).", "required": False},
            {"name": "pr_number", "description": "Open PR number if one already exists.", "required": False},
        ],
    },
    {
        "name": "bisect_fix_security",
        "description": "Pick up open Bisect Security findings (CVEs, major outdated deps, SAST), upgrade/patch locally, run real tests, and open a PR.",
        "arguments": [
            {"name": "repo_path", "description": "Absolute path to the local git repository.", "required": False},
            {"name": "repo", "description": "Repository as owner/name or short name.", "required": False},
            {"name": "finding_ids", "description": "Optional comma-separated finding IDs to target.", "required": False},
        ],
    },
    {
        "name": "bisect_clean_tests",
        "description": "Pick up safe CI/CD & Test Hygiene recommendations, benchmark test runtime before/after locally, prune/consolidate bloat, and open a PR.",
        "arguments": [
            {"name": "repo_path", "description": "Absolute path to the local git repository.", "required": False},
            {"name": "repo", "description": "Repository as owner/name or short name.", "required": False},
            {"name": "finding_ids", "description": "Optional comma-separated finding IDs to target.", "required": False},
        ],
    },
    {
        "name": "bisect_fix_pr_findings",
        "description": "Fetch open Bisect findings and CI failure diagnoses for a PR, fix them locally, verify tests, and pre-review before pushing.",
        "arguments": [
            {"name": "repo", "description": "Repository as owner/name or short name.", "required": True},
            {"name": "pr_number", "description": "Pull request number.", "required": True},
            {"name": "repo_path", "description": "Optional absolute path to local git checkout.", "required": False},
        ],
    },
]


def render_prompt(name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    args = arguments or {}
    if name == "bisect_fix_pr_findings":
        repo_arg = str(args.get("repo") or "").strip()
        pr_num = str(args.get("pr_number") or "").strip()
        repo_path_arg = str(args.get("repo_path") or "").strip()
        call_bits = []
        if repo_arg:
            call_bits.append(f'repo="{repo_arg}"')
        if pr_num:
            call_bits.append(f"pr_number={pr_num}")
        call_sig = ", ".join(call_bits)
        prereview_hint = (
            f'prepare_local_review(repo_path="{repo_path_arg}")'
            if repo_path_arg
            else "prepare_local_review(repo_path=...)"
        )
        text = (
            f"Resolve open Bisect review findings and CI failures on this pull request:\n"
            f"1. Call `get_pr_fix_plan({call_sig})` to inspect every open finding (with exact file/line anchors and verification notes) and any failed CI diagnoses.\n"
            f"2. Inspect each affected file and its callers/tests locally before editing.\n"
            f"3. Apply minimal, targeted fixes for every verified issue (and any PR-caused CI regression), then run the repository's tests, linters, and build locally until completely green.\n"
            f"4. Run Bisect's 4-step local pre-review (`{prereview_hint}` -> Lenses A-D -> commit -> `submit_local_prereview`), then push to update the PR."
        )
        return {
            "description": "Bisect local PR findings & CI remediation workflow",
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }
    if name == "bisect_fix_security":
        hints = []
        if args.get("repo_path"):
            hints.append(f'repo_path="{args["repo_path"]}"')
        if args.get("repo"):
            hints.append(f'repo="{args["repo"]}"')
        arg_str = ", ".join(hints)
        target_note = (
            f"Focus specifically on finding IDs `{args['finding_ids']}`."
            if args.get("finding_ids")
            else "Start with the highest-priority open P0/P1 findings (or a cohesive `bundle_key` Fix Pack)."
        )
        text = (
            f"Remediate Bisect Security findings locally and verify everything passes:\n"
            f"1. Call `list_security_findings({arg_str}{', ' if arg_str else ''}status=\"open\")` to inspect open CVEs, major-version outdated dependencies, and SAST findings. {target_note}\n"
            f"2. Claim the selected batch with `claim_security_finding(finding_ids=[...])` to lock the items and retrieve the Remediation Pack (call sites, breaking-change notes, upgrade commands, and verify commands).\n"
            f"3. Create a short branch (e.g. `fix/security-...`) from `main`, apply the upgrades or patches locally, inspect every flagged call site, and run the repository's real local test suite and build until completely green.\n"
            f"4. Run Bisect's 4-step local pre-review (`prepare_local_review` -> Lenses A-D -> `submit_local_prereview`), push the branch, open a PR summarizing the patched advisories/versions and test output, and call `resolve_security_finding(finding_ids=[...], resolution=\"in_pr\", pr_number=...)`."
        )
        return {
            "description": "Bisect local Security remediation workflow",
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }
    if name == "bisect_clean_tests":
        hints = []
        if args.get("repo_path"):
            hints.append(f'repo_path="{args["repo_path"]}"')
        if args.get("repo"):
            hints.append(f'repo="{args["repo"]}"')
        arg_str = ", ".join(hints)
        target_note = (
            f"Focus specifically on finding IDs `{args['finding_ids']}`."
            if args.get("finding_ids")
            else "Prioritize low-risk (`risk_level='low'`) removals, consolidations, and CI workflow wins first."
        )
        text = (
            f"Clean up CI/CD bottlenecks and LLM test bloat locally using Bisect:\n"
            f"1. Call `list_test_health_findings({arg_str}{', ' if arg_str else ''}status=\"open\")` to review recommended test removals, consolidations, mock-theater rewrites, and CI optimizations. {target_note}\n"
            f"2. Claim the chosen batch with `claim_test_health_finding(finding_ids=[...])` to retrieve target files, dead prod symbols, revert-safety notes, and patch sketches.\n"
            f"3. Create a branch (e.g. `chore/test-hygiene-...`) from `main` and measure baseline test count and wall-clock runtime first.\n"
            f"4. Double-check via `git log` / `roe-kb` that no targeted test guards a live security/billing/regression invariant (if one does, call `resolve_test_health_finding(..., resolution=\"dismissed\", reason=...)` so Bisect remembers it). Apply safe cleanups/optimizations locally and re-run the full local test suite to verify green and record the runtime speedup.\n"
            f"5. Run Bisect's 4-step local pre-review, push and open a PR with before/after test counts and runtime, and call `resolve_test_health_finding(..., resolution=\"in_pr\", pr_number=..., tests_removed=..., duration_before_s=..., duration_after_s=...)`."
        )
        return {
            "description": "Bisect local CI/CD & Test Hygiene cleanup workflow",
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }
    if name != "bisect_local_review":
        raise ValueError(f"Unknown prompt: {name}")
    call_hints = []
    if args.get("repo_path"):
        call_hints.append(f'repo_path="{args["repo_path"]}"')
    if args.get("base_ref"):
        call_hints.append(f'base_ref="{args["base_ref"]}"')
    if args.get("pr_number"):
        call_hints.append(f"pr_number={args['pr_number']}")
    arg_str = ", ".join(call_hints)
    text = (
        f"Run Bisect's 4-step local pre-review workflow on this branch:\n"
        f"1. Call `prepare_local_review({arg_str})` to load changed files, repo rules, org custom rules, "
        f"deterministic pre-check warnings, matched revert dossiers, REQUIRED roe-kb docs, and any open PR findings.\n"
        f"2. Read every REQUIRED KB doc with `get_knowledge_base_document`, inspect the full git diff and "
        f"every flagged pre-check line in surrounding context, and audit every non-test changed file through "
        f"Lenses A, B, C, and D from `review_protocol`.\n"
        f"3. Run the skeptical self-verification rubric to drop false positives, assign P0/P1/P2 severities and a "
        f"1–5 confidence score, fix verified defects locally (confirming tests pass), and commit your changes.\n"
        f"4. Once the committed `head_sha` is clean (no uncommitted edits), call `submit_local_prereview` with "
        f"the exact `head_sha`, `lenses_completed: [\"A\", \"B\", \"C\", \"D\"]`, `verifier_completed: true`, "
        f"`files_reviewed`, `kb_docs_read`, and `issues_found_and_fixed`. If a PR is open and pushed, offer to "
        f"call `trigger_pr_review` so GitHub Bisect runs its lighter verification pass."
    )
    return {
        "description": "Bisect 4-step local pre-review workflow",
        "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
    }


def build_review_protocol(
    *, required_kb_paths: list[str], is_high_risk: bool
) -> dict[str, Any]:
    """Package Bisect's 4-step review workflow and canonical prompts for local agent execution."""
    steps = [
        {
            "step": 1,
            "name": "Context, Rules & Pre-check Inspection",
            "instructions": (
                "Inspect `custom_rules`, `repo_instruction_files`, `matched_revert_dossiers`, "
                "`prior_open_findings`, and every item in `precheck_warnings` in surrounding file context. "
                + (
                    f"Call `get_knowledge_base_document` on every REQUIRED KB doc before finalizing: "
                    f"{', '.join(required_kb_paths)}."
                    if required_kb_paths
                    else "Fetch 1–2 optional KB docs from `recommended_kb_docs` if changes cross module invariants."
                )
            ),
        },
        {
            "step": 2,
            "name": "Four-Lens Investigation (A, B, C, D)",
            "instructions": (
                "Inspect the branch diff (`git diff <base_sha>`) and read callers, callees, and schemas locally. "
                "Evaluate EVERY non-test changed module sequentially through Lens A (Correctness, Boundaries & Contracts), "
                "Lens B (State Machines, Lifecycle & Concurrency), Lens C (Persistence, Rollout Compatibility & Async Durability), "
                "and Lens D (Security, Access Control & Data Exposure)."
                + (
                    " This diff touches high-risk paths; also complete `specialist_security_reliability_prompt`."
                    if is_high_risk
                    else ""
                )
            ),
        },
        {
            "step": 3,
            "name": "Skeptical Self-Verification & Local Fixes",
            "instructions": (
                "Filter every candidate finding against `verifier_prompt`: verify exact 1-based file/line anchors, "
                "drop speculative noise or unverified assumptions, assign P0/P1/P2 severity, and compute the "
                "1–5 score using `scoring_rubric`. Fix verified issues locally and re-verify the touched diff."
            ),
        },
        {
            "step": 4,
            "name": "Submit Local Pre-Review Receipt",
            "instructions": (
                "Commit all fixes so the working tree matches the SHA you push to GitHub, then call "
                "`submit_local_prereview` with `repo_path` (or exact `repo` + `head_sha`), "
                "`lenses_completed: [\"A\", \"B\", \"C\", \"D\"]`, `verifier_completed: true`, `files_reviewed` "
                "(every changed non-test code file), `kb_docs_read`, `issues_found_and_fixed`, `remaining_findings`, "
                "and `local_confidence_score`. Optionally call `trigger_pr_review` after pushing to an open PR."
            ),
        },
    ]
    protocol: dict[str, Any] = {
        "steps": steps,
        "scoring_rubric": SCORING_RUBRIC,
        "investigator_prompt": INVESTIGATOR_SYSTEM_PROMPT,
        "verifier_prompt": VERIFIER_SYSTEM_PROMPT,
        "untrusted_content_rule": UNTRUSTED_NOTICE,
    }
    if is_high_risk:
        protocol["specialist_security_reliability_prompt"] = SPECIALIST_SECURITY_RELIABILITY_PROMPT
    return protocol


def serialize_prereview(
    row: LocalPrereview,
    repo_full_name: str,
    *,
    changed_files_for_check: list[str] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": row.id,
        "repository": repo_full_name,
        "pr_number": row.pr_number,
        "branch": row.branch,
        "base_sha": row.base_sha,
        "head_sha": row.head_sha,
        "tree_sha": row.tree_sha,
        "reviewer_login": row.reviewer_login,
        "client_name": row.client_name,
        "model_name": row.model_name,
        "lenses_completed": list(row.lenses_completed or []),
        "verifier_completed": row.verifier_completed,
        "prechecks_run": row.prechecks_run,
        "precheck_warnings_count": row.precheck_warnings_count,
        "files_reviewed": list(row.files_reviewed or []),
        "kb_docs_read": list(row.kb_docs_read or []),
        "issues_found_and_fixed": list(row.issues_found_and_fixed or []),
        "remaining_findings": list(row.remaining_findings or []),
        "local_confidence_score": row.local_confidence_score,
        "notes": row.notes,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }
    check_files = (
        changed_files_for_check if changed_files_for_check is not None else payload["files_reviewed"]
    )
    qualifies, reasons, _ = evaluate_local_prereview(
        payload, check_files, expected_head_sha=row.head_sha
    )
    payload["qualifies_for_light_review"] = qualifies
    payload["stepdown_blockers"] = reasons
    return payload


def _recommend_kb_from_db(
    db: Session,
    repo: Repo,
    changed_files: list[str],
    *,
    include_index: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    snap = db.scalar(
        select(KbSnapshot).where(KbSnapshot.repo_id == repo.id, KbSnapshot.is_current.is_(True))
    )
    if snap is None:
        return [], [], []
    docs = db.scalars(
        select(KbDoc).where(KbDoc.snapshot_id == snap.id).order_by(KbDoc.section, KbDoc.path)
    ).all()
    _, enriched_docs = build_taxonomy_view(
        [{"section": d.section, "path": d.path, "title": d.title, "globs": d.globs} for d in docs],
        snap.manifest_json,
    )
    meta_by_path = {str(item["path"]): item for item in enriched_docs}
    scored: list[tuple[tuple[float, str], dict[str, Any]]] = []
    reverts: list[dict[str, Any]] = []
    overview: list[dict[str, Any]] = []
    for doc in docs:
        if doc.path == "index.md" and include_index:
            overview.append({"path": doc.path, "content": doc.content[:12_000]})
            continue
        if doc.section == "learnings" and include_index and len(overview) < 4:
            overview.append({"path": doc.path, "content": doc.content[:6_000]})
            continue
        globs = list(doc.globs or [])
        if doc.section == "docs" and changed_files and globs:
            hits = sum(1 for f in changed_files if _matches_any_glob(f, globs))
            if hits > 0:
                meta = meta_by_path.get(doc.path, {})
                file_count = meta.get("file_count")
                denom = file_count if isinstance(file_count, int) and file_count > 0 else len(globs) * 5
                specificity = hits / math.log2(max(denom, 4))
                scored.append(
                    (
                        (-specificity, doc.path),
                        {
                            "path": doc.path,
                            "title": doc.title or doc.path,
                            "summary": str(meta.get("summary") or ""),
                            "category": meta.get("category"),
                            "matched_files": hits,
                            "domain_files": file_count,
                            "is_umbrella": False,
                        },
                    )
                )
        elif doc.section == "reverts" and changed_files and globs and len(reverts) < 4:
            if any(_matches_any_glob(f, globs) for f in changed_files):
                reverts.append(
                    {"path": doc.path, "title": doc.title or doc.path, "excerpt": doc.content[:4_000]}
                )
    scored.sort(key=lambda item: item[0])
    return [entry for _, entry in scored[:6]], reverts, overview


def _resolve_scoped_repo(
    db: Session,
    settings: Settings,
    repo_key: str,
    *,
    org_id: int | None = None,
) -> Repo | None:
    """Resolve `owner/name` (preferred) or short repo `name` strictly within the active org scope."""
    cleaned = (repo_key or "").strip()
    if not cleaned:
        return None
    org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
    exact_stmt = select(Repo).where(Repo.full_name == cleaned)
    if org_clause is not None:
        exact_stmt = exact_stmt.where(org_clause)
    hit = db.scalar(exact_stmt)
    if hit is not None:
        return hit
    short_stmt = select(Repo).where(Repo.name == cleaned)
    if org_clause is not None:
        short_stmt = short_stmt.where(org_clause)
    return db.scalar(short_stmt.order_by(Repo.id.asc()).limit(1))


def _scope_mcp_repo_names(
    db: Session,
    settings: Settings,
    org_id: int | None,
    requested_repos: list[str] | None,
) -> list[str] | None:
    """Intersect optional `requested_repos` with the active org's repositories in multi-org mode."""
    if not is_multi_org_strict(db, settings):
        return requested_repos
    if org_id is None:
        return ["__bisect_empty_org_scope__"]
    org_repos = db.scalars(select(Repo).where(Repo.org_id == org_id)).all()
    if not org_repos:
        return ["__bisect_empty_org_scope__"]
    if not requested_repos:
        return [r.full_name for r in org_repos]
    wanted = {r.strip().lower() for r in requested_repos if r.strip()}
    matched = [
        r.full_name
        for r in org_repos
        if r.full_name.lower() in wanted or r.name.lower() in wanted
    ]
    return matched or ["__bisect_empty_org_scope__"]


def build_server_review_context(
    db: Session,
    settings: Settings,
    *,
    repo_key: str,
    changed_files: list[str],
    lines_added: int = 0,
    lines_deleted: int = 0,
    pr_number: int | None = None,
    head_sha: str | None = None,
    include_index: bool = True,
    org_id: int | None = None,
) -> dict[str, Any]:
    cleaned_key = repo_key.strip()
    repo_row = _resolve_scoped_repo(db, settings, cleaned_key, org_id=org_id)
    active_org = db.get(Organization, org_id) if org_id is not None else None
    default_org_login = active_org.github_login if active_org is not None else settings.github_org
    full_name = (
        repo_row.full_name
        if repo_row is not None
        else (cleaned_key if "/" in cleaned_key else f"{default_org_login}/{cleaned_key}")
    )

    rule_rows = load_matching_rules(
        db,
        repo_row.id if repo_row is not None else None,
        changed_files=changed_files if changed_files else None,
        org_id=org_id,
        settings=settings,
    )
    custom_rules = [
        {
            "id": r.id,
            "scope": r.scope,
            "kind": r.kind,
            "title": r.title,
            "body": r.body,
            "file_globs": normalize_file_globs(r.file_globs),
        }
        for r in rule_rows
    ]

    allow_fs_kb = not is_multi_org_strict(db, settings)
    kb_reader = (
        LocalKbReader(settings.kb_dir, full_name)
        if allow_fs_kb and settings.kb_dir.is_dir()
        else None
    )
    ranked_docs: list[dict[str, Any]] = []
    revert_dossiers: list[dict[str, Any]] = []
    kb_overview: list[dict[str, Any]] = []
    if kb_reader is not None and kb_reader.exists:
        ranked_docs, matched_reverts = kb_reader.recommend_for_files(
            changed_files, include_docs=True, include_reverts=True, doc_limit=6, revert_limit=4
        )
        for rel in matched_reverts:
            revert_dossiers.append({"path": rel, "excerpt": kb_reader.read_doc(rel, max_chars=4_000)})
        if include_index:
            if kb_reader._allowed_path("index.md"):
                kb_overview.append(
                    {"path": "index.md", "content": kb_reader.read_doc("index.md", max_chars=12_000)}
                )
            for rel in kb_reader.list_docs():
                if rel.startswith("learnings/") and len(kb_overview) < 4:
                    kb_overview.append(
                        {"path": rel, "content": kb_reader.read_doc(rel, max_chars=6_000)}
                    )
    elif repo_row is not None:
        ranked_docs, revert_dossiers, kb_overview = _recommend_kb_from_db(
            db, repo_row, changed_files, include_index=include_index
        )

    cluster_context = ""
    cluster_siblings: list[str] = []
    if repo_row is not None:
        cluster_context, cluster_siblings = load_cluster_sibling_kb_context(
            db, settings, repo_row.id, max_total_chars=12_000
        )

    non_test = [f for f in changed_files if is_non_test_code_path(f)]
    is_nontrivial = len(non_test) >= 2 or (lines_added + lines_deleted) >= 80
    narrow = [entry for entry in ranked_docs if not entry.get("is_umbrella")]
    mandatory_entries = (narrow[:2] if narrow else ranked_docs[:1]) if is_nontrivial else []
    mandatory_paths = {entry["path"] for entry in mandatory_entries}
    recommended_kb_docs = [
        {**entry, "priority": "REQUIRED" if entry["path"] in mandatory_paths else "optional"}
        for entry in ranked_docs
    ]
    required_kb_paths = [entry["path"] for entry in mandatory_entries]

    prior_open_findings: list[dict[str, Any]] = []
    if repo_row is not None and pr_number is not None:
        open_rows = db.scalars(
            select(BotFinding)
            .where(
                BotFinding.repo_id == repo_row.id,
                BotFinding.pr_number == pr_number,
                BotFinding.source == "bisect",
                BotFinding.status == "open",
            )
            .order_by(BotFinding.id.asc())
        ).all()
        prior_open_findings = [
            {
                "id": f.id,
                "path": f.path,
                "start_line": f.start_line,
                "end_line": f.end_line,
                "severity": f.severity,
                "title": f.title,
                "body": f.body[:1200],
                "thread_resolved": f.thread_resolved,
                "url": f.url,
            }
            for f in open_rows
        ]

    existing_prereviews: list[dict[str, Any]] = []
    if repo_row is not None and (head_sha or pr_number is not None):
        stmt = select(LocalPrereview).where(LocalPrereview.repo_id == repo_row.id)
        if head_sha:
            stmt = stmt.where(LocalPrereview.head_sha == head_sha)
        elif pr_number is not None:
            stmt = stmt.where(LocalPrereview.pr_number == pr_number)
        rows = db.scalars(stmt.order_by(LocalPrereview.id.desc()).limit(3)).all()
        existing_prereviews = [
            serialize_prereview(r, repo_row.full_name, changed_files_for_check=changed_files)
            for r in rows
        ]

    thinking_mode = (
        repo_row.thinking_level
        if repo_row is not None
        and repo_row.thinking_level in ("auto", "low", "medium", "high", "xhigh")
        else settings.default_thinking_level
    )
    effort = choose_thinking_level(
        mode=thinking_mode,  # type: ignore[arg-type]
        changed_files=changed_files,
        adds=lines_added,
        dels=lines_deleted,
        has_open_threads=bool(prior_open_findings),
    )
    risk = has_high_risk_paths(changed_files)
    return {
        "repository": full_name,
        "repo_registered": repo_row is not None,
        "kb_namespace_id": full_name if repo_row is not None else full_name.split("/")[-1],
        "changed_files_count": len(changed_files),
        "non_test_files": non_test,
        "is_high_risk": risk,
        "recommended_effort": {"level": effort.level, "reason": effort.reason},
        "custom_rules": custom_rules,
        "recommended_kb_docs": recommended_kb_docs,
        "required_kb_paths": required_kb_paths,
        "matched_revert_dossiers": revert_dossiers,
        "kb_overview": kb_overview,
        "cluster_siblings": cluster_siblings,
        "cluster_context": cluster_context or None,
        "prior_open_findings": prior_open_findings,
        "existing_prereviews": existing_prereviews,
        "review_protocol": build_review_protocol(
            required_kb_paths=required_kb_paths, is_high_risk=risk
        ),
        "untrustedContent": True,
        "notice": UNTRUSTED_NOTICE,
    }


def _slice_lines(text: str, start_line: int | None, end_line: int | None, max_chars: int = 80_000) -> str:
    if start_line is None and end_line is None:
        if len(text) > max_chars:
            return text[:max_chars] + "\n... [truncated; pass start_line/end_line to continue]"
        return text
    lines = text.splitlines()
    total = len(lines)
    start = max(1, start_line or 1)
    if start > total:
        return f"ERROR: start_line {start} exceeds length ({total} lines)"
    end = max(start, min(end_line or (start + 299), total))
    rendered = "\n".join(f"{i}: {ln}" for i, ln in enumerate(lines[start - 1 : end], start=start))
    if len(rendered) > max_chars:
        return rendered[:max_chars] + "\n... [truncated; pass start_line/end_line to continue]"
    return rendered


def _window_from_days(days: int | None) -> tuple[datetime | None, datetime | None]:
    if days is None:
        return None, None
    now = datetime.now(UTC)
    return now - timedelta(days=max(1, min(int(days), 365))), now


def _as_str_list(raw: Any) -> list[str] | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        return [raw] if raw.strip() else None
    if isinstance(raw, list):
        return [str(x) for x in raw if str(x).strip()]
    return None


def _run_git(cwd: Path, args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=20.0,
        check=False,
    )
    if check and proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip() or f"git {' '.join(args)} exited {proc.returncode}"
        raise ValueError(msg)
    return proc


def parse_github_repo_from_remote(remote_url: str) -> str | None:
    match = GITHUB_REMOTE_RE.search(remote_url.strip())
    return match.group(1) if match else None


def _parse_hunk_added_lines(diff_text: str) -> dict[str, set[int]]:
    hunks: dict[str, set[int]] = {}
    current_path: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_path = line[6:].strip()
            hunks.setdefault(current_path, set())
        elif line.startswith("@@ ") and current_path is not None:
            match = HUNK_HEADER_RE.match(line)
            if match:
                start = int(match.group(1))
                count = int(match.group(2)) if match.group(2) is not None else 1
                if count > 0:
                    hunks[current_path].update(range(start, start + count))
    return hunks


def _resolve_local_base_ref(root: Path, requested: str | None) -> str:
    if requested:
        cleaned = requested.strip()
        if not cleaned or cleaned.startswith("-") or not REF_SAFE_RE.match(cleaned):
            raise ValueError(f"Invalid base_ref: {requested!r}")
        _run_git(root, ["rev-parse", "--verify", "--end-of-options", f"{cleaned}^{{commit}}"])
        return cleaned
    for candidate in ("origin/main", "main", "origin/master", "master"):
        probe = _run_git(
            root, ["rev-parse", "--verify", "--quiet", f"{candidate}^{{commit}}"], check=False
        )
        if probe.returncode == 0:
            return candidate
    probe_parent = _run_git(root, ["rev-parse", "--verify", "--quiet", "HEAD~1^{commit}"], check=False)
    return "HEAD~1" if probe_parent.returncode == 0 else "HEAD"


def inspect_local_repo(
    repo_path: Path,
    *,
    base_ref: str | None = None,
    include_uncommitted: bool = True,
    changed_files_override: list[str] | None = None,
    include_semgrep: bool = True,
) -> dict[str, Any]:
    resolved = repo_path.expanduser().resolve()
    if not resolved.is_dir():
        raise ValueError(f"repo_path does not exist or is not a directory: {repo_path}")
    top = Path(_run_git(resolved, ["rev-parse", "--show-toplevel"]).stdout.strip()).resolve()
    remote_proc = _run_git(top, ["remote", "get-url", "origin"], check=False)
    detected_repo = (
        parse_github_repo_from_remote(remote_proc.stdout) if remote_proc.returncode == 0 else None
    )
    branch = _run_git(top, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    head_sha = _run_git(top, ["rev-parse", "HEAD"]).stdout.strip()
    tree_sha = _run_git(top, ["rev-parse", "HEAD^{tree}"]).stdout.strip()
    dirty = bool(_run_git(top, ["status", "--porcelain"]).stdout.strip())

    resolved_base_ref = _resolve_local_base_ref(top, base_ref)
    mb_proc = _run_git(top, ["merge-base", resolved_base_ref, "HEAD"], check=False)
    base_sha = (
        mb_proc.stdout.strip()
        if mb_proc.returncode == 0 and mb_proc.stdout.strip()
        else _run_git(top, ["rev-parse", f"{resolved_base_ref}^{{commit}}"]).stdout.strip()
    )
    diff_spec = [base_sha] if include_uncommitted else [f"{base_sha}..HEAD"]

    if changed_files_override is not None:
        changed_files = [str(f).strip().lstrip("./") for f in changed_files_override if str(f).strip()]
    else:
        names = _run_git(
            top, ["diff", "--name-only", "--diff-filter=ACMRTX", *diff_spec, "--"]
        ).stdout.splitlines()
        seen = {n.strip() for n in names if n.strip()}
        if include_uncommitted:
            untracked = _run_git(top, ["ls-files", "--others", "--exclude-standard"]).stdout.splitlines()
            seen.update(n.strip() for n in untracked if n.strip())
        changed_files = sorted(seen)

    numstat = _run_git(top, ["diff", "--numstat", *diff_spec, "--"]).stdout.splitlines()
    adds = 0
    dels = 0
    for line in numstat:
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            adds += int(parts[0])
            dels += int(parts[1])
    diff_stat = _run_git(top, ["diff", "--stat", *diff_spec, "--"]).stdout[:12_000]
    raw_u0 = _run_git(top, ["diff", "-U0", *diff_spec, "--"]).stdout if changed_files else ""
    hunk_map = _parse_hunk_added_lines(raw_u0)

    rule_files = [
        {"path": rel, "content": content}
        for rel, content in collect_repo_rule_files(top, changed_files, max_total_chars=40_000)
    ]
    semgrep_available = bool(include_semgrep and shutil.which("semgrep"))
    prechecks = (
        [
            w.model_dump()
            for w in run_prechecks(
                top,
                changed_files,
                repo_full_name=detected_repo,
                enable_semgrep=semgrep_available,
                hunk_map=hunk_map,
            )
        ]
        if changed_files
        else []
    )
    return {
        "repo_root": str(top),
        "repository": detected_repo,
        "branch": branch,
        "base_ref": resolved_base_ref,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "tree_sha": tree_sha,
        "working_tree_dirty": dirty,
        "include_uncommitted": include_uncommitted,
        "changed_files": changed_files,
        "lines_added": adds,
        "lines_deleted": dels,
        "diff_stat": diff_stat,
        "repo_instruction_files": rule_files,
        "semgrep_executed": semgrep_available,
        "precheck_warnings": prechecks,
    }


def _normalize_server_url(server_url: str) -> str:
    cleaned = server_url.strip().rstrip("/")
    if not cleaned.startswith(("https://", "http://")):
        raise ValueError(f"Bisect server URL must start with https:// or http:// (got {server_url!r})")
    return cleaned


def load_cached_token(
    server_url: str, creds_path: Path = DEFAULT_CREDENTIALS_PATH, *, min_ttl_seconds: int = 300
) -> str | None:
    key = _normalize_server_url(server_url)
    if not creds_path.is_file():
        return None
    try:
        raw = json.loads(creds_path.read_text(encoding="utf-8"))
        entry = (raw.get("servers") or {}).get(key) if isinstance(raw, dict) else None
        if not isinstance(entry, dict):
            return None
        token = entry.get("token")
        exp_raw = entry.get("expires_at")
        if not token or not exp_raw:
            return None
        exp_dt = datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
        if exp_dt.timestamp() <= time.time() + min_ttl_seconds:
            return None
        return str(token)
    except Exception:
        return None


def save_cached_token(
    server_url: str, payload: dict[str, Any], creds_path: Path = DEFAULT_CREDENTIALS_PATH
) -> None:
    key = _normalize_server_url(server_url)
    data: dict[str, Any] = {"servers": {}}
    if creds_path.is_file():
        try:
            loaded = json.loads(creds_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("servers"), dict):
                data = loaded
        except Exception:
            data = {"servers": {}}
    data["servers"][key] = {
        "token": payload.get("token"),
        "expires_at": payload.get("expires_at"),
        "user": payload.get("user"),
    }
    creds_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(creds_path.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=".bisect-creds-", dir=str(creds_path.parent))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp_name, creds_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def clear_cached_token(server_url: str, creds_path: Path = DEFAULT_CREDENTIALS_PATH) -> None:
    key = _normalize_server_url(server_url)
    if not creds_path.is_file():
        return
    try:
        data = json.loads(creds_path.read_text(encoding="utf-8"))
        servers = data.get("servers") if isinstance(data, dict) else None
        if isinstance(servers, dict) and key in servers:
            del servers[key]
            creds_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
            os.chmod(creds_path, 0o600)
    except Exception:
        pass


def resolve_github_cli_token(server_url: str = DEFAULT_SERVER_URL) -> str:
    env_tok = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if env_tok:
        return env_tok
    setup_url = f"{_normalize_server_url(server_url)}/mcp"
    gh_bin = shutil.which("gh")
    if not gh_bin:
        raise RuntimeError(
            f"No GitHub token found. Copy a one-time setup code from {setup_url} "
            "(or run `gh auth login -s read:org`)."
        )
    proc = subprocess.run(
        [gh_bin, "auth", "token"],
        capture_output=True,
        text=True,
        timeout=10.0,
        check=False,
    )
    tok = proc.stdout.strip()
    if proc.returncode != 0 or not tok:
        raise RuntimeError(
            f"GitHub CLI is not authenticated. Copy a one-time setup code from {setup_url} "
            "or run `gh auth login -s read:org`."
        )
    return tok


def login_with_setup_code(
    code: str,
    server_url: str = DEFAULT_SERVER_URL,
    *,
    creds_path: Path = DEFAULT_CREDENTIALS_PATH,
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Exchange a single-use 10-minute `bsetup_` code from `/mcp` for a persisted MCP token."""
    base = _normalize_server_url(server_url)
    cleaned = code.strip()
    if not cleaned:
        raise RuntimeError("Setup code cannot be empty.")
    post_fn = http_client.post if http_client is not None else httpx.post
    resp = post_fn(
        f"{base}/api/auth/mcp-codes/exchange",
        headers={"User-Agent": "bisect-mcp/0.1.0"},
        json={"code": cleaned},
        timeout=20.0,
    )
    if resp.status_code >= 400:
        detail = ""
        try:
            detail = str(resp.json().get("detail") or "")
        except Exception:
            detail = resp.text[:240]
        raise RuntimeError(
            f"Bisect setup code exchange failed ({resp.status_code}): {detail or resp.reason_phrase}"
        )
    payload = resp.json()
    if payload.get("token"):
        save_cached_token(base, payload, creds_path=creds_path)
    return {
        "server_url": base,
        "auth_required": payload.get("auth_required", True),
        "label": payload.get("label"),
        "token_prefix": payload.get("token_prefix"),
        "expires_at": payload.get("expires_at"),
        "user": payload.get("user"),
        "credentials_path": str(creds_path) if payload.get("token") else None,
    }


def login_with_github(
    server_url: str = DEFAULT_SERVER_URL,
    *,
    github_token: str | None = None,
    creds_path: Path = DEFAULT_CREDENTIALS_PATH,
) -> dict[str, Any]:
    base = _normalize_server_url(server_url)
    gh_tok = (github_token or "").strip() or resolve_github_cli_token(base)
    resp = httpx.post(
        f"{base}/api/auth/github-token",
        headers={"Authorization": f"Bearer {gh_tok}", "User-Agent": "bisect-mcp/0.1.0"},
        timeout=20.0,
    )
    if resp.status_code >= 400:
        detail = ""
        try:
            detail = str(resp.json().get("detail") or "")
        except Exception:
            detail = resp.text[:240]
        raise RuntimeError(f"Bisect GitHub auth failed ({resp.status_code}): {detail or resp.reason_phrase}")
    payload = resp.json()
    if payload.get("token"):
        save_cached_token(base, payload, creds_path=creds_path)
    return {
        "server_url": base,
        "auth_required": payload.get("auth_required", True),
        "expires_at": payload.get("expires_at"),
        "user": payload.get("user"),
        "credentials_path": str(creds_path) if payload.get("token") else None,
    }


def _format_http_error(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        detail = data.get("detail") if isinstance(data, dict) else None
    except Exception:
        detail = None
    return f"Bisect API error ({resp.status_code}): {detail or resp.text[:300] or resp.reason_phrase}"


class LocalBisectMcpClient:
    """Stdio MCP tool adapter backed by a Bisect server + local git repository inspection."""

    def __init__(
        self,
        server_url: str = DEFAULT_SERVER_URL,
        *,
        token: str | None = None,
        org: str | None = None,
        creds_path: Path = DEFAULT_CREDENTIALS_PATH,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.server_url = _normalize_server_url(server_url)
        self._explicit_token = (token or "").strip() or None
        self._org = (org or "").strip() or None
        self.creds_path = creds_path
        self._active_tool: str | None = None
        self._client = http_client or httpx.Client(
            timeout=30.0, headers={"User-Agent": "bisect-mcp/0.1.0"}
        )

    def _get_bearer(self, *, force_refresh: bool = False) -> str | None:
        if self._explicit_token:
            return self._explicit_token
        if not force_refresh:
            cached = load_cached_token(self.server_url, self.creds_path)
            if cached:
                return cached
        else:
            clear_cached_token(self.server_url, self.creds_path)
        login_with_github(self.server_url, creds_path=self.creds_path)
        return load_cached_token(self.server_url, self.creds_path, min_ttl_seconds=0)

    def _api(
        self,
        method: str,
        path: str,
        *,
        params: list[tuple[str, Any]] | dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.server_url}{path}"
        token = self._get_bearer(force_refresh=False)
        for attempt in range(2):
            headers: dict[str, str] = {"X-Bisect-MCP-Transport": "stdio"}
            if self._active_tool:
                headers["X-Bisect-MCP-Tool"] = self._active_tool
            if self._org:
                headers["X-Bisect-Org"] = self._org
            if token:
                headers["Authorization"] = f"Bearer {token}"
            resp = self._client.request(method, url, params=params, json=json_body, headers=headers)
            if resp.status_code == 401 and attempt == 0 and not self._explicit_token:
                token = self._get_bearer(force_refresh=True)
                continue
            if resp.status_code >= 400:
                raise RuntimeError(_format_http_error(resp))
            return resp.json() if resp.content else {}
        raise RuntimeError("Bisect API rejected authentication after token refresh.")

    def _mcp_rpc(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        resp = self._api("POST", "/api/mcp", json_body=payload)
        if not isinstance(resp, dict):
            raise RuntimeError("Unexpected MCP response.")
        if resp.get("error"):
            err = resp["error"]
            raise RuntimeError(str(err.get("message") if isinstance(err, dict) else err))
        result = resp.get("result") or {}
        content = result.get("content") or []
        text = str(content[0].get("text") or "") if content and isinstance(content[0], dict) else ""
        if result.get("isError"):
            raise RuntimeError(text or f"MCP tool `{tool_name}` failed.")
        return json.loads(text) if text else {}

    def _range_params(self, days: int | None) -> list[tuple[str, Any]]:
        start, end = _window_from_days(days)
        params: list[tuple[str, Any]] = []
        if start is not None:
            params.append(("start_time", start.isoformat()))
        if end is not None:
            params.append(("end_time", end.isoformat()))
        return params

    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        prev_tool = self._active_tool
        self._active_tool = name
        try:
            return self._dispatch_tool(name, args)
        finally:
            self._active_tool = prev_tool

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "whoami":
            info = self._api("GET", "/api/auth/me")
            return {**info, "server_url": self.server_url, "transport": "stdio"}

        if name == "list_repositories":
            data = self._api("GET", "/api/settings/repos")
            items = list(data.get("items") or [])
            if args.get("reviews_enabled_only"):
                items = [r for r in items if r.get("reviews_enabled")]
            needle = str(args.get("search") or "").strip().lower()
            if needle:
                items = [
                    r
                    for r in items
                    if needle in str(r.get("full_name") or "").lower()
                    or needle in str(r.get("name") or "").lower()
                ]
            limit = max(1, min(int(args.get("limit", 100)), 200))
            return {"total": len(items), "returned": min(len(items), limit), "repositories": items[:limit]}

        if name == "list_knowledge_bases":
            data = self._api("GET", "/api/kb/repos")
            items = list(data.get("items") or [])
            offset = max(0, int(args.get("offset", 0)))
            limit = max(1, min(int(args.get("limit", 20)), 100))
            page = items[offset : offset + limit]
            return {
                "contentGuidance": UNTRUSTED_NOTICE,
                "repositories": [
                    {
                        "namespaceId": r["slug"],
                        "repoName": r["full_name"],
                        "tier": r.get("tier"),
                        "versionId": r.get("version_id"),
                        "commitSha": r.get("commit_sha"),
                        "counts": r.get("counts"),
                    }
                    for r in page
                ],
                "total": len(items),
                "returned": len(page),
            }

        if name == "list_knowledge_base_documents":
            ns = str(args.get("namespaceId") or "").strip().split("/")[-1]
            if not ns:
                raise ValueError("namespaceId is required.")
            data = self._api("GET", f"/api/kb/{quote(ns, safe='')}/tree")
            sections = set(args.get("sections") or VALID_SECTIONS)
            invalid = sections - set(VALID_SECTIONS)
            if invalid:
                raise ValueError(f"Unsupported sections: {sorted(invalid)}")
            paths = []
            for item in data.get("items") or []:
                p = str(item.get("path") or "")
                sec = "docs" if p == "index.md" else p.split("/", 1)[0]
                if p == "index.md" or sec in sections:
                    paths.append(p)
            offset = max(0, int(args.get("offset", 0)))
            limit = max(1, min(int(args.get("limit", 100)), 100))
            page = paths[offset : offset + limit]
            payload_out: dict[str, Any] = {
                "contentGuidance": UNTRUSTED_NOTICE,
                "namespaceId": ns,
                "repoName": data.get("repository"),
                "versionId": data.get("version_id"),
                "commitSha": data.get("commit_sha"),
                "documentPaths": page,
                "total": len(paths),
                "returned": len(page),
            }
            if "docs" in sections and data.get("categories"):
                payload_out["categories"] = data["categories"]
            return payload_out

        if name == "get_knowledge_base_document":
            ns = str(args.get("namespaceId") or "").strip().split("/")[-1]
            path = str(args.get("path") or "").strip()
            if not ns or not path:
                raise ValueError("namespaceId and path are required.")
            data = self._api("GET", f"/api/kb/{quote(ns, safe='')}/doc", params={"path": path})
            content = _slice_lines(
                str(data.get("content") or ""),
                int(args["start_line"]) if args.get("start_line") is not None else None,
                int(args["end_line"]) if args.get("end_line") is not None else None,
            )
            doc_out: dict[str, Any] = {
                "namespaceId": ns,
                "repoName": data.get("repository"),
                "path": data.get("path"),
                "section": data.get("section"),
                "title": data.get("title"),
                "commitSha": data.get("commit_sha"),
                "characterCount": data.get("character_count"),
                "content": content,
            }
            if data.get("category"):
                doc_out["category"] = data["category"]
                doc_out["categoryTitle"] = data.get("category_title")
            if data.get("summary"):
                doc_out["summary"] = data["summary"]
            if data.get("resolved_from"):
                doc_out["resolvedFrom"] = data["resolved_from"]
            return {
                "document": doc_out,
                "untrustedContent": True,
                "notice": UNTRUSTED_NOTICE,
            }

        if name == "search_knowledge_base":
            ns = str(args.get("namespaceId") or "").strip().split("/")[-1]
            query = str(args.get("query") or "").strip()
            if not ns or len(query) < 2:
                raise ValueError("namespaceId and query (min 2 chars) are required.")
            data = self._api("GET", f"/api/kb/{quote(ns, safe='')}/search", params={"q": query})
            sections = set(args.get("sections") or VALID_SECTIONS)
            limit = max(1, min(int(args.get("limit", 10)), 50))
            filtered = [
                r
                for r in (data.get("results") or [])
                if r.get("path") == "index.md"
                or str(r.get("path") or "").split("/", 1)[0] in sections
            ]
            return {
                "namespaceId": ns,
                "query": query,
                "results": filtered[:limit],
                "total": len(filtered),
                "returned": min(len(filtered), limit),
                "untrustedContent": True,
                "notice": UNTRUSTED_NOTICE,
            }

        if name == "list_custom_rules":
            data = self._api("GET", "/api/rules")
            items = list(data.get("items") or [])
            if not args.get("include_disabled"):
                items = [r for r in items if r.get("enabled")]
            repo_filter = str(args.get("repo") or "").strip().lower()
            if repo_filter:
                items = [
                    r
                    for r in items
                    if r.get("repo_id") is None
                    or str(r.get("repository") or "").lower() == repo_filter
                    or str(r.get("repository") or "").lower().endswith(f"/{repo_filter}")
                ]
            changed = _as_str_list(args.get("changed_files"))
            if changed is not None:
                items = [
                    r for r in items if rule_matches_files(r.get("file_globs"), changed)
                ]
            return {"total": len(items), "rules": items}

        if name in ("create_custom_rule", "update_custom_rule", "delete_custom_rule"):
            return self._mcp_rpc(name, args)

        if name == "prepare_local_review":
            local_info: dict[str, Any] | None = None
            raw_path = args.get("repo_path")
            explicit_files = _as_str_list(args.get("changed_files"))
            if raw_path or (not args.get("repo") and explicit_files is None):
                local_info = inspect_local_repo(
                    Path(str(raw_path or os.getcwd())),
                    base_ref=str(args["base_ref"]) if args.get("base_ref") else None,
                    include_uncommitted=bool(args.get("include_uncommitted", True)),
                    changed_files_override=explicit_files,
                    include_semgrep=bool(args.get("include_semgrep", True)),
                )
            repo = str(args.get("repo") or (local_info or {}).get("repository") or "").strip()
            if not repo:
                raise ValueError(
                    "Could not detect repository. Pass `repo` (e.g. roe-ai/roe-main) or `repo_path`."
                )
            changed_files = (
                explicit_files
                if explicit_files is not None
                else list((local_info or {}).get("changed_files") or [])
            )
            ctx_body = {
                "repo": repo,
                "changed_files": changed_files,
                "lines_added": int(args.get("lines_added", (local_info or {}).get("lines_added", 0))),
                "lines_deleted": int(
                    args.get("lines_deleted", (local_info or {}).get("lines_deleted", 0))
                ),
                "pr_number": int(args["pr_number"]) if args.get("pr_number") is not None else None,
                "head_sha": str(args.get("head_sha") or (local_info or {}).get("head_sha") or "") or None,
                "include_index": bool(args.get("include_index", True)),
            }
            server_ctx = self._api("POST", "/api/mcp/review-context", json_body=ctx_body)
            if local_info is not None:
                return {**server_ctx, "local_git": local_info}
            return server_ctx

        if name == "submit_local_prereview":
            body: dict[str, Any] = {
                k: v for k, v in args.items() if k != "repo_path" and v is not None
            }
            dirty_warning: str | None = None
            if args.get("repo_path"):
                top = Path(
                    _run_git(Path(str(args["repo_path"])).expanduser().resolve(), ["rev-parse", "--show-toplevel"]).stdout.strip()
                ).resolve()
                if not body.get("repo"):
                    rem = _run_git(top, ["remote", "get-url", "origin"], check=False)
                    detected = parse_github_repo_from_remote(rem.stdout) if rem.returncode == 0 else None
                    if detected:
                        body["repo"] = detected
                body.setdefault("branch", _run_git(top, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip())
                body.setdefault("head_sha", _run_git(top, ["rev-parse", "HEAD"]).stdout.strip())
                body.setdefault("tree_sha", _run_git(top, ["rev-parse", "HEAD^{tree}"]).stdout.strip())
                if not body.get("base_sha"):
                    bref = _resolve_local_base_ref(top, None)
                    mb = _run_git(top, ["merge-base", bref, "HEAD"], check=False)
                    if mb.returncode == 0 and mb.stdout.strip():
                        body["base_sha"] = mb.stdout.strip()
                if _run_git(top, ["status", "--porcelain"]).stdout.strip():
                    dirty_warning = (
                        "Working tree has uncommitted changes that are NOT included in head_sha. "
                        "Commit and submit a fresh receipt after your final commit so GitHub Bisect matches the pushed SHA."
                    )
            if not body.get("repo") or not body.get("head_sha"):
                raise ValueError("`repo` and `head_sha` are required (or pass `repo_path` inside a git repo).")
            result = self._api("POST", "/api/prereviews", json_body=body)
            if dirty_warning:
                result["working_tree_dirty"] = True
                result["warning"] = dirty_warning
            return result

        if name == "get_local_prereviews":
            params: dict[str, Any] = {"limit": max(1, min(int(args.get("limit", 15)), 50))}
            for key in ("repo", "pr_number", "head_sha", "reviewer"):
                if args.get(key) is not None:
                    params[key] = args[key]
            return self._api("GET", "/api/prereviews", params=params)

        if name == "trigger_pr_review":
            body = {
                "repo": str(args["repo"]),
                "pr_number": int(args["pr_number"]),
                "hint": args.get("hint"),
                "effort_override": args.get("effort"),
            }
            return self._api("POST", "/api/pulls/retrigger", json_body=body)

        if name == "get_my_stats":
            me = self._api("GET", "/api/auth/me")
            login = ((me.get("user") or {}).get("login")) or None
            if not login:
                raise ValueError("No authenticated user session; call get_user_stats(login=...) instead.")
            params_list = self._range_params(args.get("days"))
            if args.get("source"):
                params_list.append(("source", str(args["source"])))
            try:
                return self._api(
                    "GET", f"/api/analytics/users/{quote(str(login), safe='')}", params=params_list
                )
            except RuntimeError as exc:
                if "(404)" in str(exc):
                    return {"user": {"login": login}, "recent_findings": []}
                raise

        if name == "get_analytics_overview":
            params_list = self._range_params(args.get("days"))
            for field_name in ("repo", "author", "team"):
                for val in _as_str_list(args.get(field_name)) or []:
                    params_list.append((field_name, val))
            if args.get("source"):
                params_list.append(("source", str(args["source"])))
            return self._api("GET", "/api/analytics/overview", params=params_list)

        if name == "get_user_stats":
            params_list = self._range_params(args.get("days"))
            if args.get("source"):
                params_list.append(("source", str(args["source"])))
            login = str(args.get("login") or "").strip()
            if login:
                return self._api("GET", f"/api/analytics/users/{quote(login, safe='')}", params=params_list)
            for field_name in ("repo", "team"):
                for val in _as_str_list(args.get(field_name)) or []:
                    params_list.append((field_name, val))
            return self._api("GET", "/api/analytics/users", params=params_list)

        if name == "list_pr_reviews":
            params = {
                "limit": max(1, min(int(args.get("limit", 25)), 100)),
                "offset": max(0, int(args.get("offset", 0))),
            }
            if args.get("repo"):
                params["repo"] = str(args["repo"])
            if args.get("pr_number") is not None:
                params["pr"] = int(args["pr_number"])
            if args.get("source"):
                params["source"] = str(args["source"])
            return self._api("GET", "/api/pulls", params=params)

        if name == "get_pr_review":
            return self._api("GET", f"/api/pulls/{int(args['run_id'])}")

        if name == "get_pr_fix_plan":
            return self._mcp_rpc("get_pr_fix_plan", args)

        if name == "list_findings":
            params_list = self._range_params(args.get("days"))
            for field_name in ("repo", "author", "severity", "status"):
                for val in _as_str_list(args.get(field_name)) or []:
                    params_list.append((field_name, val))
            if args.get("security") is not None:
                params_list.append(("security", str(bool(args["security"])).lower()))
            if args.get("search"):
                params_list.append(("search", str(args["search"])))
            if args.get("source"):
                params_list.append(("source", str(args["source"])))
            params_list.append(("limit", max(1, min(int(args.get("limit", 25)), 100))))
            params_list.append(("offset", max(0, int(args.get("offset", 0)))))
            return self._api("GET", "/api/analytics/findings", params=params_list)

        if name in ("list_security_findings", "list_test_health_findings"):
            kind = AUDIT_KIND_SECURITY if name == "list_security_findings" else AUDIT_KIND_CI_TESTS
            repo = str(args.get("repo") or "").strip() or None
            if not repo and args.get("repo_path"):
                top = Path(
                    _run_git(
                        Path(str(args["repo_path"])).expanduser().resolve(),
                        ["rev-parse", "--show-toplevel"],
                    ).stdout.strip()
                ).resolve()
                rem = _run_git(top, ["remote", "get-url", "origin"], check=False)
                repo = parse_github_repo_from_remote(rem.stdout) if rem.returncode == 0 else None
            params_q: dict[str, Any] = {
                "limit": max(1, min(int(args.get("limit", 50)), 100)),
                "status": str(args.get("status") or "active"),
            }
            if repo:
                params_q["repo"] = repo
            for key in (
                "severity",
                "category",
                "action_type",
                "risk_level",
                "reachability",
                "verification_status",
                "bundle_key",
                "search",
            ):
                if args.get(key):
                    params_q[key] = str(args[key])
            return self._api("GET", f"/api/audits/{kind}/findings", params=params_q)

        if name in ("claim_security_finding", "claim_test_health_finding"):
            kind = AUDIT_KIND_SECURITY if name == "claim_security_finding" else AUDIT_KIND_CI_TESTS
            repo = str(args.get("repo") or "").strip() or None
            if not repo and args.get("repo_path"):
                top = Path(
                    _run_git(
                        Path(str(args["repo_path"])).expanduser().resolve(),
                        ["rev-parse", "--show-toplevel"],
                    ).stdout.strip()
                ).resolve()
                rem = _run_git(top, ["remote", "get-url", "origin"], check=False)
                repo = parse_github_repo_from_remote(rem.stdout) if rem.returncode == 0 else None
            body_claim: dict[str, Any] = {}
            if args.get("finding_ids") is not None:
                body_claim["finding_ids"] = [int(x) for x in args["finding_ids"]]
            if args.get("bundle_key"):
                body_claim["bundle_key"] = str(args["bundle_key"])
            if repo:
                body_claim["repo"] = repo
            return self._api("POST", f"/api/audits/{kind}/claim", json_body=body_claim)

        if name in ("resolve_security_finding", "resolve_test_health_finding"):
            kind = AUDIT_KIND_SECURITY if name == "resolve_security_finding" else AUDIT_KIND_CI_TESTS
            body_res: dict[str, Any] = {
                "finding_ids": [int(x) for x in (args.get("finding_ids") or [])],
                "resolution": str(args.get("resolution") or "resolved"),
            }
            for key in ("pr_number", "head_sha", "reason", "snooze_days", "tests_removed", "duration_before_s", "duration_after_s"):
                if args.get(key) is not None:
                    body_res[key] = args[key]
            return self._api("POST", f"/api/audits/{kind}/resolve", json_body=body_res)

        if name == "trigger_audit_autofix":
            kind = str(args.get("audit_kind") or "").strip().lower()
            if kind not in (AUDIT_KIND_SECURITY, AUDIT_KIND_CI_TESTS):
                raise ValueError("`audit_kind` must be 'security' or 'ci_tests'.")
            repo = str(args.get("repo") or "").strip() or None
            if not repo and args.get("repo_path"):
                top = Path(
                    _run_git(
                        Path(str(args["repo_path"])).expanduser().resolve(),
                        ["rev-parse", "--show-toplevel"],
                    ).stdout.strip()
                ).resolve()
                rem = _run_git(top, ["remote", "get-url", "origin"], check=False)
                repo = parse_github_repo_from_remote(rem.stdout) if rem.returncode == 0 else None
            body_af: dict[str, Any] = {}
            if args.get("finding_ids") is not None:
                body_af["finding_ids"] = [int(x) for x in args["finding_ids"]]
            if args.get("bundle_key"):
                body_af["bundle_key"] = str(args["bundle_key"])
            if repo:
                body_af["repo"] = repo
            return self._api("POST", f"/api/audits/{kind}/autofix", json_body=body_af)

        if name == "list_audit_autofix_jobs":
            kind = str(args.get("audit_kind") or "").strip().lower()
            if kind not in (AUDIT_KIND_SECURITY, AUDIT_KIND_CI_TESTS):
                raise ValueError("`audit_kind` must be 'security' or 'ci_tests'.")
            repo = str(args.get("repo") or "").strip() or None
            if not repo and args.get("repo_path"):
                top = Path(
                    _run_git(
                        Path(str(args["repo_path"])).expanduser().resolve(),
                        ["rev-parse", "--show-toplevel"],
                    ).stdout.strip()
                ).resolve()
                rem = _run_git(top, ["remote", "get-url", "origin"], check=False)
                repo = parse_github_repo_from_remote(rem.stdout) if rem.returncode == 0 else None
            params_af: dict[str, Any] = {
                "limit": max(1, min(int(args.get("limit", 30)), 100)),
            }
            if repo:
                params_af["repo"] = repo
            if args.get("status"):
                params_af["status"] = str(args["status"])
            return self._api("GET", f"/api/audits/{kind}/autofix", params=params_af)

        raise ValueError(f"Unknown tool: {name}")


def call_server_mcp_tool(
    db: Session,
    settings: Settings,
    *,
    user: dict[str, Any] | None,
    name: str,
    args: dict[str, Any],
    org_id: int | None = None,
) -> dict[str, Any]:
    """In-process MCP tool executor mounted behind Streamable HTTP `POST /api/mcp`."""
    active_org = db.get(Organization, org_id) if org_id is not None else None
    active_org_login = active_org.github_login if active_org is not None else settings.github_org
    repo_org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
    rule_org_clause = org_id_filter_clause(Rule.org_id, org_id, db, settings)

    if name == "whoami":
        target_user = (
            bind_user_to_org(db, settings, user, org_id) if user is not None else None
        )
        effective = (
            resolve_effective_org_user(settings, target_user, use_cache=True, db=db)
            if target_user is not None
            else None
        )
        return {
            "auth_required": settings.auth_enabled,
            "authenticated": effective is not None,
            "is_admin": is_org_admin(effective),
            "can_edit_settings": not settings.auth_enabled,
            "admin_teams": sorted(effective_admin_teams_for_org(db, settings, org=active_org)),
            "org": active_org_login,
            "active_org_id": org_id,
            "user": effective,
            "server_url": settings.public_url,
            "transport": "streamable-http",
        }

    if name == "list_repositories":
        stmt = select(Repo).order_by(Repo.full_name.asc())
        if repo_org_clause is not None:
            stmt = stmt.where(repo_org_clause)
        if args.get("reviews_enabled_only"):
            stmt = stmt.where(Repo.reviews_enabled.is_(True))
        rows = db.scalars(stmt).all()
        needle = str(args.get("search") or "").strip().lower()
        items = [
            {
                "id": r.id,
                "name": r.name,
                "full_name": r.full_name,
                "reviews_enabled": r.reviews_enabled,
                "trigger_mode": normalize_trigger_mode(r.trigger_mode),
                "thinking_level": r.thinking_level,
                "kb_enabled": r.kb_enabled,
                "kb_tier": r.kb_tier,
                "security_audit_cadence": r.security_audit_cadence,
                "test_audit_cadence": r.test_audit_cadence,
                "security_autofix_mode": r.security_autofix_mode,
                "test_autofix_mode": r.test_autofix_mode,
                "strict_5_gated": is_repo_strict_5_gated(
                    reviews_enabled=r.reviews_enabled,
                    trigger_mode=r.trigger_mode,
                    auto_merge_enabled=r.auto_merge_enabled,
                    auto_approve_on_5=r.auto_approve_on_5,
                ),
                "auto_merge_enabled": r.auto_merge_enabled,
                "auto_approve_on_5": bool(r.auto_approve_on_5 or r.auto_merge_enabled),
                "auto_approve_admins_only": bool(getattr(r, "auto_approve_admins_only", False)),
            }
            for r in rows
            if not needle or needle in r.full_name.lower() or needle in r.name.lower()
        ]
        limit = max(1, min(int(args.get("limit", 100)), 200))
        return {"total": len(items), "returned": min(len(items), limit), "repositories": items[:limit]}

    if name in (
        "list_knowledge_bases",
        "list_knowledge_base_documents",
        "get_knowledge_base_document",
        "search_knowledge_base",
    ):
        return _call_server_kb_tool(db, settings, name, args, org_id=org_id)

    if name == "list_custom_rules":
        stmt = select(Rule).order_by(Rule.enabled.desc(), Rule.id.asc())
        if rule_org_clause is not None:
            stmt = stmt.where(rule_org_clause)
        if not args.get("include_disabled"):
            stmt = stmt.where(Rule.enabled.is_(True))
        rules = db.scalars(stmt).all()
        repo_stmt = select(Repo.id, Repo.full_name)
        if repo_org_clause is not None:
            repo_stmt = repo_stmt.where(repo_org_clause)
        repo_names = dict(db.execute(repo_stmt).all())
        totals, addressed = load_rule_usage_counts(db, [r.id for r in rules])
        repo_filter = str(args.get("repo") or "").strip().lower()
        changed = _as_str_list(args.get("changed_files"))
        items = []
        for r in rules:
            rname = repo_names.get(r.repo_id) if r.repo_id else None
            if repo_filter and r.repo_id is not None:
                low = (rname or "").lower()
                if low != repo_filter and not low.endswith(f"/{repo_filter}"):
                    continue
            if changed is not None and not rule_matches_files(r.file_globs, changed):
                continue
            items.append(
                serialize_rule(
                    r,
                    repo_full_name=rname,
                    uses=totals.get(r.id, 0),
                    addressed=addressed.get(r.id, 0),
                )
            )
        return {"total": len(items), "rules": items}

    if name in ("create_custom_rule", "update_custom_rule", "delete_custom_rule"):
        if is_multi_org_strict(db, settings) and org_id is None:
            raise PermissionError("Active organization is required to manage custom rules.")
        target_user = (
            bind_user_to_org(db, settings, user, org_id) if user is not None else None
        )
        effective_user = (
            resolve_effective_org_user(settings, target_user, use_cache=False, db=db)
            if target_user is not None
            else None
        )
        if settings.auth_enabled and not is_org_admin(effective_user):
            raise PermissionError("Only Bisect admins can create, edit, or delete custom rules.")
        actor = (
            str(effective_user["login"])
            if effective_user and effective_user.get("login")
            else "local"
        )
        if name == "create_custom_rule":
            clean_title = str(args.get("title") or "").strip()[:255]
            clean_body = str(args.get("body") or "").strip()
            if not clean_title or not clean_body:
                raise ValueError("Rule `title` and `body` cannot be empty.")
            if detect_prompt_injection([clean_title, clean_body]):
                raise ValueError("Refused to save rule containing review-override or prompt-injection phrasing.")
            scope = str(args.get("scope") or ("repository" if args.get("repo") else "organization")).strip().lower()
            if scope not in ("repository", "organization"):
                raise ValueError("`scope` must be 'repository' or 'organization'.")
            repo_id: int | None = None
            repo_name: str | None = None
            if scope == "repository":
                repo_key = str(args.get("repo") or "").strip()
                if not repo_key:
                    raise ValueError("`repo` is required when `scope='repository'`.")
                repo_row = _resolve_scoped_repo(db, settings, repo_key, org_id=org_id)
                if repo_row is None:
                    raise ValueError(f"Repository not found: {repo_key!r}")
                repo_id = repo_row.id
                repo_name = repo_row.full_name
            globs = normalize_file_globs(args.get("file_globs"))
            rule = Rule(
                org_id=org_id,
                repo_id=repo_id,
                scope=scope,
                kind="custom",
                title=clean_title,
                body=clean_body,
                file_globs=globs,
                created_by=actor,
                enabled=bool(args.get("enabled", True)),
            )
            db.add(rule)
            db.flush()
            record_audit_log(
                db,
                actor_login=actor,
                action="rule.created_mcp",
                resource_type="rule",
                resource_id=rule.id,
                resource_label=rule.title,
                after={
                    "scope": rule.scope,
                    "repository": repo_name or "All repositories",
                    "title": rule.title,
                    "body": rule.body,
                    "file_globs": globs,
                    "enabled": rule.enabled,
                },
                org_id=org_id,
            )
            db.commit()
            db.refresh(rule)
            return {
                "id": rule.id,
                "status": "created",
                "rule": serialize_rule(rule, repo_full_name=repo_name),
            }

        if name == "update_custom_rule":
            rule_id = int(args.get("rule_id") or 0)
            rule = db.get(Rule, rule_id)
            if rule is None or (
                is_multi_org_strict(db, settings) and (org_id is None or rule.org_id != org_id)
            ):
                raise ValueError(f"Rule not found: {rule_id}")
            prev_repo = db.get(Repo, rule.repo_id) if rule.repo_id is not None else None
            before = serialize_rule(rule, repo_full_name=prev_repo.full_name if prev_repo else None)
            if "title" in args and args["title"] is not None:
                clean_title = str(args["title"]).strip()[:255]
                if not clean_title:
                    raise ValueError("Rule `title` cannot be empty.")
                if detect_prompt_injection([clean_title]):
                    raise ValueError("Refused to save rule containing review-override or prompt-injection phrasing.")
                rule.title = clean_title
            if "body" in args and args["body"] is not None:
                clean_body = str(args["body"]).strip()
                if not clean_body:
                    raise ValueError("Rule `body` cannot be empty.")
                if detect_prompt_injection([clean_body]):
                    raise ValueError("Refused to save rule containing review-override or prompt-injection phrasing.")
                rule.body = clean_body
            if "file_globs" in args and args["file_globs"] is not None:
                rule.file_globs = normalize_file_globs(args["file_globs"])
            if "enabled" in args and args["enabled"] is not None:
                rule.enabled = bool(args["enabled"])
            next_scope = str(args.get("scope") or rule.scope).strip().lower()
            if next_scope not in ("repository", "organization"):
                raise ValueError("`scope` must be 'repository' or 'organization'.")
            next_repo_name: str | None = None
            if next_scope == "organization":
                rule.scope = "organization"
                rule.repo_id = None
            else:
                repo_key = str(args.get("repo") or "").strip()
                if repo_key:
                    next_repo = _resolve_scoped_repo(db, settings, repo_key, org_id=org_id)
                    if next_repo is None:
                        raise ValueError(f"Repository not found: {repo_key!r}")
                    rule.repo_id = next_repo.id
                    next_repo_name = next_repo.full_name
                elif rule.repo_id is not None:
                    cur = db.get(Repo, rule.repo_id)
                    next_repo_name = cur.full_name if cur else None
                else:
                    raise ValueError("`repo` is required when `scope='repository'`.")
                rule.scope = "repository"
            after = serialize_rule(rule, repo_full_name=next_repo_name)
            record_audit_log(
                db,
                actor_login=actor,
                action="rule.updated_mcp",
                resource_type="rule",
                resource_id=rule.id,
                resource_label=rule.title,
                before=before,
                after=after,
                org_id=rule.org_id if rule.org_id is not None else org_id,
            )
            db.commit()
            db.refresh(rule)
            return {"id": rule.id, "status": "updated", "rule": after}

        rule_id = int(args.get("rule_id") or 0)
        rule = db.get(Rule, rule_id)
        if rule is None or (
            is_multi_org_strict(db, settings) and (org_id is None or rule.org_id != org_id)
        ):
            raise ValueError(f"Rule not found: {rule_id}")
        prev_repo = db.get(Repo, rule.repo_id) if rule.repo_id is not None else None
        before = serialize_rule(rule, repo_full_name=prev_repo.full_name if prev_repo else None)
        title_label = rule.title
        rule_org_id = rule.org_id if rule.org_id is not None else org_id
        db.delete(rule)
        record_audit_log(
            db,
            actor_login=actor,
            action="rule.deleted_mcp",
            resource_type="rule",
            resource_id=rule_id,
            resource_label=title_label,
            before=before,
            org_id=rule_org_id,
        )
        db.commit()
        return {"id": rule_id, "status": "deleted"}

    if name == "prepare_local_review":
        repo = str(args.get("repo") or "").strip()
        if not repo:
            raise ValueError("`repo` is required on the remote HTTP MCP endpoint (use `roe-bisect mcp` stdio mode for local `repo_path` discovery).")
        return build_server_review_context(
            db,
            settings,
            repo_key=repo,
            changed_files=_as_str_list(args.get("changed_files")) or [],
            lines_added=int(args.get("lines_added", 0)),
            lines_deleted=int(args.get("lines_deleted", 0)),
            pr_number=int(args["pr_number"]) if args.get("pr_number") is not None else None,
            head_sha=str(args["head_sha"]) if args.get("head_sha") else None,
            include_index=bool(args.get("include_index", True)),
            org_id=org_id,
        )

    if name == "submit_local_prereview":
        return record_local_prereview(db, settings, user=user, payload=args, org_id=org_id)

    if name == "get_local_prereviews":
        return query_local_prereviews(
            db,
            repo_key=str(args["repo"]) if args.get("repo") else None,
            pr_number=int(args["pr_number"]) if args.get("pr_number") is not None else None,
            head_sha=str(args["head_sha"]) if args.get("head_sha") else None,
            reviewer=str(args["reviewer"]) if args.get("reviewer") else None,
            limit=max(1, min(int(args.get("limit", 15)), 50)),
            org_id=org_id,
            settings=settings,
        )

    if name == "trigger_pr_review":
        repo_key = str(args.get("repo") or "").strip()
        pr_number = int(args.get("pr_number") or 0)
        if not repo_key or pr_number < 1:
            raise ValueError("`repo` and positive `pr_number` are required.")
        repo_row = _resolve_scoped_repo(db, settings, repo_key, org_id=org_id)
        if repo_row is None or "/" not in repo_row.full_name:
            raise ValueError(f"Repository not found: {repo_key!r}")
        if not repo_row.reviews_enabled:
            raise ValueError("Reviews are disabled for this repository.")
        owner, rname = repo_row.full_name.split("/", 1)
        repo_org = db.get(Organization, repo_row.org_id) if repo_row.org_id is not None else active_org
        with create_github_client(
            settings,
            installation_id=repo_org.installation_id if repo_org is not None else None,
            repositories=[rname],
            db=db,
        ) as gh:
            live_pr = gh.get_pull_request(owner, rname, pr_number)
        if str(live_pr.get("state") or "").lower() != "open":
            raise ValueError("Only open pull requests can be retriggered.")
        head_sha = str((live_pr.get("head") or {}).get("sha") or "")
        actor = str(user["login"]) if user and user.get("login") else None
        pr_author = str((live_pr.get("user") or {}).get("login") or "") or None
        ok, reason = check_trigger_authorized(triggered_by=actor, pr_author=pr_author, settings=settings)
        if not ok:
            raise ValueError(reason or "Not authorized to trigger reviews.")
        hint = str(args.get("hint") or "").strip()[:2000] or None
        raw_effort = str(args.get("effort") or "").strip().lower()
        effort_override = raw_effort if raw_effort in ("low", "medium", "high", "xhigh") else None
        job = enqueue_review_job(
            db,
            repo=repo_row,
            pr_number=pr_number,
            head_sha=head_sha,
            trigger_type="retrigger",
            triggered_by=actor,
            trigger_hint=hint,
            effort_override=effort_override,
            shadow_mode=False,
        )
        db.commit()
        if job is not None:
            dispatch_cloudflare_job(
                "review",
                job.id,
                repo_row.org_id if repo_row.org_id is not None else org_id,
                settings,
            )
        return {
            "status": "queued" if job is not None else "already_queued",
            "job_id": job.id if job is not None else None,
            "repository": repo_row.full_name,
            "pr_number": pr_number,
            "head_sha": head_sha,
        }

    if name in ("get_my_stats", "get_analytics_overview", "get_user_stats", "list_findings"):
        start, end = _window_from_days(args.get("days"))
        s_utc, e_utc, _, gran = resolve_range(start, end, "UTC", "auto")
        source = str(args.get("source") or "all")
        strict_multi = is_multi_org_strict(db, settings)
        if name == "get_my_stats":
            login = str(user["login"]) if user and user.get("login") else ""
            if not login:
                raise ValueError("No authenticated user; call get_user_stats(login=...) instead.")
            scoped_repos = _scope_mcp_repo_names(db, settings, org_id, None)
            flt = AnalyticsFilters(
                s_utc,
                e_utc,
                "UTC",
                gran,
                None,
                scoped_repos,
                [login],
                False,
                source,
                org_id=org_id,
                strict_multi_org=strict_multi,
            )
            rows = list_user_analytics(db, flt)
            if not rows:
                return {"user": {"login": login}, "recent_findings": []}
            return {"user": rows[0], "recent_findings": list_analytics_findings(db, flt, limit=20, offset=0)["items"]}
        if name == "get_analytics_overview":
            scoped_repos = _scope_mcp_repo_names(db, settings, org_id, _as_str_list(args.get("repo")))
            flt = AnalyticsFilters(
                s_utc,
                e_utc,
                "UTC",
                gran,
                _as_str_list(args.get("team")),
                scoped_repos,
                _as_str_list(args.get("author")),
                True,
                source,
                org_id=org_id,
                strict_multi_org=strict_multi,
            )
            return get_analytics_overview(db, flt)
        if name == "get_user_stats":
            login = str(args.get("login") or "").strip()
            scoped_repos = _scope_mcp_repo_names(db, settings, org_id, _as_str_list(args.get("repo")))
            if login:
                flt = AnalyticsFilters(
                    s_utc,
                    e_utc,
                    "UTC",
                    gran,
                    None,
                    scoped_repos,
                    [login],
                    False,
                    source,
                    org_id=org_id,
                    strict_multi_org=strict_multi,
                )
                rows = list_user_analytics(db, flt)
                if not rows:
                    raise ValueError(f"No activity found for user {login!r}")
                return {"user": rows[0], "recent_findings": list_analytics_findings(db, flt, limit=20, offset=0)["items"]}
            flt = AnalyticsFilters(
                s_utc,
                e_utc,
                "UTC",
                gran,
                _as_str_list(args.get("team")),
                scoped_repos,
                None,
                True,
                source,
                org_id=org_id,
                strict_multi_org=strict_multi,
            )
            rows = list_user_analytics(db, flt)
            return {"total": len(rows), "items": rows}
        scoped_repos = _scope_mcp_repo_names(db, settings, org_id, _as_str_list(args.get("repo")))
        flt = AnalyticsFilters(
            s_utc,
            e_utc,
            "UTC",
            gran,
            None,
            scoped_repos,
            _as_str_list(args.get("author")),
            True,
            source,
            org_id=org_id,
            strict_multi_org=strict_multi,
        )
        return list_analytics_findings(
            db,
            flt,
            severities=_as_str_list(args.get("severity")),
            security_only=bool(args.get("security", False)),
            statuses=_as_str_list(args.get("status")),
            search=str(args["search"]) if args.get("search") else None,
            limit=max(1, min(int(args.get("limit", 25)), 100)),
            offset=max(0, int(args.get("offset", 0))),
        )

    if name == "list_pr_reviews":
        stmt = select(BotReviewRun, Repo.full_name).join(Repo, Repo.id == BotReviewRun.repo_id)
        if repo_org_clause is not None:
            stmt = stmt.where(repo_org_clause)
        if args.get("repo"):
            rk = str(args["repo"])
            stmt = stmt.where((Repo.full_name == rk) | (Repo.name == rk))
        if args.get("pr_number") is not None:
            stmt = stmt.where(BotReviewRun.pr_number == int(args["pr_number"]))
        if args.get("source") and args["source"] != "all":
            stmt = stmt.where(BotReviewRun.source == str(args["source"]))
        limit = max(1, min(int(args.get("limit", 25)), 100))
        offset = max(0, int(args.get("offset", 0)))
        rows = db.execute(stmt.order_by(BotReviewRun.started_at.desc()).offset(offset).limit(limit)).all()
        return {
            "items": [
                {
                    "id": r.id,
                    "source": r.source,
                    "repository": repo_name,
                    "pr_number": r.pr_number,
                    "pr_url": github_pr_url(repo_name, r.pr_number, ""),
                    "pr_author": r.pr_author_login,
                    "round_number": r.round_number,
                    "head_sha": r.head_sha,
                    "status": r.status,
                    "confidence_score": r.confidence_score,
                    "cost_usd": r.cost_usd,
                    "started_at": r.started_at.isoformat(),
                }
                for r, repo_name in rows
            ]
        }

    if name == "get_pr_review":
        run_id = int(args.get("run_id") or 0)
        run = db.get(BotReviewRun, run_id)
        if run is None:
            raise ValueError(f"Review run {run_id} not found.")
        repo_row = db.get(Repo, run.repo_id)
        if is_multi_org_strict(db, settings) and (repo_row is None or repo_row.org_id != org_id):
            raise ValueError(f"Review run {run_id} not found.")
        findings = db.scalars(
            select(BotFinding).where(BotFinding.run_id == run.id).order_by(BotFinding.id.asc())
        ).all()
        return {
            "id": run.id,
            "repository": repo_row.full_name if repo_row else "",
            "pr_number": run.pr_number,
            "round_number": run.round_number,
            "head_sha": run.head_sha,
            "status": run.status,
            "confidence_score": run.confidence_score,
            "impact_level": run.impact_level,
            "model": run.model,
            "thinking_level": run.thinking_level,
            "cost_usd": run.cost_usd,
            "summary_markdown": run.summary_markdown,
            "findings": [
                {
                    "id": f.id,
                    "path": f.path,
                    "start_line": f.start_line,
                    "end_line": f.end_line,
                    "severity": f.severity,
                    "status": f.status,
                    "status_reason": f.status_reason,
                    "resolved_by_pr_number": f.resolved_by_pr_number,
                    "resolved_by_pr_url": (
                        github_pr_url(repo_row.full_name, f.resolved_by_pr_number)
                        if repo_row and f.resolved_by_pr_number is not None
                        else None
                    ),
                    "resolved_by_commit_sha": f.resolved_by_commit_sha,
                    "resolved_by_commit_url": (
                        github_commit_url(repo_row.full_name, f.resolved_by_commit_sha)
                        if repo_row
                        else None
                    ),
                    "resolution_note": f.resolution_note,
                    "title": f.title,
                    "body": f.body,
                    "url": f.url,
                }
                for f in findings
            ],
        }

    if name == "get_pr_fix_plan":
        repo_arg = str(args.get("repo") or "").strip()
        pr_number = int(args.get("pr_number") or 0)
        include_ci = bool(args.get("include_ci_failures", True))
        if not repo_arg or pr_number < 1:
            raise ValueError("Both `repo` and positive `pr_number` are required.")
        repo_row = _resolve_scoped_repo(db, settings, repo_arg, org_id=org_id)
        if repo_row is None:
            raise ValueError(f"Repository '{repo_arg}' not found.")
        open_findings = db.scalars(
            select(BotFinding)
            .where(
                BotFinding.repo_id == repo_row.id,
                BotFinding.pr_number == pr_number,
                BotFinding.status == "open",
            )
            .order_by(BotFinding.severity.asc(), BotFinding.id.asc())
        ).all()
        ci_rows = (
            db.scalars(
                select(CiFailureAnalysis)
                .where(
                    CiFailureAnalysis.repo_id == repo_row.id,
                    CiFailureAnalysis.pr_number == pr_number,
                    CiFailureAnalysis.status == "completed",
                )
                .order_by(CiFailureAnalysis.id.desc())
                .limit(5)
            ).all()
            if include_ci
            else []
        )
        serialized_findings = [
            {
                "id": f.id,
                "path": f.path,
                "start_line": f.start_line,
                "end_line": f.end_line,
                "severity": f.severity,
                "is_security": bool(f.is_security),
                "title": f.title,
                "body": f.body,
                "suggested_fix": f.suggested_fix,
                "verification_note": f.verification_note,
                "kb_doc_path": f.kb_doc_path,
                "url": f.url,
                "agent_prompt": render_finding_agent_prompt(
                    path=f.path,
                    start_line=f.start_line,
                    end_line=f.end_line,
                    severity=f.severity,
                    title=f.title,
                    body=f.body,
                    suggested_fix=f.suggested_fix or "",
                    verification_note=f.verification_note or "",
                    repo_full_name=repo_row.full_name,
                    pr_number=pr_number,
                ),
            }
            for f in open_findings
        ]
        serialized_ci = [
            {
                "id": c.id,
                "workflow_run_id": c.workflow_run_id,
                "workflow_name": c.workflow_name,
                "workflow_url": c.workflow_url,
                "head_sha": c.head_sha,
                "classification": c.classification,
                "root_cause_summary": c.root_cause_summary,
                "suggested_fix": c.suggested_fix,
                "failing_jobs": c.failing_jobs_json or [],
                "matched_flakes": c.matched_flakes_json or [],
            }
            for c in ci_rows
        ]
        combined_prompt = (
            render_pr_fix_all_agent_prompt(
                serialized_findings,
                repo_full_name=repo_row.full_name,
                pr_number=pr_number,
                ci_failures=serialized_ci,
            )
            if (serialized_findings or serialized_ci)
            else f"No open Bisect findings or CI failures found for {repo_row.full_name}#{pr_number}."
        )
        return {
            "repository": repo_row.full_name,
            "pr_number": pr_number,
            "open_findings_count": len(serialized_findings),
            "findings": serialized_findings,
            "ci_failures": serialized_ci,
            "agent_prompt": combined_prompt,
            "untrustedContent": True,
            "notice": UNTRUSTED_NOTICE,
        }

    if name in ("list_security_findings", "list_test_health_findings"):
        from roe_bisect.server.auth import is_mcp_user_org_admin

        kind = AUDIT_KIND_SECURITY if name == "list_security_findings" else AUDIT_KIND_CI_TESTS
        caller_is_admin = is_mcp_user_org_admin(user, settings, db=db, org_id=org_id)
        return list_audit_findings(
            db,
            audit_kind=kind,
            repo_key=str(args["repo"]) if args.get("repo") else None,
            severity=str(args["severity"]) if args.get("severity") else None,
            category=str(args["category"]) if args.get("category") else None,
            action_type=str(args["action_type"]) if args.get("action_type") else None,
            risk_level=str(args["risk_level"]) if args.get("risk_level") else None,
            reachability=str(args["reachability"]) if args.get("reachability") else None,
            verification_status=(
                str(args["verification_status"]) if args.get("verification_status") else None
            ),
            status=str(args.get("status") or "active"),
            bundle_key=str(args["bundle_key"]) if args.get("bundle_key") else None,
            search=str(args["search"]) if args.get("search") else None,
            limit=max(1, min(int(args.get("limit", 50)), 100)),
            claim_ttl_hours=settings.audit_claim_ttl_hours,
            org_id=org_id,
            settings=settings,
            is_admin=caller_is_admin,
        )

    if name in ("claim_security_finding", "claim_test_health_finding"):
        from roe_bisect.server.auth import is_mcp_user_org_admin

        kind = AUDIT_KIND_SECURITY if name == "claim_security_finding" else AUDIT_KIND_CI_TESTS
        actor = str(user["login"]) if user and user.get("login") else "local"
        caller_is_admin = is_mcp_user_org_admin(user, settings, db=db, org_id=org_id)
        raw_ids = args.get("finding_ids")
        fids = [int(x) for x in raw_ids] if isinstance(raw_ids, list) else None
        return claim_audit_findings(
            db,
            settings,
            audit_kind=kind,
            actor_login=actor,
            finding_ids=fids,
            bundle_key=str(args["bundle_key"]) if args.get("bundle_key") else None,
            repo_key=str(args["repo"]) if args.get("repo") else None,
            org_id=org_id,
            is_admin=caller_is_admin,
        )

    if name in ("resolve_security_finding", "resolve_test_health_finding"):
        from roe_bisect.server.auth import is_mcp_user_org_admin

        kind = AUDIT_KIND_SECURITY if name == "resolve_security_finding" else AUDIT_KIND_CI_TESTS
        actor = str(user["login"]) if user and user.get("login") else "local"
        caller_is_admin = is_mcp_user_org_admin(user, settings, db=db, org_id=org_id)
        raw_ids = args.get("finding_ids")
        if not isinstance(raw_ids, list) or not raw_ids:
            raise ValueError("`finding_ids` must be a non-empty list of integers.")
        metrics_patch: dict[str, Any] | None = None
        if any(args.get(k) is not None for k in ("tests_removed", "duration_before_s", "duration_after_s")):
            metrics_patch = {}
            if args.get("tests_removed") is not None:
                metrics_patch["tests_removed"] = int(args["tests_removed"])
            if args.get("duration_before_s") is not None:
                metrics_patch["duration_before_s"] = float(args["duration_before_s"])
            if args.get("duration_after_s") is not None:
                metrics_patch["duration_after_s"] = float(args["duration_after_s"])
        return resolve_audit_findings(
            db,
            audit_kind=kind,
            finding_ids=[int(x) for x in raw_ids],
            actor_login=actor,
            resolution=str(args.get("resolution") or "resolved"),
            pr_number=int(args["pr_number"]) if args.get("pr_number") is not None else None,
            head_sha=str(args["head_sha"]) if args.get("head_sha") else None,
            reason=str(args["reason"]) if args.get("reason") else None,
            snooze_days=int(args.get("snooze_days", 30)),
            metrics_patch=metrics_patch,
            org_id=org_id,
            settings=settings,
            is_admin=caller_is_admin,
        )

    if name == "trigger_audit_autofix":
        from roe_bisect.server.auth import is_mcp_user_org_admin

        kind = str(args.get("audit_kind") or "").strip().lower()
        if kind not in (AUDIT_KIND_SECURITY, AUDIT_KIND_CI_TESTS):
            raise ValueError("`audit_kind` must be 'security' or 'ci_tests'.")
        actor = str(user["login"]) if user and user.get("login") else "local"
        caller_is_admin = is_mcp_user_org_admin(user, settings, db=db, org_id=org_id)
        raw_ids = args.get("finding_ids")
        fids = [int(x) for x in raw_ids] if isinstance(raw_ids, list) else None
        repo_row: Repo | None = None
        if args.get("repo"):
            repo_row = resolve_repo_row(db, str(args["repo"]), org_id=org_id, settings=settings)
        elif fids:
            first_f = db.get(RepoAuditFinding, fids[0])
            if first_f is not None:
                repo_row = db.get(Repo, first_f.repo_id)
        if repo_row is None or "/" not in repo_row.full_name or (
            is_multi_org_strict(db, settings) and (org_id is None or repo_row.org_id != org_id)
        ):
            raise ValueError("Repository not found. Pass `repo` or valid `finding_ids`.")
        if repo_row.is_archived:
            raise ValueError("Cannot open Auto-PR on an archived repository.")
        job, created = enqueue_autofix_job(
            db,
            settings,
            repo=repo_row,
            audit_kind=kind,
            requested_by=actor,
            finding_ids=fids,
            bundle_key=str(args["bundle_key"]) if args.get("bundle_key") else None,
            trigger_type="manual",
            is_admin=caller_is_admin,
        )
        if created:
            record_audit_log(
                db,
                actor_login=actor,
                action=f"audit.{kind}_autofix_requested",
                resource_type="autofix",
                resource_id=job.id,
                resource_label=repo_row.full_name,
                after={
                    "audit_kind": kind,
                    "job_id": job.id,
                    "finding_ids": job.finding_ids_json,
                    "bundle_key": job.bundle_key,
                    "via": "mcp",
                },
                org_id=repo_row.org_id if repo_row.org_id is not None else org_id,
            )
        db.commit()
        db.refresh(job)
        if created:
            dispatch_cloudflare_job(
                "autofix",
                job.id,
                repo_row.org_id if repo_row.org_id is not None else org_id,
                settings,
            )
        from roe_bisect.audits.autofix import autofix_job_has_restricted_findings

        is_redacted = not caller_is_admin and autofix_job_has_restricted_findings(db, job)
        return {
            "status": "queued" if created else "already_active",
            "job": serialize_autofix_job(job, repo_row.full_name, redacted=is_redacted),
        }

    if name == "list_audit_autofix_jobs":
        from roe_bisect.server.auth import is_mcp_user_org_admin

        kind = str(args.get("audit_kind") or "").strip().lower()
        if kind not in (AUDIT_KIND_SECURITY, AUDIT_KIND_CI_TESTS):
            raise ValueError("`audit_kind` must be 'security' or 'ci_tests'.")
        limit = max(1, min(int(args.get("limit", 30)), 100))
        caller_is_admin = is_mcp_user_org_admin(user, settings, db=db, org_id=org_id)
        stmt_af = (
            select(AuditAutofixJob, Repo.full_name)
            .join(Repo, Repo.id == AuditAutofixJob.repo_id)
            .where(AuditAutofixJob.audit_kind == kind)
        )
        if repo_org_clause is not None:
            stmt_af = stmt_af.where(repo_org_clause)
        if args.get("repo"):
            repo_row = resolve_repo_row(db, str(args["repo"]), org_id=org_id, settings=settings)
            if repo_row is None:
                return {"items": []}
            stmt_af = stmt_af.where(AuditAutofixJob.repo_id == repo_row.id)
        if args.get("status"):
            stmt_af = stmt_af.where(AuditAutofixJob.status == str(args["status"]).strip().lower())
        rows_af = db.execute(
            stmt_af.order_by(AuditAutofixJob.created_at.desc(), AuditAutofixJob.id.desc()).limit(limit)
        ).all()
        restricted_af_ids = (
            set() if caller_is_admin else restricted_autofix_job_ids(db, [j for j, _ in rows_af])
        )
        return {
            "items": [
                serialize_autofix_job(j, rname, redacted=(j.id in restricted_af_ids))
                for j, rname in rows_af
            ]
        }

    raise ValueError(f"Unknown tool: {name}")


def _call_server_kb_tool(
    db: Session,
    settings: Settings,
    name: str,
    args: dict[str, Any],
    *,
    org_id: int | None = None,
) -> dict[str, Any]:
    strict_multi_org = is_multi_org_strict(db, settings)
    repo_org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
    fs_svc = None if strict_multi_org else RoeKbService(settings.kb_dir, org=settings.github_org)

    if name == "list_knowledge_bases":
        snap_stmt = (
            select(KbSnapshot, Repo)
            .join(Repo, Repo.id == KbSnapshot.repo_id)
            .where(KbSnapshot.is_current.is_(True))
            .order_by(Repo.full_name)
        )
        if repo_org_clause is not None:
            snap_stmt = snap_stmt.where(repo_org_clause)
        snaps = db.execute(snap_stmt).all()
        items: list[dict[str, Any]] = []
        seen: set[str] = set()
        for snap, repo in snaps:
            seen.add(repo.name)
            seen.add(repo.full_name)
            counts = dict(
                db.execute(
                    select(KbDoc.section, func.count(KbDoc.id))
                    .where(KbDoc.snapshot_id == snap.id)
                    .group_by(KbDoc.section)
                ).all()
            )
            items.append(
                {
                    "namespaceId": repo.full_name,
                    "repoName": repo.full_name,
                    "versionId": snap.version_id,
                    "commitSha": snap.commit_sha,
                    "counts": counts,
                }
            )
        if fs_svc is not None:
            for entry in fs_svc.list_knowledge_bases(limit=100)["repositories"]:
                if entry["namespaceId"] not in seen and entry.get("repoName") not in seen:
                    items.append(entry)
        offset = max(0, int(args.get("offset", 0)))
        limit = max(1, min(int(args.get("limit", 20)), 100))
        page = items[offset : offset + limit]
        return {"contentGuidance": UNTRUSTED_NOTICE, "repositories": page, "total": len(items), "returned": len(page)}

    ns = str(args.get("namespaceId") or "").strip()
    if not ns:
        raise ValueError("namespaceId is required.")
    repo = _resolve_scoped_repo(db, settings, ns, org_id=org_id)
    snap = (
        db.scalar(select(KbSnapshot).where(KbSnapshot.repo_id == repo.id, KbSnapshot.is_current.is_(True)))
        if repo is not None
        else None
    )
    if name == "list_knowledge_base_documents":
        sections = args.get("sections")
        allowed = set(sections or VALID_SECTIONS)
        invalid = allowed - set(VALID_SECTIONS)
        if invalid:
            raise ValueError(f"Unsupported sections: {sorted(invalid)}")
        if snap is not None and repo is not None:
            docs = db.scalars(select(KbDoc).where(KbDoc.snapshot_id == snap.id)).all()
            filtered_raw = [
                {"section": d.section, "path": d.path, "title": d.title, "globs": d.globs}
                for d in docs
                if d.path == "index.md" or d.path.split("/", 1)[0] in allowed
            ]
            categories, enriched = build_taxonomy_view(filtered_raw, snap.manifest_json)
            paths = [str(item["path"]) for item in enriched]
            offset = max(0, int(args.get("offset", 0)))
            limit = max(1, min(int(args.get("limit", 100)), 100))
            page = paths[offset : offset + limit]
            res_payload: dict[str, Any] = {
                "contentGuidance": UNTRUSTED_NOTICE,
                "namespaceId": repo.full_name,
                "repoName": repo.full_name,
                "versionId": snap.version_id,
                "documentPaths": page,
                "total": len(paths),
                "returned": len(page),
            }
            if "docs" in allowed and categories:
                res_payload["categories"] = categories
            return res_payload
        if fs_svc is None:
            raise ValueError(f"Knowledge base not found: {ns!r}")
        return fs_svc.list_documents(ns, sections=sections, limit=int(args.get("limit", 100)), offset=int(args.get("offset", 0)))

    if name == "get_knowledge_base_document":
        raw_path = str(args.get("path") or "").strip()
        cleaned = normalize_kb_rel_path(raw_path)
        if cleaned is None:
            raise ValueError("Invalid params: path must be index.md or under docs/, reverts/, or learnings/.")
        start_line = int(args["start_line"]) if args.get("start_line") is not None else None
        end_line = int(args["end_line"]) if args.get("end_line") is not None else None
        if snap is not None and repo is not None:
            available_paths = list(
                db.scalars(select(KbDoc.path).where(KbDoc.snapshot_id == snap.id)).all()
            )
            resolved_path = resolve_doc_path(cleaned, available_paths, snap.manifest_json)
            if resolved_path is None:
                raise ValueError("Knowledge base document not found")
            doc = db.scalar(select(KbDoc).where(KbDoc.snapshot_id == snap.id, KbDoc.path == resolved_path))
            if doc is None:
                raise ValueError("Knowledge base document not found")
            _, enriched = build_taxonomy_view(
                [{"section": doc.section, "path": doc.path, "title": doc.title, "globs": doc.globs}],
                snap.manifest_json,
            )
            meta = enriched[0] if enriched else {}
            doc_dict: dict[str, Any] = {
                "namespaceId": repo.full_name,
                "repoName": repo.full_name,
                "path": doc.path,
                "section": doc.section,
                "title": doc.title,
                "characterCount": doc.character_count,
                "content": _slice_lines(doc.content, start_line, end_line),
            }
            if meta.get("category"):
                doc_dict["category"] = meta["category"]
                doc_dict["categoryTitle"] = meta.get("category_title")
            if meta.get("summary"):
                doc_dict["summary"] = meta["summary"]
            if doc.path != cleaned:
                doc_dict["resolvedFrom"] = cleaned
            return {
                "document": doc_dict,
                "untrustedContent": True,
                "notice": UNTRUSTED_NOTICE,
            }
        if fs_svc is None:
            raise ValueError(f"Knowledge base not found: {ns!r}")
        res = fs_svc.get_document(ns, cleaned, max_chars=250_000)
        res["document"]["content"] = _slice_lines(res["document"]["content"], start_line, end_line)
        return res

    query = str(args.get("query") or "").strip()
    if len(query) < 2:
        raise ValueError("query must be at least 2 characters.")
    sections = args.get("sections")
    limit = max(1, min(int(args.get("limit", 10)), 50))
    if snap is not None and repo is not None:
        allowed = set(sections or VALID_SECTIONS)
        needle = query.lower()
        docs = db.scalars(select(KbDoc).where(KbDoc.snapshot_id == snap.id)).all()
        results = []
        for d in docs:
            if d.path != "index.md" and d.path.split("/", 1)[0] not in allowed:
                continue
            matches = []
            for idx, line in enumerate(d.content.splitlines(), start=1):
                if needle in line.lower():
                    matches.append({"lineNumber": idx, "snippet": line[:320]})
                    if len(matches) >= 3:
                        break
            if matches:
                results.append({"path": d.path, "section": d.section, "matches": matches})
        return {
            "namespaceId": repo.full_name,
            "query": query,
            "results": results[:limit],
            "total": len(results),
            "returned": min(len(results), limit),
            "untrustedContent": True,
            "notice": UNTRUSTED_NOTICE,
        }
    if fs_svc is None:
        raise ValueError(f"Knowledge base not found: {ns!r}")
    return fs_svc.search(ns, query, sections=sections, limit=limit)


def record_local_prereview(
    db: Session,
    settings: Settings,
    *,
    user: dict[str, Any] | None,
    payload: dict[str, Any],
    org_id: int | None = None,
) -> dict[str, Any]:
    repo_key = str(payload.get("repo") or "").strip()
    head_sha = str(payload.get("head_sha") or "").strip().lower()
    if not repo_key:
        raise ValueError("`repo` is required.")
    if not head_sha or not SHA_RE.match(head_sha):
        raise ValueError("`head_sha` must be a valid 7–64 character git commit SHA.")
    repo_row = _resolve_scoped_repo(db, settings, repo_key, org_id=org_id)
    if repo_row is None:
        raise ValueError(f"Repository not found in Bisect: {repo_key!r}")

    lenses = sorted(
        {
            str(x).strip().upper()
            for x in (payload.get("lenses_completed") or [])
            if str(x).strip().upper() in {"A", "B", "C", "D"}
        }
    )
    score = int(payload.get("local_confidence_score") or 0)
    if not (1 <= score <= 5):
        raise ValueError("`local_confidence_score` must be between 1 and 5.")
    files_reviewed = [
        str(f).strip().lstrip("./")
        for f in (payload.get("files_reviewed") or [])[:400]
        if str(f).strip()
    ]
    kb_docs_read = [
        str(d).strip().lstrip("/")
        for d in (payload.get("kb_docs_read") or [])[:100]
        if str(d).strip()
    ]
    fixed = [
        {
            "path": str(item.get("path") or "")[:300],
            "severity": str(item.get("severity") or "P2")[:8],
            "title": str(item.get("title") or "")[:200],
            "resolution": str(item.get("resolution") or "")[:500],
        }
        for item in (payload.get("issues_found_and_fixed") or [])[:50]
        if isinstance(item, dict)
    ]
    remaining = [
        {
            "path": str(item.get("path") or "")[:300],
            "start_line": int(item["start_line"]) if item.get("start_line") is not None else None,
            "severity": str(item.get("severity") or "P2")[:8],
            "title": str(item.get("title") or "")[:200],
            "reason": str(item.get("reason") or "")[:500],
        }
        for item in (payload.get("remaining_findings") or [])[:50]
        if isinstance(item, dict)
    ]
    reviewer_login = (
        str(user["login"])
        if user and user.get("login")
        else (
            str(payload.get("reviewer_login") or "local-dev").strip()[:128]
            if not settings.auth_enabled
            else "unknown"
        )
    )
    base_sha_raw = str(payload.get("base_sha") or "").strip().lower() or None
    tree_sha_raw = str(payload.get("tree_sha") or "").strip().lower() or None
    row = LocalPrereview(
        repo_id=repo_row.id,
        pr_number=int(payload["pr_number"]) if payload.get("pr_number") is not None else None,
        branch=str(payload.get("branch") or "").strip()[:256],
        base_sha=base_sha_raw if (base_sha_raw and SHA_RE.match(base_sha_raw)) else None,
        head_sha=head_sha,
        tree_sha=tree_sha_raw if (tree_sha_raw and SHA_RE.match(tree_sha_raw)) else None,
        reviewer_login=reviewer_login,
        client_name=str(payload.get("client_name") or "mcp").strip()[:64] or "mcp",
        model_name=str(payload.get("model_name") or "").strip()[:128] or None,
        lenses_completed=lenses,
        verifier_completed=bool(payload.get("verifier_completed", False)),
        prechecks_run=bool(payload.get("prechecks_run", False)),
        precheck_warnings_count=max(0, int(payload.get("precheck_warnings_count", 0))),
        files_reviewed=files_reviewed,
        kb_docs_read=kb_docs_read,
        issues_found_and_fixed=fixed,
        remaining_findings=remaining,
        local_confidence_score=score,
        notes=str(payload.get("notes") or "").strip()[:4000] or None,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return serialize_prereview(row, repo_row.full_name)


def query_local_prereviews(
    db: Session,
    *,
    repo_key: str | None = None,
    pr_number: int | None = None,
    head_sha: str | None = None,
    reviewer: str | None = None,
    limit: int = 15,
    offset: int = 0,
    org_id: int | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    stmt = select(LocalPrereview, Repo.full_name).join(Repo, Repo.id == LocalPrereview.repo_id)
    if settings is not None:
        org_clause = org_id_filter_clause(Repo.org_id, org_id, db, settings)
        if org_clause is not None:
            stmt = stmt.where(org_clause)
    elif org_id is not None:
        stmt = stmt.where(Repo.org_id == org_id)
    if repo_key:
        rk = repo_key.strip()
        stmt = stmt.where((Repo.full_name == rk) | (Repo.name == rk))
    if pr_number is not None:
        stmt = stmt.where(LocalPrereview.pr_number == pr_number)
    if head_sha:
        stmt = stmt.where(LocalPrereview.head_sha == head_sha.strip().lower())
    if reviewer:
        stmt = stmt.where(func.lower(LocalPrereview.reviewer_login) == reviewer.strip().lower())
    cap = max(1, min(limit, 50))
    safe_offset = max(0, int(offset))
    rows = db.execute(
        stmt.order_by(LocalPrereview.id.desc()).offset(safe_offset).limit(cap)
    ).all()
    return {"items": [serialize_prereview(row, repo_name) for row, repo_name in rows]}


def dispatch_jsonrpc(
    req: dict[str, Any], tool_handler: Callable[[str, dict[str, Any]], dict[str, Any]]
) -> dict[str, Any] | None:
    """Process one MCP JSON-RPC 2.0 request; return `None` for notifications."""
    is_notification = "id" not in req
    req_id = req.get("id")
    method = str(req.get("method") or "")
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

    if is_notification or method.startswith("notifications/"):
        return None

    try:
        if method == "initialize":
            requested = str(params.get("protocolVersion") or "")
            version = (
                requested
                if requested in SUPPORTED_PROTOCOL_VERSIONS
                else SUPPORTED_PROTOCOL_VERSIONS[0]
            )
            result: Any = {
                "protocolVersion": version,
                "capabilities": {"tools": {}, "prompts": {}},
                "serverInfo": {"name": "bisect", "version": "0.1.0"},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS_MANIFEST}
        elif method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            data = tool_handler(tool_name, tool_args)
            result = {"content": [{"type": "text", "text": json.dumps(data)}]}
        elif method == "prompts/list":
            result = {"prompts": PROMPTS_MANIFEST}
        elif method == "prompts/get":
            result = render_prompt(str(params.get("name") or ""), params.get("arguments"))
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        return {"jsonrpc": "2.0", "id": req_id, "result": result}
    except Exception as exc:
        if method == "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": str(exc)}]},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": str(exc)},
        }


def serve_stdio(
    server_url: str = DEFAULT_SERVER_URL,
    *,
    token: str | None = None,
    creds_path: Path = DEFAULT_CREDENTIALS_PATH,
) -> None:
    client = LocalBisectMcpClient(server_url=server_url, token=token, creds_path=creds_path)
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(req, dict):
            continue
        resp = dispatch_jsonrpc(req, client.call_tool)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
