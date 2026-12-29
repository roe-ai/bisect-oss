"""Retroactive versioned changelog for Bisect with cached live GitHub merged-PR auto-sync."""
from __future__ import annotations

import logging
import re
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from roe_bisect.config import Settings
from roe_bisect.github_app import create_github_client

logger = logging.getLogger(__name__)

CURRENT_VERSION = "1.0.0"
CHANGELOG_REPO_DEFAULT = "roe-ai/bisect-oss"
LIVE_SYNC_TTL_SECONDS = 300.0
REFRESH_COOLDOWN_SECONDS = 30.0
VALID_CATEGORIES: frozenset[str] = frozenset(
    {"feature", "security", "ui", "mcp", "infra", "perf", "fix"}
)


@dataclass(frozen=True, slots=True)
class ChangelogLink:
    label: str
    href: str


@dataclass(frozen=True, slots=True)
class ChangelogHighlight:
    text: str
    links: tuple[ChangelogLink, ...] = ()


@dataclass(frozen=True, slots=True)
class ChangelogEntry:
    pr_number: int | None
    title: str
    summary: str
    category: str
    date: str
    author: str = "bisect"
    links: tuple[ChangelogLink, ...] = ()


@dataclass(frozen=True, slots=True)
class ChangelogRelease:
    version: str
    date: str
    title: str
    summary: str
    highlights: tuple[ChangelogHighlight, ...]
    entries: tuple[ChangelogEntry, ...]


def _safe_internal_href(raw: str | None) -> str | None:
    cleaned = (raw or "").strip()
    if not cleaned or not cleaned.startswith("/") or cleaned.startswith("//"):
        return None
    if any(ord(ch) < 32 or ch.isspace() for ch in cleaned):
        return None
    return cleaned


def _serialize_links(links: Sequence[ChangelogLink]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for link in links:
        href = _safe_internal_href(link.href)
        label = (link.label or "").strip()
        if not href or not label or href in seen:
            continue
        seen.add(href)
        out.append({"label": label, "href": href})
    return out


CURATED_RELEASES: tuple[ChangelogRelease, ...] = (
    ChangelogRelease(
        version="1.0.0",
        date="2026-12-14",
        title="Runtime Verification, Incident Dossiers, Slack Bot & Eval Gate",
        summary=(
            "Completed Milestone 5: opt-in read-only worktree verification, SSRF-hardened preview "
            "deployment smoke checks, Sentry/Datadog incident ingestion into roe-kb dossiers, "
            "interactive Slack @bisect Q&A, CODEOWNERS reviewer routing, and a deterministic offline eval gate."
        ),
        highlights=(
            ChangelogHighlight(
                text="Opt-in read-only Python AST & ruff worktree checks injected into PR review context",
                links=(ChangelogLink("Repo guardrails", "/settings"),),
            ),
            ChangelogHighlight(
                text="SSRF-hardened GitHub deployment_status preview smoke checks with DNS-pinned TLS SNI",
                links=(ChangelogLink("Repo guardrails", "/settings"),),
            ),
            ChangelogHighlight(
                text="Encrypted Sentry & Datadog incident webhooks that synthesize reverts/ KB dossiers",
                links=(
                    ChangelogLink("Integrations", "/settings?tab=integrations"),
                    ChangelogLink("Knowledge base", "/kb"),
                ),
            ),
            ChangelogHighlight(
                text="Interactive Slack Events API @bisect bot grounded in roe-kb and PR history",
                links=(ChangelogLink("Integrations", "/settings?tab=integrations"),),
            ),
            ChangelogHighlight(
                text="CODEOWNERS + git-history human reviewer routing and deterministic CI eval-gate",
            ),
        ),
        entries=(
            ChangelogEntry(
                pr_number=53,
                title="Worktree runtime verification, preview smoke checks, incident dossiers, Slack bot, reviewer routing, and eval gate",
                summary=(
                    "Added read-only worktree verification, SSRF-guarded preview smoke checks, "
                    "Sentry/Datadog incident webhook dossiers, interactive Slack Events API bot, "
                    "CODEOWNERS/git-history reviewer routing, and the roe-bisect eval-gate CI workflow."
                ),
                category="feature",
                date="2026-12-14",
                links=(
                    ChangelogLink("Integrations", "/settings?tab=integrations"),
                    ChangelogLink("Repo guardrails", "/settings"),
                ),
            ),
        ),
    ),
    ChangelogRelease(
        version="0.9.0",
        date="2026-12-14",
        title="4-Tab PR Review Cockpit, Editable KB, Command Palette & Weekly Digests",
        summary=(
            "Turned /pulls into an interactive 4-tab PR review workspace with Code Tour and Agent Chat, "
            "made Knowledge Base docs editable with GitHub line citations, and added Cmd+K navigation, "
            "per-developer review pause toggles, and Weekly PR Digests."
        ),
        highlights=(
            ChangelogHighlight(
                text="4-tab PR Cockpit on /pulls: Overview (live CI/mergeability), Code Tour, Diff viewer & Agent Chat",
                links=(ChangelogLink("Code reviews", "/pulls"),),
            ),
            ChangelogHighlight(
                text="Assessed Risks & behavior-grouped Code Tour in PR reviews",
            ),
            ChangelogHighlight(
                text="Editable /kb Markdown editor with clickable GitHub line-range citations",
                links=(ChangelogLink("Knowledge base", "/kb"),),
            ),
            ChangelogHighlight(
                text="Global Cmd+K Command Palette, per-user Auto-review pause switch, and Weekly PR Digest",
                links=(
                    ChangelogLink("GitHub users", "/analytics/users"),
                    ChangelogLink("Notifications", "/settings?tab=notifications"),
                ),
            ),
        ),
        entries=(
            ChangelogEntry(
                pr_number=52,
                title="PR cockpit, editable KB, Cmd+K palette, per-user pause, and weekly PR digest",
                summary=(
                    "Shipped Assessed Risks, behavior-grouped Code Tour, 4-tab /pulls cockpit with "
                    "grounded Agent Chat, editable /kb docs with line citations, Cmd+K Command Palette, "
                    "per-developer pause/resume switch in /analytics/users, and Weekly PR Digest."
                ),
                category="ui",
                date="2026-12-14",
                links=(
                    ChangelogLink("Code reviews", "/pulls"),
                    ChangelogLink("Knowledge base", "/kb"),
                    ChangelogLink("GitHub users", "/analytics/users"),
                ),
            ),
        ),
    ),
    ChangelogRelease(
        version="0.8.0",
        date="2026-12-14",
        title="AI Agent Fix Prompts, @bisect fix Remediation & CI Failure Forensics",
        summary=(
            "Enabled one-click remediation handoffs for coding agents, automated @bisect fix and "
            "@bisect fix-ci branch remediation, and opt-in GitHub Actions CI failure root-cause analysis."
        ),
        highlights=(
            ChangelogHighlight(
                text="Collapsible Prompt for AI Agents on GitHub PR comments & /pulls, plus MCP get_pr_fix_plan",
                links=(
                    ChangelogLink("Code reviews", "/pulls"),
                    ChangelogLink("Connect MCP", "/mcp"),
                ),
            ),
            ChangelogHighlight(
                text="@bisect fix and @bisect fix-ci push fixes directly to same-repo PR branches (stacked-PR fallback)",
            ),
            ChangelogHighlight(
                text="Opt-in workflow_run CI failure forensics posting concise root-cause summaries on PRs",
                links=(ChangelogLink("Repo guardrails", "/settings"),),
            ),
        ),
        entries=(
            ChangelogEntry(
                pr_number=51,
                title="AI agent fix prompts, @bisect fix/fix-ci remediation, and CI failure forensics",
                summary=(
                    "Added Prompt for AI Agents blocks, MCP get_pr_fix_plan + bisect_fix_pr_findings "
                    "prompt, automated @bisect fix / fix-ci PR remediation, and opt-in workflow_run CI forensics."
                ),
                category="feature",
                date="2026-12-14",
                links=(ChangelogLink("Code reviews", "/pulls"),),
            ),
        ),
    ),
    ChangelogRelease(
        version="0.7.0",
        date="2026-12-14",
        title="Cross-Repo Clusters, Linear Context, Parallel Swarm & Per-Repo Controls",
        summary=(
            "Connected interdependent repositories via shared KB clusters, added encrypted Linear ticket "
            "context and parallel specialist swarm mode, and introduced granular per-repo guardrails."
        ),
        highlights=(
            ChangelogHighlight(
                text="Cross-Repo Context Clusters load sibling repo KB docs automatically during reviews",
                links=(ChangelogLink("Cross-repo clusters", "/rules?tab=clusters"),),
            ),
            ChangelogHighlight(
                text="Encrypted Linear integration grounds PR reviews against linked ticket intent",
                links=(ChangelogLink("Integrations", "/settings?tab=integrations"),),
            ),
            ChangelogHighlight(
                text="Parallel swarm review mode, strictness levels, path-based effort routing & auto-merge caps",
                links=(ChangelogLink("Repo guardrails", "/settings"),),
            ),
        ),
        entries=(
            ChangelogEntry(
                pr_number=50,
                title="Cross-repo clusters, Linear context, swarm mode, and per-repo controls",
                summary=(
                    "Added Cross-Repo Clusters, encrypted Linear ticket context, parallel swarm mode, "
                    "per-repo strictness/summary/routing rules, and fail-closed auto-merge impact caps & branch allowlists."
                ),
                category="feature",
                date="2026-12-14",
                links=(
                    ChangelogLink("Cross-repo clusters", "/rules?tab=clusters"),
                    ChangelogLink("Integrations", "/settings?tab=integrations"),
                ),
            ),
        ),
    ),
    ChangelogRelease(
        version="0.6.0",
        date="2026-12-14",
        title="Interactive @bisect Threads, @bisect remember, Scoped Rules & Mermaid v11 Fix",
        summary=(
            "Made inline review threads conversational, added natural-language rule teaching directly "
            "from PR comments, introduced glob-scoped rules with MCP CRUD, and fixed GitHub Mermaid rendering."
        ),
        highlights=(
            ChangelogHighlight(
                text="Reply with @bisect in inline finding threads to verify fixes or discuss trade-offs",
            ),
            ChangelogHighlight(
                text="Teach persistent org/repo rules directly from PRs using @bisect remember",
                links=(ChangelogLink("Rules", "/rules"),),
            ),
            ChangelogHighlight(
                text="Glob-scoped rules (file_globs + rule:#id attribution), MCP rule CRUD & tabbed /rules UI",
                links=(ChangelogLink("Rules", "/rules"),),
            ),
            ChangelogHighlight(
                text="Mermaid v11 sanitizer & static validator eliminating broken GitHub PR summary diagrams",
            ),
        ),
        entries=(
            ChangelogEntry(
                pr_number=49,
                title="Interactive @bisect threads, @bisect remember, glob-scoped rules, and MCP rule CRUD",
                summary=(
                    "Shipped @bisect inline thread replies, @bisect remember rule teaching, explicit "
                    "effort overrides, glob-scoped rules, MCP rule CRUD, tabbed /rules UI, and Mermaid v11 sanitization."
                ),
                category="feature",
                date="2026-12-14",
                links=(ChangelogLink("Rules", "/rules"),),
            ),
        ),
    ),
    ChangelogRelease(
        version="0.5.0",
        date="2026-12-14",
        title="Strict 5/5 GitHub Gate, Streaming Watchdog, Performance & Security Hardening",
        summary=(
            "Hardened worker execution and web dependencies, streamlined Settings and Audit pages, "
            "automated GitHub branch ruleset gating, and made large dashboard tables fast and lightweight."
        ),
        highlights=(
            ChangelogHighlight(
                text="Strict 5/5 Gate with automated GitHub branch ruleset creation & allow_auto_merge sync",
                links=(ChangelogLink("Repositories", "/settings"),),
            ),
            ChangelogHighlight(
                text="Streaming NDJSON watchdog, per-run HOME isolation, and worker heartbeats for agy",
            ),
            ChangelogHighlight(
                text="Lightweight dashboard polling, paginated large tables, and web dependency security upgrades",
            ),
            ChangelogHighlight(
                text="Automated Mermaid v11 validation and repair for generated roe-kb documentation",
                links=(ChangelogLink("Knowledge base", "/kb"),),
            ),
        ),
        entries=(
            ChangelogEntry(
                pr_number=48,
                title="Prevent pytest from spawning real agy CLI and touching macOS Keychain",
                summary="Hardened local test isolation so pytest never invokes live agy CLI or system Keychain.",
                category="infra",
                date="2026-12-14",
            ),
            ChangelogEntry(
                pr_number=47,
                title="Make dashboard polling, large tables, and audit APIs lightweight and reliable",
                summary="Added visibility/idle-aware polling, server pagination, and lean payloads for dashboard tables.",
                category="perf",
                date="2026-12-14",
            ),
            ChangelogEntry(
                pr_number=46,
                title="Upgrade web dependencies and isolate semgrep CLI tool",
                summary="Upgraded frontend dependencies to remediate advisories and isolated Semgrep CLI execution.",
                category="security",
                date="2026-12-14",
            ),
            ChangelogEntry(
                pr_number=45,
                title="Streaming NDJSON watchdog, per-run HOME isolation, and worker heartbeats",
                summary="Added live NDJSON stall detection, isolated per-run agy HOME directories, and worker heartbeat renewals.",
                category="infra",
                date="2026-12-13",
            ),
            ChangelogEntry(
                pr_number=44,
                title="Shorten Alembic revision 0014 ID to fit VARCHAR(32)",
                summary="Fixed Alembic revision identifier length to stay safely within alembic_version column bounds.",
                category="fix",
                date="2026-12-12",
            ),
            ChangelogEntry(
                pr_number=43,
                title="Simplify merge settings to strict 5/5 gate with GitHub ruleset sync",
                summary="Unified merge controls into a single Strict 5/5 Gate with automated GitHub ruleset synchronization.",
                category="feature",
                date="2026-12-12",
                links=(ChangelogLink("Repositories", "/settings"),),
            ),
            ChangelogEntry(
                pr_number=42,
                title="Validate and auto-repair generated KB docs and Mermaid v11 diagrams",
                summary="Added deterministic validation and auto-repair for generated roe-kb Markdown and Mermaid diagrams.",
                category="fix",
                date="2026-12-12",
                links=(ChangelogLink("Knowledge base", "/kb"),),
            ),
            ChangelogEntry(
                pr_number=41,
                title="Simplify Security and CI/CD Test pages with clear fix workflows",
                summary="Streamlined Security and CI/CD Test audit dashboards with clearer remediation and Auto-PR workflows.",
                category="ui",
                date="2026-12-12",
                links=(
                    ChangelogLink("Security", "/security"),
                    ChangelogLink("CI/CD & Tests", "/ci-tests"),
                ),
            ),
            ChangelogEntry(
                pr_number=40,
                title="Simplify and clean up Settings pages and CLI/API switcher",
                summary="Reorganized /settings into clean tabs with a unified CLI/API backend switcher.",
                category="ui",
                date="2026-12-12",
                links=(ChangelogLink("Review engine", "/settings?tab=reviewer"),),
            ),
        ),
    ),
    ChangelogRelease(
        version="0.4.0",
        date="2026-12-12",
        title="Live SSE Review Queue, CLI Quota Tracking & Adaptive Analytics",
        summary=(
            "Added real-time Server-Sent Events streaming on /pulls, calibrated Antigravity CLI 5h/weekly "
            "quota accounting with automatic Gemini API failover, and reworked analytics for CLI workloads."
        ),
        highlights=(
            ChangelogHighlight(
                text="Real-time SSE review queue updates on /pulls with live job status",
                links=(ChangelogLink("Code reviews", "/pulls"),),
            ),
            ChangelogHighlight(
                text="Calibrated Antigravity CLI 5h & weekly quota tracking with automatic Gemini API backup",
                links=(ChangelogLink("Usage & spend", "/analytics/usage"),),
            ),
            ChangelogHighlight(
                text="CLI-adaptive analytics rework, faster throughput optimizations, and RoeLogo loaders",
                links=(ChangelogLink("Overview", "/analytics"),),
            ),
        ),
        entries=(
            ChangelogEntry(
                pr_number=39,
                title="Reconcile CLI quota windows, optimize analytics performance, and add RoeLogo loaders",
                summary="Aligned 5h/weekly CLI quota window reconciliation, sped up analytics queries, and added branded loaders.",
                category="perf",
                date="2026-12-12",
                links=(ChangelogLink("Usage & spend", "/analytics/usage"),),
            ),
            ChangelogEntry(
                pr_number=38,
                title="Bump pinned AGY_VERSION to 1.5.30",
                summary="Updated pinned Antigravity CLI release with checksum verification.",
                category="infra",
                date="2026-12-12",
            ),
            ChangelogEntry(
                pr_number=37,
                title="Keep gemini-4-neon on low-effort CLI reviews",
                summary="Preserved gemini-4-neon model consistency when stepping down CLI reviews to low effort.",
                category="fix",
                date="2026-12-12",
            ),
            ChangelogEntry(
                pr_number=35,
                title="CLI-adaptive analytics rework and lean CLI throughput optimizations",
                summary="Adapted /analytics/usage for CLI quota plans and trimmed redundant CLI prompt overhead.",
                category="perf",
                date="2026-12-12",
                links=(ChangelogLink("Usage & spend", "/analytics/usage"),),
            ),
            ChangelogEntry(
                pr_number=34,
                title="Optimize CLI speed/parity, tighten failover timeouts, and auto-reset quota calibration",
                summary="Improved agy review latency, tightened Gemini failover timeouts, and auto-reset calibration on tier changes.",
                category="perf",
                date="2026-12-12",
            ),
            ChangelogEntry(
                pr_number=33,
                title="Antigravity CLI quota usage % tracking and live polling on Pulls & Bugs",
                summary="Tracked per-run CLI quota percentages and surfaced live status updates on /pulls and /analytics/bugs.",
                category="feature",
                date="2026-12-12",
                links=(
                    ChangelogLink("Code reviews", "/pulls"),
                    ChangelogLink("Bugs caught", "/analytics/bugs"),
                ),
            ),
            ChangelogEntry(
                pr_number=32,
                title="SSE live review queue on /pulls and agy CLI hardening with Gemini API backup",
                summary="Shipped Server-Sent Events streaming for active review queues and hardened agy-to-Gemini failover.",
                category="feature",
                date="2026-12-12",
                links=(ChangelogLink("Code reviews", "/pulls"),),
            ),
        ),
    ),
    ChangelogRelease(
        version="0.3.0",
        date="2026-12-11",
        title="Antigravity CLI Runtime, Scheduled Security/CI Audits, Auto-PR & Zero-Downtime Deploys",
        summary=(
            "Added dual-backend review execution (Antigravity CLI + Gemini API), scheduled repository "
            "Security and CI/CD Test Hygiene audits with opt-in Auto-PR self-healing, and blue/green deploys."
        ),
        highlights=(
            ChangelogHighlight(
                text="Admin runtime switcher between Antigravity CLI and Gemini API with dashboard credential management",
                links=(ChangelogLink("Review engine", "/settings?tab=reviewer"),),
            ),
            ChangelogHighlight(
                text="Scheduled Security and CI/CD Test Hygiene audits with opt-in Auto-PR & CI self-healing",
                links=(
                    ChangelogLink("Security", "/security"),
                    ChangelogLink("CI/CD & Tests", "/ci-tests"),
                ),
            ),
            ChangelogHighlight(
                text="Zero-downtime blue/green rolling deploy script, OnCall Slack alerts, and local-timezone UI",
                links=(ChangelogLink("Notifications", "/settings?tab=notifications"),),
            ),
        ),
        entries=(
            ChangelogEntry(
                pr_number=31,
                title="Opt-in Auto-PR & self-heal for Security and CI/CD & Test audits",
                summary="Added automated fix branch/PR generation with CI self-heal loops for Security and Test Hygiene findings.",
                category="feature",
                date="2026-12-11",
                links=(
                    ChangelogLink("Security", "/security"),
                    ChangelogLink("CI/CD & Tests", "/ci-tests"),
                ),
            ),
            ChangelogEntry(
                pr_number=30,
                title="Display local-timezone dates, times, and job schedules",
                summary="Converted dashboard timestamps and scheduled UTC audit times to the viewer's local timezone.",
                category="ui",
                date="2026-12-11",
            ),
            ChangelogEntry(
                pr_number=29,
                title="Zero-downtime rolling deploy and OnCall Slack settings UI",
                summary="Introduced blue/green rolling deploys for api/web and encrypted OnCall Slack webhook configuration.",
                category="infra",
                date="2026-12-11",
                links=(ChangelogLink("Notifications", "/settings?tab=notifications"),),
            ),
            ChangelogEntry(
                pr_number=28,
                title="Use non-empty 'unchanged' sentinel in Gemini verifier enum",
                summary="Fixed Gemini structured-output enum validation during audit finding verification.",
                category="fix",
                date="2026-12-11",
            ),
            ChangelogEntry(
                pr_number=27,
                title="Repair KB index loading, Gemini schemas, and Semgrep YAML",
                summary="Resolved audit KB index resolution, response schema edges, and Semgrep rule parsing.",
                category="fix",
                date="2026-12-11",
            ),
            ChangelogEntry(
                pr_number=26,
                title="Add scheduled Security and CI/CD Test Hygiene reviews",
                summary="Launched recurring repository-wide Security and CI/CD Test Health audits with claim/resolve workflows.",
                category="security",
                date="2026-12-11",
                links=(
                    ChangelogLink("Security", "/security"),
                    ChangelogLink("CI/CD & Tests", "/ci-tests"),
                ),
            ),
            ChangelogEntry(
                pr_number=25,
                title="Harden agy credential install and login lifecycle",
                summary="Hardened Antigravity CLI credential storage, permissions, and verification lifecycle.",
                category="security",
                date="2026-12-11",
            ),
            ChangelogEntry(
                pr_number=24,
                title="Manage the Antigravity CLI credential from the dashboard",
                summary="Added admin UI to connect, inspect, and rotate Antigravity CLI credentials safely.",
                category="feature",
                date="2026-12-11",
                links=(ChangelogLink("Review engine", "/settings?tab=reviewer"),),
            ),
            ChangelogEntry(
                pr_number=23,
                title="Admin runtime switch for the review backend",
                summary="Allowed org admins to switch live between Antigravity CLI and Gemini API backends without redeploying.",
                category="feature",
                date="2026-12-11",
                links=(ChangelogLink("Review engine", "/settings?tab=reviewer"),),
            ),
            ChangelogEntry(
                pr_number=22,
                title="Add a backend switch and keep both credentials configured",
                summary="Supported configuring both Antigravity CLI and Gemini API credentials side-by-side for instant failover.",
                category="infra",
                date="2026-12-11",
            ),
            ChangelogEntry(
                pr_number=21,
                title="Pin and checksum-verify the agy release download",
                summary="Pinned the Antigravity CLI version in Docker builds with SHA-256 checksum verification.",
                category="security",
                date="2026-12-11",
            ),
            ChangelogEntry(
                pr_number=20,
                title="Run production reviews through the Antigravity CLI",
                summary="Integrated headless Antigravity CLI execution into production review workers.",
                category="infra",
                date="2026-12-11",
            ),
        ),
    ),
    ChangelogRelease(
        version="0.2.0",
        date="2026-12-11",
        title="Bisect MCP Server, Local Pre-Reviews, Org Admin RBAC & KB Reader",
        summary=(
            "Launched the Bisect MCP server for IDE local pre-reviews with automatic effort step-down, "
            "built the /mcp onboarding page, introduced GitHub org-admin RBAC with audit logging, and "
            "upgraded the /kb documentation reader."
        ),
        highlights=(
            ChangelogHighlight(
                text="Bisect MCP server with 4-lens local pre-review receipts and automatic GitHub effort step-down",
                links=(ChangelogLink("Connect MCP", "/mcp"),),
            ),
            ChangelogHighlight(
                text="/mcp onboarding dashboard with single-use setup codes, revocable tokens, and Antigravity/Claude/Cursor/Codex tabs",
                links=(ChangelogLink("Connect MCP", "/mcp"),),
            ),
            ChangelogHighlight(
                text="GitHub org-admin & team RBAC, session revocation, audit log, bulk repo settings, and auto-merge log",
                links=(
                    ChangelogLink("Audit log", "/settings?tab=audit"),
                    ChangelogLink("Auto-merge log", "/settings?tab=automerge"),
                ),
            ),
            ChangelogHighlight(
                text="2-level Knowledge Base documentation taxonomy and unified dashboard UI primitives",
                links=(ChangelogLink("Knowledge base", "/kb"),),
            ),
        ),
        entries=(
            ChangelogEntry(
                pr_number=19,
                title="Add 2-level documentation taxonomy and KB reader navigation polish",
                summary="Organized roe-kb docs into 2-level categories with polished sidebar navigation on /kb.",
                category="ui",
                date="2026-12-11",
                links=(ChangelogLink("Knowledge base", "/kb"),),
            ),
            ChangelogEntry(
                pr_number=17,
                title="Elevate MCP pre-review tip to top GFM callout",
                summary="Made local MCP pre-review guidance clearer in GitHub PR summary comments.",
                category="mcp",
                date="2026-12-11",
            ),
            ChangelogEntry(
                pr_number=16,
                title="Shorten Alembic revision 0010 ID to fit varchar(32)",
                summary="Fixed migration revision ID length for PostgreSQL compatibility.",
                category="fix",
                date="2026-12-11",
            ),
            ChangelogEntry(
                pr_number=15,
                title="Session revocation, admin teams, audit log, rule CRUD, bulk repo edits & auto-merge log",
                summary=(
                    "Shipped enterprise governance: session revocation, team-based admin RBAC, immutable "
                    "settings audit log, manual KB/org sync, rule CRUD, repo defaults/bulk edits, and MCP adoption stats."
                ),
                category="security",
                date="2026-12-11",
                links=(
                    ChangelogLink("Audit log", "/settings?tab=audit"),
                    ChangelogLink("Auto-merge log", "/settings?tab=automerge"),
                ),
            ),
            ChangelogEntry(
                pr_number=14,
                title="Restrict settings and rules edits to GitHub org admins and add user role filter",
                summary="Enforced org-admin authorization on settings/rule mutations and added role filtering on /analytics/users.",
                category="security",
                date="2026-12-11",
                links=(ChangelogLink("GitHub users", "/analytics/users"),),
            ),
            ChangelogEntry(
                pr_number=13,
                title="Remind connected MCP authors to run a local pre-review",
                summary="Added targeted PR summary reminders when connected MCP users skip local pre-review.",
                category="mcp",
                date="2026-12-11",
            ),
            ChangelogEntry(
                pr_number=12,
                title="Show subtle MCP pre-review tip for unconnected org authors",
                summary="Added onboarding links in PR summaries to help org developers connect the Bisect MCP server.",
                category="mcp",
                date="2026-12-11",
                links=(ChangelogLink("Connect MCP", "/mcp"),),
            ),
            ChangelogEntry(
                pr_number=11,
                title="Default merge_method to AUTO, unify dashboard UI primitives, add style guide and AGENTS.md",
                summary="Standardized Select/Switch/SegmentedControl/SearchInput primitives, documented STYLE_GUIDE.md, and added AGENTS.md.",
                category="ui",
                date="2026-12-11",
            ),
            ChangelogEntry(
                pr_number=10,
                title="Add per-repo KB toggle/tier, AUTO merge method, and polished /settings controls",
                summary="Introduced per-repo KB enablement, micro/standard/monorepo tiers, and AUTO merge method.",
                category="feature",
                date="2026-12-11",
                links=(ChangelogLink("Repositories", "/settings"),),
            ),
            ChangelogEntry(
                pr_number=9,
                title="Add ChatGPT / Codex tab to /mcp onboarding page",
                summary="Added one-click Codex / ChatGPT MCP setup instructions on /mcp.",
                category="mcp",
                date="2026-12-11",
                links=(ChangelogLink("Connect MCP", "/mcp"),),
            ),
            ChangelogEntry(
                pr_number=8,
                title="Add /mcp onboarding dashboard with single-use setup codes and revocable MCP tokens",
                summary="Built self-serve MCP token provisioning with single-use setup codes and token revocation.",
                category="mcp",
                date="2026-12-11",
                links=(ChangelogLink("Connect MCP", "/mcp"),),
            ),
            ChangelogEntry(
                pr_number=7,
                title="Show local pre-review badge and effort reason on /pulls and document MCP setup",
                summary="Surfaced local pre-review receipts and auto effort-stepdown reasons directly in the /pulls table.",
                category="mcp",
                date="2026-12-11",
                links=(ChangelogLink("Code reviews", "/pulls"),),
            ),
            ChangelogEntry(
                pr_number=6,
                title="Add Bisect MCP server with local pre-reviews and harden follow-up review signals",
                summary="Launched the Bisect MCP server (prepare_local_review, submit_local_prereview, KB & analytics tools).",
                category="mcp",
                date="2026-12-11",
                links=(ChangelogLink("Connect MCP", "/mcp"),),
            ),
        ),
    ),
    ChangelogRelease(
        version="0.1.0",
        date="2026-12-10",
        title="Initial Launch: Automated PR Reviews, roe-kb, Backtest Evals & Cost Reporting",
        summary=(
            "First production release of Bisect: 4-lens automated PR review engine, Semgrep SAST precheck, "
            "repository Knowledge Bases (roe-kb), leakage-free backtest evaluations, separate KB/review billing, "
            "and interactive GitHub PR comment controls."
        ),
        highlights=(
            ChangelogHighlight(
                text="4-lens PR reviewer with sandboxed git worktrees, auto effort routing, and Semgrep SAST precheck",
                links=(ChangelogLink("Code reviews", "/pulls"),),
            ),
            ChangelogHighlight(
                text="SHA-pinned roe-kb Knowledge Base generation with separate billing and refresh schedules",
                links=(ChangelogLink("Knowledge base", "/kb"),),
            ),
            ChangelogHighlight(
                text="Backtest evaluation suite with leakage-filtered KB replay and blinded human voting on /evals",
                links=(ChangelogLink("Backtests", "/evals"),),
            ),
            ChangelogHighlight(
                text="GitHub PR comment View in Bisect & Retrigger actions, thumbs-up clean follow-ups, and cost analytics",
                links=(
                    ChangelogLink("Overview", "/analytics"),
                    ChangelogLink("Usage & spend", "/analytics/usage"),
                ),
            ),
        ),
        entries=(
            ChangelogEntry(
                pr_number=5,
                title="React with thumbs up when a follow-up review passes clean",
                summary="Added lightweight 👍 GitHub reactions when incremental follow-up commits resolve cleanly.",
                category="feature",
                date="2026-12-10",
            ),
            ChangelogEntry(
                pr_number=4,
                title="Separate KB generation billing and refresh schedule from PR reviews",
                summary="Split KB generation spend tracking and scheduled refreshes cleanly from PR review usage.",
                category="feature",
                date="2026-12-10",
                links=(ChangelogLink("Usage & spend", "/analytics/usage"),),
            ),
            ChangelogEntry(
                pr_number=3,
                title="Add View in Bisect and Retrigger buttons to PR summary comments",
                summary="Added direct dashboard deep-links and one-click Retrigger links on every PR summary comment.",
                category="ui",
                date="2026-12-10",
                links=(ChangelogLink("Code reviews", "/pulls"),),
            ),
            ChangelogEntry(
                pr_number=2,
                title="Link GitHub PRs everywhere and expand Gemini API cost reporting",
                summary="Linked PRs across analytics and bugs views and expanded token/cache/cost reporting.",
                category="ui",
                date="2026-12-10",
                links=(
                    ChangelogLink("Usage & spend", "/analytics/usage"),
                    ChangelogLink("Bugs caught", "/analytics/bugs"),
                ),
            ),
            ChangelogEntry(
                pr_number=None,
                title="Initial Bisect foundation: 4-lens reviewer, roe-kb, Semgrep precheck, /evals & DO stack",
                summary=(
                    "Established the core FastAPI + PostgreSQL + worker + scheduler + Next.js platform, "
                    "4-lens review taxonomy, adaptive KB generation, Semgrep prechecks, and backtest evaluation harness."
                ),
                category="feature",
                date="2026-12-10",
                links=(
                    ChangelogLink("Overview", "/analytics"),
                    ChangelogLink("Backtests", "/evals"),
                ),
            ),
        ),
    ),
)

CURATED_PR_NUMBERS: frozenset[int] = frozenset(
    entry.pr_number
    for rel in CURATED_RELEASES
    for entry in rel.entries
    if entry.pr_number is not None
)
MAX_CURATED_PR_NUMBER: int = max(CURATED_PR_NUMBERS) if CURATED_PR_NUMBERS else 0

_CONVENTIONAL_PREFIX_RE = re.compile(r"^([a-z]+)(?:\(([^)]+)\))?!?:\s*(.+)$", re.IGNORECASE)
_LIVE_ROUTE_HINTS: tuple[tuple[tuple[str, ...], ChangelogLink], ...] = (
    (("/analytics/users",), ChangelogLink("GitHub users", "/analytics/users")),
    (("/analytics/usage",), ChangelogLink("Usage & spend", "/analytics/usage")),
    (("/analytics/bugs",), ChangelogLink("Bugs caught", "/analytics/bugs")),
    (("/analytics",), ChangelogLink("Overview", "/analytics")),
    (("/pulls", "pr cockpit", "code tour"), ChangelogLink("Code reviews", "/pulls")),
    (("/security",), ChangelogLink("Security", "/security")),
    (("/ci-tests",), ChangelogLink("CI/CD & Tests", "/ci-tests")),
    (("/kb", "knowledge base"), ChangelogLink("Knowledge base", "/kb")),
    (("cluster",), ChangelogLink("Cross-repo clusters", "/rules?tab=clusters")),
    (("/rules",), ChangelogLink("Rules", "/rules")),
    (("/evals", "backtest"), ChangelogLink("Backtests", "/evals")),
    (("/mcp",), ChangelogLink("Connect MCP", "/mcp")),
    (("/settings",), ChangelogLink("Settings", "/settings")),
)

_CACHE_LOCK = threading.Lock()
_LIVE_CACHE: dict[str, Any] = {
    "repo": None,
    "fetched_at": 0.0,
    "synced_at": None,
    "items": [],
    "error": None,
}


def reset_live_changelog_cache() -> None:
    """Clear the in-memory live GitHub PR cache (used in tests)."""
    with _CACHE_LOCK:
        _LIVE_CACHE.update(
            {"repo": None, "fetched_at": 0.0, "synced_at": None, "items": [], "error": None}
        )


def infer_feature_links_from_title(title: str) -> list[dict[str, str]]:
    """Infer up to 2 relevant in-app dashboard links from a post-release PR title (skipping /changelog)."""
    lower = (title or "").strip().lower()
    if not lower:
        return []
    matched: list[ChangelogLink] = []
    for tokens, link in _LIVE_ROUTE_HINTS:
        if link.href == "/analytics" and any(m.href.startswith("/analytics/") for m in matched):
            continue
        if any(
            (
                re.search(rf"(?<![a-z0-9/_-]){re.escape(tok)}(?![a-z0-9/_-])", lower)
                if tok.startswith("/")
                else tok in lower
            )
            for tok in tokens
        ):
            matched.append(link)
            if len(matched) >= 2:
                break
    return _serialize_links(matched)


def classify_pr_category(title: str) -> str:
    """Infer a concise changelog category from a Conventional Commit or freeform PR title."""
    raw = (title or "").strip()
    lower = raw.lower()
    m = _CONVENTIONAL_PREFIX_RE.match(raw)
    if m:
        prefix = m.group(1).lower()
        scope = (m.group(2) or "").lower()
        if "security" in scope or "security" in lower or "auth" in scope:
            return "security"
        if "mcp" in scope:
            return "mcp"
        if scope in ("web", "ui", "frontend"):
            return "ui"
        if prefix == "perf":
            return "perf"
        if prefix == "fix":
            return "fix"
        if prefix in ("chore", "ci", "build", "test", "docs", "deploy"):
            return "infra"
        if prefix == "feat":
            return "feature"
    if any(tok in lower for tok in ("security", "cve", "ssrf", "rbac", "auth", "encrypt")):
        return "security"
    if "mcp" in lower:
        return "mcp"
    if any(tok in lower for tok in ("perf", "latency", "lightweight", "optimi")):
        return "perf"
    if any(tok in lower for tok in ("fix", "repair", "bug", "prevent")):
        return "fix"
    if any(tok in lower for tok in ("dashboard", "ui", "page", "palette", "cockpit")):
        return "ui"
    if any(tok in lower for tok in ("deploy", "docker", "ci", "workflow", "alembic", "caddy")):
        return "infra"
    return "feature"


def _clean_pr_title(title: str) -> str:
    cleaned = (title or "").strip()
    m = _CONVENTIONAL_PREFIX_RE.match(cleaned)
    if m:
        rest = m.group(3).strip()
        if rest:
            return rest[0].upper() + rest[1:]
    return cleaned


def _safe_github_pr_url(raw_url: str | None, repo_full_name: str, pr_number: int) -> str:
    fallback = f"https://github.com/{repo_full_name}/pull/{pr_number}"
    candidate = (raw_url or "").strip()
    if candidate.startswith("https://github.com/") and f"/pull/{pr_number}" in candidate:
        return candidate
    return fallback


_REFRESH_IN_PROGRESS: set[str] = set()


def _sync_live_merged_prs_now(
    settings: Settings,
    repo_full_name: str,
    *,
    gh_factory: Callable[[Settings], Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    owner, name = repo_full_name.split("/", 1)
    items: list[dict[str, Any]] = []
    err_msg: str | None = None
    synced_at: str | None = None

    try:
        if gh_factory is not None:
            gh = gh_factory(settings)
        else:
            try:
                gh = create_github_client(
                    settings, repositories=[name], timeout=4.0, max_retries=0
                )
            except TypeError:
                gh = create_github_client(settings)
        try:
            pulls = gh.list_closed_pull_requests(owner, name, per_page=30)
        finally:
            gh.close()

        merged_rows: list[dict[str, Any]] = []
        for pr in pulls:
            if not isinstance(pr, dict) or not pr.get("merged_at"):
                continue
            try:
                num = int(pr["number"])
            except (KeyError, TypeError, ValueError):
                continue
            if num <= MAX_CURATED_PR_NUMBER or num in CURATED_PR_NUMBERS:
                continue
            raw_title = str(pr.get("title") or f"Pull request #{num}").strip()
            merged_at = str(pr.get("merged_at") or "")
            user = pr.get("user") if isinstance(pr.get("user"), dict) else {}
            author = str(user.get("login") or "unknown").strip()
            merged_rows.append(
                {
                    "pr_number": num,
                    "title": _clean_pr_title(raw_title),
                    "raw_title": raw_title,
                    "summary": raw_title,
                    "category": classify_pr_category(raw_title),
                    "date": merged_at[:10] if len(merged_at) >= 10 else "",
                    "merged_at": merged_at,
                    "author": author,
                    "url": _safe_github_pr_url(
                        str(pr.get("html_url") or ""), repo_full_name, num
                    ),
                    "links": infer_feature_links_from_title(raw_title),
                }
            )
        merged_rows.sort(key=lambda r: (r["merged_at"], r["pr_number"]), reverse=True)
        items = merged_rows
        synced_at = datetime.now(UTC).isoformat()
    except Exception as exc:
        logger.warning("Live changelog GitHub sync failed for %s: %s", repo_full_name, exc)
        err_msg = "Live GitHub PR sync is temporarily unavailable; showing curated releases."
        with _CACHE_LOCK:
            if _LIVE_CACHE["repo"] == repo_full_name:
                synced_at = _LIVE_CACHE["synced_at"]
                if _LIVE_CACHE["items"]:
                    items = list(_LIVE_CACHE["items"])

    with _CACHE_LOCK:
        _LIVE_CACHE.update(
            {
                "repo": repo_full_name,
                "fetched_at": time.monotonic(),
                "synced_at": synced_at,
                "items": list(items),
                "error": err_msg,
            }
        )

    return items, {"enabled": True, "synced_at": synced_at, "error": err_msg}


def _refresh_changelog_in_background(settings: Settings, repo_full_name: str) -> None:
    with _CACHE_LOCK:
        if repo_full_name in _REFRESH_IN_PROGRESS:
            return
        _REFRESH_IN_PROGRESS.add(repo_full_name)

    def _run() -> None:
        try:
            _sync_live_merged_prs_now(settings, repo_full_name)
        finally:
            with _CACHE_LOCK:
                _REFRESH_IN_PROGRESS.discard(repo_full_name)

    try:
        threading.Thread(target=_run, name="changelog-live-sync", daemon=True).start()
    except Exception:
        with _CACHE_LOCK:
            _REFRESH_IN_PROGRESS.discard(repo_full_name)


def _fetch_live_merged_prs(
    settings: Settings,
    repo_full_name: str,
    *,
    force_refresh: bool = False,
    gh_factory: Callable[[Settings], Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fetch newly merged PRs beyond `MAX_CURATED_PR_NUMBER`, with 5-minute TTL + SWR caching."""
    can_query_gh = gh_factory is not None or bool(settings.has_github_app or settings.github_token)
    if not can_query_gh or "/" not in repo_full_name:
        return [], {"enabled": False, "synced_at": None, "error": None}

    now = time.monotonic()
    stale_snapshot: tuple[list[dict[str, Any]], dict[str, Any]] | None = None
    with _CACHE_LOCK:
        same_repo = _LIVE_CACHE["repo"] == repo_full_name
        age = now - float(_LIVE_CACHE["fetched_at"] or 0.0)
        if same_repo and _LIVE_CACHE["fetched_at"] > 0:
            if not force_refresh and age < LIVE_SYNC_TTL_SECONDS:
                return list(_LIVE_CACHE["items"]), {
                    "enabled": True,
                    "synced_at": _LIVE_CACHE["synced_at"],
                    "error": _LIVE_CACHE["error"],
                }
            if force_refresh and age < REFRESH_COOLDOWN_SECONDS:
                return list(_LIVE_CACHE["items"]), {
                    "enabled": True,
                    "synced_at": _LIVE_CACHE["synced_at"],
                    "error": _LIVE_CACHE["error"],
                }
            if not force_refresh and gh_factory is None:
                stale_snapshot = (
                    list(_LIVE_CACHE["items"]),
                    {
                        "enabled": True,
                        "synced_at": _LIVE_CACHE["synced_at"],
                        "error": _LIVE_CACHE["error"],
                    },
                )

    if stale_snapshot is not None:
        _refresh_changelog_in_background(settings, repo_full_name)
        return stale_snapshot

    return _sync_live_merged_prs_now(settings, repo_full_name, gh_factory=gh_factory)


def build_changelog_payload(
    settings: Settings,
    *,
    force_refresh: bool = False,
    gh_factory: Callable[[Settings], Any] | None = None,
) -> dict[str, Any]:
    """Serialize Bisect's retroactive versioned changelog plus live post-release merged PRs."""
    repo_full_name = CHANGELOG_REPO_DEFAULT

    live_items, live_sync = _fetch_live_merged_prs(
        settings,
        repo_full_name,
        force_refresh=force_refresh,
        gh_factory=gh_factory,
    )

    serialized_releases: list[dict[str, Any]] = []
    for rel in CURATED_RELEASES:
        cats: list[str] = []
        entries_out: list[dict[str, Any]] = []
        for entry in rel.entries:
            cat = entry.category if entry.category in VALID_CATEGORIES else "feature"
            if cat not in cats:
                cats.append(cat)
            entries_out.append(
                {
                    "pr_number": entry.pr_number,
                    "title": entry.title,
                    "summary": entry.summary,
                    "category": cat,
                    "date": entry.date,
                    "author": entry.author,
                    "url": (
                        f"https://github.com/{repo_full_name}/pull/{entry.pr_number}"
                        if entry.pr_number is not None
                        else f"https://github.com/{repo_full_name}"
                    ),
                    "links": _serialize_links(entry.links),
                }
            )
        highlight_items = [
            {
                "text": h.text,
                "links": _serialize_links(h.links),
            }
            for h in rel.highlights
        ]
        serialized_releases.append(
            {
                "version": rel.version,
                "date": rel.date,
                "title": rel.title,
                "summary": rel.summary,
                "highlights": [h.text for h in rel.highlights],
                "highlight_items": highlight_items,
                "categories": cats,
                "pr_count": sum(1 for e in rel.entries if e.pr_number is not None),
                "entries": entries_out,
            }
        )

    total_curated_prs = len(CURATED_PR_NUMBERS)
    return {
        "repo": repo_full_name,
        "repo_url": f"https://github.com/{repo_full_name}",
        "current_version": CURRENT_VERSION,
        "total_releases": len(serialized_releases),
        "total_prs": total_curated_prs + len(live_items),
        "unreleased": {
            "title": "Latest merged PRs",
            "items": live_items,
        },
        "releases": serialized_releases,
        "live_sync": live_sync,
    }
