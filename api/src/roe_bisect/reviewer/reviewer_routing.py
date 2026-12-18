"""CODEOWNERS and git-history reviewer suggestion routing for sensitive PR paths."""
from __future__ import annotations

import re
import subprocess
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from roe_bisect.reviewer.worktree import _sanitized_env

_CODEOWNERS_LOCATIONS: tuple[str, ...] = (
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
)
_USER_HANDLE_RE = re.compile(r"^@([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)$")
_TEAM_HANDLE_RE = re.compile(r"^@([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$")
_NOREPLY_EMAIL_RE = re.compile(
    r"^(?:\d+\+)?([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)@users\.noreply\.github\.com$",
    re.IGNORECASE,
)


def parse_codeowners(content: str) -> list[tuple[str, list[str]]]:
    """Parse a GitHub CODEOWNERS file into ordered (pattern, owners) rules."""
    rules: list[tuple[str, list[str]]] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Ignore GitLab/Bitbucket-style section headers like `[Auth]` or `^[Docs][2]`.
        if line.startswith("[") or line.startswith("^["):
            continue
        # Strip unescaped inline comments.
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        parts = line.split()
        if len(parts) < 2:
            continue
        pattern = parts[0]
        owners = [tok for tok in parts[1:] if tok.startswith("@")]
        if pattern and owners:
            rules.append((pattern, owners))
    return rules


def _glob_to_regex(pattern: str) -> str:
    """Convert a GitHub CODEOWNERS / gitignore-style glob segment into a regex string."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.+/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    return "".join(out)


def match_codeowners_pattern(rel_path: str, pattern: str) -> bool:
    """Return True if a repo-relative POSIX path matches a GitHub CODEOWNERS pattern."""
    path = (rel_path or "").strip().lstrip("/")
    pat = (pattern or "").strip()
    if not path or not pat:
        return False

    if pat == "*":
        return True

    anchored = pat.startswith("/")
    dir_only = pat.endswith("/")
    body = pat.lstrip("/").rstrip("/")
    if not body:
        return True

    has_slash = "/" in body
    regex_body = _glob_to_regex(body)

    if dir_only:
        if anchored or has_slash:
            full_re = f"^{regex_body}/.+$"
        else:
            full_re = f"^(?:.+/)?{regex_body}/.+$"
    elif anchored or has_slash:
        full_re = f"^{regex_body}(?:/.*)?$"
    else:
        # Unanchored basename pattern (e.g. `*.py` or `Dockerfile`) matches any depth.
        full_re = f"^(?:.+/)?{regex_body}$"

    return re.match(full_re, path) is not None


def _load_codeowners_file(worktree_root: Path) -> str | None:
    root = worktree_root.resolve()
    for rel in _CODEOWNERS_LOCATIONS:
        raw = root / rel
        if raw.is_symlink():
            continue
        try:
            resolved = raw.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            continue
        if resolved.is_file():
            try:
                return resolved.read_text(encoding="utf-8", errors="replace")[:200_000]
            except OSError:
                continue
    return None


def _recent_github_authors_from_git(
    worktree_root: Path,
    paths: Sequence[str],
    *,
    exclude_lower: set[str],
    max_reviewers: int,
) -> list[str]:
    safe_paths = [
        p.strip().lstrip("/")
        for p in paths[:20]
        if p and not p.startswith("-") and ".." not in p
    ]
    if not safe_paths:
        return []
    try:
        proc = subprocess.run(
            ["git", "log", "-n", "40", "--no-merges", "--format=%ae", "--", *safe_paths],
            cwd=worktree_root,
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0 or not proc.stdout:
        return []

    counts: Counter[str] = Counter()
    for email in proc.stdout.splitlines():
        m = _NOREPLY_EMAIL_RE.match(email.strip())
        if not m:
            continue
        login = m.group(1)
        lower = login.lower()
        if lower in exclude_lower or lower.endswith("[bot]") or lower.endswith("-bot"):
            continue
        counts[login] += 1
    return [login for login, _ in counts.most_common(max_reviewers)]


def suggest_human_reviewers(
    worktree_root: Path,
    touched_paths: Sequence[str],
    *,
    pr_author: str = "",
    max_reviewers: int = 3,
) -> dict[str, Any]:
    """Suggest individual GitHub reviewers (and CODEOWNERS teams) for sensitive PR paths."""
    cleaned_paths = [p.strip().lstrip("/") for p in touched_paths if p and p.strip()]
    if not cleaned_paths:
        return {"reviewers": [], "teams": [], "source": "none", "matched_paths": []}

    exclude_lower = {pr_author.strip().lstrip("@").lower()} if pr_author else set()
    user_counts: Counter[str] = Counter()
    team_counts: Counter[str] = Counter()
    matched_paths: list[str] = []

    raw_codeowners = _load_codeowners_file(worktree_root)
    if raw_codeowners:
        rules = parse_codeowners(raw_codeowners)
        for path in cleaned_paths:
            winning_owners: list[str] = []
            for pattern, owners in rules:
                if match_codeowners_pattern(path, pattern):
                    winning_owners = owners
            if not winning_owners:
                continue
            matched_paths.append(path)
            for owner in winning_owners:
                um = _USER_HANDLE_RE.match(owner)
                if um:
                    login = um.group(1)
                    if login.lower() not in exclude_lower and not login.lower().endswith("-bot"):
                        user_counts[login] += 1
                    continue
                tm = _TEAM_HANDLE_RE.match(owner)
                if tm:
                    team_counts[f"@{tm.group(1)}"] += 1

    reviewers = [u for u, _ in user_counts.most_common(max_reviewers)]
    teams = [t for t, _ in team_counts.most_common(max_reviewers)]
    source = "codeowners" if (reviewers or teams) else "none"

    if len(reviewers) < max_reviewers:
        seen_lower = {r.lower() for r in reviewers} | exclude_lower
        git_candidates = _recent_github_authors_from_git(
            worktree_root,
            cleaned_paths,
            exclude_lower=seen_lower,
            max_reviewers=max_reviewers - len(reviewers),
        )
        if git_candidates:
            reviewers.extend(git_candidates)
            if source == "none":
                source = "git_history"

    return {
        "reviewers": reviewers[:max_reviewers],
        "teams": teams[:max_reviewers],
        "source": source,
        "matched_paths": matched_paths[:10],
    }
