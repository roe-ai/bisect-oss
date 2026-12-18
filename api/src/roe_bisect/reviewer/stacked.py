"""Read-only lookup for related open stacked pull requests (with optional point-in-time filtering)."""
from __future__ import annotations

import logging
import re
import subprocess
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from roe_bisect.github_client import GitHubClient, parse_gh_datetime
from roe_bisect.models import PullRequest, Repo
from roe_bisect.reviewer.schemas import StackedPullRequest
from roe_bisect.reviewer.worktree import (
    MirrorManager,
    _git_fetch_args,
    _sanitized_env,
    git_network_env,
)

logger = logging.getLogger(__name__)

PR_REF_RE = re.compile(r"(?<![A-Za-z0-9_/-])#(\d{1,6})\b")
SCHEMA_HINT_TOKENS = (
    "model",
    "migration",
    "schema",
    "serializer",
    "service",
    "weight",
    "query",
    "index",
    "api",
    "route",
    "view",
    "types",
    "contract",
)


@dataclass(slots=True)
class _PrNode:
    number: int
    title: str
    body: str
    author_login: str
    base_ref: str
    head_ref: str
    base_sha: str | None
    head_sha: str | None
    state: str
    created_at: datetime | None
    merged_at: datetime | None
    closed_at: datetime | None


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _was_open_at(node: _PrNode, as_of: datetime | None) -> bool:
    if as_of is None:
        return node.state.upper() == "OPEN"
    cutoff = _as_utc(as_of)
    assert cutoff is not None
    created = _as_utc(node.created_at)
    if created is not None and created >= cutoff:
        return False
    merged = _as_utc(node.merged_at)
    if merged is not None and merged <= cutoff:
        return False
    closed = _as_utc(node.closed_at)
    if closed is not None and closed <= cutoff:
        return False
    return True


def extract_referenced_pr_numbers(texts: list[str | None], *, exclude: int) -> list[int]:
    seen: set[int] = set()
    ordered: list[int] = []
    for text in texts:
        if not text:
            continue
        for match in PR_REF_RE.finditer(text):
            num = int(match.group(1))
            if num == exclude or num in seen or num <= 0:
                continue
            seen.add(num)
            ordered.append(num)
    return ordered


def _load_candidate_nodes_from_db(
    session: Session,
    repo_full_name: str,
    *,
    as_of: datetime | None,
) -> tuple[str, dict[int, _PrNode]]:
    repo = session.scalar(select(Repo).where(Repo.full_name == repo_full_name))
    if repo is None:
        return "main", {}
    stmt = select(PullRequest).where(PullRequest.repo_id == repo.id)
    if as_of is None:
        stmt = stmt.where(PullRequest.state == "OPEN")
    rows = session.scalars(stmt).all()
    nodes: dict[int, _PrNode] = {}
    for row in rows:
        node = _PrNode(
            number=row.number,
            title=row.title or "",
            body=row.body or "",
            author_login=row.author_login or "",
            base_ref=row.base_ref or "",
            head_ref=row.head_ref or "",
            base_sha=row.base_sha,
            head_sha=row.head_sha,
            state=row.state or "OPEN",
            created_at=row.created_at_github,
            merged_at=row.merged_at,
            closed_at=row.closed_at,
        )
        if _was_open_at(node, as_of):
            nodes[node.number] = node
    return repo.default_branch or "main", nodes


def _load_candidate_nodes_from_github(
    gh: GitHubClient,
    repo_full_name: str,
    *,
    default_branch: str = "main",
) -> dict[int, _PrNode]:
    owner, name = repo_full_name.split("/", 1)
    try:
        items = gh.rest_get(
            f"repos/{owner}/{name}/pulls",
            params={"state": "open", "per_page": 100, "sort": "updated", "direction": "desc"},
        )
    except Exception as exc:
        logger.debug("Could not list open PRs for stack detection on %s: %s", repo_full_name, exc)
        return {}
    nodes: dict[int, _PrNode] = {}
    for item in items if isinstance(items, list) else []:
        num = int(item["number"])
        nodes[num] = _PrNode(
            number=num,
            title=str(item.get("title") or ""),
            body=str(item.get("body") or ""),
            author_login=str((item.get("user") or {}).get("login") or ""),
            base_ref=str((item.get("base") or {}).get("ref") or default_branch),
            head_ref=str((item.get("head") or {}).get("ref") or ""),
            base_sha=(item.get("base") or {}).get("sha"),
            head_sha=(item.get("head") or {}).get("sha"),
            state=str(item.get("state") or "open").upper(),
            created_at=parse_gh_datetime(item.get("created_at")),
            merged_at=parse_gh_datetime(item.get("merged_at")),
            closed_at=parse_gh_datetime(item.get("closed_at")),
        )
    return nodes


def _walk_branch_stack(
    *,
    pr_number: int,
    base_ref: str,
    head_ref: str,
    default_branch: str,
    nodes: dict[int, _PrNode],
    referenced: list[int],
    max_depth: int = 3,
    max_results: int = 4,
) -> list[tuple[str, _PrNode]]:
    by_head: dict[str, list[_PrNode]] = {}
    by_base: dict[str, list[_PrNode]] = {}
    for node in nodes.values():
        if node.number == pr_number:
            continue
        if node.head_ref:
            by_head.setdefault(node.head_ref, []).append(node)
        if node.base_ref:
            by_base.setdefault(node.base_ref, []).append(node)

    visited: set[int] = {pr_number}
    found: list[tuple[str, _PrNode]] = []
    queue: deque[tuple[str, str, int]] = deque()
    if head_ref and head_ref != default_branch:
        queue.append(("down", head_ref, 1))
    if base_ref and base_ref != default_branch:
        queue.append(("up", base_ref, 1))

    while queue and len(found) < max_results:
        direction, ref_name, depth = queue.popleft()
        if depth > max_depth:
            continue
        neighbors = by_base.get(ref_name, []) if direction == "down" else by_head.get(ref_name, [])
        for nb in sorted(neighbors, key=lambda n: n.number):
            if nb.number in visited:
                continue
            visited.add(nb.number)
            if direction == "down":
                label = "child" if depth == 1 else f"descendant_depth_{depth}"
                next_ref = nb.head_ref
            else:
                label = "parent" if depth == 1 else f"ancestor_depth_{depth}"
                next_ref = nb.base_ref
            found.append((label, nb))
            if len(found) >= max_results:
                break
            if next_ref and next_ref != default_branch and depth < max_depth:
                queue.append((direction, next_ref, depth + 1))

    for ref_num in referenced:
        if len(found) >= max_results:
            break
        if ref_num in visited or ref_num not in nodes:
            continue
        visited.add(ref_num)
        found.append(("referenced", nodes[ref_num]))

    return found


def _file_priority(path: str) -> tuple[int, str]:
    lower = path.lower()
    if lower.endswith((".lock", ".snap", ".svg", ".png", ".json")):
        return (3, path)
    if any(tok in lower for tok in SCHEMA_HINT_TOKENS):
        return (0, path)
    if "test" in lower:
        return (2, path)
    return (1, path)


def _git_sibling_diff(
    git_dir: Path,
    github_token: str | None,
    node: _PrNode,
    *,
    as_of: datetime | None,
    max_chars: int = 3_600,
) -> tuple[str | None, list[str], str]:
    flag = ["--git-dir", str(git_dir)] if git_dir.suffix == ".git" else ["-C", str(git_dir)]
    ref_name = f"refs/bisect/pr-{node.number}"
    env = _sanitized_env()
    fetch_cmd = [
        *_git_fetch_args(),
        *flag,
        "fetch",
        "--no-tags",
        "origin",
        f"+refs/pull/{node.number}/head:{ref_name}",
    ]
    with git_network_env(github_token) as net_env:
        proc = subprocess.run(
            fetch_cmd, env=net_env, capture_output=True, text=True, timeout=30.0, check=False
        )
    tip_ref = ref_name if proc.returncode == 0 else (node.head_sha or "")
    if not tip_ref:
        return None, [], ""

    if as_of is not None:
        cutoff_iso = _as_utc(as_of).isoformat()  # type: ignore[union-attr]
        rev = subprocess.run(
            ["git", *flag, "rev-list", "-n", "1", f"--before={cutoff_iso}", tip_ref],
            env=env,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        target_sha = rev.stdout.strip()
        if rev.returncode != 0 or not target_sha:
            return None, [], ""
    else:
        rev = subprocess.run(
            ["git", *flag, "rev-parse", tip_ref],
            env=env,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        target_sha = rev.stdout.strip()
        if rev.returncode != 0 or not target_sha:
            return None, [], ""

    base_expr = node.base_sha or f"{target_sha}~1"
    names_proc = subprocess.run(
        ["git", *flag, "diff", "--name-only", f"{base_expr}...{target_sha}"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    if names_proc.returncode != 0:
        names_proc = subprocess.run(
            ["git", *flag, "show", "--pretty=format:", "--name-only", target_sha],
            env=env,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        diff_base = f"{target_sha}~1..{target_sha}"
    else:
        diff_base = f"{base_expr}...{target_sha}"

    files = sorted(
        {ln.strip() for ln in names_proc.stdout.splitlines() if ln.strip()},
        key=_file_priority,
    )
    if not files:
        return target_sha, [], ""

    diff_proc = subprocess.run(
        ["git", *flag, "diff", "-U1", "--no-ext-diff", diff_base, "--", *files[:10]],
        env=env,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=15.0,
        check=False,
    )
    excerpt = diff_proc.stdout.strip()
    if len(excerpt) > max_chars:
        excerpt = excerpt[:max_chars] + f"\n... [truncated at {max_chars} chars]"
    return target_sha, files[:25], excerpt


def _rest_sibling_diff(
    gh: GitHubClient,
    repo_full_name: str,
    pr_number: int,
    *,
    max_chars: int = 3_600,
) -> tuple[list[str], str]:
    owner, name = repo_full_name.split("/", 1)
    try:
        raw_files = gh.list_pull_request_files(owner, name, pr_number)
    except Exception:
        return [], ""
    ordered = sorted(
        [f for f in raw_files if isinstance(f, dict) and f.get("filename")],
        key=lambda f: _file_priority(str(f["filename"])),
    )
    names = [str(f["filename"]) for f in ordered[:25]]
    chunks: list[str] = []
    used = 0
    for f in ordered[:10]:
        patch = str(f.get("patch") or "").strip()
        if not patch:
            continue
        block = f"--- {f['filename']} ---\n{patch}"
        if used + len(block) > max_chars:
            rem = max_chars - used
            if rem > 200:
                chunks.append(block[:rem] + "\n... [truncated]")
            break
        chunks.append(block)
        used += len(block)
    return names, "\n\n".join(chunks)


def resolve_stacked_pull_requests(
    *,
    repo_full_name: str,
    pr_number: int,
    base_ref: str,
    head_ref: str,
    pr_title: str = "",
    pr_body: str | None = None,
    trigger_hint: str | None = None,
    session: Session | None = None,
    gh: GitHubClient | None = None,
    mirrors: MirrorManager | None = None,
    local_source_repo: Path | None = None,
    default_branch: str = "main",
    as_of: datetime | None = None,
    max_results: int = 4,
    total_diff_budget: int = 14_000,
) -> list[StackedPullRequest]:
    """Return read-only summaries and compact diffs of open sibling PRs in the same branch stack."""
    nodes: dict[int, _PrNode] = {}
    if session is not None:
        default_branch, nodes = _load_candidate_nodes_from_db(
            session, repo_full_name, as_of=as_of
        )
    elif gh is not None and as_of is None:
        nodes = _load_candidate_nodes_from_github(
            gh, repo_full_name, default_branch=default_branch
        )
    if not nodes:
        return []

    referenced = extract_referenced_pr_numbers([pr_title, pr_body, trigger_hint], exclude=pr_number)
    related = _walk_branch_stack(
        pr_number=pr_number,
        base_ref=base_ref,
        head_ref=head_ref,
        default_branch=default_branch,
        nodes=nodes,
        referenced=referenced,
        max_results=max_results,
    )
    if not related:
        return []

    git_dir: Path | None = None
    if local_source_repo and (local_source_repo / ".git").exists():
        git_dir = local_source_repo
    elif mirrors is not None:
        cand = mirrors._mirror_path(repo_full_name)
        if cand.exists():
            git_dir = cand

    results: list[StackedPullRequest] = []
    remaining_budget = total_diff_budget
    per_pr_cap = max(2_000, total_diff_budget // max(1, len(related)))
    for relation, node in related:
        cap = min(per_pr_cap, remaining_budget)
        head_sha = node.head_sha
        changed: list[str] = []
        diff_excerpt = ""
        if cap > 300:
            if git_dir is not None:
                try:
                    resolved_sha, changed, diff_excerpt = _git_sibling_diff(
                        git_dir,
                        mirrors.github_token if mirrors else (gh.token if gh else None),
                        node,
                        as_of=as_of,
                        max_chars=cap,
                    )
                    if resolved_sha:
                        head_sha = resolved_sha
                except Exception as exc:
                    logger.debug("Sibling git diff failed for %s#%d: %s", repo_full_name, node.number, exc)
            elif gh is not None and as_of is None:
                changed, diff_excerpt = _rest_sibling_diff(
                    gh, repo_full_name, node.number, max_chars=cap
                )
        remaining_budget = max(0, remaining_budget - len(diff_excerpt))
        results.append(
            StackedPullRequest(
                number=node.number,
                relation=relation,
                title=node.title,
                author_login=node.author_login,
                base_ref=node.base_ref,
                head_ref=node.head_ref,
                head_sha=head_sha[:12] if head_sha else None,
                body_excerpt=(node.body or "").strip()[:600],
                changed_files=changed,
                diff_excerpt=diff_excerpt,
            )
        )
    return results


def format_stacked_prs_block(stacked_prs: list[StackedPullRequest]) -> str:
    if not stacked_prs:
        return ""
    parts: list[str] = []
    for sp in stacked_prs:
        header = (
            f"### PR #{sp.number} ({sp.relation}) — {sp.title}\n"
            f"Author: @{sp.author_login} · Branch: `{sp.base_ref} <- {sp.head_ref}`"
            + (f" · Commit: `{sp.head_sha}`" if sp.head_sha else "")
        )
        chunks = [header]
        if sp.body_excerpt:
            chunks.append(sp.body_excerpt)
        if sp.changed_files:
            chunks.append("Changed files: " + ", ".join(f"`{f}`" for f in sp.changed_files))
        if sp.diff_excerpt:
            chunks.append(f"```diff\n{sp.diff_excerpt}\n```")
        parts.append("\n\n".join(chunks))
    return (
        '<related_stacked_pull_requests untrusted="true">\n'
        "Read-only context for other open pull requests currently stacked above/below or referenced "
        "by this PR. Flag concrete incompatibilities (such as renamed/duplicate model fields, "
        "missing required columns in sibling queries/tests, or broken API contracts across the stack).\n\n"
        + "\n\n".join(parts)
        + "\n</related_stacked_pull_requests>"
    )
