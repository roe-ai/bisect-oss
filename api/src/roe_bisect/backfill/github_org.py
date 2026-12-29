"""Historical and incremental org-wide GitHub activity synchronization."""
from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from roe_bisect.config import default_org_rules_for_repo
from roe_bisect.github_client import (
    GitHubClient,
    graphql_allow_partial_forbidden,
    is_bot_login,
    normalize_org_role,
    parse_gh_datetime,
)
from roe_bisect.models import (
    GitHubTeam,
    GitHubUser,
    HumanReview,
    HumanReviewComment,
    Organization,
    OrgMembership,
    PullRequest,
    Repo,
    Rule,
    TeamMembership,
)
from roe_bisect.org_service import (
    CrossOrgRepoConflictError,
    displace_stale_repo_full_name_collision,
    resolve_repo_for_upsert,
)
from roe_bisect.pr_context import apply_pr_context_to_row, extract_graphql_pr_context
from roe_bisect.repo_settings import load_repo_defaults, repo_defaults_to_model_kwargs

logger = logging.getLogger(__name__)
_UNSET: Any = object()

REVERT_OR_HOTFIX_RE = re.compile(
    r"\b(revert|rollback|roll back|hotfix|incident|mitigat\w*|emergency fix)\b",
    re.IGNORECASE,
)

PR_PAGE_QUERY = """
query($owner: String!, $name: String!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(
      first: 25,
      after: $cursor,
      states: [OPEN, CLOSED, MERGED],
      orderBy: { field: UPDATED_AT, direction: DESC }
    ) {
      pageInfo { hasNextPage endCursor }
      nodes {
        databaseId
        id
        number
        title
        body
        state
        isDraft
        isCrossRepository
        mergeable
        mergeStateStatus
        reviewDecision
        url
        baseRefName
        headRefName
        baseRefOid
        headRefOid
        mergeCommit { oid }
        additions
        deletions
        changedFiles
        commits(last: 1) {
          totalCount
          nodes {
            commit {
              oid
              statusCheckRollup {
                state
                contexts(last: 40) {
                  nodes {
                    __typename
                    ... on CheckRun { name status conclusion }
                    ... on StatusContext { context state }
                  }
                }
              }
            }
          }
        }
        reviewRequests(first: 20) {
          nodes {
            requestedReviewer {
              __typename
              ... on User { login }
              ... on Team { slug }
            }
          }
        }
        createdAt
        updatedAt
        mergedAt
        closedAt
        author { __typename login avatarUrl }
        labels(first: 20) { nodes { name } }
        reviews(first: 50) {
          nodes {
            databaseId
            state
            submittedAt
            commit { oid }
            author { __typename login avatarUrl }
            comments(first: 50) {
              totalCount
              nodes {
                databaseId
                path
                createdAt
                author { __typename login avatarUrl }
              }
            }
          }
        }
      }
    }
  }
}
"""


@dataclass(slots=True)
class BackfillSummary:
    repos_synced: int = 0
    users_synced: int = 0
    teams_synced: int = 0
    prs_synced: int = 0
    human_reviews_synced: int = 0
    human_comments_synced: int = 0
    repo_errors: int = 0


def classify_kb_tier(file_count: int | None) -> str:
    if file_count is None:
        return "standard"
    if file_count < 30:
        return "micro"
    if file_count <= 300:
        return "standard"
    return "monorepo"


def _displace_stale_backfill_user_login_collision(
    session: Session,
    cache: dict[str, GitHubUser],
    *,
    login: str,
    incoming_github_id: int,
    exclude_row_id: int | None = None,
) -> None:
    """Move stale `GitHubUser.login` row(s) aside when a recycled login collides during backfill."""
    candidates = list(
        session.scalars(
            select(GitHubUser).where(func.lower(GitHubUser.login) == login.lower())
        ).all()
    )
    displaced = False
    for stale in candidates:
        if exclude_row_id is not None and stale.id == exclude_row_id:
            continue
        if stale.github_id is not None and int(stale.github_id) == incoming_github_id:
            continue
        old_login = stale.login
        suffix = (
            f"#ghid-{stale.github_id}" if stale.github_id is not None else f"#stale-{stale.id}"
        )
        max_prefix = max(1, 128 - len(suffix))
        stale.login = f"{stale.login[:max_prefix]}{suffix}"
        if cache.get(old_login) is stale:
            cache.pop(old_login, None)
        displaced = True
    if displaced:
        session.flush()


def _upsert_user(
    session: Session,
    cache: dict[str, GitHubUser],
    *,
    login: str,
    typename: str | None = None,
    avatar_url: str | None = None,
    name: str | None = None,
    github_id: int | None = None,
    is_org_member: bool | None = None,
    org_role: str | None = _UNSET,
) -> GitHubUser:
    incoming_gh_id = int(github_id) if github_id is not None else None
    existing: GitHubUser | None = None
    cached = cache.get(login)
    if cached is not None and (
        incoming_gh_id is None
        or cached.github_id is None
        or int(cached.github_id) == incoming_gh_id
    ):
        existing = cached

    if existing is None and incoming_gh_id is not None:
        existing = session.scalar(
            select(GitHubUser).where(GitHubUser.github_id == incoming_gh_id)
        )
        if existing is None:
            by_login = session.scalar(
                select(GitHubUser).where(func.lower(GitHubUser.login) == login.lower())
            )
            if by_login is not None:
                if by_login.github_id is None:
                    existing = by_login
                else:
                    _displace_stale_backfill_user_login_collision(
                        session,
                        cache,
                        login=login,
                        incoming_github_id=incoming_gh_id,
                    )
    elif existing is None:
        existing = session.scalar(select(GitHubUser).where(GitHubUser.login == login))

    if existing is None:
        resolved_role = (
            ("member" if is_org_member else None)
            if org_role is _UNSET
            else normalize_org_role(org_role)
        )
        existing = GitHubUser(
            github_id=incoming_gh_id,
            login=login,
            name=name,
            avatar_url=avatar_url,
            is_bot=is_bot_login(login, typename),
            is_org_member=bool(is_org_member),
            org_role=resolved_role,
        )
        session.add(existing)
        session.flush()
    else:
        if incoming_gh_id is not None and existing.login != login:
            _displace_stale_backfill_user_login_collision(
                session,
                cache,
                login=login,
                incoming_github_id=incoming_gh_id,
                exclude_row_id=existing.id,
            )
            if cache.get(existing.login) is existing:
                cache.pop(existing.login, None)
            existing.login = login
        if incoming_gh_id is not None and existing.github_id is None:
            existing.github_id = incoming_gh_id
        if avatar_url:
            existing.avatar_url = avatar_url
        if name:
            existing.name = name
        if typename == "Bot":
            existing.is_bot = True
        if is_org_member is not None:
            existing.is_org_member = is_org_member
            if not is_org_member and org_role is _UNSET:
                existing.org_role = None
            elif is_org_member and org_role is _UNSET and existing.org_role is None:
                existing.org_role = "member"
        if org_role is not _UNSET:
            existing.org_role = normalize_org_role(org_role)
    cache[login] = existing
    return existing


def _seed_default_rules(
    session: Session,
    repo: Repo,
    *,
    github_org: str | None = None,
    org_id: int | None = None,
) -> None:
    templates = default_org_rules_for_repo(repo.full_name, github_org=github_org)
    if not templates:
        return
    existing_count = session.scalars(select(Rule.id).where(Rule.repo_id == repo.id)).first()
    if existing_count is not None:
        return
    resolved_org_id = org_id if org_id is not None else repo.org_id
    for idx, body in enumerate(templates, start=1):
        title = body.split(".")[0][:120]
        session.add(
            Rule(
                org_id=resolved_org_id,
                repo_id=repo.id,
                scope="repository",
                kind="custom",
                title=f"Migrated rule #{idx}: {title}",
                body=body,
                enabled=True,
            )
        )


def sync_org_members_and_teams(
    session: Session,
    gh: GitHubClient,
    org: str,
    user_cache: dict[str, GitHubUser],
    *,
    org_id: int | None = None,
    raise_on_error: bool = False,
) -> tuple[int, int]:
    members_synced = 0
    teams_synced = 0
    now = datetime.now(UTC)
    members_list: list[dict[str, Any]] | None = None
    try:
        members_list = gh.rest_paginate(f"orgs/{org}/members")
    except Exception as exc:
        if raise_on_error:
            raise
        logger.warning("Skipping org members sync for %s: %s", org, exc)

    if members_list is not None:
        admin_list: list[dict[str, Any]] | None = None
        try:
            admin_list = gh.rest_paginate(f"orgs/{org}/members", params={"role": "admin"})
        except Exception as exc:
            logger.warning("Skipping org admin role sync for %s: %s", org, exc)

        admin_logins: set[str] | None = None
        if admin_list is not None:
            if not admin_list and members_list:
                logger.warning(
                    "GitHub returned zero org admins for %s despite %d members; preserving existing org_role values.",
                    org,
                    len(members_list),
                )
            else:
                admin_logins = {str(a["login"]).lower() for a in admin_list if a.get("login")}
        combined: dict[str, dict[str, Any]] = {}
        for m in members_list:
            login = m.get("login")
            if login:
                combined[str(login).lower()] = m
        for a in admin_list or []:
            login = a.get("login")
            if login and str(login).lower() not in combined:
                combined[str(login).lower()] = a

        synced_user_ids: set[int] = set()
        synced_roles: dict[int, str | None] = {}
        existing_org_memberships: dict[int, OrgMembership] = {}
        if org_id is not None:
            existing_org_memberships = {
                mem.user_id: mem
                for mem in session.scalars(
                    select(OrgMembership).where(OrgMembership.org_id == org_id)
                ).all()
            }

        for login_lower, m in combined.items():
            role_arg: Any = (
                ("admin" if login_lower in admin_logins else "member")
                if admin_logins is not None
                else _UNSET
            )
            user = _upsert_user(
                session,
                user_cache,
                login=m["login"],
                typename=m.get("type"),
                avatar_url=m.get("avatar_url"),
                github_id=m.get("id"),
                is_org_member=True,
                org_role=role_arg if org_id is None else _UNSET,
            )
            if org_id is not None:
                synced_user_ids.add(user.id)
                mem = existing_org_memberships.get(user.id)
                if admin_logins is not None:
                    resolved_role = "admin" if login_lower in admin_logins else "member"
                    if mem is None:
                        mem = OrgMembership(
                            org_id=org_id,
                            user_id=user.id,
                            role=resolved_role,
                            synced_at=now,
                        )
                        session.add(mem)
                        existing_org_memberships[user.id] = mem
                    else:
                        mem.role = resolved_role
                        mem.synced_at = now
                    synced_roles[user.id] = resolved_role
                else:
                    if mem is None:
                        mem = OrgMembership(
                            org_id=org_id,
                            user_id=user.id,
                            role="member",
                            synced_at=now,
                        )
                        session.add(mem)
                        existing_org_memberships[user.id] = mem
                    else:
                        mem.synced_at = now
                    synced_roles[user.id] = None
            members_synced += 1

        if combined:
            if org_id is not None:
                session.flush()
                removed_user_ids: list[int] = []
                for uid, mem in existing_org_memberships.items():
                    if uid not in synced_user_ids:
                        removed_user_ids.append(uid)
                        session.delete(mem)
                if removed_user_ids:
                    session.flush()
                    for uid in removed_user_ids:
                        remaining_roles = list(
                            session.scalars(
                                select(OrgMembership.role).where(OrgMembership.user_id == uid)
                            ).all()
                        )
                        user_row = session.get(GitHubUser, uid)
                        if user_row is not None:
                            if not remaining_roles:
                                user_row.is_org_member = False
                                user_row.org_role = None
                            else:
                                user_row.is_org_member = True
                                user_row.org_role = (
                                    "admin"
                                    if any(
                                        str(r or "").strip().lower() == "admin"
                                        for r in remaining_roles
                                    )
                                    else "member"
                                )
                for uid, role_val in synced_roles.items():
                    if role_val is None:
                        continue
                    user_row = session.get(GitHubUser, uid)
                    if user_row is None:
                        continue
                    if role_val == "admin":
                        user_row.org_role = "admin"
                    else:
                        other_admin = session.scalar(
                            select(OrgMembership.id)
                            .where(
                                OrgMembership.user_id == uid,
                                OrgMembership.org_id != org_id,
                                OrgMembership.role == "admin",
                            )
                            .limit(1)
                        )
                        if other_admin is None:
                            user_row.org_role = "member"
            else:
                stale_members = session.scalars(
                    select(GitHubUser).where(GitHubUser.is_org_member.is_(True))
                ).all()
                for u in stale_members:
                    if u.login.lower() not in combined:
                        u.is_org_member = False
                        u.org_role = None
        else:
            logger.warning("GitHub returned zero org members for %s; preserving existing flags.", org)

    try:
        teams = gh.rest_paginate(f"orgs/{org}/teams")
        for t in teams:
            slug = t["slug"]
            gh_team_id = int(t["id"]) if t.get("id") is not None else None
            team: GitHubTeam | None = None
            if gh_team_id is not None:
                by_id = session.scalar(
                    select(GitHubTeam).where(GitHubTeam.github_id == gh_team_id)
                )
                if by_id is not None and (
                    org_id is None or by_id.org_id is None or by_id.org_id == org_id
                ):
                    team = by_id
            if team is None:
                if org_id is not None:
                    team = session.scalar(
                        select(GitHubTeam).where(
                            GitHubTeam.org_id == org_id,
                            GitHubTeam.slug == slug,
                        )
                    )
                else:
                    team = session.scalar(
                        select(GitHubTeam)
                        .where(GitHubTeam.slug == slug)
                        .order_by(GitHubTeam.org_id.is_not(None).asc(), GitHubTeam.id.asc())
                        .limit(1)
                    )
            if team is None:
                team = GitHubTeam(
                    org_id=org_id,
                    github_id=gh_team_id,
                    slug=slug,
                    name=t.get("name") or slug,
                    description=t.get("description"),
                )
                session.add(team)
                session.flush()
            else:
                if org_id is not None and team.org_id is None:
                    team.org_id = org_id
                if gh_team_id is not None and team.github_id is None:
                    team.github_id = gh_team_id
                team.slug = slug
                team.name = t.get("name") or slug
                team.description = t.get("description")
            teams_synced += 1

            team_members = gh.rest_paginate(f"orgs/{org}/teams/{slug}/members")
            desired_user_ids: set[int] = set()
            for tm in team_members:
                user = _upsert_user(
                    session,
                    user_cache,
                    login=tm["login"],
                    typename=tm.get("type"),
                    avatar_url=tm.get("avatar_url"),
                    github_id=tm.get("id"),
                    is_org_member=True,
                )
                desired_user_ids.add(user.id)
                if org_id is not None:
                    has_mem = session.scalar(
                        select(OrgMembership.id).where(
                            OrgMembership.org_id == org_id,
                            OrgMembership.user_id == user.id,
                        )
                    )
                    if has_mem is None:
                        session.add(
                            OrgMembership(
                                org_id=org_id,
                                user_id=user.id,
                                role="member",
                                synced_at=now,
                            )
                        )

            existing_links = session.scalars(
                select(TeamMembership).where(TeamMembership.team_id == team.id)
            ).all()
            existing_ids = {link.user_id for link in existing_links}
            for link in existing_links:
                if link.user_id not in desired_user_ids:
                    session.delete(link)
            for uid in desired_user_ids - existing_ids:
                session.add(TeamMembership(team_id=team.id, user_id=uid))
    except Exception as exc:
        if raise_on_error:
            raise
        logger.warning("Skipping org teams sync for %s: %s", org, exc)

    session.commit()
    return members_synced, teams_synced


def _upsert_repo(
    session: Session,
    raw: dict[str, Any],
    *,
    defaults: dict[str, Any] | None = None,
    github_org: str | None = None,
    org_id: int | None = None,
) -> Repo:
    full_name = str(raw["full_name"])
    name = str(raw.get("name") or full_name.rsplit("/", 1)[-1])
    gh_id_raw = raw.get("id")
    incoming_gh_id = int(gh_id_raw) if gh_id_raw is not None else None
    incoming_org_id = int(org_id) if org_id is not None else None
    repo = resolve_repo_for_upsert(
        session,
        full_name=full_name,
        incoming_github_id=incoming_gh_id,
        incoming_org_id=incoming_org_id,
    )
    pushed_at = parse_gh_datetime(raw.get("pushed_at"))
    if repo is None:
        inferred_org = github_org or (full_name.split("/", 1)[0] if "/" in full_name else None)
        allow_app_fallback = int(session.scalar(select(func.count(Organization.id))) or 0) <= 1
        template = (
            defaults
            if defaults is not None
            else load_repo_defaults(
                session,
                github_org=inferred_org,
                org_id=incoming_org_id,
                allow_app_fallback=allow_app_fallback,
            )
        )
        repo = Repo(
            org_id=incoming_org_id,
            github_id=incoming_gh_id,
            full_name=full_name,
            name=name,
            default_branch=raw.get("default_branch") or "main",
            is_private=bool(raw.get("private", True)),
            is_archived=bool(raw.get("archived", False)),
            is_fork=bool(raw.get("fork", False)),
            pushed_at=pushed_at,
            **repo_defaults_to_model_kwargs(template),
        )
        session.add(repo)
        session.flush()
        _seed_default_rules(session, repo, github_org=inferred_org, org_id=incoming_org_id)
    else:
        if incoming_org_id is not None and repo.org_id is None:
            repo.org_id = incoming_org_id
        if incoming_gh_id is not None and repo.github_id is None:
            repo.github_id = incoming_gh_id
        if repo.full_name != full_name:
            displace_stale_repo_full_name_collision(
                session,
                full_name=full_name,
                incoming_github_id=(
                    incoming_gh_id if incoming_gh_id is not None else repo.github_id
                ),
                incoming_org_id=(
                    incoming_org_id if incoming_org_id is not None else repo.org_id
                ),
                exclude_repo_id=repo.id,
            )
        repo.full_name = full_name
        repo.name = name
        repo.default_branch = raw.get("default_branch") or repo.default_branch
        repo.is_private = bool(raw.get("private", repo.is_private))
        repo.is_archived = bool(raw.get("archived", repo.is_archived))
        repo.is_fork = bool(raw.get("fork", repo.is_fork))
        repo.pushed_at = pushed_at
    return repo


def _ingest_pr_node(
    session: Session,
    repo: Repo,
    node: dict[str, Any],
    user_cache: dict[str, GitHubUser],
) -> tuple[int, int]:
    author = node.get("author") or {"login": "ghost", "__typename": "User"}
    author_login = author.get("login") or "ghost"
    author_is_bot = is_bot_login(author_login, author.get("__typename"))
    _upsert_user(
        session,
        user_cache,
        login=author_login,
        typename=author.get("__typename"),
        avatar_url=author.get("avatarUrl"),
    )

    created_at = parse_gh_datetime(node["createdAt"])
    updated_at = parse_gh_datetime(node["updatedAt"])
    merged_at = parse_gh_datetime(node.get("mergedAt"))
    closed_at = parse_gh_datetime(node.get("closedAt"))
    assert created_at is not None and updated_at is not None

    merge_time = int((merged_at - created_at).total_seconds()) if merged_at else None
    labels = [lbl["name"] for lbl in (node.get("labels") or {}).get("nodes") or [] if lbl]
    title = node.get("title") or ""
    is_revert = bool(REVERT_OR_HOTFIX_RE.search(title)) or any(
        lbl.lower() in {"revert", "hotfix", "incident", "rollback"} for lbl in labels
    )

    pr = session.scalar(
        select(PullRequest).where(
            PullRequest.repo_id == repo.id, PullRequest.number == node["number"]
        )
    )
    if pr is None:
        pr = PullRequest(
            github_id=node.get("databaseId"),
            node_id=node.get("id"),
            repo_id=repo.id,
            number=node["number"],
            title=title,
            body=node.get("body"),
            state=node["state"],
            is_draft=bool(node.get("isDraft", False)),
            is_fork=bool(node.get("isCrossRepository", False)),
            is_revert_or_hotfix=is_revert,
            author_login=author_login,
            author_is_bot=author_is_bot,
            base_ref=node.get("baseRefName") or repo.default_branch,
            head_ref=node.get("headRefName") or "",
            base_sha=node.get("baseRefOid"),
            head_sha=node.get("headRefOid"),
            merge_commit_sha=(node.get("mergeCommit") or {}).get("oid"),
            additions=int(node.get("additions") or 0),
            deletions=int(node.get("deletions") or 0),
            changed_files=int(node.get("changedFiles") or 0),
            commits_count=int((node.get("commits") or {}).get("totalCount") or 0),
            labels=labels,
            url=node.get("url") or "",
            created_at_github=created_at,
            updated_at_github=updated_at,
            merged_at=merged_at,
            closed_at=closed_at,
            merge_time_seconds=merge_time,
        )
        session.add(pr)
        session.flush()
    else:
        pr.node_id = node.get("id") or pr.node_id
        pr.title = title
        pr.body = node.get("body")
        pr.state = node["state"]
        pr.is_draft = bool(node.get("isDraft", False))
        pr.is_fork = bool(node.get("isCrossRepository", False))
        pr.is_revert_or_hotfix = is_revert
        pr.base_ref = node.get("baseRefName") or pr.base_ref
        pr.head_ref = node.get("headRefName") or pr.head_ref
        pr.base_sha = node.get("baseRefOid") or pr.base_sha
        pr.head_sha = node.get("headRefOid") or pr.head_sha
        pr.merge_commit_sha = (node.get("mergeCommit") or {}).get("oid") or pr.merge_commit_sha
        pr.additions = int(node.get("additions") or 0)
        pr.deletions = int(node.get("deletions") or 0)
        pr.changed_files = int(node.get("changedFiles") or 0)
        pr.commits_count = int((node.get("commits") or {}).get("totalCount") or 0)
        pr.labels = labels
        pr.updated_at_github = updated_at
        pr.merged_at = merged_at
        pr.closed_at = closed_at
        pr.merge_time_seconds = merge_time

    apply_pr_context_to_row(pr, extract_graphql_pr_context(node), synced_at=datetime.now(UTC))

    reviews_added = 0
    comments_added = 0
    first_human: datetime | None = pr.first_human_review_at
    for rev in (node.get("reviews") or {}).get("nodes") or []:
        if not rev or not rev.get("databaseId"):
            continue
        rev_author = rev.get("author") or {"login": "ghost", "__typename": "User"}
        rev_login = rev_author.get("login") or "ghost"
        rev_is_bot = is_bot_login(rev_login, rev_author.get("__typename"))
        if rev_is_bot:
            continue
        submitted_at = parse_gh_datetime(rev.get("submittedAt"))
        if submitted_at is None:
            continue
        _upsert_user(
            session,
            user_cache,
            login=rev_login,
            typename=rev_author.get("__typename"),
            avatar_url=rev_author.get("avatarUrl"),
        )
        if rev_login != author_login and (first_human is None or submitted_at < first_human):
            first_human = submitted_at

        existing_rev = session.scalar(
            select(HumanReview).where(HumanReview.github_id == rev["databaseId"])
        )
        comments_conn = rev.get("comments") or {}
        if existing_rev is None:
            session.add(
                HumanReview(
                    github_id=rev["databaseId"],
                    pull_request_id=pr.id,
                    repo_id=repo.id,
                    author_login=rev_login,
                    author_is_bot=False,
                    state=rev["state"],
                    commit_sha=(rev.get("commit") or {}).get("oid"),
                    comments_count=int(comments_conn.get("totalCount") or 0),
                    submitted_at=submitted_at,
                )
            )
            reviews_added += 1
        else:
            existing_rev.state = rev["state"]
            existing_rev.comments_count = int(comments_conn.get("totalCount") or 0)

        for c in comments_conn.get("nodes") or []:
            if not c or not c.get("databaseId"):
                continue
            c_author = c.get("author") or {"login": "ghost", "__typename": "User"}
            c_login = c_author.get("login") or "ghost"
            if is_bot_login(c_login, c_author.get("__typename")):
                continue
            c_created = parse_gh_datetime(c.get("createdAt"))
            if c_created is None:
                continue
            if session.scalar(
                select(HumanReviewComment.id).where(HumanReviewComment.github_id == c["databaseId"])
            ) is None:
                session.add(
                    HumanReviewComment(
                        github_id=c["databaseId"],
                        pull_request_id=pr.id,
                        repo_id=repo.id,
                        author_login=c_login,
                        path=c.get("path") or "",
                        created_at_github=c_created,
                    )
                )
                comments_added += 1

    pr.first_human_review_at = first_human
    return reviews_added, comments_added


def _list_repos_for_account(
    gh: GitHubClient,
    org: str,
    *,
    is_user_account: bool = False,
) -> list[dict[str, Any]]:
    """List repositories for an Organization or personal User GitHub account."""
    if is_user_account:
        if hasattr(gh, "list_installation_repositories"):
            try:
                inst_repos = gh.list_installation_repositories()
                org_l = org.strip().lower()
                return [
                    r
                    for r in inst_repos
                    if not org_l
                    or str(
                        (r.get("owner") or {}).get("login")
                        or (r.get("full_name") or "").split("/", 1)[0]
                    ).lower()
                    == org_l
                ]
            except Exception as exc:
                logger.debug(
                    "installation/repositories unavailable for user %s (%s); falling back to users/%s/repos",
                    org,
                    exc,
                    org,
                )
        return gh.rest_paginate(f"users/{org}/repos", params={"type": "owner", "sort": "pushed"})
    return gh.rest_paginate(f"orgs/{org}/repos", params={"type": "all", "sort": "pushed"})


def backfill_github_org(
    session: Session,
    gh: GitHubClient,
    *,
    org: str,
    days: int = 180,
    only_repos: Iterable[str] | None = None,
    include_archived: bool = False,
    skip_synced_within_hours: float = 0.0,
    org_id: int | None = None,
    account_type: str = "Organization",
) -> BackfillSummary:
    """Backfill org or personal-account repos, members/teams, PRs, and human reviews updated in the last `days`."""
    summary = BackfillSummary()
    cutoff = datetime.now(UTC) - timedelta(days=days)
    user_cache: dict[str, GitHubUser] = {}
    filter_set = {r.split("/")[-1].lower() for r in only_repos} if only_repos else None
    is_user_account = str(account_type or "").strip().lower() == "user"

    if not is_user_account:
        users_count, teams_count = sync_org_members_and_teams(
            session, gh, org, user_cache, org_id=org_id
        )
        summary.users_synced = users_count
        summary.teams_synced = teams_count

    allow_app_fallback = int(session.scalar(select(func.count(Organization.id))) or 0) <= 1
    repo_defaults = load_repo_defaults(
        session,
        github_org=org,
        org_id=org_id,
        allow_app_fallback=allow_app_fallback,
    )
    raw_repos = _list_repos_for_account(gh, org, is_user_account=is_user_account)
    for raw in raw_repos:
        if not include_archived and raw.get("archived"):
            continue
        if filter_set is not None and raw["name"].lower() not in filter_set:
            continue
        try:
            repo = _upsert_repo(
                session, raw, defaults=repo_defaults, github_org=org, org_id=org_id
            )
        except CrossOrgRepoConflictError as exc:
            logger.warning(
                "Skipping cross-org conflicting repo %s during backfill for %s: %s",
                raw.get("full_name"),
                org,
                exc,
            )
            summary.repo_errors += 1
            continue
        session.commit()
        summary.repos_synced += 1

        if (
            skip_synced_within_hours > 0
            and repo.last_synced_at is not None
            and (datetime.now(UTC) - repo.last_synced_at).total_seconds()
            < skip_synced_within_hours * 3600
        ):
            logger.info("Skipping %s (synced recently at %s)", repo.full_name, repo.last_synced_at.isoformat())
            continue

        if repo.pushed_at and repo.pushed_at < cutoff and filter_set is None:
            repo.last_synced_at = datetime.now(UTC)
            session.commit()
            continue

        owner, name = repo.full_name.split("/", 1)
        repo_full_name = repo.full_name
        cursor: str | None = None
        repo_prs = 0
        try:
            while True:
                data = graphql_allow_partial_forbidden(
                    gh,
                    PR_PAGE_QUERY,
                    {"owner": owner, "name": name, "cursor": cursor},
                )
                conn = (data.get("repository") or {}).get("pullRequests")
                if not conn:
                    break
                stop = False
                for node in conn.get("nodes") or []:
                    if not node:
                        continue
                    updated_at = parse_gh_datetime(node.get("updatedAt"))
                    if updated_at and updated_at < cutoff:
                        stop = True
                        break
                    r_cnt, c_cnt = _ingest_pr_node(session, repo, node, user_cache)
                    repo_prs += 1
                    summary.prs_synced += 1
                    summary.human_reviews_synced += r_cnt
                    summary.human_comments_synced += c_cnt
                session.commit()
                if stop or not conn["pageInfo"]["hasNextPage"]:
                    break
                cursor = conn["pageInfo"]["endCursor"]

            repo.last_synced_at = datetime.now(UTC)
            session.commit()
            logger.info("Synced %s: %d PRs", repo_full_name, repo_prs)
        except Exception as exc:
            session.rollback()
            user_cache.clear()
            summary.repo_errors += 1
            logger.warning("Skipping PR backfill for %s after error: %s", repo_full_name, exc)

    return summary
