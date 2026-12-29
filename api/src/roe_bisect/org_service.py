"""Multi-org provisioning, encrypted BYOK secrets, org settings, and GitHub App Manifest helpers."""
from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import quote, urlencode, urlsplit

import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from roe_bisect.config import VALID_LLM_PROVIDERS, LlmProviderKind, Settings
from roe_bisect.models import (
    GitHubUser,
    Organization,
    OrgMembership,
    OrgSecret,
    OrgSetting,
    PlatformGitHubApp,
    Repo,
)
from roe_bisect.secrets_crypto import (
    decrypt_secret,
    encrypt_secret,
)

logger = logging.getLogger(__name__)

GITHUB_API_BASE = "https://api.github.com"
SAAS_TRIAL_DAYS = 14

PermissionProfileKind = Literal["read_only", "autofix", "full"]
VALID_PERMISSION_PROFILES: tuple[PermissionProfileKind, ...] = ("read_only", "autofix", "full")

GITHUB_PERMISSION_PROFILES: dict[PermissionProfileKind, dict[str, str]] = {
    "read_only": {
        "pull_requests": "write",
        "checks": "write",
        "issues": "write",
        "contents": "read",
        "metadata": "read",
        "statuses": "read",
        "members": "read",
        "actions": "read",
        "deployments": "read",
    },
    "autofix": {
        "pull_requests": "write",
        "checks": "write",
        "issues": "write",
        "contents": "write",
        "metadata": "read",
        "statuses": "read",
        "members": "read",
        "actions": "read",
        "deployments": "read",
        "vulnerability_alerts": "read",
        "secret_scanning_alerts": "read",
        "code_scanning_alerts": "read",
    },
    "full": {
        "pull_requests": "write",
        "checks": "write",
        "issues": "write",
        "contents": "write",
        "administration": "write",
        "metadata": "read",
        "statuses": "read",
        "members": "read",
        "actions": "read",
        "deployments": "read",
        "vulnerability_alerts": "read",
        "secret_scanning_alerts": "read",
        "code_scanning_alerts": "read",
    },
}


def normalize_installation_permissions(raw: Any) -> dict[str, str] | None:
    """Normalize a GitHub App `installation.permissions` mapping into lowercase key -> level."""
    if not isinstance(raw, dict):
        return None
    cleaned: dict[str, str] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or not isinstance(val, str):
            continue
        k = key.strip().lower()
        v = val.strip().lower()
        if k and v in ("read", "write", "admin"):
            cleaned[k] = v
    return cleaned or None


def derive_installation_capabilities(permissions: dict[str, str] | None) -> dict[str, Any]:
    """Derive feature capabilities from a GitHub App installation's granted permissions.

    When `permissions` is None (legacy installations before sync, or PAT self-hosted mode),
    returns `permissions_known=False` with optimistic feature flags so existing setups
    continue working smoothly while clearly signaling that live permissions haven't been synced.
    """
    norm = normalize_installation_permissions(permissions)
    if norm is None:
        return {
            "permissions_known": False,
            "permission_tier": "unknown",
            "pr_reviews": True,
            "check_runs": True,
            "kb_sync": True,
            "autofix_prs": True,
            "auto_merge": True,
            "branch_gate_sync": True,
            "ci_telemetry": True,
            "security_alerts": False,
            "permissions": {},
        }

    def _has_read(perm: str) -> bool:
        return norm.get(perm) in ("read", "write", "admin")

    def _has_write(perm: str) -> bool:
        return norm.get(perm) in ("write", "admin")

    can_contents_read = _has_read("contents")
    can_contents_write = _has_write("contents")
    can_pr_write = _has_write("pull_requests")
    can_checks_write = _has_write("checks")
    can_admin_write = _has_write("administration")
    can_actions_read = _has_read("actions")
    can_security_alerts = (
        _has_read("vulnerability_alerts")
        or _has_read("secret_scanning_alerts")
        or _has_read("code_scanning_alerts")
    )

    pr_reviews = can_contents_read and can_pr_write
    autofix_prs = can_contents_write and can_pr_write
    auto_merge = can_contents_write and can_pr_write

    if pr_reviews and autofix_prs and can_admin_write:
        tier = "full"
    elif pr_reviews and autofix_prs:
        tier = "autofix"
    elif pr_reviews:
        tier = "read_only"
    else:
        tier = "limited"

    return {
        "permissions_known": True,
        "permission_tier": tier,
        "pr_reviews": pr_reviews,
        "check_runs": can_checks_write,
        "kb_sync": can_contents_read,
        "autofix_prs": autofix_prs,
        "auto_merge": auto_merge,
        "branch_gate_sync": can_admin_write,
        "ci_telemetry": can_actions_read,
        "security_alerts": can_security_alerts,
        "permissions": norm,
    }


def update_org_installation_permissions(
    org: Organization, permissions: Any
) -> dict[str, str] | None:
    """Persist normalized GitHub App installation permissions onto `org` when present."""
    norm = normalize_installation_permissions(permissions)
    if norm is None:
        return None
    org.installation_permissions = norm
    org.installation_permissions_synced_at = datetime.now(UTC)
    return norm

PLATFORM_APP_ORG_ID = 0
PLATFORM_APP_CLIENT_SECRET_KIND = "platform_github_app.client_secret"
PLATFORM_APP_PEM_KIND = "platform_github_app.pem"
PLATFORM_APP_WEBHOOK_SECRET_KIND = "platform_github_app.webhook_secret"

PROVIDER_SECRET_KINDS: dict[LlmProviderKind, str] = {
    "gemini": "gemini_api_key",
    "anthropic": "anthropic_api_key",
    "openai": "openai_api_key",
}

VALID_SECRET_KINDS: frozenset[str] = frozenset(
    {
        "gemini_api_key",
        "anthropic_api_key",
        "openai_api_key",
        "linear_api_key",
        "slack_webhook",
        "slack_bot_token",
        "slack_signing_secret",
        "sentry_secret",
        "datadog_secret",
    }
)


def serialize_org_summary(
    org: Organization,
    *,
    role: str = "member",
    billing_enabled: bool | None = None,
) -> dict[str, Any]:
    """Serialize an `Organization` row into the shared frontend/backend `OrgSummary` contract."""
    norm_perms = normalize_installation_permissions(
        getattr(org, "installation_permissions", None)
    )
    caps = derive_installation_capabilities(norm_perms)
    plan_tier = org.plan_tier or "self_hosted"
    billing_status = org.billing_status or "active"
    if billing_enabled is False and plan_tier != "self_hosted":
        plan_tier = "free"
        billing_status = "active"
    return {
        "id": org.id,
        "github_login": org.github_login,
        "account_type": org.account_type or "Organization",
        "role": role,
        "installation_status": org.installation_status or "active",
        "plan_tier": plan_tier,
        "paid_seats": int(org.paid_seats if org.paid_seats is not None else 5),
        "billing_status": billing_status,
        "setup_complete": bool(getattr(org, "setup_complete", False)),
        "installation_permissions": norm_perms or {},
        "capabilities": caps,
    }


def _env_has_github_creds(settings: Settings) -> bool:
    return bool(settings.has_github_app or settings.github_token)


def _env_has_llm_creds(settings: Settings) -> bool:
    return bool(settings.agy_enabled or any(settings.configured_providers.values()))


def get_platform_github_app(session: Session) -> PlatformGitHubApp | None:
    """Return the singleton `platform_github_app` row (id=1), if provisioned."""
    return session.get(PlatformGitHubApp, 1)


def get_platform_github_app_credentials(
    session: Session, settings: Settings
) -> dict[str, Any] | None:
    """Decrypt and return the singleton DB-backed GitHub App credentials, if present."""
    row = get_platform_github_app(session)
    if row is None:
        return None
    return {
        "app_id": str(row.app_id),
        "app_slug": row.app_slug,
        "client_id": row.client_id,
        "client_secret": decrypt_secret(
            settings.encryption_keys,
            org_id=PLATFORM_APP_ORG_ID,
            secret_kind=PLATFORM_APP_CLIENT_SECRET_KIND,
            ciphertext=row.client_secret_ciphertext,
        ),
        "pem": decrypt_secret(
            settings.encryption_keys,
            org_id=PLATFORM_APP_ORG_ID,
            secret_kind=PLATFORM_APP_PEM_KIND,
            ciphertext=row.pem_ciphertext,
        ),
        "webhook_secret": decrypt_secret(
            settings.encryption_keys,
            org_id=PLATFORM_APP_ORG_ID,
            secret_kind=PLATFORM_APP_WEBHOOK_SECRET_KIND,
            ciphertext=row.webhook_secret_ciphertext,
        ),
        "html_url": row.html_url,
    }


def get_or_create_default_org(session: Session, settings: Settings) -> Organization:
    """Idempotently ensure the default `Organization` row exists in `self_hosted` mode.

    Automatically marks `setup_complete=True` whenever GitHub credentials AND an LLM API key
    (or `agy_enabled`) are already configured via environment so existing single-org
    deployments like `bisect.example.com` never get redirected to `/setup`.
    """
    target_login = (settings.github_org or "").strip() or "default"
    env_ready = _env_has_github_creds(settings) and _env_has_llm_creds(settings)

    org = session.scalar(
        select(Organization).where(func.lower(Organization.github_login) == target_login.lower())
    )
    if org is None and settings.deployment_mode == "self_hosted":
        # Prefer an already-installed org row if the user connected a different GitHub org via /setup.
        org = session.scalar(
            select(Organization)
            .where(Organization.installation_id.is_not(None))
            .order_by(Organization.id.asc())
            .limit(1)
        )
    if org is None and settings.deployment_mode == "self_hosted":
        org = session.scalar(select(Organization).order_by(Organization.id.asc()).limit(1))

    if org is not None:
        changed = False
        if (
            settings.deployment_mode == "self_hosted"
            and not org.setup_complete
            and env_ready
        ):
            org.setup_complete = True
            changed = True
        if (
            settings.github_app_installation_id is not None
            and org.installation_id is None
            and org.github_login.lower() == target_login.lower()
        ):
            org.installation_id = settings.github_app_installation_id
            changed = True
        if changed:
            session.flush()
        return org

    has_existing_repos = (session.scalar(select(func.count(Repo.id))) or 0) > 0
    auto_complete = bool(
        settings.deployment_mode == "self_hosted" and (env_ready or has_existing_repos)
    )
    org = Organization(
        github_login=target_login,
        account_type="Organization",
        installation_id=settings.github_app_installation_id,
        installation_status="active",
        plan_tier="self_hosted" if settings.deployment_mode == "self_hosted" else "team",
        paid_seats=5,
        billing_status="active",
        setup_complete=auto_complete,
    )
    try:
        with session.begin_nested():
            session.add(org)
            session.flush()
    except IntegrityError:
        existing = session.scalar(
            select(Organization).where(
                func.lower(Organization.github_login) == target_login.lower()
            )
        )
        if existing is None:
            existing = session.scalar(select(Organization).order_by(Organization.id.asc()).limit(1))
        if existing is None:
            raise
        return existing
    session.info.pop("_is_multi_org_strict", None)
    return org


def _displace_stale_org_login_collision(
    session: Session,
    *,
    github_login: str,
    incoming_account_id: int | None,
    exclude_org_id: int | None = None,
) -> None:
    """Move stale `Organization.github_login` row(s) aside when GitHub recycles an account login."""
    candidates = list(
        session.scalars(
            select(Organization).where(
                func.lower(Organization.github_login) == github_login.lower()
            )
        ).all()
    )
    displaced = False
    for stale in candidates:
        if exclude_org_id is not None and stale.id == exclude_org_id:
            continue
        if (
            incoming_account_id is not None
            and stale.github_account_id is not None
            and int(stale.github_account_id) == incoming_account_id
        ):
            continue
        suffix = (
            f"#ghid-{stale.github_account_id}"
            if stale.github_account_id is not None
            else f"#stale-{stale.id}"
        )
        max_prefix = max(1, 128 - len(suffix))
        stale.github_login = f"{stale.github_login[:max_prefix]}{suffix}"
        displaced = True
    if displaced:
        session.flush()


class CrossOrgRepoConflictError(ValueError):
    """Raised when a repository's immutable `github_id` already belongs to a different org."""


def displace_stale_repo_full_name_collision(
    session: Session,
    *,
    full_name: str,
    incoming_github_id: int | None,
    incoming_org_id: int | None,
    exclude_repo_id: int | None = None,
) -> None:
    """Move stale `Repo.full_name` row(s) aside on recycled-login or rename collisions."""
    candidates = list(
        session.scalars(
            select(Repo).where(func.lower(Repo.full_name) == full_name.lower())
        ).all()
    )
    displaced = False
    for stale in candidates:
        if exclude_repo_id is not None and stale.id == exclude_repo_id:
            continue
        if (
            incoming_github_id is not None
            and stale.github_id is not None
            and int(stale.github_id) == incoming_github_id
        ):
            continue
        if (
            exclude_repo_id is None
            and incoming_github_id is None
            and (
                incoming_org_id is None
                or stale.org_id is None
                or int(stale.org_id) == incoming_org_id
            )
        ):
            continue
        suffix = (
            f"#ghid-{stale.github_id}" if stale.github_id is not None else f"#stale-{stale.id}"
        )
        max_prefix = max(1, 255 - len(suffix))
        stale.full_name = f"{stale.full_name[:max_prefix]}{suffix}"
        displaced = True
    if displaced:
        session.flush()


def resolve_repo_for_upsert(
    session: Session,
    *,
    full_name: str,
    incoming_github_id: int | None,
    incoming_org_id: int | None,
) -> Repo | None:
    """Resolve an existing `Repo` by immutable `github_id` first, then compatible `full_name`.

    Never adopts another tenant's or another GitHub repo's row on a recycled-login `full_name`
    collision: incompatible colliding rows have their `full_name` displaced (within 255 chars)
    and flushed so the caller can safely insert a fresh `Repo` row.
    """
    if incoming_github_id is not None:
        by_gh_id = session.scalar(select(Repo).where(Repo.github_id == incoming_github_id))
        if by_gh_id is not None:
            if (
                incoming_org_id is not None
                and by_gh_id.org_id is not None
                and int(by_gh_id.org_id) != incoming_org_id
            ):
                raise CrossOrgRepoConflictError(
                    "Repository github_id belongs to a different organization."
                )
            return by_gh_id

    name_matches = list(
        session.scalars(
            select(Repo)
            .where(func.lower(Repo.full_name) == full_name.lower())
            .order_by(Repo.id.asc())
        ).all()
    )
    if not name_matches:
        return None

    compatible: list[Repo] = []
    for candidate in name_matches:
        gh_id_compatible = (
            candidate.github_id is None
            or incoming_github_id is None
            or int(candidate.github_id) == incoming_github_id
        )
        org_compatible = (
            candidate.org_id is None
            or incoming_org_id is None
            or int(candidate.org_id) == incoming_org_id
        )
        if gh_id_compatible and org_compatible:
            compatible.append(candidate)

    if compatible:
        compatible.sort(
            key=lambda r: (
                0 if (incoming_org_id is not None and r.org_id == incoming_org_id) else 1,
                0 if r.full_name == full_name else 1,
                r.id,
            )
        )
        return compatible[0]

    displace_stale_repo_full_name_collision(
        session,
        full_name=full_name,
        incoming_github_id=incoming_github_id,
        incoming_org_id=incoming_org_id,
    )
    return None


def upsert_org_from_installation(
    session: Session,
    *,
    github_account_id: int | None,
    github_login: str,
    account_type: str = "Organization",
    installation_id: int | None,
    status: str = "active",
    deployment_mode: str = "self_hosted",
    trial_days: int | None = None,
    billing_enabled: bool | None = None,
    permissions: dict[str, Any] | None = None,
    settings: Settings | None = None,
) -> Organization:
    """Provision or update an `Organization` row from a GitHub App installation lifecycle event."""
    clean_login = (github_login or "").strip()
    if not clean_login:
        raise ValueError("github_login is required to provision an organization.")
    effective_mode = settings.deployment_mode if settings is not None else deployment_mode
    effective_billing_enabled = (
        bool(billing_enabled)
        if billing_enabled is not None
        else (
            bool(settings.billing_enabled)
            if settings is not None
            else (trial_days is not None)
        )
    )
    effective_trial_days = (
        int(trial_days)
        if trial_days is not None
        else (int(settings.saas_trial_days) if settings is not None else SAAS_TRIAL_DAYS)
    )
    norm_type = "User" if str(account_type or "").strip().lower() == "user" else "Organization"
    norm_status = str(status or "active").strip().lower()
    if norm_status not in ("active", "suspended", "uninstalled"):
        norm_status = "active"
    norm_perms = normalize_installation_permissions(permissions)
    incoming_acct_id = int(github_account_id) if github_account_id is not None else None
    incoming_inst_id = int(installation_id) if installation_id is not None else None

    org: Organization | None = None
    if incoming_inst_id is not None:
        by_inst = session.scalar(
            select(Organization).where(Organization.installation_id == incoming_inst_id)
        )
        if by_inst is not None:
            if (
                incoming_acct_id is not None
                and by_inst.github_account_id is not None
                and int(by_inst.github_account_id) != incoming_acct_id
            ):
                raise ValueError(
                    "GitHub installation_id belongs to a different immutable github_account_id."
                )
            org = by_inst
    if org is None and incoming_acct_id is not None:
        org = session.scalar(
            select(Organization).where(Organization.github_account_id == incoming_acct_id)
        )
    if org is None:
        by_login = session.scalar(
            select(Organization).where(func.lower(Organization.github_login) == clean_login.lower())
        )
        if by_login is not None:
            if by_login.github_account_id is None or (
                incoming_acct_id is not None
                and int(by_login.github_account_id) == incoming_acct_id
            ):
                org = by_login
            elif incoming_acct_id is not None:
                # A different immutable GitHub account already owns this login (recycled login):
                # displace the stale login while preserving the victim org's ID, installation,
                # repos, memberships, and secrets, then provision a fresh Organization row.
                _displace_stale_org_login_collision(
                    session,
                    github_login=clean_login,
                    incoming_account_id=incoming_acct_id,
                )
            else:
                raise ValueError(
                    "Cannot adopt an organization with an immutable github_account_id without a matching ID."
                )
    if org is None and effective_mode == "self_hosted":
        # Adopt an unlinked placeholder row created during initial /setup before App install.
        placeholders = session.scalars(
            select(Organization).where(
                Organization.github_account_id.is_(None),
                Organization.installation_id.is_(None),
                Organization.setup_complete.is_(False),
            )
        ).all()
        if len(placeholders) == 1:
            org = placeholders[0]

    now = datetime.now(UTC)
    if org is None:
        is_saas = effective_mode == "saas"
        use_paid_trial = is_saas and effective_billing_enabled
        org = Organization(
            github_account_id=incoming_acct_id,
            github_login=clean_login,
            account_type=norm_type,
            installation_id=None if norm_status == "uninstalled" else incoming_inst_id,
            installation_status=norm_status,
            installation_permissions=norm_perms,
            installation_permissions_synced_at=now if norm_perms is not None else None,
            plan_tier=("team" if use_paid_trial else ("free" if is_saas else "self_hosted")),
            paid_seats=5,
            billing_status=("trialing" if use_paid_trial else "active"),
            trial_ends_at=(now + timedelta(days=effective_trial_days)) if use_paid_trial else None,
            setup_complete=False,
        )
        session.add(org)
        session.flush()
        session.info.pop("_is_multi_org_strict", None)
        return org

    if org.github_login != clean_login:
        owner_acct_id = (
            incoming_acct_id if incoming_acct_id is not None else org.github_account_id
        )
        _displace_stale_org_login_collision(
            session,
            github_login=clean_login,
            incoming_account_id=owner_acct_id,
            exclude_org_id=org.id,
        )
    org.github_login = clean_login
    if incoming_acct_id is not None and org.github_account_id is None:
        org.github_account_id = incoming_acct_id
    org.account_type = norm_type
    org.installation_status = norm_status
    if norm_perms is not None:
        org.installation_permissions = norm_perms
        org.installation_permissions_synced_at = now
    if norm_status == "uninstalled":
        org.installation_id = None
    elif incoming_inst_id is not None:
        org.installation_id = incoming_inst_id
    session.flush()
    session.info.pop("_is_multi_org_strict", None)
    return org


def upsert_org_membership(
    session: Session,
    *,
    org_id: int,
    user_id: int,
    role: str = "member",
) -> OrgMembership:
    """Idempotently upsert an `OrgMembership` row for `(org_id, user_id)`."""
    norm_role = "admin" if str(role or "").strip().lower() == "admin" else "member"
    now = datetime.now(UTC)
    row = session.scalar(
        select(OrgMembership).where(
            OrgMembership.org_id == org_id,
            OrgMembership.user_id == user_id,
        )
    )
    if row is None:
        row = OrgMembership(org_id=org_id, user_id=user_id, role=norm_role, synced_at=now)
        session.add(row)
    else:
        row.role = norm_role
        row.synced_at = now
    session.flush()
    return row


def list_user_orgs(session: Session, user_login: str) -> list[tuple[Organization, str]]:
    """Return all `(Organization, role)` pairs for `user_login` ordered by org id."""
    rows = session.execute(
        select(Organization, OrgMembership.role)
        .join(OrgMembership, OrgMembership.org_id == Organization.id)
        .join(GitHubUser, GitHubUser.id == OrgMembership.user_id)
        .where(func.lower(GitHubUser.login) == user_login.strip().lower())
        .order_by(Organization.id.asc())
    ).all()
    return [(org, str(role or "member")) for org, role in rows]


def get_user_org_membership(
    session: Session, *, user_login: str, org_id: int
) -> tuple[Organization, str] | None:
    """Return `(Organization, role)` if `user_login` has an active membership row in `org_id`."""
    hit = session.execute(
        select(Organization, OrgMembership.role)
        .join(OrgMembership, OrgMembership.org_id == Organization.id)
        .join(GitHubUser, GitHubUser.id == OrgMembership.user_id)
        .where(
            Organization.id == org_id,
            func.lower(GitHubUser.login) == user_login.strip().lower(),
        )
    ).first()
    if hit is None:
        return None
    return hit[0], str(hit[1] or "member")


# ---------------------------------------------------------------------------
# Encrypted per-org BYOK secrets & org_settings
# ---------------------------------------------------------------------------


def set_org_secret(
    session: Session,
    settings: Settings,
    *,
    org_id: int,
    secret_kind: str,
    plaintext: str,
    updated_by: str | None = None,
) -> OrgSecret:
    """Encrypt and store a per-org secret in `org_secrets`. Never stores plaintext."""
    kind = (secret_kind or "").strip().lower()
    if kind not in VALID_SECRET_KINDS:
        raise ValueError(f"Unsupported secret kind: {secret_kind!r}")
    cleaned = plaintext.strip() if kind != "pem" else plaintext
    if not cleaned.strip():
        raise ValueError("Secret value cannot be empty.")

    ciphertext, key_version, masked_preview = encrypt_secret(
        settings.encryption_keys,
        org_id=org_id,
        secret_kind=kind,
        plaintext=cleaned,
    )
    now = datetime.now(UTC)
    row = session.scalar(
        select(OrgSecret).where(
            OrgSecret.org_id == org_id,
            OrgSecret.secret_kind == kind,
        )
    )
    actor = (updated_by or "").strip()[:128] or None
    if row is None:
        row = OrgSecret(
            org_id=org_id,
            secret_kind=kind,
            ciphertext=ciphertext,
            key_version=key_version,
            masked_preview=masked_preview,
            updated_by=actor,
            updated_at=now,
        )
        session.add(row)
    else:
        row.ciphertext = ciphertext
        row.key_version = key_version
        row.masked_preview = masked_preview
        row.updated_by = actor
        row.updated_at = now
    session.flush()
    return row


def delete_org_secret(session: Session, *, org_id: int, secret_kind: str) -> bool:
    """Delete a per-org secret row, returning True if a row was removed."""
    kind = (secret_kind or "").strip().lower()
    res = session.execute(
        delete(OrgSecret).where(
            OrgSecret.org_id == org_id,
            OrgSecret.secret_kind == kind,
        )
    )
    return bool(res.rowcount and res.rowcount > 0)


def get_org_secret(
    session: Session,
    settings: Settings,
    *,
    org_id: int,
    secret_kind: str,
) -> str | None:
    """Decrypt and return a per-org secret, or None if not set."""
    kind = (secret_kind or "").strip().lower()
    row = session.scalar(
        select(OrgSecret).where(
            OrgSecret.org_id == org_id,
            OrgSecret.secret_kind == kind,
        )
    )
    if row is None:
        return None
    return decrypt_secret(
        settings.encryption_keys,
        org_id=org_id,
        secret_kind=kind,
        ciphertext=row.ciphertext,
    )


def list_org_configured_providers(
    session: Session,
    settings: Settings,
    *,
    org_id: int | None = None,
) -> dict[str, Any]:
    """Return configured-provider booleans and non-reversible masked previews (never plaintext).

    In `self_hosted` mode, environment API keys supplement DB-stored `org_secrets`.
    In `saas` mode, provider status is strictly scoped to the tenant's own `org_secrets`.
    """
    previews: dict[LlmProviderKind, str | None] = {
        "gemini": None,
        "anthropic": None,
        "openai": None,
    }
    db_present: dict[LlmProviderKind, bool] = {
        "gemini": False,
        "anthropic": False,
        "openai": False,
    }
    if org_id is not None:
        kind_to_provider = {v: k for k, v in PROVIDER_SECRET_KINDS.items()}
        rows = session.scalars(
            select(OrgSecret).where(
                OrgSecret.org_id == org_id,
                OrgSecret.secret_kind.in_(tuple(PROVIDER_SECRET_KINDS.values())),
            )
        ).all()
        for row in rows:
            provider = kind_to_provider.get(row.secret_kind)
            if provider is not None:
                db_present[provider] = True
                previews[provider] = row.masked_preview

    from roe_bisect.backend_settings import is_org_agy_allowed

    allow_host_env = settings.deployment_mode == "self_hosted" or is_org_agy_allowed(
        session, settings, org_id=org_id, require_local_runtime=True
    )
    env_configured = settings.configured_providers if allow_host_env else {}
    configured: dict[LlmProviderKind, bool] = {
        p: bool(db_present[p] or env_configured.get(p, False))
        for p in VALID_LLM_PROVIDERS
    }
    return {
        "configured_providers": configured,
        "provider_key_previews": previews,
    }


def resolve_org_provider_api_key(
    session: Session,
    settings: Settings,
    *,
    provider: str,
    org_id: int | None = None,
) -> str | None:
    """Resolve the API key for `provider`, preferring per-org encrypted `org_secrets` over env."""
    from roe_bisect.backend_settings import is_org_agy_allowed

    norm = (provider or "").strip().lower()
    secret_kind = PROVIDER_SECRET_KINDS.get(norm)  # type: ignore[arg-type]
    if secret_kind is None:
        return None
    if org_id is not None:
        db_val = get_org_secret(session, settings, org_id=org_id, secret_kind=secret_kind)
        if db_val:
            return db_val
    if settings.deployment_mode == "self_hosted" or is_org_agy_allowed(
        session, settings, org_id=org_id, require_local_runtime=True
    ):
        return settings.resolve_api_key_for_provider(norm)
    return None


def set_org_setting(
    session: Session, *, org_id: int, key: str, value_json: dict[str, Any]
) -> OrgSetting:
    """Upsert a per-org JSON setting in `org_settings`."""
    row = session.get(OrgSetting, (org_id, key))
    now = datetime.now(UTC)
    if row is None:
        row = OrgSetting(org_id=org_id, key=key, value_json=dict(value_json), updated_at=now)
        session.add(row)
    else:
        row.value_json = dict(value_json)
        row.updated_at = now
    session.flush()
    return row


def get_org_setting(session: Session, *, org_id: int, key: str) -> dict[str, Any] | None:
    row = session.get(OrgSetting, (org_id, key))
    if row is None or not isinstance(row.value_json, dict):
        return None
    return dict(row.value_json)


# ---------------------------------------------------------------------------
# 1-Click GitHub App Manifest flow
# ---------------------------------------------------------------------------


def validate_public_url(raw_url: str) -> str:
    """Validate that `public_url` is an http(s) origin URL with a non-empty hostname."""
    cleaned = (raw_url or "").strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("public_url must start with http:// or https:// and include a host.")
    return cleaned


def build_github_app_manifest(
    public_url: str,
    *,
    app_name: str | None = None,
    org_slug: str | None = None,
    account_type: str = "Organization",
    permission_profile: PermissionProfileKind = "read_only",
    state: str | None = None,
) -> dict[str, Any]:
    """Build the GitHub App Manifest payload and form `action_url` for 1-click creation.

    Critically sets `request_oauth_on_install: False` (preventing OAuth state-cookie clash
    during install) and requests Organization `members: "read"` (required for GitHub App
    OAuth membership and role checks).

    Supports three permission profiles:
    - `read_only` (default): `contents: read` (PR reviews, Check Runs, KB, MCP, read-only audits)
    - `autofix`: adds `contents: write` + security/secret/code scanning alert reads
    - `full`: adds `administration: write` for automatic `Bisect 5/5 Gate` ruleset sync
    """
    base = validate_public_url(public_url)
    clean_slug = (org_slug or "").strip().strip("/")
    norm_type = "User" if str(account_type or "").strip().lower() == "user" else "Organization"
    norm_profile = str(permission_profile or "read_only").strip().lower()
    if norm_profile not in GITHUB_PERMISSION_PROFILES:
        norm_profile = "read_only"
    permissions = dict(GITHUB_PERMISSION_PROFILES[norm_profile])  # type: ignore[index]

    if app_name and app_name.strip():
        resolved_name = app_name.strip()[:34]
    elif clean_slug:
        resolved_name = f"Bisect ({clean_slug})"[:34]
    else:
        resolved_name = "Bisect Code Reviewer"

    manifest: dict[str, Any] = {
        "name": resolved_name,
        "url": base,
        "hook_attributes": {
            "url": f"{base}/webhooks/github",
            "active": True,
        },
        "redirect_url": f"{base}/api/setup/github-manifest/callback",
        "callback_urls": [f"{base}/api/auth/callback"],
        "setup_url": f"{base}/api/setup/github-install/callback",
        "setup_on_update": True,
        "request_oauth_on_install": False,
        "public": False,
        "default_permissions": permissions,
        "default_events": [
            "pull_request",
            "pull_request_review",
            "pull_request_review_comment",
            "pull_request_review_thread",
            "issue_comment",
            "push",
            "repository",
            "organization",
            "membership",
            "team",
            "workflow_run",
            "deployment_status",
        ],
    }

    if clean_slug and norm_type == "Organization":
        action_base = f"https://github.com/organizations/{quote(clean_slug, safe='')}/settings/apps/new"
    else:
        action_base = "https://github.com/settings/apps/new"
    action_url = f"{action_base}?{urlencode({'state': state})}" if state else action_base

    return {
        "action_url": action_url,
        "manifest": manifest,
        "manifest_json": json.dumps(manifest, separators=(",", ":")),
        "permission_profile": norm_profile,
    }


def exchange_manifest_code(
    code: str, *, client: httpx.Client | None = None
) -> dict[str, Any]:
    """Exchange GitHub's single-use manifest conversion `code` for App credentials."""
    clean_code = (code or "").strip()
    if not clean_code:
        raise ValueError("Manifest conversion code is required.")
    own_client = client is None
    http = client or httpx.Client(timeout=20.0)
    try:
        resp = http.post(
            f"{GITHUB_API_BASE}/app-manifests/{quote(clean_code, safe='')}/conversions",
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "bisect/0.1.0",
            },
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or not data.get("id") or not data.get("pem"):
            raise ValueError("Unexpected response from GitHub App Manifest conversion API.")
        return data
    finally:
        if own_client:
            http.close()


def save_platform_github_app(
    session: Session,
    settings: Settings,
    conversion: dict[str, Any],
) -> PlatformGitHubApp:
    """Encrypt and persist singleton `PlatformGitHubApp` credentials from a manifest conversion."""
    app_id = int(conversion["id"])
    app_slug = str(conversion.get("slug") or f"bisect-app-{app_id}").strip()[:128]
    client_id = str(conversion.get("client_id") or "").strip()[:128]
    client_secret = str(conversion.get("client_secret") or "").strip()
    pem = str(conversion.get("pem") or "")
    webhook_secret = str(conversion.get("webhook_secret") or "").strip()
    html_url = str(conversion.get("html_url") or f"https://github.com/apps/{app_slug}").strip()[:256]

    if not client_id or not client_secret or not pem.strip() or not webhook_secret:
        raise ValueError("Manifest conversion payload is missing required GitHub App credentials.")

    cs_ct, key_version, _ = encrypt_secret(
        settings.encryption_keys,
        org_id=PLATFORM_APP_ORG_ID,
        secret_kind=PLATFORM_APP_CLIENT_SECRET_KIND,
        plaintext=client_secret,
    )
    pem_ct, _, _ = encrypt_secret(
        settings.encryption_keys,
        org_id=PLATFORM_APP_ORG_ID,
        secret_kind=PLATFORM_APP_PEM_KIND,
        plaintext=pem,
    )
    ws_ct, _, _ = encrypt_secret(
        settings.encryption_keys,
        org_id=PLATFORM_APP_ORG_ID,
        secret_kind=PLATFORM_APP_WEBHOOK_SECRET_KIND,
        plaintext=webhook_secret,
    )

    now = datetime.now(UTC)
    row = session.get(PlatformGitHubApp, 1)
    if row is None:
        row = PlatformGitHubApp(
            id=1,
            app_id=app_id,
            app_slug=app_slug,
            client_id=client_id,
            client_secret_ciphertext=cs_ct,
            pem_ciphertext=pem_ct,
            webhook_secret_ciphertext=ws_ct,
            html_url=html_url,
            key_version=key_version,
            created_at=now,
            updated_at=now,
        )
        session.add(row)
    else:
        row.app_id = app_id
        row.app_slug = app_slug
        row.client_id = client_id
        row.client_secret_ciphertext = cs_ct
        row.pem_ciphertext = pem_ct
        row.webhook_secret_ciphertext = ws_ct
        row.html_url = html_url
        row.key_version = key_version
        row.updated_at = now
    session.flush()
    return row
