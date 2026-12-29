"""Cloudflare for SaaS custom domain provisioning, validation, and lifecycle service.

Allows hosted SaaS organizations to connect vanity domains (e.g. `bisect.acme.com`)
anchored on the configured Cloudflare for SaaS fallback origin (`BISECT_CF_SAAS_FALLBACK_ORIGIN`)
without transferring their root DNS away from Route 53, GoDaddy, or Namecheap.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from roe_bisect.config import Settings
from roe_bisect.models import AdminAuditLog, Organization

logger = logging.getLogger(__name__)

CLOUDFLARE_API_BASE = "https://api.cloudflare.com/client/v4"
CLOUDFLARE_HTTP_TIMEOUT = 15.0

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^[a-z]{2,63}$")

_RESERVED_TLDS = frozenset(
    {
        "localhost",
        "local",
        "localdomain",
        "internal",
        "intranet",
        "corp",
        "home",
        "lan",
        "arpa",
        "example",
        "invalid",
        "test",
    }
)

_BLOCKED_PLATFORM_SUFFIXES = (
    "workers.dev",
    "pages.dev",
    "cloudflare.com",
    "cloudflareaccess.com",
    "dcv.cloudflare.com",
    "nip.io",
    "sslip.io",
    "xip.io",
)


class CustomDomainError(RuntimeError):
    """Base error raised for custom domain validation or provisioning failures."""


class CustomDomainValidationError(CustomDomainError):
    """Raised when a requested custom hostname fails format or safety validation."""


class CustomDomainNotConfiguredError(CustomDomainError):
    """Raised when Cloudflare for SaaS API credentials are not configured."""


class CustomDomainConflictError(CustomDomainError):
    """Raised when a custom domain is already claimed by another organization."""


class CustomDomainUpstreamError(CustomDomainError):
    """Raised when Cloudflare's Custom Hostnames API returns an error or times out."""


def is_cf_saas_configured(settings: Settings) -> bool:
    """Return True when Cloudflare for SaaS zone ID and scoped API token are configured."""
    return bool(
        (settings.cf_saas_zone_id or "").strip()
        and (settings.cf_saas_api_token or "").strip()
    )


def normalize_host_header(raw: str | None, *, trusted_hops: int | None = None) -> str:
    """Extract a bare lowercase hostname (no port, no trailing dot) from a Host header.

    When `raw` contains comma-separated values (e.g. from an appending reverse proxy's
    `X-Forwarded-Host`), NEVER trust the client-controlled leftmost entry (`[0]`).
    - By default (`trusted_hops is None`), multi-value comma headers are rejected (`""`).
    - When `trusted_hops` is given (>= 1), selects the rightmost trusted hop (`entries[-hops]`).
    """
    raw_text = (raw or "").strip()
    if not raw_text:
        return ""
    if "," in raw_text:
        if trusted_hops is None:
            return ""
        parts = [p.strip() for p in raw_text.split(",") if p.strip()]
        if not parts:
            return ""
        idx = max(0, len(parts) - max(1, int(trusted_hops)))
        text = parts[idx].lower()
    else:
        text = raw_text.lower()
    if not text:
        return ""
    if "@" in text or "/" in text or "\\" in text or any(ch.isspace() for ch in text):
        return ""
    if text.startswith("["):
        # IPv6 bracketed literal — never a valid custom domain
        return text
    host = text.split(":", 1)[0].strip().rstrip(".")
    return host


def _extract_url_host(url: str | None) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    parsed = urlsplit(raw if "://" in raw else f"https://{raw}")
    return (parsed.hostname or "").strip().lower().rstrip(".")


def _is_same_or_subdomain(candidate: str, root: str) -> bool:
    c = candidate.strip().lower().rstrip(".")
    r = root.strip().lower().rstrip(".")
    if not c or not r:
        return False
    return c == r or c.endswith(f".{r}")


def validate_custom_domain(raw: str, *, settings: Settings) -> str:
    """Validate and normalize a customer-provided FQDN for Cloudflare for SaaS."""
    cleaned = (raw or "").strip().lower()
    if not cleaned:
        raise CustomDomainValidationError("Enter a domain name, such as bisect.yourcompany.com.")
    if "://" in cleaned or "/" in cleaned or "?" in cleaned or "#" in cleaned or "@" in cleaned:
        raise CustomDomainValidationError(
            "Enter a bare hostname without protocol or path (e.g. bisect.yourcompany.com)."
        )
    if ":" in cleaned or any(ch.isspace() for ch in cleaned):
        raise CustomDomainValidationError(
            "Enter a bare hostname without ports or spaces (e.g. bisect.yourcompany.com)."
        )
    if "*" in cleaned:
        raise CustomDomainValidationError(
            "Wildcard hostnames are not supported. Use a specific subdomain such as bisect.yourcompany.com."
        )

    cleaned = cleaned.rstrip(".")
    if not cleaned or len(cleaned) > 253:
        raise CustomDomainValidationError("Domain name must be between 4 and 253 characters.")

    # Reject raw IPv4 / IPv6 addresses.
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        raise CustomDomainValidationError("IP addresses cannot be used as a custom domain.")

    labels = cleaned.split(".")
    if len(labels) < 2:
        raise CustomDomainValidationError(
            "Enter a full domain name including a TLD (e.g. bisect.yourcompany.com)."
        )
    for label in labels:
        if not _HOSTNAME_LABEL_RE.match(label):
            raise CustomDomainValidationError(
                "Domain labels may only contain lowercase letters, numbers, and interior hyphens."
            )

    tld = labels[-1]
    if tld in _RESERVED_TLDS:
        raise CustomDomainValidationError(f"Reserved top-level domain '.{tld}' is not allowed.")
    if not _TLD_RE.match(tld):
        raise CustomDomainValidationError("Domain must end with a valid top-level domain.")

    for suffix in _BLOCKED_PLATFORM_SUFFIXES:
        if _is_same_or_subdomain(cleaned, suffix):
            raise CustomDomainValidationError(f"Platform domain '{suffix}' cannot be claimed.")

    # Prevent claiming the canonical SaaS host, fallback origin, or its parent SaaS zone.
    public_host = _extract_url_host(settings.public_url)
    if public_host and public_host != "localhost" and _is_same_or_subdomain(cleaned, public_host):
        raise CustomDomainValidationError(
            f"Cannot claim the platform domain '{public_host}' or its subdomains."
        )
    fallback_host = _extract_url_host(settings.cf_saas_fallback_origin)
    if fallback_host:
        if _is_same_or_subdomain(cleaned, fallback_host):
            raise CustomDomainValidationError(
                f"Cannot claim the fallback origin '{fallback_host}'."
            )
        fallback_parts = fallback_host.split(".")
        if len(fallback_parts) >= 3:
            fallback_parent = ".".join(fallback_parts[1:])
            if _is_same_or_subdomain(cleaned, fallback_parent):
                raise CustomDomainValidationError(
                    f"Cannot claim the platform zone '{fallback_parent}' or its subdomains."
                )

    return cleaned


def _extract_cf_error(resp: httpx.Response) -> str:
    try:
        data = resp.json()
    except Exception:
        data = None
    if isinstance(data, dict):
        errors = data.get("errors")
        if isinstance(errors, list) and errors:
            first = errors[0]
            if isinstance(first, dict):
                code = first.get("code")
                msg = str(first.get("message") or "").strip()
                if msg:
                    prefix = f"[{code}] " if code is not None else ""
                    return f"{prefix}{msg}"[:240]
    return f"Cloudflare API returned HTTP {resp.status_code}."


def _cf_headers(settings: Settings) -> dict[str, str]:
    token = (settings.cf_saas_api_token or "").strip()
    return {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _extract_verification_metadata(cf_result: dict[str, Any]) -> dict[str, Any]:
    """Extract only safe, user-facing DNS verification and SSL status fields from CF payload."""
    ssl_obj = cf_result.get("ssl") if isinstance(cf_result.get("ssl"), dict) else {}
    ownership = (
        cf_result.get("ownership_verification")
        if isinstance(cf_result.get("ownership_verification"), dict)
        else None
    )
    raw_errors = cf_result.get("verification_errors")
    verification_errors: list[str] = []
    if isinstance(raw_errors, list):
        for item in raw_errors[:6]:
            text = str(item or "").strip()
            if text:
                verification_errors.append(text[:240])

    ssl_errors = ssl_obj.get("validation_errors")
    if isinstance(ssl_errors, list):
        for item in ssl_errors[:4]:
            if isinstance(item, dict):
                msg = str(item.get("message") or "").strip()
            else:
                msg = str(item or "").strip()
            if msg and msg not in verification_errors:
                verification_errors.append(msg[:240])

    dcv_delegation: list[dict[str, str]] = []
    raw_dcv = ssl_obj.get("dcv_delegation_records")
    if isinstance(raw_dcv, list):
        for rec in raw_dcv[:4]:
            if not isinstance(rec, dict):
                continue
            cname = str(rec.get("cname") or "").strip()
            target = str(rec.get("cname_target") or "").strip()
            if cname and target:
                dcv_delegation.append({"cname": cname, "cname_target": target})

    validation_records: list[dict[str, str]] = []
    raw_val = ssl_obj.get("validation_records")
    if isinstance(raw_val, list):
        for rec in raw_val[:4]:
            if not isinstance(rec, dict):
                continue
            txt_name = str(rec.get("txt_name") or "").strip()
            txt_value = str(rec.get("txt_value") or "").strip()
            if txt_name and txt_value:
                validation_records.append(
                    {
                        "txt_name": txt_name,
                        "txt_value": txt_value,
                        "status": str(rec.get("status") or "pending").strip(),
                    }
                )

    clean_ownership: dict[str, str] | None = None
    if ownership:
        name = str(ownership.get("name") or "").strip()
        value = str(ownership.get("value") or "").strip()
        otype = str(ownership.get("type") or "txt").strip().upper()
        if name and value:
            clean_ownership = {"type": otype, "name": name, "value": value}

    return {
        "cf_status": str(cf_result.get("status") or "pending").strip().lower(),
        "ssl_status": str(ssl_obj.get("status") or "initializing").strip().lower(),
        "ownership_verification": clean_ownership,
        "dcv_delegation_records": dcv_delegation,
        "validation_records": validation_records,
        "verification_errors": verification_errors,
        "checked_at": datetime.now(UTC).isoformat(),
    }


def normalize_cf_hostname_status(meta: dict[str, Any]) -> str:
    """Map Cloudflare hostname + SSL states to Bisect's 4-state custom domain lifecycle."""
    cf_status = str(meta.get("cf_status") or "").strip().lower()
    ssl_status = str(meta.get("ssl_status") or "").strip().lower()

    if cf_status == "active" and ssl_status == "active":
        return "active"
    if cf_status in {"moved", "deleted"} or ssl_status in {
        "validation_timed_out",
        "expired",
        "deleted",
    }:
        return "failed"
    if cf_status == "active":
        return "pending_tls"
    return "pending_dns"


def create_cf_custom_hostname(hostname: str, settings: Settings) -> tuple[str, dict[str, Any]]:
    """Register a Cloudflare for SaaS custom hostname (TXT DCV) and return `(cf_id, metadata)`."""
    if not is_cf_saas_configured(settings):
        raise CustomDomainNotConfiguredError(
            "Cloudflare for SaaS is not configured on this instance."
        )
    zone_id = quote((settings.cf_saas_zone_id or "").strip(), safe="")
    url = f"{CLOUDFLARE_API_BASE}/zones/{zone_id}/custom_hostnames"
    payload = {
        "hostname": hostname,
        "ssl": {
            "method": "txt",
            "type": "dv",
            "settings": {
                "http2": "on",
                "tls_1_3": "on",
                "min_tls_version": "1.2",
            },
        },
    }
    try:
        resp = httpx.post(
            url,
            headers=_cf_headers(settings),
            json=payload,
            timeout=CLOUDFLARE_HTTP_TIMEOUT,
        )
    except httpx.HTTPError as exc:
        raise CustomDomainUpstreamError(
            f"Could not reach Cloudflare Custom Hostnames API: {exc.__class__.__name__}."
        ) from exc

    if resp.status_code == 409:
        raise CustomDomainConflictError(
            "This hostname is already registered on Cloudflare for SaaS."
        )
    if not resp.is_success:
        msg = _extract_cf_error(resp)
        if "duplicate" in msg.lower() or "already exists" in msg.lower():
            raise CustomDomainConflictError(
                "This hostname is already registered on Cloudflare for SaaS."
            )
        raise CustomDomainUpstreamError(msg)

    body = resp.json()
    result = body.get("result") if isinstance(body, dict) else None
    if not isinstance(result, dict) or not result.get("id"):
        raise CustomDomainUpstreamError(
            "Cloudflare returned an unexpected custom hostname response."
        )
    cf_id = str(result["id"]).strip()
    meta = _extract_verification_metadata(result)

    # Cloudflare often populates `validation_records` / `dcv_delegation_records` ~1s after
    # creation; if `ssl_status` is still `initializing`, do one immediate read to grab them.
    if meta["ssl_status"] == "initializing" and not meta["dcv_delegation_records"]:
        try:
            refreshed = get_cf_custom_hostname(cf_id, settings)
            meta = refreshed
        except CustomDomainError:
            pass

    return cf_id, meta


def get_cf_custom_hostname(cf_id: str, settings: Settings) -> dict[str, Any]:
    """Fetch live validation & TLS status for an existing Cloudflare custom hostname."""
    if not is_cf_saas_configured(settings):
        raise CustomDomainNotConfiguredError(
            "Cloudflare for SaaS is not configured on this instance."
        )
    zone_id = quote((settings.cf_saas_zone_id or "").strip(), safe="")
    safe_cf_id = quote(cf_id.strip(), safe="")
    url = f"{CLOUDFLARE_API_BASE}/zones/{zone_id}/custom_hostnames/{safe_cf_id}"
    try:
        resp = httpx.get(
            url,
            headers=_cf_headers(settings),
            timeout=CLOUDFLARE_HTTP_TIMEOUT,
        )
    except httpx.HTTPError as exc:
        raise CustomDomainUpstreamError(
            f"Could not reach Cloudflare Custom Hostnames API: {exc.__class__.__name__}."
        ) from exc

    if not resp.is_success:
        raise CustomDomainUpstreamError(_extract_cf_error(resp))

    body = resp.json()
    result = body.get("result") if isinstance(body, dict) else None
    if not isinstance(result, dict):
        raise CustomDomainUpstreamError(
            "Cloudflare returned an unexpected custom hostname payload."
        )
    return _extract_verification_metadata(result)


def delete_cf_custom_hostname(cf_id: str, settings: Settings) -> None:
    """Delete a Cloudflare custom hostname, treating HTTP 404 as idempotently deleted."""
    if not is_cf_saas_configured(settings) or not (cf_id or "").strip():
        return
    zone_id = quote((settings.cf_saas_zone_id or "").strip(), safe="")
    safe_cf_id = quote(cf_id.strip(), safe="")
    url = f"{CLOUDFLARE_API_BASE}/zones/{zone_id}/custom_hostnames/{safe_cf_id}"
    try:
        resp = httpx.delete(
            url,
            headers=_cf_headers(settings),
            timeout=CLOUDFLARE_HTTP_TIMEOUT,
        )
    except httpx.HTTPError as exc:
        raise CustomDomainUpstreamError(
            f"Could not reach Cloudflare Custom Hostnames API: {exc.__class__.__name__}."
        ) from exc

    if resp.status_code == 404:
        return
    if not resp.is_success:
        raise CustomDomainUpstreamError(_extract_cf_error(resp))


def _parse_verification_json(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def build_domain_dns_records(
    hostname: str,
    verification_meta: dict[str, Any],
    fallback_origin: str,
) -> list[dict[str, Any]]:
    """Return the exact copyable DNS records a customer must configure."""
    cf_status = str(verification_meta.get("cf_status") or "").lower()
    ssl_status = str(verification_meta.get("ssl_status") or "").lower()
    errors = [str(e).lower() for e in verification_meta.get("verification_errors") or []]
    cname_missing = any("does not cname" in e for e in errors)
    routing_verified = cf_status == "active" and not cname_missing
    ownership_verified = cf_status == "active"
    tls_verified = ssl_status == "active"

    records: list[dict[str, Any]] = [
        {
            "purpose": "routing",
            "label": "Route traffic to Bisect",
            "type": "CNAME",
            "name": hostname,
            "value": fallback_origin,
            "verified": routing_verified,
            "required": True,
        }
    ]

    ownership = verification_meta.get("ownership_verification")
    if isinstance(ownership, dict) and ownership.get("name") and ownership.get("value"):
        records.append(
            {
                "purpose": "ownership",
                "label": "Pre-verify domain ownership",
                "type": str(ownership.get("type") or "TXT").upper(),
                "name": str(ownership["name"]),
                "value": str(ownership["value"]),
                "verified": ownership_verified,
                "required": True,
            }
        )

    # Prefer auto-renewing DCV delegation CNAME whenever Cloudflare provides it.
    dcv_records = verification_meta.get("dcv_delegation_records")
    if isinstance(dcv_records, list) and dcv_records:
        for rec in dcv_records:
            if isinstance(rec, dict) and rec.get("cname") and rec.get("cname_target"):
                records.append(
                    {
                        "purpose": "tls_dcv",
                        "label": "Auto-renewing TLS certificate (DCV delegation)",
                        "type": "CNAME",
                        "name": str(rec["cname"]),
                        "value": str(rec["cname_target"]),
                        "verified": tls_verified,
                        "required": True,
                    }
                )
    else:
        val_records = verification_meta.get("validation_records")
        if isinstance(val_records, list):
            for rec in val_records:
                if isinstance(rec, dict) and rec.get("txt_name") and rec.get("txt_value"):
                    records.append(
                        {
                            "purpose": "tls_dcv",
                            "label": "TLS certificate validation",
                            "type": "TXT",
                            "name": str(rec["txt_name"]),
                            "value": str(rec["txt_value"]),
                            "verified": tls_verified or str(rec.get("status") or "").lower() == "active",
                            "required": True,
                        }
                    )

    return records


def get_org_domain_summary(org: Organization, settings: Settings) -> dict[str, Any]:
    """Build the API response payload for `GET /api/settings/domain`."""
    fallback_origin = (settings.cf_saas_fallback_origin or "").strip()
    canonical_url = (settings.public_url or "").rstrip("/")
    hostname = (org.custom_domain or "").strip() or None
    meta = _parse_verification_json(org.custom_domain_verification_json)
    status = (org.custom_domain_status or "").strip() or None
    if hostname and not status:
        status = normalize_cf_hostname_status(meta)

    dns_records = (
        build_domain_dns_records(hostname, meta, fallback_origin) if hostname else []
    )
    active_origin = f"https://{hostname}" if hostname and status == "active" else canonical_url

    return {
        "deployment_mode": settings.deployment_mode,
        "cf_saas_configured": is_cf_saas_configured(settings),
        "fallback_origin": fallback_origin,
        "canonical_url": canonical_url,
        "custom_domain": hostname,
        "status": status,
        "ssl_status": meta.get("ssl_status") if hostname else None,
        "verification_errors": meta.get("verification_errors") or [] if hostname else [],
        "dns_records": dns_records,
        "verified_at": org.custom_domain_verified_at.isoformat()
        if org.custom_domain_verified_at
        else None,
        "last_checked_at": meta.get("checked_at") if hostname else None,
        "dashboard_url": active_origin,
        "mcp_url": f"{active_origin}/api/mcp" if active_origin else "",
    }


def find_active_custom_domain_org(db: Session, host: str | None) -> Organization | None:
    """Resolve an active, verified custom domain hostname to its owning Organization."""
    normalized = normalize_host_header(host)
    if not normalized:
        return None
    return db.scalar(
        select(Organization)
        .where(
            Organization.custom_domain == normalized,
            Organization.custom_domain_status == "active",
        )
        .limit(1)
    )


def set_org_custom_domain(
    db: Session,
    org: Organization,
    raw_hostname: str,
    settings: Settings,
    *,
    actor_login: str,
) -> dict[str, Any]:
    """Attach or replace an organization's Cloudflare for SaaS custom domain."""
    hostname = validate_custom_domain(raw_hostname, settings=settings)
    if not is_cf_saas_configured(settings):
        raise CustomDomainNotConfiguredError(
            "Cloudflare for SaaS is not configured on this instance yet."
        )

    org_id = int(org.id)
    existing_domain = (org.custom_domain or "").strip().lower()
    old_cf_id = (org.cf_custom_hostname_id or "").strip() or None

    # Idempotent refresh when re-submitting the org's already-configured domain.
    if existing_domain == hostname and old_cf_id:
        return refresh_org_custom_domain(db, org, settings)

    # Check if another org already claims this hostname before making outbound API calls.
    conflict = db.scalar(
        select(Organization.id)
        .where(Organization.custom_domain == hostname, Organization.id != org_id)
        .limit(1)
    )
    if conflict is not None:
        raise CustomDomainConflictError(
            "That domain is already connected to another Bisect organization."
        )

    # Release any read transaction before making outbound Cloudflare HTTP calls.
    db.rollback()

    new_cf_id, meta = create_cf_custom_hostname(hostname, settings)
    new_status = normalize_cf_hostname_status(meta)
    now = datetime.now(UTC)

    refreshed_org = db.get(Organization, org_id)
    if refreshed_org is None:
        try:
            delete_cf_custom_hostname(new_cf_id, settings)
        except CustomDomainError:
            logger.warning("Failed to clean up orphan CF custom hostname %s", new_cf_id)
        raise CustomDomainValidationError("Organization not found.")

    superseded_domain = (refreshed_org.custom_domain or "").strip() or None
    superseded_cf_id = (refreshed_org.cf_custom_hostname_id or "").strip() or None

    refreshed_org.custom_domain = hostname
    refreshed_org.cf_custom_hostname_id = new_cf_id
    refreshed_org.custom_domain_status = new_status
    refreshed_org.custom_domain_verification_json = json.dumps(meta, separators=(",", ":"))
    refreshed_org.custom_domain_verified_at = now if new_status == "active" else None
    db.add(
        AdminAuditLog(
            org_id=org_id,
            actor_login=actor_login,
            action="custom_domain_updated",
            resource_type="custom_domain",
            resource_id=str(org_id),
            resource_label=hostname,
            before_json={"custom_domain": superseded_domain},
            after_json={"custom_domain": hostname, "status": new_status},
        )
    )

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        try:
            delete_cf_custom_hostname(new_cf_id, settings)
        except CustomDomainError:
            logger.warning("Failed to clean up raced CF custom hostname %s", new_cf_id)
        raise CustomDomainConflictError(
            "That domain is already connected to another Bisect organization."
        ) from exc

    db.refresh(refreshed_org)

    # Clean up the actually superseded Cloudflare Custom Hostname only after durable commit.
    cleanup_ids: list[str] = []
    for candidate_id in (superseded_cf_id, old_cf_id):
        if candidate_id and candidate_id != new_cf_id and candidate_id not in cleanup_ids:
            cleanup_ids.append(candidate_id)
    for stale_cf_id in cleanup_ids:
        try:
            delete_cf_custom_hostname(stale_cf_id, settings)
        except CustomDomainError:
            logger.warning(
                "Could not remove previous Cloudflare custom hostname %s for org %s",
                stale_cf_id,
                org_id,
            )

    return get_org_domain_summary(refreshed_org, settings)


def refresh_org_custom_domain(
    db: Session, org: Organization, settings: Settings
) -> dict[str, Any]:
    """Poll Cloudflare for the latest DNS/TLS status of the org's custom domain."""
    org_id = int(org.id)
    cf_id = (org.cf_custom_hostname_id or "").strip()
    hostname = (org.custom_domain or "").strip().lower()
    if not hostname or not cf_id:
        return get_org_domain_summary(org, settings)
    if not is_cf_saas_configured(settings):
        raise CustomDomainNotConfiguredError(
            "Cloudflare for SaaS is not configured on this instance yet."
        )

    db.rollback()
    meta = get_cf_custom_hostname(cf_id, settings)
    new_status = normalize_cf_hostname_status(meta)

    refreshed_org = db.get(Organization, org_id)
    if refreshed_org is None:
        raise CustomDomainValidationError("Organization not found.")

    # Guard against TOCTOU races: never stamp polled status onto a replaced or deleted domain.
    if (
        (refreshed_org.cf_custom_hostname_id or "").strip() != cf_id
        or (refreshed_org.custom_domain or "").strip().lower() != hostname
    ):
        return get_org_domain_summary(refreshed_org, settings)

    verified_at = (
        refreshed_org.custom_domain_verified_at or datetime.now(UTC)
        if new_status == "active"
        else None
    )
    res = db.execute(
        update(Organization)
        .where(
            Organization.id == org_id,
            Organization.cf_custom_hostname_id == cf_id,
            Organization.custom_domain == hostname,
        )
        .values(
            custom_domain_status=new_status,
            custom_domain_verification_json=json.dumps(meta, separators=(",", ":")),
            custom_domain_verified_at=verified_at,
        )
    )
    if res.rowcount:
        db.commit()
    else:
        db.rollback()
    db.expire(refreshed_org)
    refreshed_org = db.get(Organization, org_id)
    if refreshed_org is None:
        raise CustomDomainValidationError("Organization not found.")
    return get_org_domain_summary(refreshed_org, settings)


def delete_org_custom_domain(
    db: Session,
    org: Organization,
    settings: Settings,
    *,
    actor_login: str,
) -> dict[str, Any]:
    """Remove an organization's custom domain from Cloudflare for SaaS and the database."""
    org_id = int(org.id)
    previous_domain = (org.custom_domain or "").strip().lower() or None
    cf_id = (org.cf_custom_hostname_id or "").strip() or None

    if not previous_domain and not cf_id:
        return get_org_domain_summary(org, settings)

    db.rollback()
    if cf_id and is_cf_saas_configured(settings):
        delete_cf_custom_hostname(cf_id, settings)

    refreshed_org = db.get(Organization, org_id)
    if refreshed_org is None:
        raise CustomDomainValidationError("Organization not found.")

    # Guard against concurrent replacement: only clear if the org still holds the deleted domain.
    conds = [Organization.id == org_id]
    if cf_id is not None:
        conds.append(Organization.cf_custom_hostname_id == cf_id)
    else:
        conds.append(Organization.cf_custom_hostname_id.is_(None))
    if previous_domain is not None:
        conds.append(Organization.custom_domain == previous_domain)
    else:
        conds.append(Organization.custom_domain.is_(None))

    res = db.execute(
        update(Organization)
        .where(*conds)
        .values(
            custom_domain=None,
            cf_custom_hostname_id=None,
            custom_domain_status=None,
            custom_domain_verification_json=None,
            custom_domain_verified_at=None,
        )
    )
    if res.rowcount:
        db.add(
            AdminAuditLog(
                org_id=org_id,
                actor_login=actor_login,
                action="custom_domain_removed",
                resource_type="custom_domain",
                resource_id=str(org_id),
                resource_label=previous_domain or "",
                before_json={"custom_domain": previous_domain},
                after_json={"custom_domain": None},
            )
        )
        db.commit()
    else:
        db.rollback()
    db.expire(refreshed_org)
    refreshed_org = db.get(Organization, org_id)
    if refreshed_org is None:
        raise CustomDomainValidationError("Organization not found.")
    return get_org_domain_summary(refreshed_org, settings)
