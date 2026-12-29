"""Flat $5/seat/month BYOK Stripe billing service and hosted SaaS entitlement enforcement.

All billing enforcement and Stripe operations gracefully no-op in `self_hosted` mode
(such as self-hosted and OSS BYOVM deployments).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import time
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from roe_bisect.config import Settings
from roe_bisect.github_app import resolve_github_app_install_url
from roe_bisect.github_client import is_bot_login
from roe_bisect.models import (
    BotReviewRun,
    GitHubUser,
    LlmUsageEvent,
    Organization,
    PullRequest,
    Repo,
    ReviewJob,
    StripeWebhookEvent,
)
from roe_bisect.org_service import (
    derive_installation_capabilities,
    normalize_installation_permissions,
)

logger = logging.getLogger(__name__)

STRIPE_API_BASE = "https://api.stripe.com/v1"
MAX_PAID_SEATS = 10_000

_STRIPE_SUBSCRIPTION_STATUS_MAP: dict[str, str] = {
    "trialing": "trialing",
    "active": "active",
    "past_due": "past_due",
    "canceled": "canceled",
    "unpaid": "unpaid",
    "incomplete": "past_due",
    "incomplete_expired": "canceled",
    "paused": "past_due",
}


class StripeBillingError(RuntimeError):
    """Base error raised for Stripe billing API or webhook failures."""


class StripeNotConfiguredError(StripeBillingError):
    """Raised when required Stripe credentials or price IDs are not configured."""


class StripeSignatureError(StripeBillingError):
    """Raised when a Stripe webhook fails HMAC-SHA256 signature or replay verification."""


class StripePayloadError(StripeBillingError):
    """Raised when a Stripe webhook payload is malformed or missing required fields."""


class StripeActiveSubscriptionConflictError(StripeBillingError):
    """Raised when an org already has an active or trialing Stripe subscription."""


def is_stripe_configured(settings: Settings) -> bool:
    """Return True when billing is enabled and Stripe API credentials + price ID are configured."""
    return bool(
        settings.billing_enabled
        and (settings.stripe_secret_key or "").strip()
        and (settings.stripe_team_price_id or "").strip()
    )


def verify_stripe_signature(
    payload: bytes,
    sig_header: str,
    secret: str,
    *,
    tolerance_seconds: int = 300,
    now: float | None = None,
) -> bool:
    """Verify a Stripe `Stripe-Signature` v1 HMAC-SHA256 header with replay protection."""
    cleaned_secret = (secret or "").strip()
    cleaned_header = (sig_header or "").strip()
    if not cleaned_secret or not cleaned_header:
        return False

    timestamp: int | None = None
    v1_signatures: list[str] = []
    for part in cleaned_header.split(","):
        piece = part.strip()
        if not piece or "=" not in piece:
            continue
        key, val = piece.split("=", 1)
        k = key.strip()
        v = val.strip()
        if k == "t":
            try:
                timestamp = int(v)
            except ValueError:
                return False
        elif k == "v1" and v:
            v1_signatures.append(v)

    if timestamp is None or not v1_signatures:
        return False

    current_ts = time.time() if now is None else float(now)
    if tolerance_seconds > 0 and abs(current_ts - timestamp) > tolerance_seconds:
        return False

    signed_payload = f"{timestamp}.".encode() + payload
    expected = hmac.new(
        cleaned_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()

    matched = False
    for candidate in v1_signatures:
        if hmac.compare_digest(expected, candidate):
            matched = True
    return matched


def _normalized_origin(raw_url: str) -> tuple[str, str, int] | None:
    parsed = urlsplit(raw_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    return scheme, host, effective_port


def validate_redirect_url(
    url: str | None,
    *,
    default_path: str,
    settings: Settings,
    extra_allowed_origins: list[str] | None = None,
) -> str:
    """Strictly validate Checkout/Portal redirect URLs to prevent open redirects.

    Allows only:
    - `None` / empty string -> `{app_base_url}{default_path}`
    - Relative paths starting with `/` (never `//`, no backslashes or control chars)
    - Absolute URLs with an exact scheme/host/port origin match to `settings.app_base_url`
      or an explicitly provided verified org custom-domain origin.
    """
    base = (
        getattr(settings, "app_base_url", None) or settings.public_url or "http://localhost:3000"
    ).strip().rstrip("/")
    base_origin = _normalized_origin(base)
    if base_origin is None:
        raise ValueError("Application public URL is not a valid http(s) origin.")

    clean_default = (default_path or "/").strip()
    if not clean_default.startswith("/") or clean_default.startswith("//"):
        clean_default = "/"

    if url is None or not url.strip():
        return f"{base}{clean_default}"

    cleaned = url.strip()
    if any(ch in cleaned for ch in ("\r", "\n", "\x00", "\\")):
        raise ValueError("Redirect URL contains forbidden characters.")

    if cleaned.startswith("/"):
        if cleaned.startswith("//"):
            raise ValueError("Protocol-relative redirect URLs are not permitted.")
        parsed_rel = urlsplit(cleaned)
        if parsed_rel.scheme or parsed_rel.netloc:
            raise ValueError("Relative redirect URL must not specify a scheme or host.")
        return f"{base}{cleaned}"

    allowed_origins = {base_origin}
    for extra in extra_allowed_origins or []:
        norm_extra = _normalized_origin(extra)
        if norm_extra is not None:
            allowed_origins.add(norm_extra)

    target_origin = _normalized_origin(cleaned)
    if target_origin is None or target_origin not in allowed_origins:
        raise ValueError(
            "Redirect URL must be a relative path or match the Bisect application origin."
        )
    return cleaned


def _stripe_post_form(
    path: str,
    form_data: dict[str, str],
    *,
    secret_key: str,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    own_client = client is None
    http = client or httpx.Client(timeout=20.0)
    try:
        resp = http.post(
            f"{STRIPE_API_BASE}{path}",
            headers={
                "Authorization": f"Bearer {secret_key}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            data=form_data,
        )
        try:
            body = resp.json()
        except Exception:
            body = {}
        if resp.status_code >= 400:
            err_msg = ""
            if isinstance(body, dict) and isinstance(body.get("error"), dict):
                err_msg = str(body["error"].get("message") or "")
            raise StripeBillingError(
                f"Stripe API error ({resp.status_code}): {err_msg or resp.text[:300]}"
            )
        if not isinstance(body, dict):
            raise StripeBillingError("Unexpected non-object response from Stripe API.")
        return body
    except httpx.HTTPError as exc:
        raise StripeBillingError(f"Failed contacting Stripe API: {exc}") from exc
    finally:
        if own_client:
            http.close()


def create_checkout_session(
    db: Session,
    org: Organization,
    *,
    seats: int,
    success_url: str | None,
    cancel_url: str | None,
    settings: Settings,
    client: httpx.Client | None = None,
) -> dict[str, str]:
    """Create a Stripe Subscription Checkout Session for flat $5/seat/month billing."""
    secret_key = (settings.stripe_secret_key or "").strip()
    price_id = (settings.stripe_team_price_id or "").strip()
    if not secret_key or not price_id:
        raise StripeNotConfiguredError("Stripe billing is not configured on this instance.")

    # Extract needed org attributes before releasing the DB transaction so no
    # connection or lock is held across outbound Stripe HTTP calls.
    org_id = int(org.id)
    org_login = str(org.github_login or "")
    existing_sub_id = (org.stripe_subscription_id or "").strip()
    existing_billing_status = (org.billing_status or "").strip().lower()
    customer_id = (org.stripe_customer_id or "").strip()

    if existing_sub_id and existing_billing_status in ("active", "trialing"):
        raise StripeActiveSubscriptionConflictError(
            "Organization already has an active Stripe subscription. "
            "Use the Stripe Customer Portal to manage seats or billing."
        )

    seat_count = int(seats)
    if seat_count < 1 or seat_count > MAX_PAID_SEATS:
        raise ValueError(f"seats must be between 1 and {MAX_PAID_SEATS}.")

    extra_origins = (
        [f"https://{org.custom_domain.strip().lower()}"]
        if (org.custom_domain or "").strip() and (org.custom_domain_status or "") == "active"
        else None
    )
    resolved_success = validate_redirect_url(
        success_url,
        default_path="/settings?tab=billing&checkout=success",
        settings=settings,
        extra_allowed_origins=extra_origins,
    )
    resolved_cancel = validate_redirect_url(
        cancel_url,
        default_path="/settings?tab=billing&checkout=canceled",
        settings=settings,
        extra_allowed_origins=extra_origins,
    )

    # Release the read transaction before making any outbound Stripe HTTP calls.
    db.rollback()

    if not customer_id:
        customer = _stripe_post_form(
            "/customers",
            {
                "name": org_login,
                "metadata[bisect_org_id]": str(org_id),
                "metadata[github_login]": org_login,
            },
            secret_key=secret_key,
            client=client,
        )
        customer_id = str(customer.get("id") or "").strip()
        if not customer_id:
            raise StripeBillingError("Stripe customer creation did not return an id.")
        # Persist the newly created Stripe customer in its own short transaction before
        # creating the checkout session so a failed checkout call never rolls it back
        # or orphans duplicate Stripe customers on retry.
        persisted_org = db.get(Organization, org_id)
        if persisted_org is None:
            db.rollback()
            raise StripeBillingError("Organization no longer exists.")
        existing_persisted_cust = (persisted_org.stripe_customer_id or "").strip()
        if not existing_persisted_cust:
            persisted_org.stripe_customer_id = customer_id
            try:
                db.commit()
            except IntegrityError as exc:
                db.rollback()
                raise StripeBillingError(
                    "Concurrent Stripe customer update conflict; please retry."
                ) from exc
        else:
            customer_id = existing_persisted_cust
            db.rollback()
        # Ensure no transaction remains open during the checkout session HTTP call.
        db.rollback()

    session_data = _stripe_post_form(
        "/checkout/sessions",
        {
            "mode": "subscription",
            "customer": customer_id,
            "line_items[0][price]": price_id,
            "line_items[0][quantity]": str(seat_count),
            "line_items[0][adjustable_quantity][enabled]": "true",
            "line_items[0][adjustable_quantity][minimum]": "1",
            "line_items[0][adjustable_quantity][maximum]": str(MAX_PAID_SEATS),
            "success_url": resolved_success,
            "cancel_url": resolved_cancel,
            "client_reference_id": str(org_id),
            "metadata[bisect_org_id]": str(org_id),
            "metadata[paid_seats]": str(seat_count),
            "subscription_data[metadata][bisect_org_id]": str(org_id),
        },
        secret_key=secret_key,
        client=client,
    )
    checkout_url = str(session_data.get("url") or "").strip()
    session_id = str(session_data.get("id") or "").strip()
    if not checkout_url or not session_id:
        raise StripeBillingError("Stripe Checkout session response missing url or id.")
    return {"url": checkout_url, "session_id": session_id}


def create_portal_session(
    db: Session,
    org: Organization,
    *,
    return_url: str | None,
    settings: Settings,
    client: httpx.Client | None = None,
) -> dict[str, str]:
    """Create a Stripe Customer Portal session for seat adjustments and invoices."""
    secret_key = (settings.stripe_secret_key or "").strip()
    if not secret_key:
        raise StripeNotConfiguredError("Stripe billing is not configured on this instance.")

    customer_id = (org.stripe_customer_id or "").strip()
    if not customer_id:
        raise ValueError("Organization does not have a Stripe billing customer yet.")

    extra_origins = (
        [f"https://{org.custom_domain.strip().lower()}"]
        if (org.custom_domain or "").strip() and (org.custom_domain_status or "") == "active"
        else None
    )
    resolved_return = validate_redirect_url(
        return_url,
        default_path="/settings?tab=billing",
        settings=settings,
        extra_allowed_origins=extra_origins,
    )
    # Release DB transaction before making the outbound Stripe HTTP call.
    db.rollback()
    portal = _stripe_post_form(
        "/billing_portal/sessions",
        {
            "customer": customer_id,
            "return_url": resolved_return,
        },
        secret_key=secret_key,
        client=client,
    )
    portal_url = str(portal.get("url") or "").strip()
    if not portal_url:
        raise StripeBillingError("Stripe Customer Portal response missing url.")
    return {"url": portal_url}


def _safe_positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 1 else None


def _extract_org_id_from_stripe_object(obj: dict[str, Any]) -> int | None:
    metadata = obj.get("metadata")
    if isinstance(metadata, dict):
        hit = _safe_positive_int(metadata.get("bisect_org_id"))
        if hit is not None:
            return hit
    sub_details = obj.get("subscription_details")
    if isinstance(sub_details, dict) and isinstance(sub_details.get("metadata"), dict):
        hit = _safe_positive_int(sub_details["metadata"].get("bisect_org_id"))
        if hit is not None:
            return hit
    return _safe_positive_int(obj.get("client_reference_id"))


def _resolve_org_from_stripe_object(
    db: Session, obj: dict[str, Any], *, is_subscription_object: bool = False
) -> Organization | None:
    sub_id_raw = obj.get("id") if is_subscription_object else obj.get("subscription")
    sub_id = str(sub_id_raw).strip() if isinstance(sub_id_raw, str) and sub_id_raw.strip() else None
    if sub_id:
        org = db.scalar(
            select(Organization).where(Organization.stripe_subscription_id == sub_id)
        )
        if org is not None:
            return org

    cust_raw = obj.get("customer")
    cust_id = str(cust_raw).strip() if isinstance(cust_raw, str) and cust_raw.strip() else None
    if cust_id:
        org = db.scalar(select(Organization).where(Organization.stripe_customer_id == cust_id))
        if org is not None:
            return org

    org_id = _extract_org_id_from_stripe_object(obj)
    if org_id is not None:
        org = db.get(Organization, org_id)
        if org is not None:
            return org

    return None


def _validate_and_bind_stripe_ids(
    db: Session,
    org: Organization,
    *,
    cust_id: str,
    sub_id: str,
    event_id: str,
    event_type: str,
    mutate: bool = True,
) -> str | None:
    """Verify org/customer/subscription ownership before mutating Stripe identifiers.

    Returns a non-empty conflict reason string if ownership conflicts are detected
    (leaving `org` untouched), or `None` on success.
    """
    existing_cust = (org.stripe_customer_id or "").strip()
    if cust_id:
        if existing_cust and existing_cust != cust_id:
            logger.warning(
                "Stripe webhook %s (%s) customer mismatch for org_id=%s: existing=%s incoming=%s",
                event_id,
                event_type,
                org.id,
                existing_cust,
                cust_id,
            )
            return "customer_ownership_conflict"
        other_cust_org_id = db.scalar(
            select(Organization.id).where(
                Organization.stripe_customer_id == cust_id,
                Organization.id != org.id,
            )
        )
        if other_cust_org_id is not None:
            logger.warning(
                "Stripe webhook %s (%s) refused binding customer=%s to org_id=%s: already owned by org_id=%s",
                event_id,
                event_type,
                cust_id,
                org.id,
                other_cust_org_id,
            )
            return "customer_already_bound_to_other_org"

    if sub_id:
        other_sub_org_id = db.scalar(
            select(Organization.id).where(
                Organization.stripe_subscription_id == sub_id,
                Organization.id != org.id,
            )
        )
        if other_sub_org_id is not None:
            logger.warning(
                "Stripe webhook %s (%s) refused binding subscription=%s to org_id=%s: already owned by org_id=%s",
                event_id,
                event_type,
                sub_id,
                org.id,
                other_sub_org_id,
            )
            return "subscription_already_bound_to_other_org"

    if mutate:
        if cust_id:
            org.stripe_customer_id = cust_id
        if sub_id:
            org.stripe_subscription_id = sub_id
    return None


def _extract_subscription_seats_with_source(obj: dict[str, Any]) -> tuple[int | None, bool]:
    """Return `(seats, is_authoritative)` distinguishing subscription line-item quantities
    from the initial `metadata['paid_seats']` fallback."""
    items = obj.get("items")
    if isinstance(items, dict):
        data = items.get("data")
        if isinstance(data, list) and data and isinstance(data[0], dict):
            qty = _safe_positive_int(data[0].get("quantity"))
            if qty is not None:
                return min(qty, MAX_PAID_SEATS), True
    line_items = obj.get("line_items")
    if isinstance(line_items, dict):
        data = line_items.get("data")
        if isinstance(data, list) and data and isinstance(data[0], dict):
            qty = _safe_positive_int(data[0].get("quantity"))
            if qty is not None:
                return min(qty, MAX_PAID_SEATS), True
    metadata = obj.get("metadata")
    if isinstance(metadata, dict):
        qty = _safe_positive_int(metadata.get("paid_seats"))
        if qty is not None:
            return min(qty, MAX_PAID_SEATS), False
    return None, False


def _extract_subscription_seats(obj: dict[str, Any]) -> int | None:
    seats, _ = _extract_subscription_seats_with_source(obj)
    return seats


def handle_stripe_webhook(
    db: Session,
    payload: bytes,
    sig_header: str,
    settings: Settings,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify, deduplicate, and apply a Stripe subscription lifecycle webhook."""
    webhook_secret = (settings.stripe_webhook_secret or "").strip()
    if not webhook_secret:
        raise StripeNotConfiguredError("BISECT_STRIPE_WEBHOOK_SECRET is not configured.")

    if not verify_stripe_signature(payload, sig_header, webhook_secret, now=now):
        raise StripeSignatureError("Invalid Stripe webhook signature.")

    try:
        event = json.loads(payload.decode("utf-8"))
    except Exception as exc:
        raise StripePayloadError("Invalid JSON Stripe webhook payload.") from exc

    if not isinstance(event, dict):
        raise StripePayloadError("Stripe webhook payload must be a JSON object.")

    event_id = str(event.get("id") or "").strip()
    event_type = str(event.get("type") or "").strip()
    if not event_id or not event_type:
        raise StripePayloadError("Stripe webhook payload missing required 'id' or 'type'.")

    # Idempotent deduplication via primary-key insert on stripe_webhook_events.
    try:
        with db.begin_nested():
            db.add(StripeWebhookEvent(event_id=event_id, event_type=event_type))
            db.flush()
    except IntegrityError:
        return {
            "status": "duplicate",
            "event_id": event_id,
            "event_type": event_type,
        }

    data_wrapper = event.get("data")
    obj = data_wrapper.get("object") if isinstance(data_wrapper, dict) else None
    if not isinstance(obj, dict):
        return {
            "status": "ignored",
            "event_id": event_id,
            "event_type": event_type,
            "reason": "missing_data_object",
        }

    if event_type == "checkout.session.completed":
        mode = str(obj.get("mode") or "").strip().lower()
        payment_status = str(obj.get("payment_status") or "").strip().lower()
        if mode != "subscription":
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "reason": "non_subscription_checkout",
            }
        if payment_status not in ("paid", "no_payment_required"):
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "reason": "payment_not_settled",
            }
        org = _resolve_org_from_stripe_object(db, obj)
        if org is None:
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "reason": "org_not_found",
            }
        cust_id = str(obj.get("customer") or "").strip()
        sub_id = str(obj.get("subscription") or "").strip()
        existing_sub_id = (org.stripe_subscription_id or "").strip()
        existing_billing_status = (org.billing_status or "").strip().lower()
        conflict = _validate_and_bind_stripe_ids(
            db,
            org,
            cust_id=cust_id,
            sub_id=sub_id,
            event_id=event_id,
            event_type=event_type,
            mutate=False,
        )
        if conflict is not None:
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "org_id": org.id,
                "reason": conflict,
            }
        # Guard against delayed checkout.session.completed for an older superseded subscription.
        if (
            sub_id
            and existing_sub_id
            and existing_sub_id != sub_id
            and existing_billing_status in ("active", "trialing")
        ):
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "org_id": org.id,
                "reason": "stale_subscription_id",
            }
        already_bound_to_sub = bool(sub_id and existing_sub_id == sub_id)
        if cust_id:
            org.stripe_customer_id = cust_id
        if sub_id:
            org.stripe_subscription_id = sub_id
        org.plan_tier = "team"
        org.billing_status = "active"
        seats, is_authoritative = _extract_subscription_seats_with_source(obj)
        # If customer.subscription.created/updated already bound this subscription with
        # an authoritative quantity (e.g., after adjustable_quantity edits in Checkout),
        # never overwrite org.paid_seats with the stale metadata["paid_seats"] fallback.
        if seats is not None and (is_authoritative or not already_bound_to_sub):
            org.paid_seats = seats
        db.flush()
        return {
            "status": "processed",
            "event_id": event_id,
            "event_type": event_type,
            "org_id": org.id,
        }

    if event_type in ("customer.subscription.created", "customer.subscription.updated"):
        org = _resolve_org_from_stripe_object(db, obj, is_subscription_object=True)
        if org is None:
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "reason": "org_not_found",
            }
        sub_id = str(obj.get("id") or "").strip()
        cust_id = str(obj.get("customer") or "").strip()
        raw_status = str(obj.get("status") or "").strip().lower()
        mapped_status = _STRIPE_SUBSCRIPTION_STATUS_MAP.get(raw_status)
        conflict = _validate_and_bind_stripe_ids(
            db,
            org,
            cust_id=cust_id,
            sub_id=sub_id,
            event_id=event_id,
            event_type=event_type,
            mutate=False,
        )
        if conflict is not None:
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "org_id": org.id,
                "reason": conflict,
            }
        # Guard against delayed/out-of-order events for a superseded subscription ID.
        # Only allow replacing a different bound subscription during a legitimate
        # re-subscription (prior sub already non-active AND incoming sub is active/trialing).
        existing_sub_id = (org.stripe_subscription_id or "").strip()
        existing_billing_status = (org.billing_status or "").strip().lower()
        if sub_id and existing_sub_id and existing_sub_id != sub_id:
            if (
                existing_billing_status in ("active", "trialing")
                or mapped_status not in ("active", "trialing")
            ):
                return {
                    "status": "ignored",
                    "event_id": event_id,
                    "event_type": event_type,
                    "org_id": org.id,
                    "reason": "stale_subscription_id",
                }
        if cust_id:
            org.stripe_customer_id = cust_id
        if sub_id:
            org.stripe_subscription_id = sub_id
        seats = _extract_subscription_seats(obj)
        if seats is not None:
            org.paid_seats = seats

        if mapped_status is not None:
            org.billing_status = mapped_status
            org.plan_tier = "free" if mapped_status == "canceled" else "team"
        if "trial_end" in obj:
            raw_trial_end = obj.get("trial_end")
            if isinstance(raw_trial_end, int | float) and raw_trial_end > 0:
                org.trial_ends_at = datetime.fromtimestamp(int(raw_trial_end), tz=UTC)
            elif raw_trial_end is None:
                org.trial_ends_at = None
        db.flush()
        return {
            "status": "processed",
            "event_id": event_id,
            "event_type": event_type,
            "org_id": org.id,
        }

    if event_type == "customer.subscription.deleted":
        org = _resolve_org_from_stripe_object(db, obj, is_subscription_object=True)
        if org is None:
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "reason": "org_not_found",
            }
        cust_id = str(obj.get("customer") or "").strip()
        deleted_sub_id = str(obj.get("id") or "").strip()
        conflict = _validate_and_bind_stripe_ids(
            db,
            org,
            cust_id=cust_id,
            sub_id=deleted_sub_id,
            event_id=event_id,
            event_type=event_type,
            mutate=False,
        )
        if conflict is not None:
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "org_id": org.id,
                "reason": conflict,
            }
        # Guard against out-of-order deletion of an older superseded subscription.
        if (
            deleted_sub_id
            and org.stripe_subscription_id
            and org.stripe_subscription_id != deleted_sub_id
        ):
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "org_id": org.id,
                "reason": "stale_subscription_id",
            }
        org.billing_status = "canceled"
        org.plan_tier = "free"
        org.paid_seats = 1
        org.stripe_subscription_id = None
        db.flush()
        return {
            "status": "processed",
            "event_id": event_id,
            "event_type": event_type,
            "org_id": org.id,
        }

    if event_type == "invoice.payment_failed":
        org = _resolve_org_from_stripe_object(db, obj)
        if org is None:
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "reason": "org_not_found",
            }
        cust_id = str(obj.get("customer") or "").strip()
        failed_sub_id = str(obj.get("subscription") or "").strip()
        conflict = _validate_and_bind_stripe_ids(
            db,
            org,
            cust_id=cust_id,
            sub_id=failed_sub_id,
            event_id=event_id,
            event_type=event_type,
            mutate=False,
        )
        if conflict is not None:
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "org_id": org.id,
                "reason": conflict,
            }
        # Guard against stale payment failure events for an older superseded subscription.
        if (
            failed_sub_id
            and org.stripe_subscription_id
            and org.stripe_subscription_id != failed_sub_id
        ):
            return {
                "status": "ignored",
                "event_id": event_id,
                "event_type": event_type,
                "org_id": org.id,
                "reason": "stale_subscription_id",
            }
        org.billing_status = "past_due"
        db.flush()
        return {
            "status": "processed",
            "event_id": event_id,
            "event_type": event_type,
            "org_id": org.id,
        }

    return {
        "status": "ignored",
        "event_id": event_id,
        "event_type": event_type,
        "reason": "unhandled_event_type",
    }


def _repo_org_filter(db: Session, org: Organization, settings: Settings) -> Any:
    if settings.deployment_mode == "saas":
        return Repo.org_id == org.id
    org_count = db.scalar(select(func.count(Organization.id))) or 0
    if int(org_count) > 1:
        return Repo.org_id == org.id
    return or_(Repo.org_id == org.id, Repo.org_id.is_(None))


def _usage_org_filter(db: Session, org: Organization, settings: Settings) -> Any:
    if settings.deployment_mode == "saas":
        return LlmUsageEvent.org_id == org.id
    org_count = db.scalar(select(func.count(Organization.id))) or 0
    if int(org_count) > 1:
        return LlmUsageEvent.org_id == org.id
    return or_(LlmUsageEvent.org_id == org.id, LlmUsageEvent.org_id.is_(None))


def compute_org_daily_pr_limit(org: Organization, settings: Settings) -> int:
    """Compute the pooled UTC-day PR review allowance (fair-use free cap or `20 * paid_seats`)."""
    if org.daily_pr_limit_override is not None and int(org.daily_pr_limit_override) > 0:
        return int(org.daily_pr_limit_override)
    if not settings.billing_enabled:
        return int(settings.saas_free_daily_pr_limit)
    plan_tier = (org.plan_tier or "").strip().lower()
    if plan_tier == "free":
        effective_seats = 1
    else:
        effective_seats = max(1, int(org.paid_seats if org.paid_seats is not None else 1))
    return effective_seats * int(settings.saas_daily_prs_per_seat)


def count_org_daily_pr_reviews(
    db: Session,
    org: Organization,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> int:
    """Count Bisect PR review runs started during the current UTC day for `org`."""
    ts = now or datetime.now(UTC)
    day_start = ts.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    count = db.scalar(
        select(func.count(BotReviewRun.id))
        .join(Repo, Repo.id == BotReviewRun.repo_id)
        .where(
            _repo_org_filter(db, org, settings),
            BotReviewRun.source == "bisect",
            BotReviewRun.started_at >= day_start,
        )
    )
    return int(count or 0)


def _compute_org_author_metrics_30d(
    db: Session,
    org: Organization,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> tuple[int, int]:
    """Return `(active_human_authors_30d, bot_prs_reviewed_30d)` excluding all AI/automation bots from seat count."""
    ts = now or datetime.now(UTC)
    cutoff = ts.astimezone(UTC) - timedelta(days=30)

    # Aggregate unique (run_author, pr_author, pr_author_is_bot) groups in SQL instead of
    # streaming every BotReviewRun from the last 30 days into Python.
    rows = db.execute(
        select(
            BotReviewRun.pr_author_login,
            PullRequest.author_login,
            PullRequest.author_is_bot,
            func.count(BotReviewRun.id),
        )
        .join(Repo, Repo.id == BotReviewRun.repo_id)
        .outerjoin(
            PullRequest,
            and_(
                PullRequest.repo_id == BotReviewRun.repo_id,
                PullRequest.number == BotReviewRun.pr_number,
            ),
        )
        .where(
            _repo_org_filter(db, org, settings),
            BotReviewRun.source == "bisect",
            BotReviewRun.started_at >= cutoff,
        )
        .group_by(
            BotReviewRun.pr_author_login,
            PullRequest.author_login,
            PullRequest.author_is_bot,
        )
    ).all()

    if not rows:
        return 0, 0

    candidate_logins = {
        str(run_author or pr_author or "").strip().lower()
        for run_author, pr_author, _, _ in rows
        if (run_author or pr_author or "").strip()
    }
    known_bot_logins: set[str] = set()
    if candidate_logins:
        cand_list = list(candidate_logins)
        for idx in range(0, len(cand_list), 80):
            bot_rows = db.scalars(
                select(GitHubUser.login).where(
                    func.lower(GitHubUser.login).in_(cand_list[idx : idx + 80]),
                    GitHubUser.is_bot.is_(True),
                )
            ).all()
            known_bot_logins.update(str(login).strip().lower() for login in bot_rows if login)

    human_authors: set[str] = set()
    bot_prs_reviewed = 0
    for run_author, pr_author, pr_author_is_bot, cnt in rows:
        login = str(run_author or pr_author or "").strip()
        norm = login.lower()
        is_bot = bool(pr_author_is_bot or (norm in known_bot_logins) or is_bot_login(login))
        if is_bot:
            bot_prs_reviewed += int(cnt or 0)
        elif norm:
            human_authors.add(norm)

    return len(human_authors), bot_prs_reviewed


def get_billing_summary(
    db: Session,
    org: Organization,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build the `/api/billing/summary` contract for the active organization."""
    ts = (now or datetime.now(UTC)).astimezone(UTC)
    cutoff_30d = ts - timedelta(days=30)

    paid_seats = max(1, int(org.paid_seats if org.paid_seats is not None else 5))
    billing_status = (org.billing_status or "active").strip() or "active"
    plan_tier = (
        org.plan_tier or ("self_hosted" if settings.deployment_mode == "self_hosted" else "free")
    ).strip()

    trial_ends_at_iso: str | None = None
    trial_days_remaining: int | None = None
    if org.trial_ends_at is not None:
        trial_dt = (
            org.trial_ends_at.astimezone(UTC)
            if org.trial_ends_at.tzinfo is not None
            else org.trial_ends_at.replace(tzinfo=UTC)
        )
        trial_ends_at_iso = trial_dt.isoformat()
        if billing_status == "trialing":
            remaining_s = (trial_dt - ts).total_seconds()
            trial_days_remaining = 0 if remaining_s <= 0 else int(math.ceil(remaining_s / 86400.0))

    daily_pr_limit = compute_org_daily_pr_limit(org, settings)
    daily_pr_used = count_org_daily_pr_reviews(db, org, settings, now=ts)
    active_human_authors_30d, bot_prs_reviewed_30d = _compute_org_author_metrics_30d(
        db, org, settings, now=ts
    )

    byok_micro = db.scalar(
        select(func.coalesce(func.sum(LlmUsageEvent.raw_cost_micro_usd), 0)).where(
            _usage_org_filter(db, org, settings),
            LlmUsageEvent.created_at >= cutoff_30d,
        )
    )
    byok_spend_30d_usd = round(float(byok_micro or 0) / 1_000_000.0, 4)

    has_stripe_customer = bool((org.stripe_customer_id or "").strip())
    has_active_subscription = bool(
        (org.stripe_subscription_id or "").strip() and billing_status in ("active", "trialing")
    )
    billing_enabled = bool(settings.billing_enabled)
    norm_perms = normalize_installation_permissions(
        getattr(org, "installation_permissions", None)
    )
    capabilities = derive_installation_capabilities(norm_perms)
    perms_synced_at = getattr(org, "installation_permissions_synced_at", None)
    perms_synced_iso: str | None = None
    if perms_synced_at is not None:
        dt = (
            perms_synced_at.astimezone(UTC)
            if perms_synced_at.tzinfo is not None
            else perms_synced_at.replace(tzinfo=UTC)
        )
        perms_synced_iso = dt.isoformat()

    effective_plan_tier = (
        "self_hosted"
        if settings.deployment_mode == "self_hosted"
        else ("free" if not billing_enabled else plan_tier)
    )
    effective_billing_status = "active" if not billing_enabled else billing_status
    effective_price_per_seat = 0 if not billing_enabled else int(settings.stripe_price_per_seat_usd)

    return {
        "deployment_mode": settings.deployment_mode,
        "billing_enabled": billing_enabled,
        "stripe_configured": is_stripe_configured(settings),
        "org_id": org.id,
        "org_login": org.github_login,
        "account_type": org.account_type or "Organization",
        "plan_tier": effective_plan_tier,
        "billing_status": effective_billing_status,
        "paid_seats": paid_seats,
        "price_per_seat_usd": effective_price_per_seat,
        "trial_ends_at": trial_ends_at_iso if billing_enabled else None,
        "trial_days_remaining": trial_days_remaining if billing_enabled else None,
        "daily_pr_limit": daily_pr_limit,
        "daily_pr_used": daily_pr_used,
        "max_concurrent_jobs": int(settings.saas_max_concurrent_jobs_per_org),
        "active_human_authors_30d": active_human_authors_30d,
        "bot_prs_reviewed_30d": bot_prs_reviewed_30d,
        "seat_nudge_active": bool(billing_enabled and active_human_authors_30d > paid_seats),
        "has_stripe_customer": has_stripe_customer if billing_enabled else False,
        "has_active_subscription": has_active_subscription if billing_enabled else False,
        "byok_spend_30d_usd": byok_spend_30d_usd,
        "daily_spend_cap_usd": org.daily_spend_cap_usd,
        "monthly_spend_cap_usd": org.monthly_spend_cap_usd,
        "install_app_url": resolve_github_app_install_url(settings, db=db),
        "installation_permissions": norm_perms or {},
        "installation_permissions_synced_at": perms_synced_iso,
        "capabilities": capabilities,
    }


def check_org_saas_entitlement(
    db: Session,
    org: Organization | None,
    settings: Settings,
    *,
    exclude_job_id: int | None = None,
    ignore_daily_pr_limit: bool = False,
    ignore_concurrency_limit: bool = False,
    now: datetime | None = None,
) -> tuple[bool, str | None]:
    """Enforce hosted Cloud fair-use guardrails (and optional Stripe billing when enabled).

    Always returns `(True, None)` immediately in `self_hosted` mode.
    When `settings.billing_enabled` is False (default free mode), trial/subscription status
    never blocks reviews — only fair-use daily PR & org concurrency guardrails apply.
    """
    if settings.deployment_mode != "saas":
        return True, None
    if org is None:
        return False, "Workspace context is required in hosted cloud mode."

    ts = (now or datetime.now(UTC)).astimezone(UTC)
    billing_status = (org.billing_status or "").strip().lower()
    plan_tier = (org.plan_tier or "").strip().lower()

    if settings.billing_enabled:
        if billing_status == "trialing" and org.trial_ends_at is not None:
            trial_dt = (
                org.trial_ends_at.astimezone(UTC)
                if org.trial_ends_at.tzinfo is not None
                else org.trial_ends_at.replace(tzinfo=UTC)
            )
            if trial_dt <= ts:
                return (
                    False,
                    "Your Bisect free trial has expired. Subscribe ($5/seat/month BYOK) in "
                    "Settings -> Billing to resume automated PR reviews.",
                )

        if billing_status in ("canceled", "unpaid", "past_due") and plan_tier != "free":
            return (
                False,
                f"Organization subscription is '{billing_status}'. Update your billing in "
                "Settings -> Billing to resume automated PR reviews.",
            )

    if not ignore_daily_pr_limit:
        daily_limit = compute_org_daily_pr_limit(org, settings)
        daily_used = count_org_daily_pr_reviews(db, org, settings, now=ts)
        if daily_used >= daily_limit:
            if settings.billing_enabled:
                return (
                    False,
                    f"Pooled daily PR review allowance reached ({daily_used}/{daily_limit} PRs today UTC). "
                    "Add seats in Settings -> Billing to raise your daily limit.",
                )
            return (
                False,
                f"Fair-use daily PR review guardrail reached ({daily_used}/{daily_limit} PRs today UTC). "
                "Allowance resets automatically at 00:00 UTC.",
            )

    if not ignore_concurrency_limit:
        stale_cutoff = ts - timedelta(minutes=max(1, int(settings.worker_stale_lock_minutes)))
        effective_lock_ts = func.coalesce(ReviewJob.heartbeat_at, ReviewJob.locked_at)
        concurrency_filters = [
            Repo.org_id == org.id,
            ReviewJob.status == "running",
            # Exclude stale-locked running jobs (crashed containers) so they cannot
            # permanently deadlock an organization's concurrency slots.
            or_(
                effective_lock_ts.is_(None),
                effective_lock_ts >= stale_cutoff,
            ),
        ]
        if exclude_job_id is not None:
            concurrency_filters.append(ReviewJob.id != exclude_job_id)
        in_flight = int(
            db.scalar(
                select(func.count(ReviewJob.id))
                .join(Repo, Repo.id == ReviewJob.repo_id)
                .where(*concurrency_filters)
            )
            or 0
        )
        max_concurrent = int(settings.saas_max_concurrent_jobs_per_org)
        if in_flight >= max_concurrent:
            return (
                False,
                f"Organization concurrency limit reached ({in_flight}/{max_concurrent} running jobs). "
                "Please wait for an active review to finish.",
            )

    return True, None
