"""Optional Cloudflare R2 S3v4 artifact storage and OrgCoordinator event bridge.

Uses stdlib `hashlib`/`hmac`/`gzip` + `httpx` with zero heavy cloud SDK dependencies.
Gracefully no-ops whenever R2 or Cloudflare Coordinator env vars are unset.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import logging
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from roe_bisect.config import Settings

logger = logging.getLogger(__name__)

_R2_REGION = "auto"
_R2_SERVICE = "s3"
_GZIP_MAGIC = b"\x1f\x8b"

_COMPACT_TRACE_STUB_KEYS: tuple[str, ...] = (
    "ablation",
    "billing_mode",
    "cli_weekly_usage_pct",
    "cli_5h_usage_pct",
    "cli_usage_method",
    "effort_reason",
    "fallback_from_backend",
    "fallback_reason",
    "local_prereview_id",
    "local_prereview_by",
    "strictness_level",
    "swarm_mode",
)


def is_r2_configured(settings: Settings) -> bool:
    """Return True when all four Cloudflare R2 S3-compatible settings are populated."""
    return bool(
        (settings.r2_endpoint_url or "").strip()
        and (settings.r2_bucket or "").strip()
        and (settings.r2_access_key_id or "").strip()
        and (settings.r2_secret_access_key or "").strip()
    )


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _validate_r2_key(key: str) -> list[str]:
    """Validate an R2 object key against path traversal, empty keys, and malformed slashes."""
    if not isinstance(key, str) or not key or key != key.strip():
        raise ValueError("R2 object key must be a non-empty string without surrounding whitespace.")
    if key.startswith("/") or key.endswith("/") or "//" in key:
        raise ValueError("R2 object key must not contain leading, trailing, or duplicate slashes.")
    if any(ch in key for ch in ("\\", "\x00", "\r", "\n")):
        raise ValueError("R2 object key contains forbidden characters.")
    segments = key.split("/")
    if not segments or any(seg in ("", ".", "..") for seg in segments):
        raise ValueError("R2 object key must not contain empty, '.', or '..' path segments.")
    return segments


def _build_r2_object_url(endpoint_url: str, bucket: str, key: str) -> tuple[str, str, str]:
    """Return `(full_url, host_header, canonical_uri)` for path-style R2 S3 access."""
    base = endpoint_url.strip().rstrip("/")
    parsed = urlsplit(base)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError("BISECT_R2_ENDPOINT_URL must be a valid http(s) URL.")

    raw_bucket = (bucket or "").strip()
    if not raw_bucket or "/" in raw_bucket or "\\" in raw_bucket or raw_bucket in (".", ".."):
        raise ValueError("BISECT_R2_BUCKET must be a valid single bucket name.")
    segments = _validate_r2_key(key)

    base_path = parsed.path.rstrip("/")
    clean_bucket = quote(raw_bucket, safe="-_.~")
    clean_key = "/".join(quote(seg, safe="-_.~") for seg in segments)
    canonical_uri = f"{base_path}/{clean_bucket}/{clean_key}"
    full_url = f"{parsed.scheme.lower()}://{parsed.netloc}{canonical_uri}"
    return full_url, parsed.netloc.lower(), canonical_uri


def sign_s3_v4_headers(
    *,
    method: str,
    endpoint_url: str,
    bucket: str,
    key: str,
    body: bytes,
    access_key_id: str,
    secret_access_key: str,
    region: str = _R2_REGION,
    service: str = _R2_SERVICE,
    content_type: str | None = None,
    now: datetime | None = None,
) -> tuple[str, dict[str, str]]:
    """Generate AWS Signature Version 4 signed headers and request URL for Cloudflare R2."""
    ts = (now or datetime.now(UTC)).astimezone(UTC)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")

    full_url, host_header, canonical_uri = _build_r2_object_url(endpoint_url, bucket, key)
    payload_hash = hashlib.sha256(body).hexdigest()

    canonical_headers = (
        f"host:{host_header}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            "",
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    k_date = _hmac_sha256(f"AWS4{secret_access_key}".encode(), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(
        k_signing, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    headers = {
        "Host": host_header,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": auth_header,
    }
    if content_type:
        headers["Content-Type"] = content_type
    return full_url, headers


def _r2_put_object(
    key: str,
    body: bytes,
    settings: Settings,
    *,
    content_type: str = "application/octet-stream",
    client: httpx.Client | None = None,
    timeout: float = 15.0,
) -> bool:
    if not is_r2_configured(settings):
        return False
    url, headers = sign_s3_v4_headers(
        method="PUT",
        endpoint_url=settings.r2_endpoint_url,
        bucket=settings.r2_bucket,
        key=key,
        body=body,
        access_key_id=settings.r2_access_key_id,
        secret_access_key=settings.r2_secret_access_key,
        content_type=content_type,
    )
    own_client = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        resp = http.put(url, headers=headers, content=body)
        if 200 <= resp.status_code < 300:
            return True
        logger.warning(
            "R2 PUT failed for key=%s (status=%d): %s",
            key,
            resp.status_code,
            resp.text[:200],
        )
        return False
    except Exception as exc:
        logger.warning("R2 PUT error for key=%s: %s", key, exc)
        return False
    finally:
        if own_client:
            http.close()


def _r2_get_object(
    key: str,
    settings: Settings,
    *,
    client: httpx.Client | None = None,
    timeout: float = 15.0,
) -> bytes | None:
    if not is_r2_configured(settings) or not (key or "").strip():
        return None
    url, headers = sign_s3_v4_headers(
        method="GET",
        endpoint_url=settings.r2_endpoint_url,
        bucket=settings.r2_bucket,
        key=key,
        body=b"",
        access_key_id=settings.r2_access_key_id,
        secret_access_key=settings.r2_secret_access_key,
    )
    own_client = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        resp = http.get(url, headers=headers)
        if resp.status_code == 200:
            return resp.content
        if resp.status_code != 404:
            logger.warning(
                "R2 GET failed for key=%s (status=%d): %s",
                key,
                resp.status_code,
                resp.text[:200],
            )
        return None
    except Exception as exc:
        logger.warning("R2 GET error for key=%s: %s", key, exc)
        return None
    finally:
        if own_client:
            http.close()


def build_offloaded_trace_stub(trace_json: Any) -> dict[str, Any]:
    """Build a compact inline metadata stub when full `trace_json` is offloaded to R2."""
    stub: dict[str, Any] = {"_r2_offloaded": True}
    if isinstance(trace_json, dict):
        for k in _COMPACT_TRACE_STUB_KEYS:
            if k in trace_json:
                stub[k] = trace_json[k]
    return stub


def offload_trace_json(
    org_id: int | None,
    run_id: int,
    trace_json: Any,
    settings: Settings,
    *,
    client: httpx.Client | None = None,
) -> str | None:
    """Gzip and upload oversized `trace_json` to Cloudflare R2, returning its object key."""
    if not is_r2_configured(settings) or trace_json is None:
        return None
    raw = json.dumps(trace_json, separators=(",", ":"), default=str).encode("utf-8")
    if len(raw) < int(settings.r2_trace_offload_min_bytes):
        return None

    compressed = gzip.compress(raw, compresslevel=6)
    safe_org_id = int(org_id) if org_id is not None else 0
    key = f"traces/{safe_org_id}/{int(run_id)}.json.gz"
    ok = _r2_put_object(
        key,
        compressed,
        settings,
        content_type="application/gzip",
        client=client,
    )
    return key if ok else None


def _is_trace_key_owned_by_org(key: str, expected_org_id: int) -> bool:
    """Return True only when `key` is a valid R2 key strictly under `traces/{expected_org_id}/`."""
    try:
        _validate_r2_key(key)
    except ValueError:
        return False
    return key.startswith(f"traces/{int(expected_org_id)}/")


def fetch_trace_json(
    key: str | None,
    settings: Settings,
    *,
    expected_org_id: int | None = None,
    client: httpx.Client | None = None,
) -> Any | None:
    """Fetch and decode a previously offloaded `trace_json` object from Cloudflare R2."""
    if not key or not is_r2_configured(settings):
        return None
    if expected_org_id is not None and not _is_trace_key_owned_by_org(key, expected_org_id):
        logger.warning(
            "Refusing R2 trace fetch for key=%r: does not match expected prefix traces/%d/",
            key,
            int(expected_org_id),
        )
        return None
    try:
        raw = _r2_get_object(key, settings, client=client)
    except ValueError as exc:
        logger.warning("Refusing invalid R2 trace key=%r: %s", key, exc)
        return None
    if raw is None:
        return None
    try:
        payload_bytes = gzip.decompress(raw) if raw[:2] == _GZIP_MAGIC else raw
        return json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        logger.warning("Failed decoding R2 trace payload for key=%s: %s", key, exc)
        return None


def hydrate_trace_json(
    inline_trace: Any,
    trace_r2_key: str | None,
    settings: Settings,
    *,
    expected_org_id: int | None = None,
    client: httpx.Client | None = None,
) -> Any:
    """Return full `trace_json`, hydrating from R2 if offloaded."""
    needs_hydration = bool(trace_r2_key) and (
        inline_trace is None
        or (
            isinstance(inline_trace, dict)
            and (bool(inline_trace.get("_r2_offloaded")) or "turns" not in inline_trace)
        )
    )
    if needs_hydration:
        if expected_org_id is not None and not _is_trace_key_owned_by_org(
            str(trace_r2_key), expected_org_id
        ):
            logger.warning(
                "Refusing R2 trace hydration for key=%r: does not match expected prefix traces/%d/",
                trace_r2_key,
                int(expected_org_id),
            )
            return inline_trace
        fetched = fetch_trace_json(
            trace_r2_key,
            settings,
            expected_org_id=expected_org_id,
            client=client,
        )
        if fetched is not None:
            return fetched
    return inline_trace


def upload_mirror_bundle(
    org_id: int | None,
    repo_id: int,
    bundle_path: Path,
    settings: Settings,
    *,
    client: httpx.Client | None = None,
) -> str | None:
    """Gzip (if needed) and upload a git mirror bundle to R2 under `mirrors/{org_id}/{repo_id}.bundle.gz`."""
    if not is_r2_configured(settings):
        return None
    src = Path(bundle_path)
    if not src.is_file():
        return None
    raw = src.read_bytes()
    payload = raw if raw[:2] == _GZIP_MAGIC else gzip.compress(raw, compresslevel=6)
    safe_org_id = int(org_id) if org_id is not None else 0
    key = f"mirrors/{safe_org_id}/{int(repo_id)}.bundle.gz"
    ok = _r2_put_object(
        key,
        payload,
        settings,
        content_type="application/gzip",
        client=client,
        timeout=60.0,
    )
    return key if ok else None


def download_mirror_bundle(
    org_id: int | None,
    repo_id: int,
    dest_path: Path,
    settings: Settings,
    *,
    client: httpx.Client | None = None,
) -> bool:
    """Download a git mirror bundle from R2 to `dest_path`, decompressing unless dest ends in `.gz`."""
    if not is_r2_configured(settings):
        return False
    safe_org_id = int(org_id) if org_id is not None else 0
    key = f"mirrors/{safe_org_id}/{int(repo_id)}.bundle.gz"
    raw = _r2_get_object(key, settings, client=client, timeout=60.0)
    if raw is None:
        return False

    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        data = (
            raw
            if dest.name.endswith(".gz") or raw[:2] != _GZIP_MAGIC
            else gzip.decompress(raw)
        )
        fd, tmp_name = tempfile.mkstemp(prefix=".r2-bundle-", dir=str(dest.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            os.replace(tmp_name, dest)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return True
    except Exception as exc:
        logger.warning("Failed writing R2 mirror bundle key=%s to %s: %s", key, dest, exc)
        return False


def publish_coordinator_event(
    org_id: int | None,
    event_type: str,
    payload: dict[str, Any],
    settings: Settings,
    *,
    client: httpx.Client | None = None,
) -> bool:
    """Best-effort event push to Cloudflare `OrgCoordinator` Durable Object for live fan-out."""
    base_url = (settings.cloudflare_coordinator_url or "").strip().rstrip("/")
    if not base_url or org_id is None:
        return False

    headers: dict[str, str] = {"Content-Type": "application/json"}
    secret = (settings.internal_dispatch_secret or "").strip()
    if secret:
        headers["X-Bisect-Internal-Secret"] = secret

    body = {
        "org_id": int(org_id),
        "event_type": str(event_type),
        "payload": payload,
        "timestamp": datetime.now(UTC).isoformat(),
    }
    own_client = client is None
    http = client or httpx.Client(timeout=2.5)
    try:
        resp = http.post(f"{base_url}/internal/events/publish", headers=headers, json=body)
        if 200 <= resp.status_code < 300:
            return True
        logger.debug(
            "Coordinator event publish returned status=%d for org=%s event=%s",
            resp.status_code,
            org_id,
            event_type,
        )
        return False
    except Exception as exc:
        logger.debug(
            "Coordinator event publish skipped/failed for org=%s event=%s: %s",
            org_id,
            event_type,
            exc,
        )
        return False
    finally:
        if own_client:
            http.close()


def dispatch_cloudflare_job(
    job_type: str,
    job_id: int,
    org_id: int | None,
    settings: Settings,
    *,
    client: httpx.Client | None = None,
) -> bool:
    """Best-effort dispatch of a newly committed DB job onto Cloudflare `JOB_QUEUE`.

    No-op outside Cloudflare (when `BISECT_CLOUDFLARE_COORDINATOR_URL` is unset).
    Uses the in-process `coordinator.bisect.internal` `outboundByHost` bridge on Cloudflare
    Containers so manual UI/MCP triggers execute immediately instead of waiting for cron.
    """
    base_url = (settings.cloudflare_coordinator_url or "").strip().rstrip("/")
    if not base_url:
        return False
    norm_type = (job_type or "").strip().lower()
    if norm_type not in ("review", "kb_refresh", "audit", "autofix"):
        return False
    if int(job_id) < 1:
        return False

    headers: dict[str, str] = {"Content-Type": "application/json"}
    secret = (settings.internal_dispatch_secret or "").strip()
    if secret:
        headers["X-Bisect-Internal-Secret"] = secret

    body: dict[str, Any] = {
        "job_type": norm_type,
        "job_id": int(job_id),
    }
    if org_id is not None and int(org_id) > 0:
        body["org_id"] = int(org_id)

    own_client = client is None
    http = client or httpx.Client(timeout=3.0)
    try:
        resp = http.post(f"{base_url}/internal/jobs/enqueue", headers=headers, json=body)
        if 200 <= resp.status_code < 300:
            return True
        logger.warning(
            "Cloudflare job dispatch returned status=%d for %s#%d (org=%s)",
            resp.status_code,
            norm_type,
            job_id,
            org_id,
        )
        return False
    except Exception as exc:
        logger.warning(
            "Cloudflare job dispatch failed for %s#%d (org=%s): %s",
            norm_type,
            job_id,
            org_id,
            exc,
        )
        return False
    finally:
        if own_client:
            http.close()


def configure_org_coordinator_schedule(
    org_id: int | None,
    settings: Settings,
    *,
    enabled: bool = True,
    interval_minutes: int = 60,
    kinds: list[str] | None = None,
    client: httpx.Client | None = None,
) -> bool:
    """Best-effort configuration of staggered per-org maintenance Alarms on Cloudflare `OrgCoordinator`."""
    base_url = (settings.cloudflare_coordinator_url or "").strip().rstrip("/")
    if not base_url or org_id is None or int(org_id) < 1:
        return False

    headers: dict[str, str] = {"Content-Type": "application/json"}
    secret = (settings.internal_dispatch_secret or "").strip()
    if secret:
        headers["X-Bisect-Internal-Secret"] = secret

    body: dict[str, Any] = {
        "enabled": bool(enabled),
        "interval_minutes": max(5, min(24 * 60, int(interval_minutes))),
        "kinds": list(kinds or ["reconcile", "kb_refresh", "security_audit", "test_audit"]),
    }

    own_client = client is None
    http = client or httpx.Client(timeout=3.0)
    try:
        resp = http.post(
            f"{base_url}/internal/org/{int(org_id)}/schedule",
            headers=headers,
            json=body,
        )
        if 200 <= resp.status_code < 300:
            return True
        logger.debug(
            "OrgCoordinator schedule update returned status=%d for org=%s",
            resp.status_code,
            org_id,
        )
        return False
    except Exception as exc:
        logger.debug("OrgCoordinator schedule update skipped/failed for org=%s: %s", org_id, exc)
        return False
    finally:
        if own_client:
            http.close()
