"""Centralized micro-USD LLM usage metering backed by the `llm_usage_events` ledger."""
from __future__ import annotations

import contextvars
import logging
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from datetime import datetime

from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import roe_bisect.db as db_mod
from roe_bisect.llm.types import UsageContext
from roe_bisect.models import LlmUsageEvent, Repo
from roe_bisect.pricing import RATE_TABLE_VERSION, TokenUsage, compute_micro_usd

logger = logging.getLogger(__name__)

SessionFactory = Callable[[], Session]

_ctx_session_factory: contextvars.ContextVar[SessionFactory | None] = contextvars.ContextVar(
    "bisect_llm_metering_session_factory",
    default=None,
)
_default_session_factory: SessionFactory | None = None
_sqlite_write_lock = threading.Lock()


def set_metering_session_factory(session_factory: SessionFactory | None) -> None:
    """Register a process-wide fallback session factory for `record_usage_event`."""
    global _default_session_factory
    _default_session_factory = session_factory


@contextmanager
def metering_session_scope(session_factory: SessionFactory | None) -> Iterator[None]:
    """Bind a session factory for `record_usage_event` within the current execution context."""
    token = _ctx_session_factory.set(session_factory)
    try:
        yield
    finally:
        _ctx_session_factory.reset(token)


def get_metering_session_factory(
    explicit: SessionFactory | None = None,
) -> SessionFactory | None:
    """Resolve the active session factory without forcing a cold DB connection in unit mode."""
    if explicit is not None:
        return explicit
    scoped = _ctx_session_factory.get()
    if scoped is not None:
        return scoped
    if _default_session_factory is not None:
        return _default_session_factory
    # Use the already-initialized global session factory in API/worker/scheduler processes,
    # without calling `get_session_factory()` when no DB has been configured (pure CLI/unit tests).
    return db_mod._session_factory


def record_usage_event(
    session_factory: SessionFactory | None = None,
    *,
    usage_ctx: UsageContext | None = None,
    provider: str,
    model: str,
    usage: TokenUsage | None = None,
    status: str = "ok",
    latency_ms: int = 0,
    idempotency_key: str | None = None,
) -> LlmUsageEvent | None:
    """Persist one append-only `llm_usage_events` row safely (non-fatal if DB unavailable)."""
    factory = get_metering_session_factory(session_factory)
    if factory is None:
        return None

    effective_usage = usage if usage is not None else TokenUsage()
    raw_cost_micro_usd, pricing_known = compute_micro_usd(model, effective_usage)

    feature_kind = (usage_ctx.feature_kind if usage_ctx else "unknown")[:48]
    repo_id = usage_ctx.repo_id if usage_ctx else None
    repo_full_name = usage_ctx.repo_full_name if usage_ctx else None
    job_ref_id = (usage_ctx.job_ref_id[:128] if usage_ctx and usage_ctx.job_ref_id else None)
    key_source = (usage_ctx.key_source if usage_ctx else "byok")[:16]
    idem_key = idempotency_key or (usage_ctx.idempotency_key if usage_ctx else None)
    if idem_key is not None:
        idem_key = idem_key[:160]

    try:
        session = factory()
    except Exception as exc:
        logger.debug("Non-fatal llm_usage_events write skipped: %s", exc)
        return None

    bind = session.get_bind()
    is_sqlite = bind is not None and bind.dialect.name == "sqlite"
    with _sqlite_write_lock if is_sqlite else nullcontext():
        try:
            org_id: int | None = None
            if repo_id is None and repo_full_name:
                try:
                    repo_row = session.execute(
                        select(Repo.id, Repo.org_id).where(Repo.full_name == repo_full_name).limit(1)
                    ).first()
                    if repo_row is not None:
                        repo_id, org_id = repo_row[0], repo_row[1]
                except Exception:
                    repo_id = None
                    org_id = None
            elif repo_id is not None:
                try:
                    org_id = session.scalar(
                        select(Repo.org_id).where(Repo.id == repo_id).limit(1)
                    )
                except Exception:
                    org_id = None

            event = LlmUsageEvent(
                org_id=org_id,
                repo_id=repo_id,
                feature_kind=feature_kind,
                job_ref_id=job_ref_id,
                provider=(provider or "gemini")[:24],
                model=(model or "unknown")[:120],
                key_source=key_source,
                prompt_tokens=max(0, int(effective_usage.prompt_tokens or 0)),
                cached_tokens=max(0, int(effective_usage.cached_tokens or 0)),
                output_tokens=max(0, int(effective_usage.output_tokens or 0)),
                thinking_tokens=max(0, int(effective_usage.thinking_tokens or 0)),
                raw_cost_micro_usd=raw_cost_micro_usd,
                pricing_known=pricing_known,
                rate_table_version=RATE_TABLE_VERSION,
                status=(status or "ok")[:24],
                latency_ms=max(0, int(latency_ms or 0)),
                idempotency_key=idem_key,
            )
            session.add(event)
            session.commit()
            return event
        except IntegrityError:
            try:
                session.rollback()
            except Exception:
                pass
            logger.debug("Duplicate llm_usage_events idempotency_key=%r ignored.", idem_key)
            return None
        except Exception as exc:
            try:
                session.rollback()
            except Exception:
                pass
            logger.debug("Non-fatal llm_usage_events write skipped: %s", exc)
            return None
        finally:
            try:
                session.close()
            except Exception:
                pass


def sum_usage_micro_usd(
    session: Session,
    since_dt: datetime,
    *,
    repo_id: int | None = None,
    org_id: int | None = None,
    feature_kind: str | None = None,
    provider: str | None = None,
) -> int:
    """Return total recorded `raw_cost_micro_usd` across all features since `since_dt`."""
    stmt = select(func.coalesce(func.sum(LlmUsageEvent.raw_cost_micro_usd), 0)).where(
        LlmUsageEvent.created_at >= since_dt
    )
    if org_id is not None:
        stmt = stmt.outerjoin(Repo, Repo.id == LlmUsageEvent.repo_id).where(
            or_(
                LlmUsageEvent.org_id == org_id,
                and_(LlmUsageEvent.org_id.is_(None), Repo.org_id == org_id),
            )
        )
    if repo_id is not None:
        stmt = stmt.where(LlmUsageEvent.repo_id == repo_id)
    if feature_kind is not None:
        stmt = stmt.where(LlmUsageEvent.feature_kind == feature_kind)
    if provider is not None:
        stmt = stmt.where(LlmUsageEvent.provider == provider)
    total = session.scalar(stmt)
    return int(total or 0)


def sum_usage_usd(
    session: Session,
    since_dt: datetime,
    *,
    repo_id: int | None = None,
    org_id: int | None = None,
    feature_kind: str | None = None,
    provider: str | None = None,
) -> float:
    """Return total recorded spend in USD across all features since `since_dt`."""
    return round(
        sum_usage_micro_usd(
            session,
            since_dt,
            repo_id=repo_id,
            org_id=org_id,
            feature_kind=feature_kind,
            provider=provider,
        )
        / 1_000_000.0,
        6,
    )
