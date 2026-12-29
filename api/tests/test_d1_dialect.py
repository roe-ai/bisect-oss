"""Comprehensive tests for the Cloudflare D1 HTTP/HTTPS DBAPI driver, SQLAlchemy dialect, and schema export."""

from __future__ import annotations

import base64
import json
import re
import sqlite3
import threading
from collections.abc import Generator
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, insert, inspect, select, text, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool
from typer.testing import CliRunner

from roe_bisect import d1_dialect
from roe_bisect import db as db_mod
from roe_bisect.cli import app as cli_app
from roe_bisect.config import Settings, get_settings
from roe_bisect.d1_schema import generate_d1_schema_sql
from roe_bisect.db import get_db
from roe_bisect.models import (
    Base,
    BotReviewRun,
    GitHubUser,
    KbRefreshJob,
    McpSetupCode,
    Organization,
    OrgSecret,
    PullRequest,
    Repo,
    ReviewJob,
    StripeWebhookEvent,
    WebhookDelivery,
)
from roe_bisect.org_service import upsert_org_membership
from roe_bisect.server.app import create_app
from roe_bisect.server.auth import SESSION_COOKIE, clear_org_role_cache, hash_secret, sign_payload

_TX_FORBIDDEN_RE = re.compile(
    r"^\s*(?:BEGIN|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE)\b",
    re.IGNORECASE,
)
_PURE_READ_RE = re.compile(r"^\s*(?:SELECT|WITH|PRAGMA|EXPLAIN)\b", re.IGNORECASE)
_RETURNING_RE = re.compile(r"\bRETURNING\b", re.IGNORECASE)
_D1_MAX_BIND_PARAMS = 100


class MockD1BridgeTransport(httpx.BaseTransport):
    """Faithful in-process Cloudflare D1 bridge backed by Python ``sqlite3``.

    Mirrors ``cloud/src/d1-bridge.ts`` semantics:
    - Autocommit ``sqlite3`` connection with ``PRAGMA foreign_keys = ON``.
    - Rejects interactive ``BEGIN`` / ``COMMIT`` / ``ROLLBACK`` / ``SAVEPOINT`` / ``RELEASE``
      statements with HTTP 400 (``D1_TX_UNSUPPORTED``).
    - Emits empty ``columns: []`` on 0-row ``SELECT`` / ``RETURNING`` responses (matching
      Cloudflare D1's ``stmt.raw({ columnNames: true })`` and ``stmt.all()``).
    - Enforces D1's 100 bound-parameter limit per statement.
    - Supports both ``POST /query`` (or ``/internal/d1/query``) and ``POST /batch`` (or
      ``/internal/d1/batch``) plus optional ``X-Bisect-Internal-Secret`` authentication.
    """

    def __init__(
        self,
        *,
        required_secret: str | None = None,
        load_schema: bool = True,
    ) -> None:
        self.required_secret = required_secret
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self.conn.execute("PRAGMA foreign_keys = ON")
        if load_schema:
            self.load_schema_sql(generate_d1_schema_sql())

    def load_schema_sql(self, schema_sql: str) -> None:
        with self._lock:
            for statement in _split_sql_statements(schema_sql):
                self.conn.execute(statement)

    def _exec_one(self, sql: str, params: list[Any]) -> dict[str, Any]:
        trimmed = sql.strip()
        if _TX_FORBIDDEN_RE.match(trimmed):
            raise _MockD1Error(
                400,
                "Interactive transactions are forbidden in Cloudflare D1.",
                "D1_TX_UNSUPPORTED",
            )
        if len(params) > _D1_MAX_BIND_PARAMS:
            raise _MockD1Error(
                400,
                f"D1_ERROR: too many SQL variables ({len(params)} > {_D1_MAX_BIND_PARAMS})",
                "D1_ERROR",
            )

        is_pure_read = bool(_PURE_READ_RE.match(trimmed))
        has_returning = bool(_RETURNING_RE.search(trimmed))
        returns_rows = is_pure_read or has_returning

        cur = self.conn.cursor()
        try:
            cur.execute(trimmed, params)
            if returns_rows:
                raw_rows = cur.fetchall()
                if raw_rows:
                    columns = [desc[0] for desc in (cur.description or ())]
                    rows = [list(r) for r in raw_rows]
                else:
                    # Faithful to Cloudflare D1: 0-row raw()/all() responses carry no column names.
                    columns = []
                    rows = []
                changes = 0 if is_pure_read else max(0, cur.rowcount)
                last_row_id = None if is_pure_read else (cur.lastrowid or None)
                return {
                    "ok": True,
                    "columns": columns,
                    "rows": rows,
                    "returnsRows": True,
                    "meta": {"changes": changes, "lastRowId": last_row_id},
                }

            changes = max(0, cur.rowcount) if cur.rowcount is not None and cur.rowcount >= 0 else 0
            last_row_id = cur.lastrowid if trimmed.upper().startswith("INSERT") else None
            return {
                "ok": True,
                "columns": [],
                "rows": [],
                "returnsRows": False,
                "meta": {"changes": changes, "lastRowId": last_row_id},
            }
        except sqlite3.IntegrityError as exc:
            raise _MockD1Error(400, str(exc), "SQLITE_CONSTRAINT") from exc
        except sqlite3.Error as exc:
            raise _MockD1Error(400, str(exc), "SQLITE_ERROR") from exc
        finally:
            cur.close()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if self.required_secret is not None:
            provided = request.headers.get("X-Bisect-Internal-Secret")
            if provided != self.required_secret:
                return httpx.Response(
                    401,
                    json={"ok": False, "error": "Unauthorized", "code": "UNAUTHORIZED"},
                )

        body = json.loads(request.content.decode("utf-8"))
        self.requests.append(
            {
                "method": request.method,
                "url": str(request.url),
                "path": request.url.path,
                "headers": dict(request.headers),
                "body": body,
            }
        )

        path = request.url.path
        try:
            with self._lock:
                if path.endswith("/batch"):
                    statements = body.get("statements") or []
                    results = []
                    for item in statements:
                        res = self._exec_one(item["sql"], item.get("params") or [])
                        results.append(
                            {
                                "columns": res["columns"],
                                "rows": res["rows"],
                                "returnsRows": res["returnsRows"],
                                "meta": res["meta"],
                            }
                        )
                    return httpx.Response(200, json={"ok": True, "results": results})

                if path.endswith("/query"):
                    res = self._exec_one(body["sql"], body.get("params") or [])
                    return httpx.Response(200, json=res)

                return httpx.Response(
                    404,
                    json={"ok": False, "error": f"Unknown bridge route: {path}", "code": "NOT_FOUND"},
                )
        except _MockD1Error as exc:
            return httpx.Response(
                exc.status_code,
                json={"ok": False, "error": exc.message, "code": exc.code},
            )

    def close(self) -> None:
        return None

    def shutdown(self) -> None:
        self.conn.close()


class _MockD1Error(Exception):
    def __init__(self, status_code: int, message: str, code: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.code = code


def _split_sql_statements(schema_sql: str) -> list[str]:
    """Split generated SQL DDL into individual statements (ignoring comment-only lines)."""
    lines = [
        line for line in schema_sql.splitlines() if not line.lstrip().startswith("--")
    ]
    cleaned = "\n".join(lines)
    return [stmt.strip() for stmt in cleaned.split(";") if stmt.strip()]


def _make_d1_engine(
    transport: MockD1BridgeTransport,
    url: str = "d1+http://d1.bisect.internal/query",
) -> Any:
    return create_engine(
        url,
        poolclass=NullPool,
        pool_pre_ping=False,
        connect_args={"transport": transport},
    )


# ---------------------------------------------------------------------------
# 1. D1 Schema Generation & CLI Export Tests
# ---------------------------------------------------------------------------


def test_generate_d1_schema_sql_loads_all_tables_and_partial_indexes() -> None:
    sql_first = generate_d1_schema_sql()
    sql_second = generate_d1_schema_sql()
    assert sql_first == sql_second, "Schema export must be 100% deterministic."

    statements = _split_sql_statements(sql_first)
    assert len(statements) >= len(Base.metadata.tables)
    for stmt in statements:
        assert not _TX_FORBIDDEN_RE.match(stmt), f"Unexpected tx control statement: {stmt}"
        assert not stmt.upper().startswith("PRAGMA"), f"Unexpected PRAGMA statement: {stmt}"

    conn = sqlite3.connect(":memory:")
    try:
        # Execute twice to prove IF NOT EXISTS idempotency.
        for _ in range(2):
            for stmt in statements:
                conn.execute(stmt)

        actual_tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        expected_tables = set(Base.metadata.tables.keys())
        assert actual_tables == expected_tables

        actual_indexes = {
            row[0]: row[1] or ""
            for row in conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"
            )
        }
        expected_partial = {
            "uq_review_jobs_reconcile_repo_sha": "reconcile_merged_pr",
            "uq_kb_refresh_jobs_active_repo": "status IN ('queued', 'running')",
            "uq_repo_audit_runs_active": "status IN ('queued', 'running')",
            "uq_repo_cluster_null_org_name": "org_id IS NULL",
        }
        for idx_name, expected_where in expected_partial.items():
            assert idx_name in actual_indexes, f"Missing partial index: {idx_name}"
            assert "UNIQUE INDEX" in actual_indexes[idx_name].upper()
            assert "WHERE" in actual_indexes[idx_name].upper()
            assert expected_where in actual_indexes[idx_name]
    finally:
        conn.close()


def test_cli_export_d1_schema_stdout_and_file(tmp_path: Path) -> None:
    runner = CliRunner()
    expected = generate_d1_schema_sql()

    stdout_res = runner.invoke(cli_app, ["export-d1-schema"])
    assert stdout_res.exit_code == 0, stdout_res.output
    assert stdout_res.stdout == expected

    out_file = tmp_path / "migrations" / "0001_bisect_schema.sql"
    file_res = runner.invoke(cli_app, ["export-d1-schema", "--output", str(out_file)])
    assert file_res.exit_code == 0, file_res.output
    assert out_file.is_file()
    assert out_file.read_text(encoding="utf-8") == expected


# ---------------------------------------------------------------------------
# 2. Dialect Registration, URL Parsing & db.py Engine Configuration
# ---------------------------------------------------------------------------


def test_d1_url_parsing_secret_stripping_and_dialect_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BISECT_INTERNAL_DISPATCH_SECRET", raising=False)
    transport = MockD1BridgeTransport(required_secret="super-url-secret")
    try:
        engine = _make_d1_engine(
            transport,
            url="d1+https://:super-url-secret@edge.bisect.example:8443/internal/d1/query?timeout=12",
        )
        assert engine.dialect.name == "sqlite"
        assert engine.dialect.driver == "d1_https"

        with engine.connect() as conn:
            val = conn.execute(text("SELECT 1")).scalar_one()
            assert val == 1

        # Verify SQLAlchemy schema reflection works over D1 HTTP (server_version_info >= 3.31).
        insp = inspect(engine)
        assert "organizations" in insp.get_table_names()
        org_cols = {c["name"] for c in insp.get_columns("organizations")}
        assert {"id", "github_login", "paid_seats", "setup_complete"} <= org_cols

        assert len(transport.requests) >= 1
        req = transport.requests[0]
        assert req["url"] == "https://edge.bisect.example:8443/internal/d1/query"
        assert "super-url-secret" not in req["url"]
        assert req["headers"]["x-bisect-internal-secret"] == "super-url-secret"
    finally:
        transport.shutdown()


def test_d1_env_secret_and_auth_error_never_leaks_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_value = "env-bridge-secret-xyz-999"
    monkeypatch.setenv("BISECT_INTERNAL_DISPATCH_SECRET", secret_value)

    good_transport = MockD1BridgeTransport(required_secret=secret_value)
    bad_transport = MockD1BridgeTransport(required_secret="different-secret")
    try:
        eng_ok = _make_d1_engine(good_transport, "d1+http://d1.bisect.internal/query")
        assert eng_ok.dialect.name == "sqlite"
        assert eng_ok.dialect.driver == "d1_http"
        with eng_ok.connect() as conn:
            assert conn.execute(text("SELECT 42")).scalar_one() == 42

        eng_bad = _make_d1_engine(bad_transport, "d1+http://d1.bisect.internal/query")
        with pytest.raises(OperationalError) as exc_info:
            with eng_bad.connect() as conn:
                conn.execute(text("SELECT 1"))
        assert secret_value not in str(exc_info.value)
        assert "authentication failed" in str(exc_info.value).lower()
    finally:
        good_transport.shutdown()
        bad_transport.shutdown()


def test_db_build_engine_uses_nullpool_for_d1_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    transport = MockD1BridgeTransport()
    d1_dialect.close_d1_clients()
    monkeypatch.setenv("DATABASE_URL", "d1+http://d1.bisect.internal/query")
    monkeypatch.delenv("BISECT_INTERNAL_DISPATCH_SECRET", raising=False)
    created_clients: list[httpx.Client] = []

    def _fake_create_client(
        *, timeout: float, transport: httpx.BaseTransport | None = None
    ) -> httpx.Client:
        cli = httpx.Client(transport=transport or _bridge_transport, timeout=timeout)
        created_clients.append(cli)
        return cli

    _bridge_transport = transport
    monkeypatch.setattr(d1_dialect, "_create_http_client", _fake_create_client)
    get_settings.cache_clear()
    try:
        engine = db_mod._build_engine()
        assert engine.dialect.name == "sqlite"
        assert engine.dialect.driver == "d1_http"
        assert isinstance(engine.pool, NullPool)
        assert engine.pool._pre_ping is False

        # Multiple checkouts reuse the single pooled httpx.Client with zero pre-ping SELECT 1.
        with Session(engine) as s1:
            assert s1.scalars(select(Repo)).all() == []
        with Session(engine) as s2:
            s2.add(Organization(github_login="pooled-org"))
            s2.commit()
        with Session(engine) as s3:
            assert s3.scalar(select(func.count(Organization.id))) == 1

        assert len(created_clients) == 1
        assert not any(
            req["body"].get("sql", "").strip().upper() == "SELECT 1" for req in transport.requests
        )
        engine.dispose()
    finally:
        d1_dialect.close_d1_clients()
        get_settings.cache_clear()
        transport.shutdown()


def test_cursor_fetch_methods_and_closed_guards() -> None:
    transport = MockD1BridgeTransport()
    try:
        conn = d1_dialect.connect("http://d1.bisect.internal/query", transport=transport)
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO webhook_deliveries (delivery_id, event_type) VALUES (?, ?)",
                [(f"del-{i}", "push") for i in range(5)],
            )
            cur.execute("SELECT delivery_id FROM webhook_deliveries ORDER BY delivery_id ASC")
            assert cur.fetchone() == ("del-0",)
            assert cur.fetchmany(2) == [("del-1",), ("del-2",)]
            assert list(cur) == [("del-3",), ("del-4",)]
            assert cur.fetchall() == []

        with pytest.raises(d1_dialect.ProgrammingError):
            cur.fetchone()

        conn.close()
        with pytest.raises(d1_dialect.ProgrammingError):
            conn.cursor()
    finally:
        transport.shutdown()


# ---------------------------------------------------------------------------
# 3. Empty 0-Row SELECTs, Full ORM CRUD, JsonType, DateTime, Boolean, Bulk Insert
# ---------------------------------------------------------------------------


def test_empty_selects_and_zero_row_returning() -> None:
    transport = MockD1BridgeTransport()
    try:
        engine = _make_d1_engine(transport)
        with Session(engine) as db:
            assert db.scalars(select(Repo)).all() == []
            assert db.get(Organization, 999) is None
            assert db.execute(select(func.count(Repo.id))).scalar() == 0
            assert db.execute(text("SELECT 1 WHERE 0")).fetchall() == []
            zero_ret = db.execute(
                update(McpSetupCode)
                .where(McpSetupCode.code_hash == "nonexistent")
                .values(consumed_at=datetime.now(UTC))
                .returning(McpSetupCode.user_login, McpSetupCode.org_id)
            ).first()
            assert zero_ret is None

        for req in transport.requests:
            sql = req["body"].get("sql", "")
            assert not _TX_FORBIDDEN_RE.match(sql), f"Forbidden tx SQL sent: {sql}"
    finally:
        transport.shutdown()


def test_full_orm_crud_roundtrip_and_bulk_insert_chunking() -> None:
    transport = MockD1BridgeTransport()
    try:
        engine = _make_d1_engine(transport)
        trial_end = datetime(2027, 1, 15, 10, 30, 45, 123456, tzinfo=UTC)
        created_gh = datetime(2026, 12, 10, 8, 0, 0, tzinfo=UTC)

        with Session(engine) as db:
            org = Organization(
                github_account_id=1001,
                github_login="acme-corp",
                account_type="Organization",
                installation_id=5001,
                plan_tier="team",
                paid_seats=12,
                billing_status="trialing",
                trial_ends_at=trial_end,
                setup_complete=True,
            )
            db.add(org)
            db.flush()
            assert org.id == 1

            repo = Repo(
                org_id=org.id,
                github_id=2001,
                full_name="acme-corp/payments",
                name="payments",
                is_private=True,
                auto_merge_enabled=False,
                opt_out_labels=["wip", "hold", "do-not-merge"],
                summary_settings={"show_mermaid": True, "sections": ["impact", "risk"]},
                routing_rules=[{"pattern": "api/**", "reviewers": ["alice"]}],
            )
            db.add(repo)
            db.flush()
            assert repo.id == 1

            pr = PullRequest(
                github_id=3001,
                repo_id=repo.id,
                number=42,
                title="Switch database backend to Cloudflare D1",
                state="OPEN",
                is_draft=False,
                author_login="alice",
                labels=["infra", "cloudflare"],
                created_at_github=created_gh,
                updated_at_github=created_gh,
            )
            db.add(pr)
            db.flush()
            assert pr.id == 1

            job = ReviewJob(
                repo_id=repo.id,
                pr_number=42,
                trigger_type="webhook",
                head_sha="abc123def456",
                status="queued",
                shadow_mode=False,
            )
            db.add(job)
            db.flush()
            assert job.id == 1

            run = BotReviewRun(
                source="bisect",
                external_id="run-ext-1",
                repo_id=repo.id,
                pull_request_id=pr.id,
                pr_number=42,
                pr_author_login="alice",
                head_sha="abc123def456",
                status="completed",
                confidence_score=5,
                cost_usd=0.0425,
                verifier_completed=True,
                trace_json={"turns": [{"tool": "read_file", "ms": 18}], "ok": True},
            )
            db.add(run)
            db.flush()
            assert run.id == 1

            secret_row = OrgSecret(
                org_id=org.id,
                secret_kind="gemini_api_key",
                ciphertext="v1:encrypted:payload",
                masked_preview="AIza...9999",
                updated_by="alice",
            )
            db.add(secret_row)
            db.commit()

            # Bulk-insert 4 wide (43-col) Repo rows in one flush to prove D1's 100-param ceiling
            # is respected via insertmanyvalues_max_parameters=95.
            bulk_repos = [
                Repo(org_id=org.id, full_name=f"acme-corp/service-{i}", name=f"service-{i}")
                for i in range(4)
            ]
            db.add_all(bulk_repos)
            db.commit()
            assert [r.id for r in bulk_repos] == [2, 3, 4, 5]

        # Reload in a brand-new session to verify persisted types.
        with Session(engine) as db:
            loaded_org = db.get(Organization, 1)
            assert loaded_org is not None
            assert loaded_org.setup_complete is True
            assert loaded_org.paid_seats == 12
            assert loaded_org.trial_ends_at == trial_end.replace(tzinfo=None)
            assert isinstance(loaded_org.created_at, datetime)

            loaded_repo = db.get(Repo, 1)
            assert loaded_repo is not None
            assert loaded_repo.is_private is True
            assert loaded_repo.auto_merge_enabled is False
            assert loaded_repo.opt_out_labels == ["wip", "hold", "do-not-merge"]
            assert loaded_repo.summary_settings == {
                "show_mermaid": True,
                "sections": ["impact", "risk"],
            }
            assert loaded_repo.routing_rules == [{"pattern": "api/**", "reviewers": ["alice"]}]

            loaded_run = db.get(BotReviewRun, 1)
            assert loaded_run is not None
            assert loaded_run.verifier_completed is True
            assert loaded_run.trace_json == {"turns": [{"tool": "read_file", "ms": 18}], "ok": True}

            loaded_secret = db.scalar(
                select(OrgSecret).where(OrgSecret.org_id == 1, OrgSecret.secret_kind == "gemini_api_key")
            )
            assert loaded_secret is not None
            assert loaded_secret.ciphertext == "v1:encrypted:payload"
    finally:
        transport.shutdown()


# ---------------------------------------------------------------------------
# 4. begin_nested() IntegrityError Deduplication, Partial Indexes & Tx No-Ops
# ---------------------------------------------------------------------------


def test_begin_nested_integrity_error_dedup_and_partial_unique_indexes() -> None:
    transport = MockD1BridgeTransport()
    try:
        engine = _make_d1_engine(transport)
        with Session(engine) as db:
            # First insert succeeds
            with db.begin_nested():
                db.add(WebhookDelivery(delivery_id="deliv-1", event_type="pull_request"))
                db.flush()

            # Duplicate WebhookDelivery caught inside begin_nested()
            with pytest.raises(IntegrityError):
                with db.begin_nested():
                    db.add(WebhookDelivery(delivery_id="deliv-1", event_type="pull_request"))
                    db.flush()

            # Session remains healthy for subsequent StripeWebhookEvent dedup!
            with db.begin_nested():
                db.add(StripeWebhookEvent(event_id="evt_123", event_type="invoice.paid"))
                db.flush()

            with pytest.raises(IntegrityError):
                with db.begin_nested():
                    db.add(StripeWebhookEvent(event_id="evt_123", event_type="invoice.paid"))
                    db.flush()

            # Partial unique index enforcement: uq_kb_refresh_jobs_active_repo
            repo = Repo(full_name="acme/kb-repo", name="kb-repo")
            db.add(repo)
            db.flush()

            db.add(KbRefreshJob(repo_id=repo.id, status="completed"))
            db.add(KbRefreshJob(repo_id=repo.id, status="queued"))
            db.flush()

            with pytest.raises(IntegrityError):
                with db.begin_nested():
                    db.add(KbRefreshJob(repo_id=repo.id, status="running"))
                    db.flush()

            db.commit()
            assert db.execute(select(func.count(WebhookDelivery.delivery_id))).scalar_one() == 1
            assert db.execute(select(func.count(StripeWebhookEvent.event_id))).scalar_one() == 1
            assert db.execute(select(func.count(KbRefreshJob.id))).scalar_one() == 2

        # Direct DBAPI transaction control statements silently no-op without hitting HTTP.
        before_count = len(transport.requests)
        raw_conn = d1_dialect.connect("http://d1.bisect.internal/query", transport=transport)
        raw_cur = raw_conn.cursor()
        for tx_sql in (
            "BEGIN",
            "BEGIN IMMEDIATE TRANSACTION",
            "SAVEPOINT sp_test",
            "ROLLBACK TO SAVEPOINT sp_test",
            "RELEASE SAVEPOINT sp_test",
            "COMMIT",
            "ROLLBACK",
            "/* comment */ BEGIN TRANSACTION;",
        ):
            raw_cur.execute(tx_sql)
        raw_conn.commit()
        raw_conn.rollback()
        raw_cur.close()
        raw_conn.close()
        assert len(transport.requests) == before_count
    finally:
        transport.shutdown()


# ---------------------------------------------------------------------------
# 5. INSERT/UPDATE ... RETURNING & Atomic Job Claiming rowcount
# ---------------------------------------------------------------------------


def test_returning_and_atomic_job_claim_rowcount() -> None:
    transport = MockD1BridgeTransport()
    try:
        engine = _make_d1_engine(transport)
        with Session(engine) as db:
            # INSERT ... RETURNING
            inserted = db.execute(
                insert(Organization)
                .values(github_login="returning-org", account_type="Organization")
                .returning(Organization.id, Organization.github_login)
            ).one()
            assert inserted == (1, "returning-org")

            # Mirror auth.py:1489 — atomic UPDATE ... RETURNING on McpSetupCode
            now = datetime.now(UTC)
            raw_code = "bsetup_d1_test_code"
            db.add(
                McpSetupCode(
                    org_id=1,
                    user_login="alice",
                    user_role="admin",
                    label="D1 CLI",
                    ttl_days=90,
                    code_hash=hash_secret(raw_code),
                    expires_at=now + timedelta(minutes=10),
                )
            )
            db.commit()

            claim_stmt = (
                update(McpSetupCode)
                .where(
                    McpSetupCode.code_hash == hash_secret(raw_code),
                    McpSetupCode.consumed_at.is_(None),
                    McpSetupCode.expires_at > now,
                )
                .values(consumed_at=now)
                .returning(
                    McpSetupCode.user_login,
                    McpSetupCode.user_role,
                    McpSetupCode.label,
                    McpSetupCode.ttl_days,
                    McpSetupCode.org_id,
                )
            )
            first_claim = db.execute(claim_stmt).first()
            assert first_claim == ("alice", "admin", "D1 CLI", 90, 1)

            # Second consume matches 0 rows and returns None cleanly.
            second_claim = db.execute(claim_stmt).first()
            assert second_claim is None

            # Mirror worker.py / app.py atomic job claiming rowcount
            repo = Repo(org_id=1, full_name="returning-org/app", name="app")
            db.add(repo)
            db.flush()
            job = ReviewJob(repo_id=repo.id, pr_number=7, head_sha="deadbeef", status="queued")
            db.add(job)
            db.commit()

            claim_res = db.execute(
                update(ReviewJob)
                .where(ReviewJob.id == job.id, ReviewJob.status == "queued")
                .values(status="running", locked_at=now, attempts=1)
            )
            assert claim_res.rowcount == 1

            double_claim_res = db.execute(
                update(ReviewJob)
                .where(ReviewJob.id == job.id, ReviewJob.status == "queued")
                .values(status="running", locked_at=now, attempts=2)
            )
            assert double_claim_res.rowcount == 0
    finally:
        transport.shutdown()


# ---------------------------------------------------------------------------
# 6. executemany (/batch), Parameter Serialization & Retry Semantics
# ---------------------------------------------------------------------------


def test_executemany_batch_and_parameter_serialization() -> None:
    transport = MockD1BridgeTransport()
    try:
        conn = d1_dialect.connect("http://d1.bisect.internal/query", transport=transport)
        cur = conn.cursor()

        cur.executemany(
            "INSERT INTO webhook_deliveries (delivery_id, event_type) VALUES (?, ?)",
            [("d1", "push"), ("d2", "pull_request"), ("d3", "issue_comment")],
        )
        assert cur.rowcount == 3
        assert any(r["path"] == "/batch" for r in transport.requests)

        cur.execute(
            "SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?",
            (
                None,
                True,
                False,
                42,
                3.5,
                "hello",
                Decimal("12.25"),
                datetime(2026, 12, 16, 12, 0, 0, tzinfo=UTC),
                date(2026, 12, 16),
                b"\xff\xfe",
            ),
        )
        row = cur.fetchone()
        assert row == (
            None,
            1,
            0,
            42,
            3.5,
            "hello",
            12.25,
            "2026-12-16T12:00:00+00:00",
            "2026-12-16",
            base64.b64encode(b"\xff\xfe").decode("ascii"),
        )

        # Valid UTF-8 bytes decode as UTF-8 string
        cur.execute("SELECT ?", (b"utf8-text",))
        assert cur.fetchone() == ("utf8-text",)

        # Non-finite floats raise DataError rather than sending invalid JSON
        with pytest.raises(d1_dialect.DataError):
            cur.execute("SELECT ?", (float("nan"),))

        cur.close()
        conn.close()
    finally:
        transport.shutdown()


def test_retries_transient_503_for_reads_only_and_connect_error_for_writes() -> None:
    attempts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        sql = body["sql"]
        attempts.append(sql)
        if sql.startswith("SELECT") and len(attempts) == 1:
            return httpx.Response(503, text="Service Unavailable")
        if sql.startswith("INSERT") and len(attempts) == 3:
            return httpx.Response(503, text="Service Unavailable")
        if sql.startswith("UPDATE") and len(attempts) == 4:
            raise httpx.ConnectError("transient connect refused before send")
        return httpx.Response(
            200,
            json={
                "ok": True,
                "columns": ["v"] if sql.startswith("SELECT") else [],
                "rows": [[1]] if sql.startswith("SELECT") else [],
                "returnsRows": sql.startswith("SELECT"),
                "meta": {"changes": 1, "lastRowId": 1},
            },
        )

    mock_transport = httpx.MockTransport(handler)
    conn = d1_dialect.connect(
        "http://d1.bisect.internal/query",
        transport=mock_transport,
        max_retries=2,
    )
    cur = conn.cursor()

    # 1. Pure SELECT retries 503 and succeeds on attempt 2.
    cur.execute("SELECT 1")
    assert cur.fetchone() == (1,)
    assert len(attempts) == 2

    # 2. INSERT must NOT retry 503 (raises OperationalError immediately on attempt 3).
    with pytest.raises(d1_dialect.OperationalError):
        cur.execute("INSERT INTO t VALUES (1)")
    assert len(attempts) == 3

    # 3. UPDATE retries ConnectError (request never sent) and succeeds on attempt 5.
    cur.execute("UPDATE t SET x = 2")
    assert cur.rowcount == 1
    assert len(attempts) == 5

    cur.close()
    conn.close()


# ---------------------------------------------------------------------------
# 7. End-to-End FastAPI TestClient over d1+http://d1.bisect.internal/query
# ---------------------------------------------------------------------------


def test_fastapi_endpoints_end_to_end_over_d1_http(monkeypatch: pytest.MonkeyPatch) -> None:
    clear_org_role_cache()
    transport = MockD1BridgeTransport(required_secret="e2e-d1-secret")
    monkeypatch.setenv("BISECT_INTERNAL_DISPATCH_SECRET", "e2e-d1-secret")
    try:
        engine = _make_d1_engine(transport, "d1+http://d1.bisect.internal/query")
        factory = sessionmaker(
            bind=engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )

        # Seed an active SaaS organization + repo so /api/auth/me and /api/billing/summary exercise real queries.
        with factory() as seed_db:
            org = Organization(
                github_account_id=9001,
                github_login="cloudflare-acme",
                account_type="Organization",
                installation_id=7777,
                plan_tier="team",
                paid_seats=8,
                billing_status="active",
                setup_complete=True,
            )
            seed_db.add(org)
            seed_db.flush()
            seed_db.add(
                Repo(
                    org_id=org.id,
                    full_name="cloudflare-acme/bisect-edge",
                    name="bisect-edge",
                )
            )
            alice = GitHubUser(github_id=4242, login="alice", name="Alice", is_org_member=True, org_role="admin")
            seed_db.add(alice)
            seed_db.flush()
            upsert_org_membership(seed_db, org_id=org.id, user_id=alice.id, role="admin")
            seed_db.commit()
            org_id = org.id

        session_secret = "d1-e2e-session-secret-32-bytes!!"
        settings = Settings(
            database_url="d1+http://d1.bisect.internal/query",
            deployment_mode="saas",
            billing_enabled=True,
            github_org="cloudflare-acme",
            require_auth=True,
            github_oauth_client_id="gh_d1_cid",
            github_oauth_client_secret="gh_d1_csec",
            session_secret=session_secret,
            internal_dispatch_secret="e2e-d1-secret",
        )
        app = create_app(settings_override=settings)

        def _override_db() -> Generator[Session, None, None]:
            db = factory()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _override_db
        client = TestClient(app)

        # 1. /healthz
        health_res = client.get("/healthz")
        assert health_res.status_code == 200
        health_data = health_res.json()
        assert health_data["status"] == "ok"
        assert health_data["deployment_mode"] == "saas"

        # Build signed multi-org session cookie for /api/auth/me & /api/billing/summary
        cookie_val = sign_payload(
            {
                "login": "alice",
                "role": "admin",
                "org": "cloudflare-acme",
                "account_type": "Organization",
                "multi_org": True,
                "active_org_id": org_id,
                "exp": int((datetime.now(UTC) + timedelta(hours=2)).timestamp()),
            },
            session_secret,
        )
        auth_headers = {"Cookie": f"{SESSION_COOKIE}={cookie_val}"}

        # 2. /api/auth/me
        me_res = client.get("/api/auth/me", headers=auth_headers)
        assert me_res.status_code == 200, me_res.text
        assert me_res.headers.get("X-Bisect-Resolved-Org") == str(org_id)
        me_data = me_res.json()
        assert me_data["authenticated"] is True
        assert me_data["user"]["login"] == "alice"
        assert me_data["active_org"]["github_login"] == "cloudflare-acme"

        # 3. /api/billing/summary
        billing_res = client.get("/api/billing/summary", headers=auth_headers)
        assert billing_res.status_code == 200, billing_res.text
        assert billing_res.headers.get("X-Bisect-Resolved-Org") == str(org_id)
        billing_data = billing_res.json()
        assert billing_data["plan_tier"] == "team"
        assert billing_data["paid_seats"] == 8
        assert billing_data["billing_status"] == "active"

        # Verify ZERO transaction control SQL statements were ever transmitted across all FastAPI calls.
        assert len(transport.requests) > 0
        for req in transport.requests:
            assert req["headers"]["x-bisect-internal-secret"] == "e2e-d1-secret"
            if req["path"].endswith("/query"):
                assert not _TX_FORBIDDEN_RE.match(req["body"]["sql"])

        # Untyped text("SELECT ...") returning 0 rows must work with .scalars().all() without IndexError.
        with factory() as q_db:
            assert q_db.scalars(text("SELECT id FROM organizations WHERE 1=0")).all() == []
    finally:
        transport.shutdown()


def test_d1_compacts_excess_bound_parameters_below_100_cap() -> None:
    from roe_bisect.d1_dialect import _compact_params_for_d1

    ids = list(range(1, 251))
    placeholders = ", ".join(["?"] * len(ids))
    sql = (
        f"/* keep ? in comment */ SELECT id FROM organizations "
        f"WHERE github_login != 'what?' AND id IN ({placeholders}) AND github_login != ?"
    )
    params: list[Any] = [*ids, "O'Reilly"]

    compacted_sql, remaining = _compact_params_for_d1(sql, params, max_params=90)
    assert len(remaining) <= 90
    assert "/* keep ? in comment */" in compacted_sql
    assert "github_login != 'what?'" in compacted_sql
    assert "O'Reilly" in remaining  # numeric params compacted first; string stays bound

    # Also verify >90 string params are safely SQLite-quoted when needed.
    str_vals = [f"user's-{i}" for i in range(120)]
    str_sql = f"SELECT * FROM github_users WHERE login IN ({', '.join(['?'] * 120)})"
    s_sql, s_rem = _compact_params_for_d1(str_sql, str_vals, max_params=90)
    assert len(s_rem) == 90
    assert "'user''s-0'" in s_sql

    # End-to-end execution over MockD1BridgeTransport with 200 IN-clause params stays <= 90 params on wire.
    transport = MockD1BridgeTransport(required_secret="compact-sec")
    try:
        engine = _make_d1_engine(transport, "d1+http://:compact-sec@d1.bisect.internal/query")
        with engine.connect() as conn:
            big_ids = list(range(1, 201))
            rows = conn.execute(
                select(Organization.id).where(Organization.id.in_(big_ids))
            ).all()
            assert rows == []
        query_reqs = [r for r in transport.requests if r["path"].endswith("/query")]
        assert any(len(r["body"]["params"]) <= 90 for r in query_reqs)
        assert all(len(r["body"]["params"]) <= 90 for r in query_reqs)
    finally:
        transport.shutdown()


def test_execute_read_batch_single_rtt_and_bot_run_scalar_sync() -> None:
    from roe_bisect.d1_dialect import execute_read_batch

    transport = MockD1BridgeTransport(required_secret="batch-sec")
    try:
        # Verify fresh D1Cursor initializes all PEP 249 attributes before execute().
        raw_conn = d1_dialect.connect("http://:batch-sec@d1.bisect.internal/query", transport=transport)
        with raw_conn.cursor() as fresh_cur:
            assert fresh_cur.arraysize == 1
            assert fresh_cur.description is None
            assert fresh_cur.rowcount == -1
            assert fresh_cur.lastrowid is None
            assert fresh_cur.fetchone() is None
        raw_conn.close()

        engine = _make_d1_engine(transport, "d1+http://:batch-sec@d1.bisect.internal/query")
        now = datetime.now(UTC)
        with Session(engine) as db:
            org = Organization(github_login="batch-org", installation_id=777, installation_status="active")
            db.add(org)
            db.flush()
            repo = Repo(org_id=org.id, full_name="batch-org/demo", name="demo")
            db.add(repo)
            db.flush()
            run = BotReviewRun(
                source="bisect",
                external_id="batch-run-1",
                repo_id=repo.id,
                pr_number=101,
                pr_author_login="alice",
                status="completed",
                backend="agy",
                model="gemini-4-neon-medium",
                thinking_level="medium",
                cost_usd=1.25,
                trace_json={
                    "billing_mode": "agy_org",
                    "cli_weekly_usage_pct": 0.42,
                    "cli_5h_usage_pct": 1.15,
                    "cli_usage_method": "measured_isolated",
                    "fallback_from_backend": "agy",
                    "fallback_reason": "rate_limit",
                    "effort_reason": "medium diff",
                    "local_prereview_id": 55,
                    "local_prereview_by": "alice",
                },
                started_at=now,
                completed_at=now,
            )
            db.add(run)
            db.commit()
            run_id = run.id
            repo_id = repo.id

        # Verify ORM before_insert synced all 9 promoted scalar columns, and execute_read_batch
        # executes 4 heterogeneous queries in exactly ONE POST /batch HTTP round-trip!
        transport.requests.clear()
        with Session(engine) as db:
            res_runs, res_count, res_in, res_empty = execute_read_batch(
                db,
                [
                    select(BotReviewRun).where(BotReviewRun.id == run_id),
                    select(func.count(BotReviewRun.id)).where(BotReviewRun.repo_id == repo_id),
                    select(
                        BotReviewRun.id,
                        BotReviewRun.billing_mode,
                        BotReviewRun.cli_weekly_usage_pct,
                        BotReviewRun.local_prereview_id,
                    ).where(BotReviewRun.repo_id.in_([repo_id, repo_id + 999])),
                    select(PullRequest.id).where(PullRequest.repo_id == repo_id),
                ],
            )
            loaded_run = res_runs.scalars().one()
            assert loaded_run.billing_mode == "agy_org"
            assert loaded_run.cli_weekly_usage_pct == pytest.approx(0.42)
            assert loaded_run.cli_5h_usage_pct == pytest.approx(1.15)
            assert loaded_run.cli_usage_method == "measured_isolated"
            assert loaded_run.fallback_from_backend == "agy"
            assert loaded_run.fallback_reason == "rate_limit"
            assert loaded_run.effort_reason == "medium diff"
            assert loaded_run.local_prereview_id == 55
            assert loaded_run.local_prereview_by == "alice"
            assert isinstance(loaded_run.started_at, datetime)
            assert isinstance(loaded_run.trace_json, dict)
            assert res_count.scalar_one() == 1
            assert res_in.all() == [(run_id, "agy_org", pytest.approx(0.42), 55)]
            assert res_empty.all() == []

        assert len(transport.requests) == 1
        assert transport.requests[0]["path"].endswith("/batch")
        assert len(transport.requests[0]["body"]["statements"]) == 4

        # Verify ORM before_update keeps promoted scalar columns synced when trace_json changes.
        with Session(engine) as db:
            r_obj = db.get(BotReviewRun, run_id)
            assert r_obj is not None
            r_obj.trace_json = {"billing_mode": "api_payg", "effort_reason": "updated"}
            db.commit()
        with Session(engine) as db:
            refreshed = db.get(BotReviewRun, run_id)
            assert refreshed is not None
            assert refreshed.billing_mode == "api_payg"
            assert refreshed.effort_reason == "updated"
            assert refreshed.cli_weekly_usage_pct is None
            assert refreshed.local_prereview_id is None

        # Verify transparent fallback on local SQLite.
        local_eng = create_engine("sqlite+pysqlite:///:memory:")
        Base.metadata.create_all(local_eng)
        with Session(local_eng) as local_db:
            r1, r2 = execute_read_batch(
                local_db,
                [select(func.count(Repo.id)), select(Organization.id)],
            )
            assert r1.scalar_one() == 0
            assert r2.all() == []
        local_eng.dispose()
    finally:
        transport.shutdown()


def test_d1_auth_and_settings_caches_invalidate_on_orm_writes() -> None:
    from roe_bisect.backend_settings import (
        clear_backend_settings_cache,
        resolve_models,
        save_model_overrides,
    )
    from roe_bisect.github_app import clear_github_app_auth_cache, resolve_github_app_slug
    from roe_bisect.models import PlatformGitHubApp
    from roe_bisect.server.auth import clear_org_role_cache

    transport = MockD1BridgeTransport(required_secret="cache-sec")
    clear_github_app_auth_cache()
    clear_backend_settings_cache()
    clear_org_role_cache()
    try:
        engine = _make_d1_engine(transport, "d1+http://:cache-sec@d1.bisect.internal/query")
        settings = Settings(_env_file=None, deployment_mode="saas", backend="gemini-api")
        with Session(engine) as db:
            org = Organization(github_login="cache-org", installation_id=888, installation_status="active")
            db.add(org)
            db.add(
                PlatformGitHubApp(
                    id=1,
                    app_id=12345,
                    app_slug="bisect-cached-app",
                    client_id="Iv1.test",
                    client_secret_ciphertext="enc",
                    pem_ciphertext="enc",
                    webhook_secret_ciphertext="enc",
                )
            )
            db.commit()
            org_id = org.id

        # 1. PlatformGitHubApp slug resolves in 1 query on miss, 0 queries on hit, invalidates on update.
        transport.requests.clear()
        with Session(engine) as db:
            assert resolve_github_app_slug(settings, db=db) == "bisect-cached-app"
        assert len(transport.requests) == 1
        with Session(engine) as db:
            assert resolve_github_app_slug(settings, db=db) == "bisect-cached-app"
        assert len(transport.requests) == 1  # cache hit!
        with Session(engine) as db:
            row = db.get(PlatformGitHubApp, 1)
            assert row is not None
            row.app_slug = "bisect-renamed-app"
            db.commit()
        with Session(engine) as db:
            assert resolve_github_app_slug(settings, db=db) == "bisect-renamed-app"

        # 2. Backend settings cache loads in 1 batched D1 RTT, hits in 0 RTTs, and invalidates on write.
        transport.requests.clear()
        with Session(engine) as db:
            rev_model, _ = resolve_models(db, settings, org_id=org_id)
            assert rev_model == settings.review_model
        assert len(transport.requests) == 1
        assert transport.requests[0]["path"].endswith("/batch")
        with Session(engine) as db:
            assert resolve_models(db, settings, org_id=org_id)[0] == settings.review_model
        assert len(transport.requests) == 1  # 0 extra D1 RTTs!

        with Session(engine) as db:
            save_model_overrides(
                db, review_model="gemini-2.5-pro", actor="alice", org_id=org_id
            )
            db.commit()
        after_write_count = len(transport.requests)
        with Session(engine) as db:
            assert resolve_models(db, settings, org_id=org_id)[0] == "gemini-2.5-pro"
        assert len(transport.requests) == after_write_count + 1  # invalidated and reloaded in 1 batch
    finally:
        clear_github_app_auth_cache()
        clear_backend_settings_cache()
        clear_org_role_cache()
        transport.shutdown()


def test_round2_d1_batching_server_timing_repo_cache_and_sql_agg_parity() -> None:
    """Verify Round 2 RTT caps, Server-Timing telemetry, inbox D1 cache, repo cache, and TZ parity."""
    from datetime import UTC, datetime, timedelta
    from urllib.parse import quote

    from fastapi.testclient import TestClient

    from roe_bisect.backend_settings import clear_backend_settings_cache, resolve_usage_context
    from roe_bisect.db import get_db
    from roe_bisect.models import BotFinding, GitHubUser, KbSnapshot, PullRequest
    from roe_bisect.pulls_inbox import clear_inbox_facets_cache
    from roe_bisect.server.analytics import (
        AnalyticsFilters,
        clear_analytics_repo_cache,
        get_analytics_overview,
        get_cached_org_repo_map,
    )
    from roe_bisect.server.app import _clear_watermark_cache, create_app

    transport = MockD1BridgeTransport(required_secret="r2-sec")
    clear_backend_settings_cache()
    clear_inbox_facets_cache()
    clear_analytics_repo_cache()
    _clear_watermark_cache()

    now = datetime.now(UTC)
    try:
        engine = _make_d1_engine(transport, "d1+http://:r2-sec@d1.bisect.internal/query")
        SL = sessionmaker(bind=engine)
        with SL() as db:
            org = Organization(
                github_login="r2-org",
                github_account_id=42,
                installation_id=420,
                installation_status="active",
            )
            db.add(org)
            db.flush()
            org_id = org.id

            # >25 repos exercises `_should_use_repo_subquery` paths across overview/users/usage.
            repos: list[Repo] = []
            for i in range(30):
                r = Repo(
                    org_id=org_id,
                    name=f"svc-{i}",
                    full_name=f"r2-org/svc-{i}",
                    default_branch="main",
                    reviews_enabled=True,
                    kb_enabled=True,
                )
                db.add(r)
                repos.append(r)
            for u_i in range(4):
                db.add(
                    GitHubUser(
                        github_id=5000 + u_i,
                        login=f"eng{u_i}",
                        is_org_member=True,
                        org_role="admin" if u_i == 0 else "member",
                    )
                )
            db.flush()

            # Seed open PRs + merged PRs across current 30d and prior 30d windows.
            prs: list[PullRequest] = []
            for p_i in range(40):
                repo = repos[p_i % 30]
                is_open = p_i < 8
                days_ago = (p_i % 15) + 1 if p_i < 28 else 35 + (p_i % 15)
                dt = now - timedelta(days=days_ago, hours=p_i % 6)
                pr = PullRequest(
                    repo_id=repo.id,
                    number=p_i + 1,
                    title=f"Feature {p_i}",
                    author_login=f"eng{p_i % 4}",
                    state="OPEN" if is_open else "MERGED",
                    base_ref="main",
                    head_ref=f"feat-{p_i}",
                    head_sha=f"deadbeef{p_i:04x}",
                    url=f"https://github.com/{repo.full_name}/pull/{p_i + 1}",
                    created_at_github=dt - timedelta(hours=2),
                    updated_at_github=dt,
                    merged_at=None if is_open else dt,
                    merge_time_seconds=None if is_open else 7200,
                )
                db.add(pr)
                prs.append(pr)
            db.flush()

            runs: list[BotReviewRun] = []
            for idx, pr in enumerate(prs):
                src = "greptile" if idx % 4 == 0 else "bisect"
                backend = "agy" if (src == "bisect" and idx % 3 == 0) else "gemini-api"
                bmode = "agy_plan" if backend == "agy" else "api_payg"
                run = BotReviewRun(
                    source=src,
                    backend=backend,
                    repo_id=pr.repo_id,
                    pull_request_id=pr.id,
                    pr_number=pr.number,
                    pr_author_login=pr.author_login,
                    triggered_by=f"eng{(idx + 1) % 4}" if idx % 3 == 0 else None,
                    round_number=1 if idx % 2 == 0 else 2,
                    head_sha=pr.head_sha,
                    status="completed",
                    confidence_score=5 if idx % 2 == 0 else 4,
                    model="gemini-4-neon",
                    thinking_level="medium",
                    turns_used=3,
                    prompt_tokens=60_000,
                    cached_tokens=30_000,
                    output_tokens=1_000,
                    thinking_tokens=400,
                    cost_usd=0.25,
                    latency_ms=12_000,
                    started_at=pr.updated_at_github,
                    completed_at=pr.updated_at_github,
                    billing_mode=bmode,
                    cli_weekly_usage_pct=0.2 if backend == "agy" else None,
                    cli_5h_usage_pct=0.8 if backend == "agy" else None,
                    cli_usage_method="calibrated" if backend == "agy" else None,
                )
                db.add(run)
                runs.append(run)
            db.flush()

            for idx, run in enumerate(runs):
                db.add(
                    BotFinding(
                        source=run.source,
                        run_id=run.id,
                        repo_id=run.repo_id,
                        pr_number=run.pr_number,
                        pr_author_login=run.pr_author_login,
                        fingerprint=f"r2-fp-{idx}",
                        severity="P1" if idx % 2 == 0 else "P2",
                        is_security=(idx % 5 == 0),
                        status="addressed" if idx % 2 == 0 else "open",
                        upvotes=3 if idx < 5 else 0,
                        title=f"Bug #{idx}",
                        body="Details",
                        url=f"https://github.com/r2-org/svc/pull/{run.pr_number}#f{idx}",
                        created_at_github=run.started_at,
                    )
                )

            db.add(
                KbSnapshot(
                    repo_id=repos[0].id,
                    version_id="v1",
                    commit_sha="abc1234",
                    is_current=True,
                    prompt_tokens=10_000,
                    cached_tokens=2_000,
                    output_tokens=500,
                    thinking_tokens=0,
                    cost_usd=0.05,
                    created_at=now - timedelta(days=2),
                )
            )
            db.commit()

        settings = Settings(
            _env_file=None,
            database_url="d1+http://:r2-sec@d1.bisect.internal/query",
            deployment_mode="saas",
            auth_enabled=False,
        )

        # 1. Org repo cache hits in 0 extra RTTs on D1 and invalidates immediately on ORM insert.
        transport.requests.clear()
        with SL() as db:
            m1 = get_cached_org_repo_map(db, org_id=org_id, strict_multi_org=True)
            assert len(m1) == 30
        assert len(transport.requests) == 1
        with SL() as db:
            m2 = get_cached_org_repo_map(db, org_id=org_id, strict_multi_org=True)
            assert len(m2) == 30
        assert len(transport.requests) == 1  # 0 RTTs on cache hit!
        with SL() as db:
            db.add(
                Repo(
                    org_id=org_id,
                    name="svc-extra",
                    full_name="r2-org/svc-extra",
                    default_branch="main",
                )
            )
            db.commit()
        with SL() as db:
            m3 = get_cached_org_repo_map(db, org_id=org_id, strict_multi_org=True)
            assert len(m3) == 31

        # 2. Pre-warm org config & cli calibration caches (matching warm production container).
        with SL() as db:
            resolve_usage_context(db, settings, org_id=org_id)

        app = create_app(settings)

        def _override_db():
            with SL() as s:
                yield s

        app.dependency_overrides[get_db] = _override_db
        client = TestClient(app)

        # 3. Cold /api/pulls/inbox?include_recent_runs=true collapses into <=4 RTTs (1 org lookup
        #    because auth_enabled=False + 1 watermark + 2 batches) and warm repeat hits cache (1 RTT).
        start_n = len(transport.requests)
        res_inbox = client.get(
            "/api/pulls/inbox?state=open&page=1&page_size=20&include_recent_runs=true",
            headers={"X-Bisect-Org": str(org_id)},
        )
        assert res_inbox.status_code == 200
        inbox_cold_rtts = len(transport.requests) - start_n
        assert inbox_cold_rtts <= 4
        assert "total;dur=" in res_inbox.headers.get("Server-Timing", "")
        assert "rtts;desc=" in res_inbox.headers.get("Server-Timing", "")
        body_inbox = res_inbox.json()
        assert body_inbox["total"] == 8
        assert len(body_inbox["items"]) == 8
        assert len(body_inbox["recent_runs"]) == 12
        assert body_inbox["runs_total"] == 40

        start_n = len(transport.requests)
        res_inbox_warm = client.get(
            "/api/pulls/inbox?state=open&page=1&page_size=20&include_recent_runs=true",
            headers={"X-Bisect-Org": str(org_id)},
        )
        assert res_inbox_warm.status_code == 200
        # Only the uncached auth_enabled=False Organization lookup runs (0 inbox queries!).
        assert len(transport.requests) - start_n == 1

        # 4. Analytics overview, users, and usage stay within strict RTT caps & emit Server-Timing.
        s_iso = quote((now - timedelta(days=30)).isoformat())
        e_iso = quote(now.isoformat())

        start_n = len(transport.requests)
        res_ov = client.get(
            f"/api/analytics/overview?start_time={s_iso}&end_time={e_iso}&time_zone=America/New_York",
            headers={"X-Bisect-Org": str(org_id)},
        )
        assert res_ov.status_code == 200
        # 1 org lookup + 1 watermark + 1 main batch + 1 top-PR meta batch <= 4 RTTs
        assert len(transport.requests) - start_n <= 4
        ov_data = res_ov.json()
        assert ov_data["summary"]["merged_prs_all"] > 0
        assert ov_data["summary"]["merged_prs_all_delta_pct"] is not None
        assert ov_data["summary"]["bugs_caught"] > 0
        assert ov_data["summary"]["bugs_caught_delta_pct"] is not None
        assert len(ov_data["leaderboards"]["most_upvoted_comments"]) > 0

        # Verify SQL-aggregated whole-hour TZ path matches half-hour TZ (`Asia/Kolkata`) fallback totals.
        with SL() as db:
            ov_utc = get_analytics_overview(
                db,
                AnalyticsFilters(
                    start_time=now - timedelta(days=30),
                    end_time=now,
                    time_zone="UTC",
                    org_id=org_id,
                    strict_multi_org=True,
                ),
            )
            ov_ist = get_analytics_overview(
                db,
                AnalyticsFilters(
                    start_time=now - timedelta(days=30),
                    end_time=now,
                    time_zone="Asia/Kolkata",
                    org_id=org_id,
                    strict_multi_org=True,
                ),
            )
            assert ov_utc["summary"] == ov_ist["summary"]
            assert ov_utc["feedback"] == ov_ist["feedback"]
            assert (
                ov_utc["leaderboards"]["most_upvoted_comments"]
                == ov_ist["leaderboards"]["most_upvoted_comments"]
            )

        start_n = len(transport.requests)
        res_users = client.get(
            f"/api/analytics/users?start_time={s_iso}&end_time={e_iso}&time_zone=America/New_York",
            headers={"X-Bisect-Org": str(org_id)},
        )
        assert res_users.status_code == 200
        # 1 org lookup + 1 single users batch (watermark cached!) = 2 RTTs total!
        assert len(transport.requests) - start_n <= 2
        users_data = res_users.json()
        assert users_data["total"] == 4
        assert any(u["bot_runs_on_authored_prs"] > 0 for u in users_data["items"])
        assert any((u["cost_usd"] or 0) > 0 for u in users_data["items"])

        start_n = len(transport.requests)
        res_usage = client.get(
            f"/api/analytics/usage?start_time={s_iso}&end_time={e_iso}&time_zone=America/New_York",
            headers={"X-Bisect-Org": str(org_id)},
        )
        assert res_usage.status_code == 200
        # 1 org lookup + 1 merged Batch 1 (with budget + kb schedule + earliest KB) + 1 merged Batch 2 <= 3 RTTs!
        assert len(transport.requests) - start_n <= 3
        usage_data = res_usage.json()
        assert usage_data["totals"]["bisect_runs"] > 0
        assert usage_data["totals"]["findings_count"] > 0
        assert usage_data["budget"]["mtd_kb_usd"] >= 0.0
        assert len(usage_data["kb"]["schedule"]["indexed_repos"]) == 1
    finally:
        clear_backend_settings_cache()
        clear_inbox_facets_cache()
        clear_analytics_repo_cache()
        _clear_watermark_cache()
        transport.shutdown()


def test_auth_proactive_background_refresh_respects_ttl_and_invalidation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 40-60s background SWR refresh keeps <=60s revocation ceiling & respects invalidation."""
    import threading
    import time as time_mod

    from roe_bisect.server import auth as auth_mod

    auth_mod.clear_org_role_cache()
    try:
        settings = Settings(
            _env_file=None,
            deployment_mode="self_hosted",
            github_org="acme",
            github_token="ghp_test_token",
        )
        base_user = {"login": "alice", "org": "acme", "role": "member"}

        # 1. Entry with 10s left (age 50s inside 60s TTL) returns cached role immediately AND
        #    triggers a single-flight background refresh that updates the cached role to 'admin'.
        bg_done = threading.Event()
        live_calls: list[str] = []

        def _live_admin(*_a: Any, **_kw: Any) -> tuple[bool, str | None]:
            live_calls.append("admin")
            bg_done.set()
            return (True, "admin")

        monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _live_admin)
        key = ("acme", "alice", "")
        with auth_mod._org_role_cache_lock:
            auth_mod._org_role_cache[key] = (time_mod.monotonic() + 10.0, True, "member", False)

        eff = auth_mod.resolve_effective_org_user(settings, base_user, use_cache=True)
        assert eff is not None
        assert eff["role"] == "member"  # immediate non-blocking return of still-valid cached entry
        assert bg_done.wait(timeout=2.0)
        # Wait briefly for thread to store refreshed entry.
        deadline = time_mod.monotonic() + 1.0
        while time_mod.monotonic() < deadline:
            with auth_mod._org_role_cache_lock:
                cur = auth_mod._org_role_cache.get(key)
            if cur is not None and cur[2] == "admin":
                break
            time_mod.sleep(0.01)
        eff2 = auth_mod.resolve_effective_org_user(settings, base_user, use_cache=True)
        assert eff2 is not None and eff2["role"] == "admin"

        # 2. Expired entry (>60s) NEVER serves stale and blocks synchronously for live revocation.
        monkeypatch.setattr(
            auth_mod,
            "check_org_membership_role_for_org",
            lambda *_a, **_kw: (False, None),
        )
        with auth_mod._org_role_cache_lock:
            auth_mod._org_role_cache[key] = (time_mod.monotonic() - 1.0, True, "admin", False)
        revoked = auth_mod.resolve_effective_org_user(settings, base_user, use_cache=True)
        assert revoked is None

        # 3. In-flight background refresh is discarded if invalidate_org_role_cache() runs mid-flight.
        started = threading.Event()
        release = threading.Event()

        def _slow_live(*_a: Any, **_kw: Any) -> tuple[bool, str | None]:
            started.set()
            release.wait(timeout=2.0)
            return (True, "admin")

        monkeypatch.setattr(auth_mod, "check_org_membership_role_for_org", _slow_live)
        with auth_mod._org_role_cache_lock:
            auth_mod._org_role_cache[key] = (time_mod.monotonic() + 5.0, True, "member", False)
        eff3 = auth_mod.resolve_effective_org_user(settings, base_user, use_cache=True)
        assert eff3 is not None and eff3["role"] == "member"
        assert started.wait(timeout=2.0)
        auth_mod.invalidate_org_role_cache("acme", "alice")
        release.set()
        deadline = time_mod.monotonic() + 1.0
        while time_mod.monotonic() < deadline:
            with auth_mod._org_role_cache_lock:
                if key not in auth_mod._org_role_refreshing:
                    break
            time_mod.sleep(0.01)
        with auth_mod._org_role_cache_lock:
            assert key not in auth_mod._org_role_cache  # stale refresh result discarded!
    finally:
        auth_mod.clear_org_role_cache()
