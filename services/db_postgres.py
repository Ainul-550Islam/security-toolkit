"""PostgreSQL persistence backend implementing ``DatabaseBackend``.

Requires optional ``psycopg[binary]`` (``pip install .[postgres]``).
Never includes DSNs, credentials, or raw SQL text in raised errors.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlparse

from services.db_dialect import POSTGRES_DIALECT


class PostgresBackendError(RuntimeError):
    """Sanitized PostgreSQL backend error without DSN or SQL leakage."""


class PostgresBackend:
    """Bounded PostgreSQL backend with TLS enforcement and tenant guard hooks."""

    dialect = POSTGRES_DIALECT

    def __init__(
        self,
        dsn: str,
        *,
        statement_timeout_ms: int = 15_000,
        connect_timeout_s: int = 5,
    ) -> None:
        if not dsn or not dsn.startswith(("postgresql://", "postgres://")):
            raise PostgresBackendError("Invalid PostgreSQL DSN scheme")
        env = os.environ.get("SECTOOLKIT_ENV", "development").strip().lower()
        if env == "production" and "sslmode=disable" in dsn.lower():
            raise PostgresBackendError("TLS is required for PostgreSQL in production")
        parsed = urlparse(dsn)
        if not parsed.hostname:
            raise PostgresBackendError("PostgreSQL DSN missing hostname")
        self._dsn = dsn
        self._statement_timeout_ms = max(100, int(statement_timeout_ms))
        self._connect_timeout_s = max(1, int(connect_timeout_s))

    def _connect(self) -> Any:
        try:
            import psycopg  # type: ignore[import-not-found]
            from psycopg.rows import dict_row  # type: ignore[import-not-found]
        except ImportError as exc:
            raise PostgresBackendError("psycopg[binary] is not installed") from exc
        try:
            conn = psycopg.connect(
                self._dsn,
                connect_timeout=self._connect_timeout_s,
                row_factory=dict_row,
            )
            conn.execute(f"SET statement_timeout = {self._statement_timeout_ms}")
            return conn
        except Exception as exc:
            raise PostgresBackendError("PostgreSQL connection failed") from exc

    @contextmanager
    def transaction(self, *, tenant_id: str = "") -> Iterator[Any]:
        conn = self._connect()
        try:
            with conn.transaction():
                if tenant_id:
                    conn.execute("SET LOCAL app.tenant_id = %s", (tenant_id,))
                yield conn
        except PostgresBackendError:
            raise
        except Exception as exc:
            raise PostgresBackendError("PostgreSQL transaction failed") from exc
        finally:
            conn.close()

    def query(self, sql: str, params: tuple[Any, ...] = (), *, limit: int = 1000) -> list[dict[str, Any]]:
        pg_sql = self.dialect.translate_placeholders(sql)
        conn = self._connect()
        try:
            cur = conn.execute(pg_sql, params)
            rows = cur.fetchmany(max(1, int(limit)))
            return [dict(r) for r in rows]
        except Exception as exc:
            raise PostgresBackendError("PostgreSQL query failed") from exc
        finally:
            conn.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        pg_sql = self.dialect.translate_placeholders(sql)
        with self.transaction() as conn:
            cur = conn.execute(pg_sql, params)
            return int(cur.rowcount or 0)

    def health_check(self) -> dict[str, str]:
        try:
            rows = self.query("SELECT 1 AS ok", limit=1)
            return {"backend": "postgres", "status": "ok" if rows else "degraded"}
        except Exception:
            return {"backend": "postgres", "status": "unavailable"}
