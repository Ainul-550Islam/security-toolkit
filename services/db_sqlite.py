"""Thin SQLite backend implementing ``DatabaseBackend``."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from services.db_dialect import SQLITE_DIALECT


class SqliteBackend:
    """SQLite persistence backend with WAL mode and foreign-key enforcement."""

    dialect = SQLITE_DIALECT

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN")
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def query(self, sql: str, params: tuple[Any, ...] = (), *, limit: int = 1000) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(sql, params)
                rows = cur.fetchmany(max(1, int(limit)))
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.transaction() as conn:
            cur = conn.execute(sql, params)
            return int(cur.rowcount)

    def health_check(self) -> dict[str, str]:
        try:
            rows = self.query("SELECT 1 AS ok", limit=1)
            return {"backend": "sqlite", "status": "ok" if rows else "degraded"}
        except Exception:
            return {"backend": "sqlite", "status": "unavailable"}
