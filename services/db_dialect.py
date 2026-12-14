"""SQL dialect abstraction for SQLite and PostgreSQL backends.

All dialect differences (parameter placeholders, upsert syntax, timestamps,
identifier quoting, pagination, RETURNING, and row locking) live here.
"""

from __future__ import annotations

import json
import re
from typing import Any, Protocol, runtime_checkable

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


@runtime_checkable
class Dialect(Protocol):
    """Pure SQL dialect helpers."""

    name: str
    supports_returning: bool
    supports_skip_locked: bool

    def placeholder(self, index: int = 0) -> str: ...
    def placeholders(self, count: int) -> str: ...
    def translate_placeholders(self, sql: str) -> str: ...
    def quote_ident(self, ident: str) -> str: ...
    def now_sql(self) -> str: ...
    def bool_param(self, value: bool) -> Any: ...
    def json_param(self, value: Any) -> str: ...
    def upsert_ignore_sql(self, table: str, columns: tuple[str, ...], conflict_cols: tuple[str, ...]) -> str: ...
    def upsert_update_sql(
        self,
        table: str,
        columns: tuple[str, ...],
        conflict_cols: tuple[str, ...],
        update_cols: tuple[str, ...],
    ) -> str: ...
    def pagination_sql(self, limit: int, offset: int = 0) -> str: ...
    def for_update_skip_locked(self) -> str: ...


def _validate_ident(ident: str) -> str:
    if not isinstance(ident, str) or not _IDENT_RE.match(ident):
        raise ValueError(f"Invalid SQL identifier: {ident!r}")
    return ident


class SqliteDialect:
    """SQLite dialect implementation."""

    name = "sqlite"
    supports_returning = True
    supports_skip_locked = False

    def placeholder(self, index: int = 0) -> str:
        return "?"

    def placeholders(self, count: int) -> str:
        if count < 0:
            raise ValueError("count must be non-negative")
        return ", ".join("?" for _ in range(count))

    def translate_placeholders(self, sql: str) -> str:
        return sql

    def quote_ident(self, ident: str) -> str:
        return f'"{_validate_ident(ident)}"'

    def now_sql(self) -> str:
        return "strftime('%Y-%m-%dT%H:%M:%SZ', 'now')"

    def bool_param(self, value: bool) -> int:
        return 1 if value else 0

    def json_param(self, value: Any) -> str:
        return json.dumps(value, separators=(",", ":"), sort_keys=True)

    def upsert_ignore_sql(self, table: str, columns: tuple[str, ...], conflict_cols: tuple[str, ...]) -> str:
        t = self.quote_ident(table)
        cols = ", ".join(self.quote_ident(c) for c in columns)
        ph = self.placeholders(len(columns))
        return f"INSERT OR IGNORE INTO {t} ({cols}) VALUES ({ph})"

    def upsert_update_sql(
        self,
        table: str,
        columns: tuple[str, ...],
        conflict_cols: tuple[str, ...],
        update_cols: tuple[str, ...],
    ) -> str:
        t = self.quote_ident(table)
        cols = ", ".join(self.quote_ident(c) for c in columns)
        ph = self.placeholders(len(columns))
        conflict = ", ".join(self.quote_ident(c) for c in conflict_cols)
        updates = ", ".join(f"{self.quote_ident(c)} = excluded.{self.quote_ident(c)}" for c in update_cols)
        return f"INSERT INTO {t} ({cols}) VALUES ({ph}) ON CONFLICT ({conflict}) DO UPDATE SET {updates}"

    def pagination_sql(self, limit: int, offset: int = 0) -> str:
        return f"LIMIT {max(0, int(limit))} OFFSET {max(0, int(offset))}"

    def for_update_skip_locked(self) -> str:
        return ""


class PostgresDialect:
    """PostgreSQL dialect implementation."""

    name = "postgres"
    supports_returning = True
    supports_skip_locked = True

    def placeholder(self, index: int = 0) -> str:
        return "%s"

    def placeholders(self, count: int) -> str:
        if count < 0:
            raise ValueError("count must be non-negative")
        return ", ".join("%s" for _ in range(count))

    def translate_placeholders(self, sql: str) -> str:
        out: list[str] = []
        in_single = False
        i = 0
        while i < len(sql):
            ch = sql[i]
            if ch == "'":
                out.append(ch)
                if in_single and i + 1 < len(sql) and sql[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                in_single = not in_single
            elif ch == "?" and not in_single:
                out.append("%s")
            else:
                out.append(ch)
            i += 1
        return "".join(out)

    def quote_ident(self, ident: str) -> str:
        return f'"{_validate_ident(ident)}"'

    def now_sql(self) -> str:
        return "to_char(timezone('UTC', now()), 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')"

    def bool_param(self, value: bool) -> bool:
        return bool(value)

    def json_param(self, value: Any) -> str:
        return json.dumps(value, separators=(",", ":"), sort_keys=True)

    def upsert_ignore_sql(self, table: str, columns: tuple[str, ...], conflict_cols: tuple[str, ...]) -> str:
        t = self.quote_ident(table)
        cols = ", ".join(self.quote_ident(c) for c in columns)
        ph = self.placeholders(len(columns))
        conflict = ", ".join(self.quote_ident(c) for c in conflict_cols)
        return f"INSERT INTO {t} ({cols}) VALUES ({ph}) ON CONFLICT ({conflict}) DO NOTHING"

    def upsert_update_sql(
        self,
        table: str,
        columns: tuple[str, ...],
        conflict_cols: tuple[str, ...],
        update_cols: tuple[str, ...],
    ) -> str:
        t = self.quote_ident(table)
        cols = ", ".join(self.quote_ident(c) for c in columns)
        ph = self.placeholders(len(columns))
        conflict = ", ".join(self.quote_ident(c) for c in conflict_cols)
        updates = ", ".join(f"{self.quote_ident(c)} = EXCLUDED.{self.quote_ident(c)}" for c in update_cols)
        return f"INSERT INTO {t} ({cols}) VALUES ({ph}) ON CONFLICT ({conflict}) DO UPDATE SET {updates}"

    def pagination_sql(self, limit: int, offset: int = 0) -> str:
        return f"LIMIT {max(0, int(limit))} OFFSET {max(0, int(offset))}"

    def for_update_skip_locked(self) -> str:
        return "FOR UPDATE SKIP LOCKED"


SQLITE_DIALECT = SqliteDialect()
POSTGRES_DIALECT = PostgresDialect()


def get_dialect(name: str) -> Dialect:
    normalized = name.strip().lower()
    if normalized == "sqlite":
        return SQLITE_DIALECT
    if normalized in {"postgres", "postgresql"}:
        return POSTGRES_DIALECT
    raise ValueError(f"Unsupported database dialect: {name!r}")
