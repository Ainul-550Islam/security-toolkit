"""Unit tests for SQLite and PostgreSQL SQL dialects."""

from __future__ import annotations

import unittest

from services.db_dialect import POSTGRES_DIALECT, SQLITE_DIALECT, get_dialect


class DbDialectTests(unittest.TestCase):
    def test_placeholder_translation_skips_string_literals(self) -> None:
        sql = "SELECT * FROM findings WHERE title = 'what?' AND org_id = ? AND status = ?"
        self.assertEqual(SQLITE_DIALECT.translate_placeholders(sql), sql)
        self.assertEqual(
            POSTGRES_DIALECT.translate_placeholders(sql),
            "SELECT * FROM findings WHERE title = 'what?' AND org_id = %s AND status = %s",
        )

    def test_upsert_and_quoting_and_locking(self) -> None:
        self.assertIn(
            "INSERT OR IGNORE INTO",
            SQLITE_DIALECT.upsert_ignore_sql("assets", ("id", "name"), ("id",)),
        )
        self.assertIn(
            'ON CONFLICT ("id") DO NOTHING',
            POSTGRES_DIALECT.upsert_ignore_sql("assets", ("id", "name"), ("id",)),
        )
        self.assertEqual(SQLITE_DIALECT.for_update_skip_locked(), "")
        self.assertEqual(POSTGRES_DIALECT.for_update_skip_locked(), "FOR UPDATE SKIP LOCKED")
        self.assertEqual(get_dialect("postgresql").name, "postgres")
        with self.assertRaises(ValueError):
            SQLITE_DIALECT.quote_ident("bad; DROP TABLE users")


if __name__ == "__main__":
    unittest.main()
