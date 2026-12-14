"""Opt-in PostgreSQL integration tests (skipped unless SECTOOLKIT_TEST_POSTGRES_URL is set)."""

from __future__ import annotations

import os
import unittest


class PostgresIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dsn = os.environ.get("SECTOOLKIT_TEST_POSTGRES_URL", "").strip()
        if not self.dsn:
            self.skipTest("SECTOOLKIT_TEST_POSTGRES_URL is not set (Postgres server unavailable)")

    def test_postgres_health_and_basic_query(self) -> None:
        from services.db_postgres import PostgresBackend

        backend = PostgresBackend(self.dsn)
        health = backend.health_check()
        self.assertEqual(health["backend"], "postgres")
        self.assertEqual(health["status"], "ok")


if __name__ == "__main__":
    unittest.main()
