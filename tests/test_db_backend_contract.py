"""Contract tests run against every available DatabaseBackend."""

from __future__ import annotations

import os
import tempfile
import unittest

from services.db_sqlite import SqliteBackend


class DatabaseBackendContractTests(unittest.TestCase):
    def _run_contract(self, backend: object) -> None:
        assert hasattr(backend, "query")
        assert hasattr(backend, "execute")
        assert hasattr(backend, "transaction")
        assert hasattr(backend, "health_check")

        health = backend.health_check()  # type: ignore[attr-defined]
        self.assertIn(health["status"], {"ok", "degraded", "unavailable"})
        self.assertNotIn("://", str(health))

    def test_sqlite_backend_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backend = SqliteBackend(os.path.join(tmp, "contract.db"))
            self._run_contract(backend)
            backend.execute("CREATE TABLE items (id TEXT PRIMARY KEY, val TEXT)")
            backend.execute("INSERT INTO items (id, val) VALUES (?, ?)", ("k1", "v1"))
            rows = backend.query("SELECT id, val FROM items WHERE id = ?", ("k1",))
            self.assertEqual(rows, [{"id": "k1", "val": "v1"}])

            with self.assertRaises(RuntimeError):
                with backend.transaction() as conn:
                    conn.execute("INSERT INTO items (id, val) VALUES (?, ?)", ("k2", "v2"))
                    raise RuntimeError("force rollback")
            self.assertEqual(backend.query("SELECT id FROM items WHERE id = ?", ("k2",)), [])

    def test_postgres_backend_contract_if_configured(self) -> None:
        dsn = os.environ.get("SECTOOLKIT_TEST_POSTGRES_URL", "").strip()
        if not dsn:
            self.skipTest("SECTOOLKIT_TEST_POSTGRES_URL is not set")
        from services.db_postgres import PostgresBackend

        backend = PostgresBackend(dsn)
        self._run_contract(backend)


if __name__ == "__main__":
    unittest.main()
