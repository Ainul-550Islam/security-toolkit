"""Asserts no unallowlisted secrets or private keys exist in the repository."""

from __future__ import annotations

import unittest

from scripts.scan_secrets import scan_repo


class NoSecretsInTreeTests(unittest.TestCase):
    def test_repo_has_zero_secret_hits(self) -> None:
        self.assertEqual(scan_repo(), [])


if __name__ == "__main__":
    unittest.main()
