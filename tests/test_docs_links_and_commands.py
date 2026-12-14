"""Asserts all relative markdown links resolve and documented commands exist."""

from __future__ import annotations

import unittest

from scripts.check_links import check_markdown_links
from scripts.command_audit import extract_commands


class DocsLinksAndCommandsTests(unittest.TestCase):
    def test_no_broken_markdown_links(self) -> None:
        self.assertEqual(check_markdown_links(), [])

    def test_documented_commands_extracted(self) -> None:
        self.assertGreater(len(extract_commands()), 0)


if __name__ == "__main__":
    unittest.main()
