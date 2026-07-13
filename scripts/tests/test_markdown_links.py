#!/usr/bin/env python3
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.dev.check_markdown_links import check_repository


class MarkdownLinkCheckTests(unittest.TestCase):
    def make_repo(self) -> Path:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        repo = Path(temporary.name)
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        return repo

    def test_skips_tracked_markdown_deleted_from_worktree(self) -> None:
        repo = self.make_repo()
        document = repo / "deleted.md"
        document.write_text("[missing](does-not-exist.md)\n", encoding="utf-8")
        subprocess.run(["git", "add", "deleted.md"], cwd=repo, check=True)
        document.unlink()

        self.assertEqual(check_repository(repo), [])

    def test_reports_missing_target_in_existing_markdown(self) -> None:
        repo = self.make_repo()
        document = repo / "README.md"
        document.write_text("[missing](does-not-exist.md)\n", encoding="utf-8")
        subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)

        self.assertEqual(
            check_repository(repo),
            ["README.md: missing link target: does-not-exist.md"],
        )


if __name__ == "__main__":
    unittest.main()
