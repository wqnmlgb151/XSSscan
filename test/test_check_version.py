"""Regression checks for the version consistency gate."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import check_version  # noqa: E402


class VersionGateTests(unittest.TestCase):
    def make_repo(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "cmd").mkdir()
        (root / "docs" / "releases").mkdir(parents=True)
        (root / "cmd" / "main.go").write_text('var Version = "1.2.3"\n', encoding="utf-8")
        (root / "Makefile").write_text("VERSION ?= 1.2.3\n", encoding="utf-8")
        (root / "CHANGELOG.md").write_text("## 1.2.3-r1 — 2026-01-01\n", encoding="utf-8")
        (root / "README.md").write_text("download v1.2.3-r1\n", encoding="utf-8")
        (root / "docs" / "releases" / "v1.2.3.md").write_text("notes\n", encoding="utf-8")
        return root

    def test_consistent_tree(self):
        version, errors = check_version.verify(self.make_repo())
        self.assertEqual(version, "1.2.3")
        self.assertEqual(errors, [])

    def test_makefile_mismatch(self):
        root = self.make_repo()
        (root / "Makefile").write_text("VERSION ?= 1.2.4\n", encoding="utf-8")
        _, errors = check_version.verify(root)
        self.assertTrue(any("Makefile" in e for e in errors))

    def test_changelog_mismatch(self):
        root = self.make_repo()
        (root / "CHANGELOG.md").write_text("## 1.1.0 — 2025-01-01\n", encoding="utf-8")
        _, errors = check_version.verify(root)
        self.assertTrue(any("CHANGELOG.md" in e for e in errors))

    def test_missing_release_doc(self):
        root = self.make_repo()
        (root / "docs" / "releases" / "v1.2.3.md").unlink()
        _, errors = check_version.verify(root)
        self.assertTrue(any("docs/releases" in e for e in errors))

    def test_tag_suffix(self):
        root = self.make_repo()
        _, errors = check_version.verify(root, tag="v1.2.3-r1")
        self.assertEqual(errors, [])

    def test_wrong_tag(self):
        root = self.make_repo()
        _, errors = check_version.verify(root, tag="v1.2.4")
        self.assertTrue(any("tag" in e for e in errors))

    def test_invalid_source_version(self):
        root = self.make_repo()
        (root / "cmd" / "main.go").write_text('var Version = "1.2"\n', encoding="utf-8")
        _, errors = check_version.verify(root)
        self.assertTrue(any("invalid version" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
