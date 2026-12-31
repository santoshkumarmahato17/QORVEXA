from __future__ import annotations

import unittest
from pathlib import Path

from codeguard.context.snapshot import validate_snapshot
from codeguard.hallucination.references import missing_file_references

FIXTURE = Path(__file__).parent / "fixtures" / "project"


class ReferenceAndSnapshotTests(unittest.TestCase):
    def test_missing_markdown_reference_is_reported_but_existing_one_is_not(self) -> None:
        findings = missing_file_references(FIXTURE, ["README.md", "src/app.py"])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 2)
        self.assertEqual(findings[0].classification.value, "DISPROVEN")

    def test_snapshot_detects_stale_hash_and_path_escape(self) -> None:
        result = validate_snapshot(FIXTURE)
        self.assertEqual(result["status"], "valid")
        self.assertEqual(result["stale"], ["../outside.py", "src/app.py"])


if __name__ == "__main__":
    unittest.main()
