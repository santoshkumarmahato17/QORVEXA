from __future__ import annotations

import unittest
from pathlib import Path

from codeguard.audit.runner import run_audit

FIXTURE = Path(__file__).parent / "fixtures" / "accuracy-project"


class DetectionAccuracyTests(unittest.TestCase):
    def test_controlled_fixture_matches_expected_findings_exactly(self) -> None:
        report = run_audit(FIXTURE)
        actual = {
            (finding.category, finding.path, finding.line, finding.title)
            for finding in report.findings
        }
        expected = {
            ("AI hallucination / file reference", "README.md", 1,
             "Literal file reference does not resolve: docs/not-there.md"),
            ("Correctness / import", "app.py", 3,
             "Import does not resolve to a project Python module: localpkg.absent"),
            ("Correctness / import", "app.py", 6,
             "Import does not resolve to a project Python module: localpkg.missing"),
            ("Correctness / import", "localpkg/broken.py", 1,
             "Import does not resolve to a project Python module: localpkg.missing_relative"),
            ("Correctness / unresolved call", "app.py", 24,
             "Call target is not defined or imported in this Python file: missing_helper"),
            ("Security", "app.py", 25, "Dynamic code execution via eval()"),
            ("Security", "app.py", 26, "Dynamic code execution via exec()"),
            ("Security", "app.py", 27, "subprocess.Popen uses shell=True"),
            ("Code quality", "app.py", 18, "Exact duplicate function body: _duplicate_two"),
            ("Code quality / possible unused function", "app.py", 10,
             "Private function has no inventoried references: _unused_helper"),
            ("Code quality / possible unused function", "app.py", 18,
             "Private function has no inventoried references: _duplicate_two"),
            ("Performance", "app.py", 32, "Nested range loop has potentially multiplicative cost"),
            ("Dependency", "requirements.txt", 1, "Dependency version resembles a placeholder"),
            ("Dependency / possible undeclared import", "app.py", 5,
             "Third-party-looking import is not declared in inventoried Python manifests: fake_vendor_sdk"),
            ("Configuration", "pyproject.toml", 8,
             "Console script target does not resolve: bad-command -> localpkg.missing_cli:main"),
            ("Configuration", "pyproject.toml", 9,
             "Console script target does not resolve: bad-symbol-command -> localpkg.cli:not_a_command"),
        }
        self.assertEqual(actual, expected)
        self.assertEqual(len(report.findings), len(expected))
        undeclared = [f for f in report.findings if f.category == "Dependency / possible undeclared import"]
        self.assertEqual(len(undeclared), 1)
        self.assertEqual(undeclared[0].classification.value, "UNVERIFIED")

    def test_external_import_and_defined_call_are_not_reported(self) -> None:
        report = run_audit(FIXTURE)
        invalid_imports = [f for f in report.findings if f.category == "Correctness / import"]
        unresolved_calls = [f for f in report.findings if f.category == "Correctness / unresolved call"]
        self.assertEqual([f.title for f in invalid_imports], [
            "Import does not resolve to a project Python module: localpkg.absent",
            "Import does not resolve to a project Python module: localpkg.missing",
            "Import does not resolve to a project Python module: localpkg.missing_relative",
        ])
        self.assertFalse(any("localpkg.valid" in f.title for f in invalid_imports))
        self.assertFalse(any("requests" in f.title for f in report.findings))
        self.assertFalse(any("urllib3" in f.title for f in report.findings))
        self.assertEqual([f.title for f in unresolved_calls], [
            "Call target is not defined or imported in this Python file: missing_helper"
        ])


if __name__ == "__main__":
    unittest.main()
