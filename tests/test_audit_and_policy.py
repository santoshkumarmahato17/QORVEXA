from __future__ import annotations

import unittest
from pathlib import Path

from codeguard.audit.runner import run_audit
from codeguard.repair.policy import RepairPlan
from codeguard.reporting.render import render_json, render_markdown

FIXTURE = Path(__file__).parent / "fixtures" / "project"


class AuditAndPolicyTests(unittest.TestCase):
    def test_audit_is_read_only_and_reports_findings(self) -> None:
        before = {p.relative_to(FIXTURE).as_posix(): p.read_bytes() for p in FIXTURE.rglob("*") if p.is_file()}
        report = run_audit(FIXTURE)
        after = {p.relative_to(FIXTURE).as_posix(): p.read_bytes() for p in FIXTURE.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertTrue(any(x.category.startswith("AI hallucination") for x in report.findings))
        self.assertTrue(any("Dynamic code execution" in x.title for x in report.findings))
        self.assertIn('"schema_version": "1"', render_json(report))
        self.assertIn("# CodeGuard AI Audit Report", render_markdown(report))
        self.assertEqual(report.checks[1]["status"], "NOT RUN")

    def test_repair_policy_requires_approval_for_protected_or_uncertain_changes(self) -> None:
        safe = RepairPlan("format a comment", ("README.md",), frozenset(), True, True)
        protected = RepairPlan("change auth", ("auth.py",), frozenset({"authentication"}), True, True)
        uncertain = RepairPlan("alter behavior", ("app.py",), frozenset(), True, False)
        self.assertTrue(safe.eligible_for_automatic_application)
        self.assertTrue(protected.requires_approval)
        self.assertTrue(uncertain.requires_approval)


if __name__ == "__main__":
    unittest.main()
