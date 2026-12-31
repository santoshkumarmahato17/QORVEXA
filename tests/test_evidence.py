from __future__ import annotations

import unittest
from pathlib import Path

from codeguard.core.models import Classification, Evidence
from codeguard.hallucination.claims import assess_claim, assess_project_claim

FIXTURE = Path(__file__).parent / "fixtures" / "project"


class ClaimTests(unittest.TestCase):
    def test_classifies_supported_contradicted_unknown_and_conflicting(self) -> None:
        evidence = Evidence("src/app.py", 4, "Function app is defined")
        self.assertEqual(assess_claim("app exists", supporting=(evidence,)).classification, Classification.VERIFIED)
        self.assertEqual(assess_claim("app absent", contradicting=(evidence,)).classification, Classification.DISPROVEN)
        self.assertEqual(assess_claim("unknown").classification, Classification.UNVERIFIED)
        mixed = assess_claim("mixed", supporting=(evidence,), contradicting=(Evidence("x.py", 1, "not present"),))
        self.assertEqual(mixed.classification, Classification.UNVERIFIED)

    def test_project_assessment_requires_exact_in_tree_source_line(self) -> None:
        valid = Evidence("src/app.py", 5, "class App:")
        invented = Evidence("src/app.py", 5, "class ImaginaryService:")
        self.assertEqual(assess_project_claim(FIXTURE, "App exists", supporting=(valid,)).classification,
                         Classification.VERIFIED)
        self.assertEqual(assess_project_claim(FIXTURE, "Imaginary exists", supporting=(invented,)).classification,
                         Classification.UNVERIFIED)


if __name__ == "__main__":
    unittest.main()
