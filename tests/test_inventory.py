from __future__ import annotations

import unittest
from pathlib import Path

from codeguard.context.inventory import inventory_project

FIXTURE = Path(__file__).parent / "fixtures" / "project"


class InventoryTests(unittest.TestCase):
    def test_inventory_extracts_python_symbols_imports_and_ignores_vendor(self) -> None:
        result = inventory_project(FIXTURE)
        self.assertEqual(result.languages, {"Python": 1})
        self.assertIn("src/app.py", result.files)
        self.assertEqual({x["name"] for x in result.python_symbols}, {"App", "run"})
        self.assertEqual({x["module"] for x in result.python_imports}, {"json", "os"})
        self.assertNotIn("node_modules/hidden.py", result.files)

    def test_rejects_non_directory_root(self) -> None:
        with self.assertRaises(NotADirectoryError):
            inventory_project(Path(__file__))


if __name__ == "__main__":
    unittest.main()
