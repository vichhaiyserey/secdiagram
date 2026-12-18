from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from secdiagram_core import analyze
from secdiagram_core.model import Finding

HEADER = "import sqlite3\n\ndef run(flag=False):\n    db = sqlite3.connect(':memory:')\n"
# The case labels and legacy baseline were captured at c606d0a.
CASES = {
    "late_read": ('    value = "SELECT 1"\n    db.execute(value)\n    value = input()', None),
    "overwritten": ('    value = input()\n    value = "SELECT 1"\n    db.execute(value)', None),
    "bound": ('    value = input()\n    query = "SELECT ?"\n    db.execute(query, (value,))', None),
    "direct_source": ('    value = input()\n    db.execute(value)', "tainted"),
    "branch_source": ('    value = "SELECT 1"\n    if flag:\n        value = input()\n    db.execute(value)', "tainted"),
    "unresolved": ('    value = configure_query()\n    db.execute(value)', "unknown"),
}


class PythonSQLiteFlowTests(unittest.TestCase):
    def _scan(self, files: dict[str, str]) -> list[Finding]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for path, source in files.items():
                (root / path).write_text(source + "\n", encoding="utf-8")
            return [finding for finding in analyze(root).graph.findings if finding.category == "sql"]

    def test_frozen_accuracy_cases(self) -> None:
        files = {name + ".py": HEADER + body for name, (body, _) in CASES.items()}
        expected = {
            (name + ".py", (HEADER + body).count("\n") + 1, 4): label
            for name, (body, label) in CASES.items()
            if label is not None
        }
        findings = self._scan(files)
        observed = {(item.evidence[0].path, item.evidence[0].line, item.evidence[0].col): item.metadata.get("sql_flow")
                    for item in findings}
        self.assertEqual(observed, expected)
        self.assertEqual(len(findings), len(expected))
        for finding in findings:
            if finding.metadata["sql_flow"] == "tainted":
                self.assertGreaterEqual(finding.confidence, 0.9)
                self.assertTrue(finding.trace)
                self.assertLess(finding.trace[0].line, finding.evidence[0].line)
            else:
                self.assertLess(finding.confidence, 0.9)
                self.assertFalse(finding.trace)

    def test_cursor_and_import_alias_with_bound_values(self) -> None:
        source = (
            "from sqlite3 import connect as open_db\n"
            "def report():\n"
            "    cursor = open_db(':memory:').cursor()\n"
            "    value = input()\n"
            "    cursor.execute('SELECT ?', (value,))\n"
        )
        self.assertEqual(self._scan({"report.py": source}), [])

    def test_connection_context_manager_observes_order(self) -> None:
        source = (
            "import sqlite3 as dbapi\n"
            "def report():\n"
            "    with dbapi.connect(':memory:') as db:\n"
            "        query = input()\n"
            "        query = 'SELECT 1'\n"
            "        db.execute(query)\n"
        )
        self.assertEqual(self._scan({"report.py": source}), [])

    def test_literal_false_branch_cannot_reach_known_sqlite_sink(self) -> None:
        source = HEADER + "    if False:\n        db.execute(input())"
        self.assertEqual(self._scan({"report.py": source}), [])

    def test_early_return_leaves_later_sqlite_call_unreachable(self) -> None:
        source = HEADER + "    return None\n    db.execute(input())"
        self.assertEqual(self._scan({"report.py": source}), [])

    def test_helper_return_order_is_preserved(self) -> None:
        source = (
            "from sqlite3 import connect as open_db\n"
            "def identity(query):\n"
            "    return query\n"
            "def report():\n"
            "    db = open_db(':memory:')\n"
            "    value = 'SELECT 1'\n"
            "    db.execute(identity(value))\n"
            "    value = input()\n"
            "    db.execute(identity(value))\n"
        )
        findings = self._scan({"report.py": source})
        self.assertEqual([finding.evidence[0].line for finding in findings], [9])
        self.assertEqual(findings[0].metadata["sql_flow"], "tainted")

    def test_unsupported_loop_keeps_review_signal(self) -> None:
        source = HEADER + "    for query in queries:\n        db.execute(query)"
        findings = self._scan({"report.py": source})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].metadata["sql_flow"], "unknown")
        self.assertFalse(findings[0].trace)

    def test_distinct_sites_on_one_line_have_distinct_ids(self) -> None:
        source = HEADER + "    value = input()\n    db.execute(value); db.execute(value)"
        findings = self._scan({"report.py": source})
        self.assertEqual(len(findings), 2)
        self.assertEqual(len({finding.id for finding in findings}), 2)
        self.assertEqual(len({finding.evidence[0].col for finding in findings}), 2)

    def test_separate_fixture_suite(self) -> None:
        # These labels exercise API shapes outside the frozen development cases.
        cases = {
            "batch.py": (
                "    rows = [(input(),)]\n"
                "    cursor = db.cursor()\n"
                "    cursor.executemany('SELECT ?', rows)",
                [],
            ),
            "conditional_return.py": (
                "    if flag:\n"
                "        query = input()\n"
                "        return None\n"
                "    else:\n"
                "        query = 'SELECT 1'\n"
                "    db.execute(query)",
                [],
            ),
            "script.py": (
                "    script = input()\n"
                "    db.executescript(script)",
                [(6, 4, "tainted")],
            ),
            "callback.py": (
                "    query = hook()\n"
                "    cur = db.cursor()\n"
                "    cur.execute(query)",
                [(7, 4, "unknown")],
            ),
        }
        for filename, (body, expected) in cases.items():
            with self.subTest(filename=filename):
                findings = self._scan({filename: HEADER + body})
                self.assertEqual(
                    [(item.evidence[0].line, item.evidence[0].col, item.metadata["sql_flow"]) for item in findings],
                    expected,
                )
