from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from secdiagram_core.backlog import (
    build_backlog,
    render_backlog_json,
    render_backlog_markdown,
    render_github_issues,
    render_gitlab_issues,
    render_jira_issues,
)
from secdiagram_core.model import Finding, Graph, Loc


def _graph(*findings: Finding) -> Graph:
    graph = Graph()
    graph.meta.update(
        {
            "name": "demo",
            "commit": "b" * 40,
            "branch": "main",
            "dirty": False,
            "config_hash": "config-2",
        }
    )
    graph.findings = list(findings)
    return graph


def _finding(**overrides: object) -> Finding:
    values = {
        "id": "finding-1",
        "category": "sql",
        "severity": "critical",
        "title": "SQL injection",
        "message": "Request input reaches a SQL sink.",
        "cwe": "CWE-89",
        "evidence": [Loc("app.py", 10)],
        "trace": [Loc("app.py", 4), Loc("app.py", 10)],
        "source": "secdiagram",
        "assessment": {
            "priority": "P0",
            "score": 9.4,
            "reachability": "externally_reachable",
            "exposure": "public",
            "level": "likely",
            "recommended_action": "fix",
            "blocking": True,
        },
        "remediation": {
            "summary": "Parameterize the query.",
            "actions": ["Bind request input as a query parameter."],
            "commands": [],
        },
    }
    values.update(overrides)
    return Finding(**values)  # type: ignore[arg-type]


class BacklogTests(unittest.TestCase):
    def test_backlog_is_deterministic_and_carries_owner_due_date_and_verification(self) -> None:
        graph = _graph(_finding())
        first = build_backlog(
            graph,
            as_of=date(2026, 1, 1),
            owner="alice",
            link_base="https://github.com/org/repo/blob/main",
            reproduce="secdiagram --dir . --format sarif",
        )
        second = build_backlog(
            graph,
            as_of=date(2026, 1, 1),
            owner="alice",
            link_base="https://github.com/org/repo/blob/main",
            reproduce="secdiagram --dir . --format sarif",
        )
        self.assertEqual(render_backlog_json(first), render_backlog_json(second))
        item = first["items"][0]
        self.assertEqual(item["owner"], "alice")
        self.assertEqual(item["due_date"], "2026-01-04")
        self.assertEqual(item["risk"]["priority"], "P0")
        self.assertEqual(item["verification"]["command"], "secdiagram --dir . --format sarif")
        self.assertIn(
            "https://github.com/org/repo/blob/main/app.py#L10",
            item["evidence_links"],
        )
        self.assertTrue(item["lifecycle"]["stages"]["assigned"])
        self.assertEqual(first["summary"]["by_priority"]["P0"], 1)

    def test_lifecycle_override_traces_ticket_fix_and_retest(self) -> None:
        lifecycle = {
            "finding-1": {
                "owner": "bob",
                "ticket": {"id": "SEC-42", "url": "https://tracker/SEC-42", "provider": "jira"},
                "fix_commit": "cafebabe",
                "fix_reference": "https://github.com/org/repo/pull/7",
                "verification_command": "pytest tests/test_sql.py",
                "verification_result": "passed",
                "retested_at": "2026-02-01",
            }
        }
        item = build_backlog(
            _graph(_finding()),
            as_of=date(2026, 1, 1),
            owner="unassigned",
            lifecycle=lifecycle,
        )["items"][0]
        self.assertEqual(item["owner"], "bob")
        self.assertEqual(item["ticket"]["id"], "SEC-42")
        self.assertEqual(item["fix"]["commit"], "cafebabe")
        self.assertEqual(item["verification"]["result"], "passed")
        self.assertEqual(item["lifecycle"]["current"], "closed")
        self.assertEqual(item["lifecycle"]["close_reason"], "verification_passed")
        self.assertTrue(item["lifecycle"]["stages"]["remediated"])
        self.assertTrue(item["lifecycle"]["stages"]["retested"])

    def test_priority_due_dates_are_priority_specific(self) -> None:
        graph = _graph(
            _finding(
                id="p0",
                cwe="CWE-89",
                evidence=[Loc("p0.py", 1)],
                assessment={"priority": "P0", "score": 9.0},
            ),
            _finding(
                id="p1",
                cwe="CWE-79",
                evidence=[Loc("p1.py", 1)],
                assessment={"priority": "P1", "score": 7.0},
            ),
            _finding(
                id="p2",
                cwe="CWE-22",
                evidence=[Loc("p2.py", 1)],
                assessment={"priority": "P2", "score": 4.0},
            ),
            _finding(
                id="p3",
                cwe="CWE-200",
                evidence=[Loc("p3.py", 1)],
                assessment={"priority": "P3", "score": 1.0},
            ),
        )
        items = build_backlog(graph, as_of=date(2026, 1, 1))["items"]
        self.assertEqual([item["due_date"] for item in items], ["2026-01-04", "2026-01-08", "2026-01-31", "2026-04-01"])

    def test_tracker_payloads_are_import_ready(self) -> None:
        backlog = build_backlog(
            _graph(_finding()),
            as_of=date(2026, 1, 1),
            owner="alice",
            link_base="https://github.com/org/repo/blob/main",
            reproduce="secdiagram --dir . --format sarif",
        )
        jira = json.loads(render_jira_issues(backlog))["issues"][0]["fields"]
        self.assertEqual(jira["summary"], "SQL injection")
        self.assertEqual(jira["priority"], {"name": "Highest"})
        self.assertEqual(jira["duedate"], "2026-01-04")
        self.assertEqual(jira["assignee"], {"name": "alice"})
        self.assertIn("secdiagram", jira["labels"])
        self.assertIn("Evidence links:", jira["description"])

        gitlab = json.loads(render_gitlab_issues(backlog))["issues"][0]
        self.assertEqual(gitlab["due_date"], "2026-01-04")
        self.assertIn("p0", gitlab["labels"])

        github = json.loads(render_github_issues(backlog))["issues"][0]
        self.assertEqual(github["assignee"], "alice")
        self.assertIn("Verification:", github["body"])

    def test_markdown_backlog_shows_the_full_trace(self) -> None:
        markdown = render_backlog_markdown(
            build_backlog(
                _graph(_finding()),
                as_of=date(2026, 1, 1),
                owner="alice",
                reproduce="secdiagram --dir . --format sarif",
            )
        )
        self.assertIn("# Remediation backlog", markdown)
        self.assertIn("SQL injection", markdown)
        self.assertIn("Verification:", markdown)
        self.assertIn("Risk decision:", markdown)

    def test_cli_exports_snapshot_and_all_tracker_payloads(self) -> None:
        from secdiagram_core.cli import main
        from secdiagram_core.schemas import build_schema, validate_instance

        try:
            from .support import FIXTURE
        except (ImportError, ValueError):
            from tests.support import FIXTURE

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            code = main(
                [
                    "--dir",
                    str(FIXTURE),
                    "--out",
                    str(out),
                    "--format",
                    "json",
                    "--offline",
                    "--jobs",
                    "1",
                    "--quiet",
                    "--evidence-snapshot",
                    "--backlog",
                    "all",
                    "--backlog-as-of",
                    "2026-01-01",
                    "--backlog-owner",
                    "alice",
                ]
            )
            self.assertEqual(code, 0)
            for name in (
                "backlog.json",
                "BACKLOG.md",
                "jira-issues.json",
                "gitlab-issues.json",
                "github-issues.json",
            ):
                self.assertTrue((out / name).is_file(), name)
            snapshots = sorted((out / "evidence-snapshots").glob("*.json"))
            self.assertEqual(len(snapshots), 1)
            backlog = json.loads((out / "backlog.json").read_text(encoding="utf-8"))
            self.assertEqual(validate_instance(backlog, build_schema("backlog")), [])
            snapshot = json.loads(snapshots[0].read_text(encoding="utf-8"))
            self.assertEqual(
                validate_instance(snapshot, build_schema("evidence-snapshot")), []
            )
            self.assertEqual(snapshot["snapshot_id"], snapshots[0].stem)

    def test_cli_requires_a_reference_date_for_backlog(self) -> None:
        from secdiagram_core.cli import main

        try:
            from .support import FIXTURE
        except (ImportError, ValueError):
            from tests.support import FIXTURE

        with tempfile.TemporaryDirectory() as tmp:
            code = main(
                [
                    "--dir",
                    str(FIXTURE),
                    "--out",
                    str(Path(tmp) / "out"),
                    "--format",
                    "json",
                    "--backlog",
                    "jira",
                    "--quiet",
                ]
            )
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
