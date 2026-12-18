from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from secdiagram_core import analyzer
from secdiagram_core.cli import main
from secdiagram_core.model import Finding, Graph, Loc, Node
from secdiagram_core.render_security import render_security_html, render_security_markdown
from secdiagram_core.security_report import build_security_report
from tests.support import FIXTURE, fixture_result


def _meta(**overrides) -> dict:
    meta = {
        "name": "demo",
        "security_enabled": True,
        "files_discovered": 1,
        "files_skipped": 0,
        "python_files": 1,
        "java_files": 0,
        "polyglot_files": 0,
        "iac_files": 0,
        "languages": {"Python": 1},
        "unsupported_security_languages": [],
        "analysis": {
            "parse_errors": [],
            "unresolved_count": 0,
            "truncated": False,
            "dropped_nodes": 0,
        },
        "finding_confidence_floor": 0.0,
    }
    meta.update(overrides)
    return meta


def _endpoint_graph(*findings: Finding) -> Graph:
    graph = Graph()
    endpoint = Node(
        "ep",
        "endpoint",
        "run",
        "app.run",
        path="app.py",
        line=1,
        attrs={
            "routes": [{"method": "GET", "path": "/run"}],
            "trust_boundary": "ingress",
        },
    )
    graph.nodes[endpoint.id] = endpoint
    graph.findings = list(findings)
    graph.meta.update({"name": "demo", "security_enabled": True})
    return graph


def _proven_finding(priority: str, category: str = "command") -> Finding:
    return Finding(
        id=f"finding-{priority.lower()}",
        category=category,
        severity="critical" if priority == "P0" else "high",
        title=f"{category} issue",
        message=f"{category} issue",
        evidence=[Loc("app.py", 9)],
        confidence=0.95,
        metadata={
            "risk": {
                "priority": priority,
                "score": 9.0 if priority == "P0" else 6.7,
                "exposure": "public",
                "evidence": "proven-flow",
                "entry": "ep",
            },
            "flow": [
                {"loc": "app.py:1", "node": "ep", "role": "source"},
                {"loc": "app.py:9", "node": None, "role": "sink"},
            ],
        },
    )


class ArchitectureScorecardTests(unittest.TestCase):
    def test_fixture_scorecard_separates_facts_and_judgments(self) -> None:
        result = fixture_result()
        report = build_security_report(result.graph, _meta())
        card = report.scorecard
        self.assertEqual(card.verdict.level, "conditional_pass")
        self.assertTrue(card.facts)
        self.assertTrue(card.judgments)
        self.assertTrue(card.critical_attack_paths)
        self.assertTrue(all(path.evidence_quality in {"proven-flow", "runtime-observed"} for path in card.critical_attack_paths))
        self.assertTrue(all(path.priority in {"P0", "P1"} for path in card.critical_attack_paths))
        self.assertTrue(card.control_posture)
        self.assertIn(card.coverage.level, {"high", "moderate", "low", "insufficient"})

    def test_p1_proven_path_is_conditional_and_p0_is_fail(self) -> None:
        p1 = _proven_finding("P1")
        report = build_security_report(_endpoint_graph(p1), _meta())
        self.assertEqual(report.scorecard.verdict.level, "conditional_pass")
        self.assertEqual(len(report.scorecard.critical_attack_paths), 1)
        path = report.scorecard.critical_attack_paths[0]
        self.assertEqual((path.entry, path.sink), ("app.py:1", "app.py:9"))

        p0 = _proven_finding("P0")
        report = build_security_report(_endpoint_graph(p0), _meta())
        self.assertEqual(report.scorecard.verdict.level, "fail")
        self.assertIn("P0", " ".join(report.scorecard.verdict.rationale))

    def test_pattern_evidence_is_not_reported_as_a_critical_attack_path(self) -> None:
        finding = _proven_finding("P0")
        finding.metadata["risk"]["evidence"] = "pattern"
        report = build_security_report(_endpoint_graph(finding), _meta())
        self.assertEqual(report.scorecard.critical_attack_paths, [])
        self.assertEqual(report.scorecard.verdict.level, "conditional_pass")

    def test_clean_supported_scope_passes_with_bounded_language(self) -> None:
        graph = Graph()
        node = Node("svc", "module", "svc", "app.svc", path="app.py", line=1)
        graph.nodes[node.id] = node
        report = build_security_report(graph, _meta())
        verdict = report.scorecard.verdict
        self.assertEqual(verdict.level, "pass")
        self.assertIn("bounded assurance", verdict.statement)
        self.assertIn("not proof", verdict.statement)

    def test_missing_controls_are_not_reported_as_passes(self) -> None:
        report = build_security_report(_endpoint_graph(), _meta())
        controls = {control.name: control for control in report.scorecard.control_posture}
        self.assertEqual(controls["Authentication"].status, "review_signal")
        self.assertEqual(controls["Authorization"].status, "not_assessed")
        self.assertEqual(controls["Logging and monitoring"].status, "not_assessed")
        self.assertNotIn("pass", {control.status for control in controls.values()})
        self.assertIn("not proof", report.scorecard.verdict.statement)

    def test_disabled_security_is_insufficient_evidence(self) -> None:
        report = build_security_report(
            _endpoint_graph(),
            _meta(security_enabled=False),
        )
        self.assertEqual(report.scorecard.verdict.level, "insufficient_evidence")
        self.assertEqual(report.scorecard.coverage.level, "insufficient")
        self.assertEqual(report.scorecard.control_posture[0].status, "not_assessed")

    def test_empty_scope_is_insufficient_evidence(self) -> None:
        report = build_security_report(
            Graph(),
            _meta(files_discovered=0, python_files=0, languages={}),
        )
        self.assertEqual(report.scorecard.verdict.level, "insufficient_evidence")
        self.assertIn("no supported", report.scorecard.coverage.statement.lower())

    def test_coverage_gaps_are_listed_deterministically(self) -> None:
        meta = _meta(
            unsupported_security_languages=["Ruby"],
            analysis={
                "parse_errors": ["app.py"],
                "unresolved_count": 5,
                "truncated": True,
                "dropped_nodes": 3,
            },
        )
        first = build_security_report(_endpoint_graph(), meta).scorecard
        second = build_security_report(_endpoint_graph(), meta).scorecard
        self.assertEqual(first.coverage.to_dict(), second.coverage.to_dict())
        self.assertLess(first.coverage.score, 60)
        self.assertIn("Ruby", " ".join(first.coverage.gaps))
        self.assertTrue(first.coverage.truncated)
        self.assertEqual(first.verdict.level, "insufficient_evidence")

    def test_limited_coverage_prevents_a_pass(self) -> None:
        for overrides in (
            {"analysis": {"parse_errors": ["app.py"]}},
            {"analysis": {"truncated": True, "dropped_nodes": 1}},
            {"analysis_tier": "instant"},
            {"analysis_tier": "focused"},
        ):
            with self.subTest(overrides=overrides):
                report = build_security_report(_endpoint_graph(), _meta(**overrides))
                self.assertEqual(report.scorecard.verdict.level, "insufficient_evidence")

    def test_discovery_verdict_uses_skips_outside_the_display_sample(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("def report():\n    return 1\n", encoding="utf-8")
            repo = analyzer.discover(root)
            repo.skipped = [f"path filter: excluded-{index:02}.py" for index in range(20)]
            with patch.object(analyzer, "discover", return_value=repo):
                clean = analyzer.run_analysis(analyzer.AnalysisConfig(root=root)).graph
                repo.skipped.append("unreadable file: selected.py; check permissions")
                partial = analyzer.run_analysis(analyzer.AnalysisConfig(root=root)).graph

        self.assertEqual(clean.meta["skipped_samples"], partial.meta["skipped_samples"])
        self.assertEqual(partial.meta["skip_reason_counts"], {"path filter": 20, "unreadable file": 1})
        self.assertEqual(build_security_report(clean).scorecard.verdict.level, "pass")
        self.assertEqual(build_security_report(partial).scorecard.verdict.level, "insufficient_evidence")
        del partial.meta["skip_reason_counts"]
        self.assertEqual(build_security_report(partial).scorecard.verdict.level, "insufficient_evidence")

    def test_string_privileged_flag_is_high_risk(self) -> None:
        graph = Graph()
        workload = Node("workload", "infra", "api", "api", path="compose.yaml", line=3,
                        attrs={"privileged": "true"})
        graph.nodes[workload.id] = workload
        report = build_security_report(graph, _meta(iac_files=1))
        self.assertTrue(any(risk.level == "high" for risk in report.scorecard.design_risks))
        self.assertEqual(report.scorecard.verdict.level, "conditional_pass")

    def test_markdown_and_html_render_scorecard_sections(self) -> None:
        report = build_security_report(fixture_result().graph, _meta())
        markdown = render_security_markdown(report)
        html = render_security_html(report)
        self.assertIn("## Architecture security scorecard", markdown)
        self.assertIn("### Facts and judgments", markdown)
        self.assertIn("### Critical attack paths", markdown)
        self.assertIn("**CI gate:", markdown)
        self.assertTrue(markdown.isascii())
        self.assertIn("Architecture security scorecard", html)
        self.assertIn("Facts: source-backed observations.", html)
        self.assertNotIn("<script", html.lower())

    def test_untrusted_evidence_is_escaped_in_html_scorecard(self) -> None:
        graph = _endpoint_graph()
        graph.nodes["ep"].path = "app<script>.py"
        report = build_security_report(graph, _meta())
        html = render_security_html(report)
        self.assertNotIn("app<script>.py", html)
        self.assertIn("app&lt;script&gt;.py", html)

    def test_cli_review_contains_scorecard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = main(
                    [
                        "--dir",
                        str(FIXTURE),
                        "--out",
                        str(out),
                        "--format",
                        "sarif",
                        "--security-report",
                        "both",
                        "--offline",
                        "--jobs",
                        "1",
                        "--quiet",
                    ]
                )
            self.assertEqual(code, 0, stderr.getvalue())
            markdown = (out / "SECURITY_REVIEW.md").read_text(encoding="utf-8")
            html = (out / "security-report.html").read_text(encoding="utf-8")
            self.assertIn("Architecture security scorecard", markdown)
            self.assertIn("Facts: source-backed observations.", html)


if __name__ == "__main__":
    unittest.main()
