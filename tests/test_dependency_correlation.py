from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from secdiagram_core.analyzer import analyze

PUBSPEC = "dependencies:\n  dio: any\n"
LOCKFILE = "packages:\n  dio:\n    version: 5.4.0\n"
REPORT = json.dumps({"Results": [{
    "Target": "pubspec.lock",
    "Vulnerabilities": [{
        "PkgName": "dio", "InstalledVersion": "5.4.0",
        "VulnerabilityID": "TEST-1", "Severity": "CRITICAL",
    }],
}]})


def _trivy_finding(source: str):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "pubspec.yaml").write_text(PUBSPEC, encoding="utf-8")
        (root / "pubspec.lock").write_text(LOCKFILE, encoding="utf-8")
        (root / "main.dart").write_text(source, encoding="utf-8")
        report = root / "scanner.json"
        report.write_text(REPORT, encoding="utf-8")
        result = analyze(root, trivy_report=report)
        return next(finding for finding in result.graph.findings if finding.source == "trivy"), result.graph


class FlutterEntryPointTests(unittest.TestCase):
    def test_stateful_widget_lifecycle_calls_are_reachable(self) -> None:
        finding, graph = _trivy_finding(
            "import 'package:dio/dio.dart' as dio;\n"
            "class HomePage extends StatefulWidget {\n"
            "  @override\n"
            "  State<HomePage> createState() => _HomePageState();\n"
            "}\n"
            "class _HomePageState extends State<HomePage> {\n"
            "  @override\n"
            "  void initState() { super.initState(); dio.Dio(); }\n"
            "  @override\n"
            "  Widget build(BuildContext context) { dio.Dio(); return Container(); }\n"
            "}\n"
        )
        self.assertEqual(finding.reachability, "reachable")
        self.assertEqual(finding.exposure, "unknown")
        path = finding.metadata["dependency_path"]
        self.assertIn(graph.nodes[path[0]].name, {"initState", "build"})
        self.assertEqual(graph.nodes[path[-1]].name, "dio")

    def test_stateless_widget_build_is_an_entry_point(self) -> None:
        finding, graph = _trivy_finding(
            "import 'package:dio/dio.dart' as dio;\n"
            "class HomePage extends StatelessWidget {\n"
            "  @override\n"
            "  Widget build(BuildContext context) { dio.Dio(); return Container(); }\n"
            "}\n"
        )
        self.assertEqual(finding.reachability, "reachable")
        self.assertEqual(graph.nodes[finding.metadata["dependency_path"][0]].name, "build")

    def test_did_change_dependencies_is_an_entry_point(self) -> None:
        finding, _ = _trivy_finding(
            "import 'package:dio/dio.dart' as dio;\n"
            "class HomePage extends StatefulWidget {\n"
            "  @override\n"
            "  State<HomePage> createState() => _HomePageState();\n"
            "}\n"
            "class _HomePageState extends State<HomePage> {\n"
            "  @override\n"
            "  void didChangeDependencies() { dio.Dio(); }\n"
            "}\n"
        )
        self.assertEqual(finding.reachability, "reachable")

    def test_non_widget_build_method_is_not_an_entry_point(self) -> None:
        finding, _ = _trivy_finding(
            "import 'package:dio/dio.dart' as dio;\n"
            "class Helper {\n"
            "  void build() { dio.Dio(); }\n"
            "}\n"
        )
        self.assertEqual(finding.reachability, "potentially_reachable")
        self.assertNotIn("dependency_path", finding.metadata)


if __name__ == "__main__":
    unittest.main()
