from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from secdiagram_core import analyzer
from secdiagram_core.analysis_tiers import expand_focus_files, git_changed_files
from secdiagram_core.cli import main
from secdiagram_core.model import Edge, Graph, Node
from tests.support import FIXTURE


class AnalysisTierTests(unittest.TestCase):
    def test_instant_skips_deep_checks(self) -> None:
        with patch.object(analyzer, "analyze_security", wraps=analyzer.analyze_security) as sast:
            result = analyzer.run_analysis(analyzer.AnalysisConfig(root=FIXTURE, analysis_tier="instant"))
        self.assertTrue(result.graph.nodes)
        self.assertFalse(sast.call_args.kwargs["deep"])

    def test_focused_paths_include_only_direct_neighbors(self) -> None:
        graph = Graph()
        for name in ("app", "service", "database"):
            graph.nodes[name] = Node(name, "module", name, name, path=f"{name}.py")
        graph.edges.extend([
            Edge("app", "service", "imports"),
            Edge("service", "database", "imports"),
        ])
        self.assertEqual(expand_focus_files(graph, ["app.py"]), ["app.py", "service.py"])

    def test_changed_since_rejects_option_like_and_unsafe_revisions(self) -> None:
        for revision in ("--output=/tmp/x", "-p", "", "HEAD -- .", "HEAD\n--output"):
            with self.subTest(revision=revision):
                with self.assertRaises(ValueError):
                    git_changed_files(FIXTURE, revision)

    def test_focused_run_keeps_graph_and_limits_source_checks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, source in {
                "app.py": "from service import serve\nserve()\n",
                "service.py": "def serve():\n    return 1\n",
                "unrelated.py": "def other():\n    return 2\n",
            }.items():
                (root / name).write_text(source, encoding="utf-8")
            with patch.object(analyzer, "analyze_security", wraps=analyzer.analyze_security) as sast:
                result = analyzer.run_analysis(analyzer.AnalysisConfig(
                    root=root, analysis_tier="focused", changed_files=["app.py"],
                ))
        self.assertEqual(result.focus_files, ["app.py", "service.py"])
        self.assertEqual(sast.call_args.args[4], result.focus_files)
        self.assertIn("unrelated.py", {node.path for node in result.graph.nodes.values()})

    def test_dry_run_reports_tier(self) -> None:
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()) as stdout:
            output = Path(directory) / "output"
            result = main(["--dir", str(FIXTURE), "--out", str(output), "--dry-run",
                           "--analysis-tier", "instant", "--output", "json", "--quiet"])
            self.assertEqual(result, 0)
            self.assertEqual(json.loads(stdout.getvalue())["analysis_tier"], "instant")
            self.assertFalse(output.exists())

    def test_deep_artifacts_match_default_with_or_without_timings(self) -> None:
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()) as stdout:
            default = Path(directory) / "default"
            explicit = Path(directory) / "explicit"
            args = ["--dir", str(FIXTURE), "--format", "json,mermaid", "--quiet"]
            self.assertEqual(main([*args, "--out", str(default)]), 0)
            self.assertEqual(main([*args, "--out", str(explicit), "--analysis-tier", "deep",
                                   "--timings", "--output", "json"]), 0)
            self.assertIn("stage_timings_ms", json.loads(stdout.getvalue()))
            for name in ("graph.json", "diagram.mmd"):
                self.assertEqual((default / name).read_bytes(), (explicit / name).read_bytes())
