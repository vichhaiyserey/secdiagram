"""Regression tests and precision benchmark for built-in analyzers."""

from __future__ import annotations

import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from secdiagram_core import Finding, Graph, Loc, analyze
from secdiagram_core.assessment import annotate_finding
from secdiagram_core.cli import main
from secdiagram_core.health import health_summary

FIXTURES = Path(__file__).parent / "fixtures"
CORPUS: dict[str, dict[str, set[tuple[str, int]]]] = {
    "sample_app": {
        "app/service.py": {
            ("secret", 9), ("secret", 10), ("command", 16), ("sql", 25),
            ("path", 29), ("crypto", 34), ("deserialization", 44),
        },
        "Dockerfile": {("container", 1), ("supply-chain", 1), ("secret", 2), ("supply-chain", 3)},
    },
    "sample_java": {
        "src/main/java/com/example/shop/controller/UserController.java": {("sql", 23), ("command", 28)},
    },
    "polyglot": {
        "csharp_api/src/Shop.Api/Data/OrderRepository.cs": {("sql", 17)},
        "node_api/src/routes/users.ts": {
            ("sql", 14), ("command", 34), ("path", 40), ("xss", 45),
        },
        "php_app/public/download.php": {
            ("file-inclusion", 7), ("xss", 10), ("command", 16), ("tls", 20), ("xss", 22),
        },
        "go_api/internal/handlers/handlers.go": {
            ("sql", 34), ("command", 57), ("sql", 69), ("ssrf", 76), ("crypto", 85), ("tls", 90),
        },
        "flutter_app/lib/repositories/profile_repository.dart": {("sql", 7)},
        "rust_api/src/handlers.rs": {("sql", 26), ("command", 33), ("path", 46), ("ssrf", 53)},
    },
    "security_corpus": {"safe_query.py": set()},
}


class AnalysisTrustTests(unittest.TestCase):
    def test_labeled_corpus(self) -> None:
        expected: set[tuple[str, str, str, int]] = set()
        observed: set[tuple[str, str, str, int]] = set()
        for fixture, files in CORPUS.items():
            graph = analyze(FIXTURES / fixture).graph
            self.assertEqual(graph.validation_errors(), [])
            expected.update(
                (fixture, path, category, line)
                for path, labels in files.items()
                for category, line in labels
            )
            for finding in graph.findings:
                if finding.evidence and (loc := finding.evidence[0]).path in files:
                    observed.add((fixture, loc.path, finding.category, loc.line))
        true_positives = len(observed & expected)
        precision = true_positives / len(observed) if observed else 0.0
        recall = true_positives / len(expected)
        print(f"Corpus precision {precision:.1%}, recall {recall:.1%} ({true_positives} true positives)")
        self.assertEqual(sorted(observed - expected), [], "False positives")
        self.assertEqual(sorted(expected - observed), [], "False negatives")

    def test_coverage_includes_unsupported_and_unindexed_source(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "okay.py").write_text("value = 1\n", encoding="utf-8")
            (root / "broken.py").write_text("def\n", encoding="utf-8")
            (root / "unsupported.rb").write_text("value = 1\n", encoding="utf-8")
            result = analyze(root, security=False)
        health = health_summary(result)
        coverage = health["coverage"]
        self.assertFalse(coverage["security_enabled"])
        self.assertFalse(health["complete"])
        self.assertEqual(coverage["by_language"]["python"], {
            "discovered": 2, "indexed": 1, "unindexed": ["broken.py"],
            "partial": [], "security_supported": True,
        })
        self.assertFalse(coverage["by_language"]["ruby"]["security_supported"])

    def test_finding_validation_and_legacy_loading(self) -> None:
        finding = Finding("sample", "sql", "high", "Sample", "Sample", evidence=[Loc("app.py", 1)])
        for metadata, expected in (
            ({"validation": {"arbitrary": True}}, "unverified"),
            ({"validation": {"sources": ["test-advisory"]}}, "advisory_corroborated"),
            ({"runtime_confirmed": True}, "runtime_observed"),
        ):
            finding.metadata = metadata
            annotate_finding(finding)
            self.assertEqual(finding.provenance["validation"]["status"], expected)
            self.assertEqual(finding.provenance["locations"], [Loc("app.py", 1).to_dict()])
        legacy = Graph.from_dict({"findings": [{"id": "legacy", "category": "sql"}]})
        self.assertEqual(legacy.validation_errors(), [])
        legacy.findings[0].confidence = 1.5
        self.assertEqual(legacy.validation_errors(), ["Invalid finding confidence: legacy"])

    def test_cli_artifacts_are_reproducible(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            first, second = (Path(directory) / name for name in ("first", "second"))
            for output in (first, second):
                with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                    code = main([
                        "--dir", str(FIXTURES / "sample_app"), "--out", str(output),
                        "--offline", "--format", "json,md,mermaid,sarif",
                    ])
                self.assertEqual(code, 0)
            for name in (
                "graph.json", "security.sarif", "ARCHITECTURE.md", "diagram.mmd",
                "diagram-highlevel.mmd", "diagram-taint.mmd",
            ):
                with self.subTest(artifact=name):
                    self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())


if __name__ == "__main__":
    unittest.main()
