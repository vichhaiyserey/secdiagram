from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from scripts import benchmark_sast as bench

HEADER = "# test name,category,real vulnerability,cwe,Benchmark version,Benchmark name"


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def _sarif(rules: list[dict], results: list[dict]) -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "secdiagram", "rules": rules}},
                "results": results,
            }
        ],
    }


def _result(rule_id: str, rule_index: int, uri: str) -> dict:
    return {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
    }


class LoadExpectedTests(unittest.TestCase):
    def test_rejects_incomplete_and_empty_csv(self) -> None:
        cases = (
            ("\nnot a benchmark\n", "could not find an expected-results header"),
            (HEADER + "\nexample,sqli\n", "malformed expected-results row"),
            (HEADER + "\n\n,sqli,true,89\n", "no expected test cases found"),
            (HEADER + "\nexample,sqli,unknown,89\n", "cannot parse vulnerable flag"),
        )
        with tempfile.TemporaryDirectory() as folder:
            for contents, message in cases:
                with self.subTest(message=message):
                    path = _write(Path(folder) / "expected.csv", contents)
                    with self.assertRaisesRegex(ValueError, message):
                        bench.load_expected(path)

    def test_reads_owasp_layout_with_comment_header(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = _write(
                Path(folder) / "expectedresults-0.1.csv",
                HEADER
                + "\n"
                + "BenchmarkTest00001,sqli,true,89,v0.1,OWASP Benchmark\n"
                + "BenchmarkTest00002,xss,false,79,v0.1,OWASP Benchmark\n",
            )
            cases = bench.load_expected(path)
        self.assertEqual(sorted(cases), ["BenchmarkTest00001", "BenchmarkTest00002"])
        self.assertTrue(cases["BenchmarkTest00001"].vulnerable)
        self.assertEqual(cases["BenchmarkTest00001"].cwe, 89)
        self.assertEqual(cases["BenchmarkTest00001"].category, "sqli")
        self.assertFalse(cases["BenchmarkTest00002"].vulnerable)

    def test_strips_extension_from_names(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = _write(
                Path(folder) / "expected.csv",
                HEADER + "\ntestcases/Foo_01.py,sqli,true,CWE-89,v0.1,x\n",
            )
            cases = bench.load_expected(path)
        self.assertEqual(sorted(cases), ["Foo_01"])

    def test_rejects_duplicate_test_names(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = _write(
                Path(folder) / "expected.csv",
                HEADER
                + "\nA,sqli,true,89,v0.1,x\n"
                + "A,sqli,true,89,v0.1,x\n",
            )
            with self.assertRaises(ValueError):
                bench.load_expected(path)

    def test_rejects_missing_columns(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = _write(Path(folder) / "expected.csv", "test name,category\nA,sqli\n")
            with self.assertRaises(ValueError):
                bench.load_expected(path)


class ParseCweTests(unittest.TestCase):
    def test_accepts_prefixed_and_bare_forms(self) -> None:
        self.assertEqual(bench._parse_cwe("CWE-89"), 89)
        self.assertEqual(bench._parse_cwe("cwe_78"), 78)
        self.assertEqual(bench._parse_cwe("330"), 330)

    def test_rejects_non_numeric(self) -> None:
        with self.assertRaises(ValueError):
            bench._parse_cwe("nope")


class LoadSarifTests(unittest.TestCase):
    def test_cwe_from_rule_properties(self) -> None:
        payload = _sarif(
            [{"id": "python:sql", "properties": {"cwe": "CWE-89"}}],
            [_result("python:sql", 0, "testcode/BenchmarkTest00001.py")],
        )
        with tempfile.TemporaryDirectory() as folder:
            path = _write(Path(folder) / "security.sarif", json.dumps(payload))
            findings = bench.load_sarif(path)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].file_stem, "BenchmarkTest00001")
        self.assertEqual(findings[0].cwe, 89)
        self.assertEqual(findings[0].rule_id, "python:sql")

    def test_cwe_from_rule_tag_when_property_absent(self) -> None:
        payload = _sarif(
            [{"id": "python:cmdi", "properties": {"tags": ["security", "external/cwe/cwe-78"]}}],
            [_result("python:cmdi", 0, "testcode/Test00002.py")],
        )
        with tempfile.TemporaryDirectory() as folder:
            path = _write(Path(folder) / "security.sarif", json.dumps(payload))
            findings = bench.load_sarif(path)
        self.assertEqual(findings[0].cwe, 78)

    def test_windows_paths_are_normalized(self) -> None:
        payload = _sarif(
            [{"id": "python:path", "properties": {"cwe": "CWE-22"}}],
            [_result("python:path", 0, "testcode\\Test00003.py")],
        )
        with tempfile.TemporaryDirectory() as folder:
            path = _write(Path(folder) / "security.sarif", json.dumps(payload))
            findings = bench.load_sarif(path)
        self.assertEqual(findings[0].file_stem, "Test00003")


class ScoringTests(unittest.TestCase):
    def _expected(self) -> dict[str, bench.ExpectedCase]:
        return {
            "Probe00001": bench.ExpectedCase("Probe00001", "sqli", 89, True),
            "Probe00002": bench.ExpectedCase("Probe00002", "cmdi", 78, True),
            "Probe00003": bench.ExpectedCase("Probe00003", "xss", 79, False),
            "Probe00004": bench.ExpectedCase("Probe00004", "path", 22, False),
        }

    def test_confusion_matrix_and_youden(self) -> None:
        findings = [
            bench.ReportedFinding("Probe00001", 89, "python:sql"),
            bench.ReportedFinding("Probe00003", 79, "python:xss"),
        ]
        overall, by_category, _ = bench.score(self._expected(), findings)
        self.assertEqual((overall.tp, overall.fn, overall.fp, overall.tn), (1, 1, 1, 1))
        self.assertEqual(overall.tpr(), 0.5)
        self.assertEqual(overall.fpr(), 0.5)
        self.assertEqual(overall.youden(), 0.0)
        self.assertEqual(overall.total, 4)
        self.assertEqual(sorted(cwe for _, cwe in by_category), [22, 78, 79, 89])

    def test_perfect_scanner_scores_one(self) -> None:
        findings = [bench.ReportedFinding("Probe00001", 89, "r")]
        expected = {
            "Probe00001": bench.ExpectedCase("Probe00001", "sqli", 89, True),
            "Probe00002": bench.ExpectedCase("Probe00002", "xss", 79, False),
        }
        overall, _, _ = bench.score(expected, findings)
        self.assertEqual(overall.youden(), 1.0)
        self.assertEqual(overall.precision(), 1.0)

    def test_mismatched_and_outside_findings_are_unmapped(self) -> None:
        findings = [
            bench.ReportedFinding("Probe00001", 22, "wrong-cwe"),
            bench.ReportedFinding("Unknown00001", 89, "outside"),
            bench.ReportedFinding("Probe00001", None, "no-cwe"),
        ]
        overall, _, unmapped = bench.score(self._expected(), findings)
        self.assertEqual(unmapped["mismatchedCwe"], 1)
        self.assertEqual(unmapped["missingCwe"], 1)
        self.assertEqual(unmapped["outsideExpected"], 1)
        self.assertEqual(unmapped["total"], 3)
        self.assertEqual(unmapped["ruleIds"], ["no-cwe", "outside", "wrong-cwe"])
        self.assertEqual(overall.tp, 0)


class ScorecardTests(unittest.TestCase):
    def test_critical_metrics_and_triage(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            expected, sarif = self._inputs(Path(folder))
            expected.write_text(
                HEADER + ",severity\nCase1,sqli,true,89,v0.1,Bench,critical\n"
                "Case2,xss,false,79,v0.1,Bench,\n"
                "Case3,sqli,true,89,v0.1,Bench,critical\n",
                encoding="utf-8",
            )
            payload = json.loads(sarif.read_text(encoding="utf-8"))
            for result in payload["runs"][0]["results"]:
                result["properties"] = {"severity": "critical"}
            sarif.write_text(json.dumps(payload), encoding="utf-8")
            card = bench.build_scorecard(
                expected_path=expected, sarif_path=sarif, benchmark_name="Bench",
                benchmark_version="v0.1", language="python", tool_version="test",
            )
        triage = card["triage"]
        self.assertEqual(triage["reportedFindings"], 3)
        self.assertEqual(triage["casesWithAlerts"], 1)
        self.assertEqual(triage["criticalPrecision"], 0.5)
        self.assertEqual(triage["criticalRecall"], 0.5)

    def _inputs(self, folder: Path) -> tuple[Path, Path]:
        expected = _write(
            folder / "expectedresults.csv",
            HEADER
            + "\nCase1,sqli,true,89,v0.1,Bench\n"
            + "Case2,xss,false,79,v0.1,Bench\n",
        )
        payload = _sarif(
            [
                {"id": "python:sql", "properties": {"cwe": 89}},
                {"id": "python:unrelated", "properties": {"cwe": 614}},
            ],
            [
                _result("python:sql", 0, "testcode/Case1.py"),
                _result("python:unrelated", 1, "testcode/Case1.py"),
                _result("python:unrelated", 1, "elsewhere/Other.py"),
            ],
        )
        sarif = _write(folder / "security.sarif", json.dumps(payload))
        return expected, sarif

    def test_build_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            expected, sarif = self._inputs(Path(folder))
            first = bench.build_scorecard(
                expected_path=expected,
                sarif_path=sarif,
                benchmark_name="Bench",
                benchmark_version="v0.1",
                language="python",
                tool_version="0.5.0",
            )
            second = bench.build_scorecard(
                expected_path=expected,
                sarif_path=sarif,
                benchmark_name="Bench",
                benchmark_version="v0.1",
                language="python",
                tool_version="0.5.0",
            )
        self.assertEqual(
            json.dumps(first, sort_keys=True),
            json.dumps(second, sort_keys=True),
        )
        self.assertEqual(first["summary"]["tp"], 1)
        self.assertEqual(first["summary"]["tn"], 1)
        self.assertEqual(first["unmapped"]["total"], 2)

    def test_rendered_markdown_is_ascii_safe(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            expected, sarif = self._inputs(Path(folder))
            scorecard = bench.build_scorecard(
                expected_path=expected,
                sarif_path=sarif,
                benchmark_name="Bench",
                benchmark_version="v0.1",
                language="python",
                tool_version="0.5.0",
            )
        markdown = bench.render_markdown(scorecard)
        self.assertTrue(all(ord(char) < 128 for char in markdown))

    def test_cli_writes_files_and_enforces_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            expected, sarif = self._inputs(root)
            out = root / "scorecards"
            status = bench.main(
                [
                    "--sarif",
                    str(sarif),
                    "--expected",
                    str(expected),
                    "--benchmark-name",
                    "Bench",
                    "--out-dir",
                    str(out),
                    "--min-youden",
                    "0.5",
                    "--quiet",
                ]
            )
            self.assertEqual(status, 0)
            self.assertTrue((out / "scorecard.json").exists())
            self.assertTrue((out / "scorecard.md").exists())
            data = json.loads((out / "scorecard.json").read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], bench.SCHEMA)
            self.assertEqual(data["summary"]["youden"], 1.0)

            failing = bench.main(
                [
                    "--sarif",
                    str(sarif),
                    "--expected",
                    str(expected),
                    "--min-youden",
                    "1.1",
                    "--quiet",
                ]
            )
            self.assertEqual(failing, 1)

    def test_cli_reports_input_errors(self) -> None:
        status = bench.main(
            [
                "--sarif",
                "missing.sarif",
                "--expected",
                "missing.csv",
                "--quiet",
            ]
        )
        self.assertEqual(status, 2)

    def test_explicit_output_paths_and_stdout_agree(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            expected, sarif = self._inputs(root)
            output_json = root / "json" / "results.json"
            output_markdown = root / "markdown" / "results.md"
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = bench.main([
                    "--expected", str(expected), "--sarif", str(sarif),
                    "--json-out", str(output_json), "--markdown-out", str(output_markdown),
                ])
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(output_json.read_text(encoding="utf-8"))["summary"]["youden"], 1.0)
            self.assertEqual(output_markdown.read_text(encoding="utf-8"), output.getvalue())

    def test_sarif_cwe_fallbacks_keep_results_with_missing_rules(self) -> None:
        rule = {"id": "rule:CWE-89"}
        results = [
            _result("rule:CWE-89", -1, "indexed.py"),
            {**_result("flat", -1, "flat.py"), "properties": {"cwe": "CWE-79"}},
            {**_result("nested", -1, "nested.py"), "properties": {"rule": {"cwe": "CWE-78"}}},
            _result("standalone:CWE-22", -1, "fallback.py"),
            _result("unknown", -1, "unknown.py"),
            _result("unknown", -1, ""),
        ]
        with tempfile.TemporaryDirectory() as folder:
            report = _write(Path(folder) / "report.sarif", json.dumps(_sarif([rule], results)))
            findings = bench.load_sarif(report)
        self.assertEqual({finding.file_stem: finding.cwe for finding in findings}, {
            "fallback": 22, "flat": 79, "indexed": 89, "nested": 78, "unknown": None,
        })


if __name__ == "__main__":
    unittest.main()
