from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts import benchmark_policy


class ShadowPolicyBenchmarkTests(unittest.TestCase):
    def test_golden_scans_and_determinism(self) -> None:
        result = benchmark_policy.benchmark(benchmark_policy.DEFAULT_MANIFEST)
        self.assertEqual(result, benchmark_policy.benchmark(benchmark_policy.DEFAULT_MANIFEST))
        self.assertEqual(result["expected_pass_scans"], 2)
        self.assertEqual(result["expected_block_scans"], 2)
        self.assertEqual(result["false_blocks_per_100_pass_scans"], 0.0)
        self.assertEqual(result["missed_blocks_per_100_block_scans"], 0.0)
        self.assertTrue(all(case["shadow_exit_code"] == 0 for case in result["cases"]))
        by_id = {case["id"]: case for case in result["cases"]}
        self.assertFalse(by_id["ambiguous-runtime-route"]["would_block"])
        self.assertGreater(by_id["ambiguous-runtime-route"]["review_findings"], 0)
        self.assertTrue(by_id["unique-runtime-route"]["would_block"])

    def test_check_reports_both_error_types(self) -> None:
        cases = [
            {"id": "miss", "root": "clean", "expected_block": True, "reason": "Exercise a missed block."},
            {"id": "false", "root": "positive", "expected_block": False, "reason": "Exercise a false block."},
        ]
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()) as stdout:
            root = Path(directory)
            fixtures = benchmark_policy.DEFAULT_MANIFEST.parent
            shutil.copytree(fixtures / "security_corpus", root / "clean")
            shutil.copytree(fixtures / "policy_corpus", root / "positive")
            manifest = root / "cases.json"
            manifest.write_text(json.dumps({"cases": cases}), encoding="utf-8")
            previous = Path.cwd()
            os.chdir(root)
            try:
                status = benchmark_policy.main(["--manifest", str(manifest), "--check"])
            finally:
                os.chdir(previous)
            self.assertEqual(status, 1)
            report = json.loads(stdout.getvalue())
        self.assertEqual(report["false_blocks"], ["false"])
        self.assertEqual(report["missed_blocks"], ["miss"])
        self.assertEqual(report["false_blocks_per_100_pass_scans"], 100.0)
        self.assertEqual(report["missed_blocks_per_100_block_scans"], 100.0)
        self.assertTrue(all(case["shadow_exit_code"] == 0 for case in report["cases"]))

    def test_empty_denominator_and_incomplete_scan(self) -> None:
        case = {"id": "clean", "root": "repo", "expected_block": False, "reason": "A clean fixture."}
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()) as stderr:
            root = Path(directory)
            repo = root / "repo"
            repo.mkdir()
            source = repo / "app.py"
            source.write_text("print('hello')\n", encoding="utf-8")
            manifest = root / "cases.json"
            manifest.write_text(json.dumps({"cases": [case]}), encoding="utf-8")
            previous = Path.cwd()
            os.chdir(root)
            try:
                report = benchmark_policy.benchmark(manifest)
                self.assertIsNone(report["missed_blocks_per_100_block_scans"])
                unsupported = repo / "app.rb"
                unsupported.write_text("puts 'hello'\n", encoding="utf-8")
                self.assertEqual(benchmark_policy.main(["--manifest", str(manifest)]), 2)
                self.assertIn("scan coverage is incomplete", stderr.getvalue())
                unsupported.unlink()
                stderr.truncate(0)
                stderr.seek(0)
                source.write_text("def incomplete(\n", encoding="utf-8")
                self.assertEqual(benchmark_policy.main(["--manifest", str(manifest)]), 2)
                self.assertIn("scan coverage is incomplete", stderr.getvalue())
            finally:
                os.chdir(previous)

    def test_manifest_outside_trusted_roots_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "cases.json"
            manifest.write_text(json.dumps({"cases": []}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "manifest must be inside"):
                benchmark_policy.load_cases(manifest)
