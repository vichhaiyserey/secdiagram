"""Tests for ``secdiagram doctor`` diagnostics."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from secdiagram_core.cli import main

FIXTURE = Path(__file__).parent / "fixtures" / "sample_app"


def _run(*args: str) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(list(args))
    return code, stdout.getvalue(), stderr.getvalue()


class DoctorTests(unittest.TestCase):
    def test_doctor_json_passes_on_valid_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            code, stdout, stderr = _run("doctor", str(FIXTURE), "--out", str(out_dir), "--json")
            self.assertEqual(code, 0, stderr)
            payload = json.loads(stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["schema_version"], 1)
            names = {item["name"] for item in payload["checks"]}
            self.assertIn("python", names)
            self.assertIn("workspace", names)
            self.assertIn("output", names)
            self.assertIn("policy", names)

    def test_doctor_fails_on_missing_workspace_or_invalid_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            code, stdout, _ = _run("doctor", str(missing), "--out", str(Path(tmp) / "out"), "--json")
            self.assertEqual(code, 1)
            payload = json.loads(stdout)
            self.assertFalse(payload["ok"])

            missing_policy = Path(tmp) / "missing-policy.yaml"
            code, stdout, _ = _run(
                "doctor",
                str(FIXTURE),
                "--out",
                str(Path(tmp) / "out2"),
                "--policy",
                str(missing_policy),
                "--json",
            )
            self.assertEqual(code, 1)
            payload = json.loads(stdout)
            self.assertFalse(payload["ok"])


if __name__ == "__main__":
    unittest.main()
