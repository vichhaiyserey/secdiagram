"""Unit and CLI tests for deterministic resource-limit guards."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from secdiagram_core.cli import main
from secdiagram_core.limits import (
    Deadline,
    MemoryCeiling,
    ResourceGuard,
    ResourceLimitError,
    check_output_size,
)

FIXTURE = Path(__file__).parent / "fixtures" / "sample_app"


def _run(*args: str) -> tuple[int, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(list(args))
    return code, stdout.getvalue() + stderr.getvalue()


class ResourceLimitsTests(unittest.TestCase):
    def test_deadline_expires(self) -> None:
        clock = iter([10.0, 10.5, 12.1])
        with mock.patch("secdiagram_core.limits.time.monotonic", side_effect=clock):
            deadline = Deadline(1.0)
            deadline.start()
            deadline.check()
            with self.assertRaises(ResourceLimitError):
                deadline.check()

    def test_memory_ceiling_checks_rss(self) -> None:
        ceiling = MemoryCeiling(10)
        with mock.patch("secdiagram_core.limits.process_rss_bytes", return_value=20 * 1024 * 1024):
            with self.assertRaises(ResourceLimitError):
                ceiling.check()
        with mock.patch("secdiagram_core.limits.process_rss_bytes", return_value=5 * 1024 * 1024):
            ceiling.check()

    def test_check_output_size_enforces_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "out.json"
            artifact.write_bytes(b"x" * 100)
            check_output_size(artifact, 0)
            check_output_size(artifact, 100)
            with self.assertRaises(ResourceLimitError):
                check_output_size(artifact, 99)

    def test_guard_bundles_deadline_and_memory(self) -> None:
        with mock.patch("secdiagram_core.limits.time.monotonic", side_effect=[1.0, 1.2, 5.0]):
            guard = ResourceGuard.from_values(scan_timeout=1.0, max_memory_mb=64)
            with mock.patch("secdiagram_core.limits.process_rss_bytes", return_value=1024):
                guard.check()
                with self.assertRaises(ResourceLimitError):
                    guard.check()

    def test_cli_enforces_file_limits_and_output_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, output = _run(
                "--dir",
                str(FIXTURE),
                "--out",
                str(Path(tmp) / "out1"),
                "--format",
                "json",
                "--offline",
                "--max-files",
                "1",
            )
            self.assertEqual(code, 0, output)
            self.assertIn("file limit", output.lower())

            code, output = _run(
                "--dir",
                str(FIXTURE),
                "--out",
                str(Path(tmp) / "out2"),
                "--format",
                "json",
                "--offline",
                "--max-output-bytes",
                "10",
            )
            self.assertEqual(code, 1, output)
            self.assertIn("output", output.lower())


if __name__ == "__main__":
    unittest.main()
