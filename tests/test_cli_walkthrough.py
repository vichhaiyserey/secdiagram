from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from secdiagram_core.cli import main


class WalkthroughTests(unittest.TestCase):
    def run_walkthrough(self, *answers: str) -> tuple[int, str]:
        output = io.StringIO()
        with (
            patch("builtins.input", side_effect=answers),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
        ):
            status = main(["walkthrough"])
        return status, output.getvalue()

    def test_example_previews_both_reports_and_retries_invalid_choice(self) -> None:
        status, output = self.run_walkthrough("bad", "1", "3", "1", "1")
        self.assertEqual(status, 0, output)
        self.assertIn("Choose a number", output)
        self.assertIn("Evidence appendix", output)
        self.assertIn("list_books", output)
        self.assertIn("review scan coverage", output)

    def test_repository_saves_security_evidence_to_new_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source with spaces"
            source.mkdir()
            (source / "service.py").write_text("def hello():\n    return 'hello'\n", encoding="utf-8")
            out = root / "reports"
            status, output = self.run_walkthrough("2", str(source), "2", "2", str(out), "1")
            self.assertEqual(status, 0, output)
            self.assertTrue((out / "SECURITY_REVIEW.md").is_file())
            self.assertTrue((out / "security.sarif").is_file())
            self.assertFalse((out / "ARCHITECTURE.md").exists())

    def test_cancel_creates_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "reports"
            status, output = self.run_walkthrough("1", "1", "2", str(out), "2")
            self.assertEqual(status, 0, output)
            self.assertFalse(out.exists())

    def test_end_of_input_cancels_cleanly(self) -> None:
        with patch("builtins.input", side_effect=EOFError):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["walkthrough"]), 130)
