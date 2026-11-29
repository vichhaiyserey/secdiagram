"""Path-safety contracts: traversal, symlink escape, overwrite, filenames."""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path

from secdiagram_core.cli import main
from secdiagram_core.discover import discover
from secdiagram_core.path_safety import (
    UnsafePathError,
    assert_not_source_overwrite,
    ensure_safe_output,
    is_within,
    safe_filename,
)
from secdiagram_core.workspace import discover_workspace


class PathSafetyHelpersTests(unittest.TestCase):
    def test_is_within(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            inside = root / "a" / "b.py"
            outside = Path(tmp) / "outside.py"
            inside.parent.mkdir(parents=True)
            inside.write_text("x=1", encoding="utf-8")
            outside.write_text("x=1", encoding="utf-8")
            self.assertTrue(is_within(inside, root))
            self.assertFalse(is_within(outside, root))

    def test_safe_filename_strips_traversal_and_separators(self) -> None:
        cases = {
            "../../etc/passwd": "passwd",
            "..\\..\\windows\\system32\\config": "config",
            "/absolute/report.json": "report.json",
            "..": "report",
            "": "report",
            "weird name?.json": "weird_name_.json",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(safe_filename(raw), expected)

    def test_ensure_safe_output_rejects_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            out.mkdir()
            with self.assertRaises(UnsafePathError):
                ensure_safe_output(out / ".." / "escape.json", out)
            with self.assertRaises(UnsafePathError):
                ensure_safe_output(out / "sub" / "nested.json", out)

    def test_ensure_safe_output_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            out.mkdir()
            target = out / "graph.json"
            outside = Path(tmp) / "outside.json"
            outside.write_text("{}", encoding="utf-8")
            try:
                target.symlink_to(outside)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"symlink creation unavailable: {exc}")
            with self.assertRaises(UnsafePathError):
                ensure_safe_output(target, out)

    def test_assert_not_source_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "graph.json"
            source.write_text("{}", encoding="utf-8")
            with self.assertRaises(UnsafePathError):
                assert_not_source_overwrite(source, root, ["graph.json"])
            # A file outside the input set is allowed.
            assert_not_source_overwrite(root / "diagram.mmd", root, ["graph.json"])


class PathSafetyIntegrationTests(unittest.TestCase):
    def _run(self, *args: str) -> tuple[int, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(list(args))
        return code, stdout.getvalue() + stderr.getvalue()

    def test_cli_refuses_to_overwrite_analyzed_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def work():\n    return 1\n", encoding="utf-8")
            (root / "graph.json").write_text('{"keep": true}\n', encoding="utf-8")
            code, output = self._run(
                "--dir", str(root), "--out", str(root), "--format", "json", "--quiet"
            )
            self.assertEqual(code, 1, output)
            self.assertIn("refusing to overwrite analyzed source file", output)
            self.assertEqual((root / "graph.json").read_text(encoding="utf-8"), '{"keep": true}\n')

    def test_symlink_escape_is_skipped_by_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            (root / "app.py").write_text("x = 1\n", encoding="utf-8")
            outside = Path(tmp) / "secret.py"
            outside.write_text("secret = 1\n", encoding="utf-8")
            link = root / "linked.py"
            try:
                os.symlink(outside, link)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"symlink creation unavailable: {exc}")
            info = discover(root)
            self.assertNotIn("linked.py", info.rel_files)
            self.assertTrue(any("symlink outside root" in item for item in info.skipped))

    def test_workspace_rejects_repo_outside_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            root.mkdir()
            inside = root / "svc"
            inside.mkdir()
            (inside / "app.py").write_text("x = 1\n", encoding="utf-8")
            outside = Path(tmp) / "outside"
            outside.mkdir()
            (outside / "app.py").write_text("x = 1\n", encoding="utf-8")
            workspace = discover_workspace(root, repo_paths=[outside, inside])
            names = {repo.name for repo in workspace.repos}
            self.assertIn("svc", names)
            self.assertNotIn("outside", names)


if __name__ == "__main__":
    unittest.main()
