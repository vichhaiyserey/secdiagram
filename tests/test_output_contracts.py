"""Deterministic CLI output contracts and JSON-Schema validation.

Each machine-readable artifact is generated twice and compared byte-for-byte,
then validated against the published schema. These tests are the packaging
contract: a VSIX build can cache and diff these files safely.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from secdiagram_core.cli import main
from secdiagram_core.schemas import (
    SCHEMA_NAMES,
    build_schema,
    render_schema,
    validate_instance,
)

FIXTURE = Path(__file__).parent / "fixtures" / "sample_app"
REPO_ROOT = Path(__file__).resolve().parents[1]
COMMITTED_SCHEMAS = REPO_ROOT / "schemas"


def _run(*args: str) -> tuple[int, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(list(args))
    return code, stdout.getvalue() + stderr.getvalue()


class OutputContractTests(unittest.TestCase):
    def _generate(self, out: Path) -> None:
        code, output = _run(
            "--dir",
            str(FIXTURE),
            "--out",
            str(out),
            "--format",
            "json,sarif,md,mermaid,html",
            "--offline",
            "--jobs",
            "1",
            "--quiet",
        )
        self.assertEqual(code, 0, output)

    def test_outputs_are_byte_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "first"
            second = Path(tmp) / "second"
            self._generate(first)
            self._generate(second)
            names = [
                "graph.json",
                "security.sarif",
                "ARCHITECTURE.md",
                "diagram.mmd",
                "diagram-highlevel.mmd",
                "report.html",
            ]
            for name in names:
                with self.subTest(artifact=name):
                    left = (first / name).read_bytes()
                    right = (second / name).read_bytes()
                    self.assertEqual(left, right, f"{name} is not deterministic")
                    self.assertGreater(len(left), 0)

    def test_machine_outputs_match_published_schemas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            self._generate(out)
            pairs = {
                "graph.json": "graph",
                "security.sarif": "sarif",
                "threat-model.json": "threat-model",
            }
            for filename, schema_name in pairs.items():
                with self.subTest(artifact=filename):
                    instance = json.loads((out / filename).read_text(encoding="utf-8"))
                    errors = validate_instance(instance, build_schema(schema_name))
                    self.assertEqual(errors, [], f"{filename}: {errors[:5]}")

    def test_json_console_envelope_matches_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                code = main(
                    [
                        "--dir",
                        str(FIXTURE),
                        "--out",
                        str(Path(tmp) / "out"),
                        "--format",
                        "json",
                        "--offline",
                        "--jobs",
                        "1",
                        "--output",
                        "json",
                        "--quiet",
                    ]
                )
            self.assertEqual(code, 0)
            envelope = json.loads(stdout.getvalue())
            errors = validate_instance(envelope, build_schema("cli-envelope"))
            self.assertEqual(errors, [], errors[:5])

    def test_committed_schemas_match_generated(self) -> None:
        self.assertTrue(COMMITTED_SCHEMAS.is_dir(), "schemas/ directory is missing")
        for name in SCHEMA_NAMES:
            with self.subTest(schema=name):
                path = COMMITTED_SCHEMAS / f"{name}.schema.json"
                self.assertTrue(path.is_file(), f"missing committed schema {path.name}")
                self.assertEqual(path.read_text(encoding="utf-8"), render_schema(name))

    def test_schema_command_lists_and_exports(self) -> None:
        code, output = _run("schema", "--list")
        self.assertEqual(code, 0)
        self.assertEqual(output.split(), list(SCHEMA_NAMES))
        with tempfile.TemporaryDirectory() as tmp:
            code, output = _run("schema", "--out", tmp)
            self.assertEqual(code, 0, output)
            self.assertEqual(len(list(Path(tmp).glob("*.schema.json"))), len(SCHEMA_NAMES))


if __name__ == "__main__":
    unittest.main()
