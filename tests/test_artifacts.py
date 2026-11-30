from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from secdiagram_core.artifacts import (
    ArtifactEmissionError,
    ArtifactOptions,
    ArtifactRequest,
    RenderedDocument,
    detail_diagram,
    emit_artifacts,
    highlevel_diagram,
)
from secdiagram_core.cli import main
from secdiagram_core.high_level import HighLevelArchitecture, Subsystem
from secdiagram_core.model import Graph, Node

ALL_FORMATS = frozenset({"json", "md", "mermaid", "sarif"})
CATALOGUE = [
    "workspace.json",
    "threat-model.json",
    "THREAT_MODEL.md",
    "graph.json",
    "ARCHITECTURE.md",
    "diagram.mmd",
    "diagram-highlevel.mmd",
    "diagram-taint.mmd",
    "security.sarif",
]


def _graph() -> Graph:
    graph = Graph()
    graph.nodes["app"] = Node("app", "module", "app", "app", path="app.py", line=1, feature="app")
    return graph


def _hla() -> HighLevelArchitecture:
    return HighLevelArchitecture(
        [Subsystem(id="app", name="App", tier="services", kind="service", technology="Python")]
    )


def _request(out: Path, root: Path, options: ArtifactOptions, **overrides) -> ArtifactRequest:
    values = {
        "out": out,
        "root": root,
        "rel_files": [],
        "graph": _graph(),
        "hla": _hla(),
        "meta": {"name": "demo"},
        "options": options,
        "documents": (RenderedDocument("workspace.json", "{}\n"),),
    }
    values.update(overrides)
    return ArtifactRequest(**values)


class ArtifactEmissionTests(unittest.TestCase):
    def test_catalogue_order_and_selected_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            written = emit_artifacts(_request(out, Path(tmp), ArtifactOptions(formats=ALL_FORMATS)))
            self.assertEqual([path.name for path in written], CATALOGUE)
            self.assertEqual(sorted(path.name for path in out.iterdir()), sorted(CATALOGUE))

    def test_security_off_omits_threat_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            written = emit_artifacts(
                _request(out, Path(tmp), ArtifactOptions(formats=ALL_FORMATS, security=False))
            )
            names = [path.name for path in written]
            self.assertNotIn("THREAT_MODEL.md", names)
            self.assertNotIn("threat-model.json", names)
            self.assertEqual(names, ["workspace.json", "graph.json", "ARCHITECTURE.md", "diagram.mmd", "diagram-highlevel.mmd", "diagram-taint.mmd", "security.sarif"])

    def test_deterministic_output_across_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "first"
            second = Path(tmp) / "second"
            emit_artifacts(_request(first, Path(tmp), ArtifactOptions(formats=ALL_FORMATS)))
            emit_artifacts(_request(second, Path(tmp), ArtifactOptions(formats=ALL_FORMATS)))
            for name in CATALOGUE:
                self.assertEqual(
                    (first / name).read_bytes(),
                    (second / name).read_bytes(),
                    name,
                )

    def test_high_level_detail_reuses_highlevel_projection(self) -> None:
        options = ArtifactOptions(formats=frozenset({"mermaid"}), detail="high-level")
        self.assertEqual(detail_diagram(_graph(), _hla(), options), highlevel_diagram(_hla(), options))

    def test_preflight_rejects_escaping_document_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            request = _request(
                out,
                Path(tmp),
                ArtifactOptions(formats=frozenset({"json"})),
                documents=(RenderedDocument("../escape.json", "{}\n"),),
            )
            with self.assertRaises(ArtifactEmissionError) as raised:
                emit_artifacts(request)
            self.assertEqual(raised.exception.stage, "preflight")
            self.assertFalse((Path(tmp) / "escape.json").exists())

    def test_preflight_rejects_source_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "graph.json").write_text("source\n", encoding="utf-8")
            request = _request(
                root,
                root,
                ArtifactOptions(formats=frozenset({"json"})),
                rel_files=["graph.json"],
                documents=(),
            )
            with self.assertRaises(ArtifactEmissionError) as raised:
                emit_artifacts(request)
            self.assertEqual(raised.exception.stage, "preflight")
            self.assertEqual((root / "graph.json").read_text(encoding="utf-8"), "source\n")

    def test_write_failure_reports_write_stage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            request = _request(out, Path(tmp), ArtifactOptions(formats=frozenset({"json"})))
            with mock.patch.object(Path, "write_text", side_effect=OSError("disk full")):
                with self.assertRaises(ArtifactEmissionError) as raised:
                    emit_artifacts(request)
            self.assertEqual(raised.exception.stage, "write")
            self.assertEqual(raised.exception.written, ())

    def test_render_failure_reports_render_stage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            request = _request(out, Path(tmp), ArtifactOptions(formats=frozenset({"json"})))
            with mock.patch("secdiagram_core.artifacts.render_json", side_effect=RuntimeError("boom")):
                with self.assertRaises(ArtifactEmissionError) as raised:
                    emit_artifacts(request)
            self.assertEqual(raised.exception.stage, "render")
            self.assertFalse(out.exists())

    def test_size_limit_reports_size_stage_and_keeps_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            request = _request(
                out,
                Path(tmp),
                ArtifactOptions(formats=frozenset({"json"}), max_output_bytes=1),
            )
            with self.assertRaises(ArtifactEmissionError) as raised:
                emit_artifacts(request)
            self.assertEqual(raised.exception.stage, "size")
            self.assertTrue((out / "workspace.json").exists())
            self.assertTrue((out / "graph.json").exists())


class WorkspaceArtifactParityTests(unittest.TestCase):
    def _run(self, args: list[str]) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_workspace_emits_shared_catalogue(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp) / "workspace", Path(tmp) / "out"
            service = root / "service"
            service.mkdir(parents=True)
            (service / "main.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            code, _, err = self._run(
                ["--workspace", str(root), "--out", str(out), "--format", "json,md,mermaid,sarif", "--no-security"]
            )
            self.assertEqual(code, 0, err)
            for name in ("workspace.json", "graph.json", "ARCHITECTURE.md", "diagram.mmd", "diagram-highlevel.mmd", "diagram-taint.mmd", "security.sarif"):
                self.assertTrue((out / name).exists(), name)

    def test_workspace_honors_output_size_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp) / "workspace", Path(tmp) / "out"
            service = root / "service"
            service.mkdir(parents=True)
            (service / "main.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            code, _, err = self._run(
                ["--workspace", str(root), "--out", str(out), "--format", "json", "--no-security", "--max-output-bytes", "1"]
            )
            self.assertEqual(code, 1, err)
            self.assertIn("size", err)


if __name__ == "__main__":
    unittest.main()
