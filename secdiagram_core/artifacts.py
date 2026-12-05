"""Artifact emission: render and write the selected output files deterministically.

This module is the single seam for CLI output. It owns the format-to-filename
catalogue, rendering, path preflight, writing and output-size checks, and returns
the ordered paths it wrote. Callers (single-repo and workspace modes) pass a
typed request; they do not render or write these artifacts themselves.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .high_level import HighLevelArchitecture, render_mermaid_highlevel
from .limits import ResourceLimitError, check_output_size
from .model import Graph
from .path_safety import UnsafePathError, assert_not_source_overwrite, ensure_safe_output
from .render_json import render_json
from .render_markdown import render_markdown
from .render_mermaid import render_mermaid
from .render_sarif import render_sarif
from .taint_flows import render_taint_mermaid
from .threat_model import Threat, render_threat_model
from .threat_review import build_threat_snapshot, render_snapshot

__all__ = [
    "ArtifactEmissionError",
    "ArtifactOptions",
    "ArtifactRequest",
    "RenderedDocument",
    "detail_diagram",
    "emit_artifacts",
    "highlevel_diagram",
]


@dataclass(frozen=True, slots=True)
class RenderedDocument:
    """One rendered artifact: a relative filename and its content."""

    filename: str
    text: str


@dataclass(frozen=True, slots=True)
class ArtifactOptions:
    """Emission knobs normalized by the caller (no CLI strings or Namespaces)."""

    formats: frozenset[str]
    detail: str = "architecture"
    direction: str = "TB"
    theme: str = "modern"
    link_base: str | None = None
    max_diagram_nodes: int = 150
    security: bool = True
    max_output_bytes: int = 0


@dataclass(frozen=True, slots=True)
class ArtifactRequest:
    """Everything artifact emission needs, and nothing else."""

    out: Path
    root: Path
    rel_files: Sequence[str]
    graph: Graph
    hla: HighLevelArchitecture
    meta: Mapping[str, Any]
    options: ArtifactOptions
    threats: Sequence[Threat] = ()
    documents: Sequence[RenderedDocument] = ()


class ArtifactEmissionError(Exception):
    """Failure while rendering, preflighting, writing or size-checking artifacts."""

    def __init__(self, stage: str, cause: BaseException, written: Sequence[Path] = ()) -> None:
        super().__init__(f"{stage} failed: {cause}")
        self.stage = stage
        self.cause = cause
        self.written = tuple(written)


def highlevel_diagram(hla: HighLevelArchitecture, options: ArtifactOptions) -> str:
    """Render the high-level Mermaid projection once for all consumers."""
    direction = options.direction if options.direction == "LR" else "TB"
    return render_mermaid_highlevel(hla, direction=direction, theme=options.theme)


def detail_diagram(graph: Graph, hla: HighLevelArchitecture, options: ArtifactOptions) -> str:
    """Render the detail Mermaid projection, or the high-level one when requested."""
    if options.detail in {"high-level", "overview"}:
        return highlevel_diagram(hla, options)
    return render_mermaid(
        graph,
        link_base=options.link_base,
        detail=options.detail,
        direction=options.direction,
        theme=options.theme,
        max_diagram_nodes=options.max_diagram_nodes,
    )


def _render_documents(request: ArtifactRequest) -> list[RenderedDocument]:
    options = request.options
    formats = options.formats
    documents = list(request.documents)
    highlevel = highlevel_diagram(request.hla, options)

    if options.security and {"json", "md"} & formats:
        threats = list(request.threats)
        documents.append(
            RenderedDocument(
                "threat-model.json",
                render_snapshot(build_threat_snapshot(request.graph, threats)),
            )
        )
        if "md" in formats:
            documents.append(
                RenderedDocument("THREAT_MODEL.md", render_threat_model(request.graph, threats))
            )
    if "json" in formats:
        documents.append(RenderedDocument("graph.json", render_json(request.graph)))
    if "md" in formats:
        documents.append(
            RenderedDocument(
                "ARCHITECTURE.md",
                render_markdown(request.graph, dict(request.meta), high_level_mermaid=highlevel),
            )
        )
    if "mermaid" in formats:
        documents.append(
            RenderedDocument("diagram.mmd", detail_diagram(request.graph, request.hla, options))
        )
        documents.append(RenderedDocument("diagram-highlevel.mmd", highlevel))
        documents.append(RenderedDocument("diagram-taint.mmd", render_taint_mermaid(request.graph)))
    if "sarif" in formats:
        documents.append(RenderedDocument("security.sarif", render_sarif(request.graph)))
    return documents


def emit_artifacts(request: ArtifactRequest) -> list[Path]:
    """Render, preflight, write and size-check the requested artifacts.

    Emits in a fixed catalogue order and returns the written paths in that order.
    Fail-fast: the first render, preflight, write or size failure raises
    ``ArtifactEmissionError`` carrying the paths already written. Files are never
    deleted; callers report what survived instead of rolling back user output.
    """
    try:
        documents = _render_documents(request)
    except Exception as exc:  # render boundary: translate renderer failures
        raise ArtifactEmissionError("render", exc) from exc

    written: list[Path] = []
    try:
        request.out.mkdir(parents=True, exist_ok=True)
        for document in documents:
            target = request.out / document.filename
            ensure_safe_output(target, request.out)
            assert_not_source_overwrite(target, request.root, request.rel_files)
    except (UnsafePathError, OSError) as exc:
        raise ArtifactEmissionError("preflight", exc, written) from exc

    for document in documents:
        target = request.out / document.filename
        try:
            target.write_text(document.text, encoding="utf-8", newline="\n")
        except OSError as exc:
            raise ArtifactEmissionError("write", exc, written) from exc
        written.append(target)

    for target in written:
        try:
            check_output_size(target, request.options.max_output_bytes)
        except ResourceLimitError as exc:
            raise ArtifactEmissionError("size", exc, written) from exc
    return written
