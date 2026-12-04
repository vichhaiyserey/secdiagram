"""secdiagram: deterministic architecture and security graphs for Python, .NET, Node.js, and polyglot repositories."""

from __future__ import annotations

from typing import Any

__version__ = "0.5.0"
SCHEMA_VERSION = 1
SCHEMA_FEATURES = (
    "finding.assessment/v1",
    "finding.rule/v1",
    "finding.provenance/v1",
    "finding.remediation/v1",
    "finding.provenance/v2",
    "analysis.coverage/v1",
    "analysis.swift/v1",
    "analysis.application/v1",
    "finding.application_context/v1",
    "finding.lifecycle/v1",
    "evidence.snapshot/v1",
    "remediation.backlog/v1",
)

from .analyzer import AnalysisConfig, AnalysisResult, analyze, run_analysis
from .backlog import (
    build_backlog,
    render_backlog_json,
    render_backlog_markdown,
    render_github_issues,
    render_gitlab_issues,
    render_jira_issues,
)
from .config import SecdiagramConfig, load_config
from .evidence_model import (
    EvidenceSnapshotError,
    build_evidence_snapshot,
    canonical_finding,
    correlation_key,
    dedupe_key,
    group_findings,
    load_evidence_snapshot,
    load_lifecycle,
    verify_evidence_snapshot,
    write_evidence_snapshot,
)
from .frameworks import register_framework, register_sanitizer, register_sink
from .high_level import (
    HighLevelArchitecture,
    Subsystem,
    SubsystemConnection,
    build_high_level_architecture,
    render_mermaid_highlevel,
)
from .model import (
    DependencyReachabilitySummary,
    Edge,
    Finding,
    Graph,
    Loc,
    Node,
    TaintTrace,
)
from .protocols import (
    LanguageIndexer,
    ReportExporter,
    SecurityRuleProvider,
    get_registered_exporters,
    get_registered_indexers,
    get_registered_security_providers,
    register_exporter,
    register_indexer,
    register_security_provider,
    reset_registries,
    unregister_exporter,
    unregister_indexer,
    unregister_security_provider,
)
from .render_image import ImageRenderError, render_image
from .render_mermaid import render_mermaid as _render_mermaid_graph
from .render_vex import render_vex
from .server import BasicAuthenticator, NoOpAuthenticator, create_server, serve


def render_mermaid(
    target: Any,
    *,
    direction: str = "TD",
    theme: str = "modern",
    detail: str = "architecture",
    link_base: str | None = None,
    max_diagram_nodes: int = 200,
    **kwargs: Any,
) -> str:
    """Polymorphic Mermaid renderer supporting AnalysisResult, HighLevelArchitecture, or Graph."""
    if isinstance(target, HighLevelArchitecture):
        return render_mermaid_highlevel(
            target,
            direction="TB" if direction in {"TB", "TD"} else "LR",
            theme=theme,
        )
    if hasattr(target, "graph") and isinstance(target.graph, Graph):
        return _render_mermaid_graph(
            target.graph,
            direction=direction,
            theme=theme,
            detail=detail,
            link_base=link_base,
            max_diagram_nodes=max_diagram_nodes,
        )
    if isinstance(target, Graph):
        return _render_mermaid_graph(
            target,
            direction=direction,
            theme=theme,
            detail=detail,
            link_base=link_base,
            max_diagram_nodes=max_diagram_nodes,
        )
    raise TypeError(
        f"render_mermaid expected Graph, AnalysisResult, or HighLevelArchitecture, got {type(target).__name__}"
    )


__all__ = [
    "__version__",
    "SCHEMA_VERSION",
    "SCHEMA_FEATURES",
    "analyze",
    "run_analysis",
    "AnalysisConfig",
    "AnalysisResult",
    "render_mermaid",
    "render_mermaid_highlevel",
    "render_vex",
    "render_image",
    "ImageRenderError",
    "build_evidence_snapshot",
    "write_evidence_snapshot",
    "load_evidence_snapshot",
    "verify_evidence_snapshot",
    "canonical_finding",
    "group_findings",
    "dedupe_key",
    "correlation_key",
    "load_lifecycle",
    "EvidenceSnapshotError",
    "build_backlog",
    "render_backlog_json",
    "render_backlog_markdown",
    "render_jira_issues",
    "render_gitlab_issues",
    "render_github_issues",
    "HighLevelArchitecture",
    "Subsystem",
    "SubsystemConnection",
    "build_high_level_architecture",
    "Graph",
    "Node",
    "Edge",
    "Finding",
    "Loc",
    "TaintTrace",
    "DependencyReachabilitySummary",
    "register_framework",
    "register_sanitizer",
    "register_sink",
    "create_server",
    "serve",
    "load_config",
    "SecdiagramConfig",
    "BasicAuthenticator",
    "NoOpAuthenticator",
    "LanguageIndexer",
    "SecurityRuleProvider",
    "ReportExporter",
    "register_indexer",
    "unregister_indexer",
    "get_registered_indexers",
    "register_security_provider",
    "unregister_security_provider",
    "get_registered_security_providers",
    "register_exporter",
    "unregister_exporter",
    "get_registered_exporters",
    "reset_registries",
]
