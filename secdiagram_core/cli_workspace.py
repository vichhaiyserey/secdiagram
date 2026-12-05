"""Workspace-mode orchestration and shared output/validation helpers for the CLI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .artifacts import (
    ArtifactEmissionError,
    ArtifactOptions,
    ArtifactRequest,
    RenderedDocument,
    emit_artifacts,
)
from .cli_parser import _normalize_cli_path
from .diagram_model import build_diagram_model
from .diagram_quality import (
    SEVERITY_ORDER,
    analyze_diagram_quality,
    format_quality_report,
    has_errors,
)
from .high_level import HighLevelArchitecture
from .model import Graph
from .render_mermaid import build_mermaid_model
from .risk import score_findings
from .threat_model import build_threat_model, summarize_threat_model
from .threat_review import threat_analysis_context


def _parse_role_args(role_args: list[str]) -> dict[str, str]:
    """Parse ``--role REPO=ROLE`` arguments into a dict."""
    manual_roles: dict[str, str] = {}
    for item in role_args:
        if "=" not in item:
            continue
        name, _, role = item.partition("=")
        name = name.strip()
        role = role.strip().lower()
        if name and role:
            manual_roles[name] = role
    return manual_roles


def _workspace_source_files(ws_result: Any, workspace_root: Path) -> list[str]:
    """Return analyzed files relative to the workspace root for overwrite checks."""
    root = workspace_root.resolve()
    files: set[str] = set()
    for result in ws_result.per_repo.values():
        try:
            prefix = result.repo.root.resolve().relative_to(root).as_posix()
        except (OSError, ValueError):
            continue
        for rel in result.repo.rel_files:
            files.add(rel if prefix == "." else f"{prefix}/{rel}")
    return sorted(files)


def _validate_diagrams(graph: Graph, hla: HighLevelArchitecture, args: argparse.Namespace) -> bool:
    """Validate the primary projection and accompanying high-level diagram before writes."""
    models = [build_diagram_model(graph, hla)]
    if args.diagram_detail not in {"high-level", "overview"}:
        models.append(build_mermaid_model(graph, args.diagram_detail, args.max_diagram_nodes))
    issues = sorted(
        {issue for model in models for issue in analyze_diagram_quality(model)},
        key=lambda issue: (SEVERITY_ORDER.get(issue.severity, 9), issue.code, issue.subjects, issue.message),
    )
    for line in format_quality_report(issues):
        print(line)
    if has_errors(issues):
        print("secdiagram: diagram validation failed; rendering skipped", file=sys.stderr)
        return False
    return True


def _run_workspace_mode(args: argparse.Namespace, out: Path, cache_dir: Path | None) -> int:
    """Handle the --workspace flag: analyze multiple repos as a unified product."""
    from .analyzer import run_workspace_analysis
    from .high_level import build_high_level_architecture
    from .workspace import VALID_ROLES

    workspace_root = _normalize_cli_path(args.workspace)
    manual_roles = _parse_role_args(args.role)

    for repo_name, role in manual_roles.items():
        if role not in VALID_ROLES:
            print(
                f"secdiagram: invalid role '{role}' for repo '{repo_name}'; "
                f"valid roles: {', '.join(sorted(VALID_ROLES))}",
                file=sys.stderr,
            )
            return 1

    try:
        ws_result = run_workspace_analysis(
            workspace_root,
            manual_roles=manual_roles,
            include=args.include,
            exclude=args.exclude,
            min_confidence=args.min_confidence,
            max_nodes=args.max_nodes,
            security=args.security,
            jobs=args.jobs,
            cache_dir=cache_dir,
        )
    except (FileNotFoundError, NotADirectoryError) as exc:
        print(f"secdiagram: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - defensive top-level guard
        print(f"secdiagram: workspace analysis failed: {exc}", file=sys.stderr)
        return 1

    graph = ws_result.merged_graph
    score_findings(graph)
    graph.meta["workspace_analysis"] = {
        "repositories": {
            name: {
                "analysis": threat_analysis_context(result.graph), "commit": result.repo.commit,
                **({"swift": result.graph.meta["swift"]} if "swift" in result.graph.meta else {}),
            }
            for name, result in sorted(ws_result.per_repo.items())
        },
        "unavailable_repositories": sorted(role.name for role in ws_result.workspace.repos if role.name not in ws_result.per_repo),
    }
    threats = build_threat_model(graph)
    summarize_threat_model(graph, threats)
    hla = build_high_level_architecture(workspace_root, graph)

    for repo_role in ws_result.workspace.repos:
        for sub in hla.subsystems:
            if sub.path and repo_role.name in sub.path:
                sub.metadata["workspace_role"] = repo_role.role
                sub.metadata["workspace_repo"] = repo_role.name

    if args.validate and not _validate_diagrams(graph, hla, args):
        return 1

    meta = dict(graph.meta)
    meta["name"] = ws_result.workspace.name
    options = ArtifactOptions(
        formats=frozenset(args.format),
        detail=args.diagram_detail,
        direction=args.diagram_direction,
        theme=args.diagram_theme,
        link_base=args.link_base,
        max_diagram_nodes=args.max_diagram_nodes,
        security=args.security,
        max_output_bytes=args.max_output_bytes,
    )
    request = ArtifactRequest(
        out=out,
        root=workspace_root,
        rel_files=_workspace_source_files(ws_result, workspace_root),
        graph=graph,
        hla=hla,
        meta=meta,
        options=options,
        threats=tuple(threats),
        documents=(
            RenderedDocument(
                "workspace.json",
                json.dumps(ws_result.workspace.to_dict(), indent=2, sort_keys=True) + "\n",
            ),
        ),
    )
    try:
        written = emit_artifacts(request)
    except ArtifactEmissionError as exc:
        print(f"secdiagram: could not {exc.stage} output: {exc.cause}", file=sys.stderr)
        return 1

    if not args.quiet:
        total_nodes = len(graph.nodes)
        total_edges = len(graph.edges)
        total_findings = len(graph.findings)
        repo_count = len(ws_result.workspace.repos)

        print(f"secdiagram workspace: {ws_result.workspace.name}")
        print(f"  {repo_count} repo(s), {total_nodes} nodes, {total_edges} edges, {total_findings} findings")
        for repo_role in sorted(ws_result.workspace.repos, key=lambda r: r.name):
            confidence_pct = f"{repo_role.confidence * 100:.0f}%"
            manual_tag = " (manual)" if repo_role.manual else ""
            per_repo = ws_result.per_repo.get(repo_role.name)
            file_count = len(per_repo.repo.rel_files) if per_repo else 0
            print(f"  • {repo_role.name}: {repo_role.role} ({confidence_pct}{manual_tag}) [{file_count} files]")

        cross_edges = ws_result.workspace.inter_repo_edges
        if cross_edges:
            print(f"  {len(cross_edges)} cross-repo relationship(s):")
            for edge in cross_edges:
                print(f"    {edge.src_repo} --[{edge.kind}]--> {edge.dst_repo}: {edge.label}")

        for path in written:
            print(f"  wrote {path}")

    return 0
