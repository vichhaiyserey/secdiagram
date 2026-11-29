"""Workspace-mode orchestration and shared output/validation helpers for the CLI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .cli_parser import _normalize_cli_path, _preflight_outputs
from .diagram_model import build_diagram_model
from .diagram_quality import (
    SEVERITY_ORDER,
    analyze_diagram_quality,
    format_quality_report,
    has_errors,
)
from .high_level import HighLevelArchitecture
from .model import Graph
from .path_safety import UnsafePathError
from .render_image import ImageRenderError
from .render_json import write_json
from .render_markdown import render_markdown
from .render_mermaid import build_mermaid_model, render_mermaid
from .render_sarif import render_sarif
from .risk import score_findings
from .threat_model import Threat, build_threat_model, render_threat_model, summarize_threat_model
from .threat_review import build_threat_snapshot, render_snapshot, threat_analysis_context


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


def _write_threat_outputs(graph: Graph, threats: list[Threat], args: argparse.Namespace, out: Path) -> list[Path]:
    if not args.security or not {"json", "md"}.intersection(args.format):
        return []
    paths = [out / "threat-model.json"]
    paths[0].write_text(render_snapshot(build_threat_snapshot(graph, threats)), encoding="utf-8", newline="\n")
    if "md" in args.format:
        paths.append(out / "THREAT_MODEL.md")
        paths[-1].write_text(render_threat_model(graph, threats), encoding="utf-8", newline="\n")
    return paths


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
    from .high_level import build_high_level_architecture, render_mermaid_highlevel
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

    out.mkdir(parents=True, exist_ok=True)
    try:
        _preflight_outputs(out, workspace_root, [])
    except UnsafePathError as exc:
        print(f"secdiagram: {exc}", file=sys.stderr)
        return 1
    written: list[Path] = []
    ws_json_path = out / "workspace.json"
    ws_json_path.write_text(
        json.dumps(ws_result.workspace.to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    written.append(ws_json_path)

    highlevel_mermaid = render_mermaid_highlevel(
        hla,
        direction=args.diagram_direction if args.diagram_direction == "LR" else "TB",
        theme=args.diagram_theme,
    )

    mermaid_text: str | None = None

    try:
        written.extend(_write_threat_outputs(graph, threats, args, out))
        if "json" in args.format:
            path = out / "graph.json"
            write_json(graph, path)
            written.append(path)
        if "md" in args.format:
            path = out / "ARCHITECTURE.md"
            meta = dict(graph.meta)
            meta["name"] = ws_result.workspace.name
            path.write_text(
                render_markdown(graph, meta, high_level_mermaid=highlevel_mermaid),
                encoding="utf-8",
                newline="\n",
            )
            written.append(path)
        if "mermaid" in args.format:
            if args.diagram_detail in {"high-level", "overview"}:
                mermaid_text = highlevel_mermaid
            else:
                mermaid_text = render_mermaid(
                    graph,
                    link_base=args.link_base,
                    detail=args.diagram_detail,
                    direction=args.diagram_direction,
                    theme=args.diagram_theme,
                    max_diagram_nodes=args.max_diagram_nodes,
                )
            path = out / "diagram.mmd"
            path.write_text(mermaid_text, encoding="utf-8", newline="\n")
            written.append(path)

            hl_path = out / "diagram-highlevel.mmd"
            hl_path.write_text(highlevel_mermaid, encoding="utf-8", newline="\n")
            written.append(hl_path)
        if "sarif" in args.format:
            path = out / "security.sarif"
            path.write_text(render_sarif(graph), encoding="utf-8", newline="\n")
            written.append(path)
    except (OSError, ImageRenderError) as exc:
        print(f"secdiagram: could not write output: {exc}", file=sys.stderr)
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
