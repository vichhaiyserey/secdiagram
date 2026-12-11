"""Command-line interface for secdiagram."""

from __future__ import annotations

import contextlib
import json
import os
import sys
from datetime import date
from pathlib import Path
from typing import Any

from .analysis_tiers import DEFAULT_ANALYSIS_TIER, resolve_focus_files
from .analyzer import AnalysisConfig, run_analysis
from .artifacts import (
    ArtifactEmissionError,
    ArtifactOptions,
    ArtifactRequest,
    detail_diagram,
    emit_artifacts,
    highlevel_diagram,
)
from .backlog import (
    build_backlog,
    render_backlog_json,
    render_backlog_markdown,
    render_github_issues,
    render_gitlab_issues,
    render_jira_issues,
)
from .baseline import apply_baseline, ignore_baseline, load_suppressions, write_baseline
from .cli_commands import audit_main, server_main, studio_main, threat_diff_main
from .cli_parser import (
    FORMATS,
    _normalize_cli_path,
    _security_reproduce_command,
    build_parser,
)
from .cli_workspace import (
    _parse_role_args,
    _run_workspace_mode,
    _validate_diagrams,
)
from .discover import discover
from .evidence_model import (
    EvidenceSnapshotError,
    build_evidence_snapshot,
    load_lifecycle,
    write_evidence_snapshot,
)
from .health import health_summary
from .high_level import build_high_level_architecture
from .limits import ResourceGuard, ResourceLimitError, check_output_size
from .llm import NarrativeError, generate_narrative
from .model import SEVERITY_RANK
from .path_safety import assert_not_source_overwrite, ensure_safe_output
from .policy import apply_policy
from .protocols import get_registered_exporters
from .redaction import redact_secrets
from .render_html import render_html
from .render_image import ImageRenderError, render_image
from .render_security import render_security_html, render_security_markdown
from .render_vex import render_vex
from .risk import score_findings
from .security_report import build_security_report
from .taint_flows import render_taint_mermaid
from .threat_model import build_threat_model, summarize_threat_model

__all__ = [
    "FORMATS",
    "_parse_role_args",
    "audit_main",
    "build_parser",
    "main",
    "server_main",
    "studio_main",
    "threat_diff_main",
]


def _report_files(args: Any) -> dict[str, list[Path]]:
    """Return imported evidence report paths keyed by source for snapshot hashing."""
    reports: dict[str, list[Path]] = {}
    pairs = (
        ("sonarqube", args.sonarqube_report),
        ("xray", args.xray_report),
        ("trivy", args.trivy_report),
        ("cyclonedx", args.sbom),
        ("zap", args.zap_report),
        ("nuclei", args.nuclei_report),
    )
    for source, value in pairs:
        if value:
            reports.setdefault(source, []).append(_normalize_cli_path(value))
    for value in args.advisory_db:
        reports.setdefault("advisory", []).append(_normalize_cli_path(value))
    return reports


def _write_backlog_report(out: Path, name: str, text: str, root: Path, rel_files: list[str]) -> Path:
    path = ensure_safe_output(out / name, out)
    assert_not_source_overwrite(path, root, rel_files)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _scan_main(argv: list[str] | None = None, summary: dict[str, Any] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] == "serve":
        return server_main(argv[1:])
    if argv and argv[0] == "audit":
        return audit_main(argv[1:])
    if argv and argv[0] == "threat-diff":
        return threat_diff_main(argv[1:], summary)
    if argv and argv[0] == "studio":
        return studio_main(argv[1:])
    if argv and argv[0] == "schema":
        from .cli_schema import schema_main

        return schema_main(argv[1:])
    if argv and argv[0] == "doctor":
        from .cli_doctor import doctor_main

        return doctor_main(argv[1:])
    if argv and argv[0] == "setup-scanners":
        from .cli_setup import setup_main

        return setup_main(argv[1:])

    parser = build_parser()
    args = parser.parse_args(argv)
    args.offline = args.offline or os.environ.get("SECDIAGRAM_OFFLINE", "").strip().lower() in {"1", "true", "yes"}
    summary = summary if summary is not None else {}
    summary.update({"schema_version": 1, "dry_run": args.dry_run, "stages": []})
    summary["analysis_tier"] = args.analysis_tier

    def progress(stage: str) -> None:
        summary["stages"].append(stage)
        if not args.quiet:
            print(f"secdiagram: {stage}", file=sys.stderr)

    def fail(message: str) -> int:
        summary["error"] = redact_secrets(message)
        print(f"secdiagram: {summary['error']}", file=sys.stderr)
        return 1

    if args.changed_since is not None and args.analysis_tier != "focused":
        return fail("--changed-since requires --analysis-tier focused")

    if args.config and not args.serve:
        try:
            configured = json.loads(_normalize_cli_path(args.config).read_text(encoding="utf-8"))
            allowed = {"include": list, "exclude": list, "jobs": int, "max_nodes": int,
                       "max_files": int, "max_file_bytes": int, "max_total_bytes": int, "security": bool,
                       "scan_timeout": float, "max_memory_mb": int, "max_output_bytes": int}
            if not isinstance(configured, dict):
                raise ValueError("expected a JSON object")
            for key, value in configured.items():
                if key not in allowed:
                    raise ValueError(f"unknown key or invalid type: {key}")
                if key == "scan_timeout":
                    if not isinstance(value, (int, float)) or isinstance(value, bool):
                        raise ValueError(f"unknown key or invalid type: {key}")
                elif type(value) is not allowed[key]:
                    raise ValueError(f"unknown key or invalid type: {key}")
                if isinstance(value, list) and not all(isinstance(item, str) for item in value):
                    raise ValueError(f"{key} must contain path glob strings")
                flag = "--no-security" if key == "security" else "--" + key.replace("_", "-")
                explicit = any(item.split("=", 1)[0] in {flag, "--security" if key == "security" else flag} for item in argv)
                if not explicit:
                    setattr(args, key, value)
        except (OSError, ValueError) as exc:
            return fail(f"cannot load --config {args.config}: {exc}; provide a readable scan configuration JSON file")
    if args.jobs < 0:
        parser.error("--jobs must be zero (auto) or a positive integer")
    for option in ("max_files", "max_file_bytes", "max_total_bytes", "max_nodes", "max_memory_mb", "max_output_bytes"):
        if getattr(args, option) < 0:
            return fail(f"--{option.replace('_', '-')} must be zero or positive")
    if args.scan_timeout < 0:
        return fail("--scan-timeout must be zero or positive")
    if args.backlog and args.backlog_as_of is None:
        return fail(
            "--backlog requires --backlog-as-of YYYY-MM-DD so due dates are deterministic; "
            "pass the audit reference date"
        )
    if args.lifecycle and not _normalize_cli_path(args.lifecycle).is_file():
        return fail(f"--lifecycle file does not exist or is unreadable: {args.lifecycle}")
    root = _normalize_cli_path(args.dir)

    if args.serve:
        if args.dry_run:
            return fail("--dry-run applies to --dir analysis; omit --serve to preview a scan")
        from .server import serve
        cfg_path = _normalize_cli_path(args.config) if args.config else None
        return serve(
            root=root,
            host=args.server_host,
            port=args.server_port,
            auth_username=args.server_user,
            auth_password=args.server_pass,
            read_only=args.server_read_only,
            config_path=cfg_path,
            insecure_no_auth=args.server_insecure_no_auth,
            max_request_bytes=args.server_max_request_bytes,
            rate_limit_per_minute=args.server_rate_limit,
            max_concurrent_scans=args.server_max_concurrent_scans,
            scan_roots=args.server_scan_root,
            audit_log=args.server_audit_log,
            strict_port=args.server_strict_port,
        )

    out = _normalize_cli_path(args.out) if args.out else root / ".secdiagram"
    cache_dir = None
    if args.cache:
        cache_dir = _normalize_cli_path(args.cache_dir) if args.cache_dir else out / "cache"

    # ── Workspace mode: multi-repo analysis ───────────────────────────
    if args.high_level:
        args.diagram_detail = "high-level"
    if args.workspace:
        if args.dry_run or args.output == "json" or args.verbose or any(
            item.split("=", 1)[0] in {"--max-files", "--max-file-bytes", "--max-total-bytes", "--scan-timeout", "--max-memory-mb", "--config"} for item in argv
        ):
            return fail("these scan controls currently require --dir; scan each workspace project separately")
        return _run_workspace_mode(args, out, cache_dir)

    if args.offline and (args.llm or args.ollama):
        return fail("--offline disables narrative HTTP requests; omit --llm/--ollama for a fully offline scan")
    for label, value in (
        ("--sonarqube-report", args.sonarqube_report),
        ("--xray-report", args.xray_report),
        ("--zap-report", args.zap_report),
        ("--nuclei-report", args.nuclei_report),
        ("--mermaid-js", args.mermaid_js),
    ):
        if value and not _normalize_cli_path(value).is_file():
            return fail(f"{label} file does not exist or is unreadable: {value}; provide a readable local file or omit {label}")
    for value in args.advisory_db:
        if not _normalize_cli_path(value).exists():
            return fail(f"--advisory-db path does not exist: {value}; supply a local advisory export")
    if args.offline and args.fetch_kev:
        summary["error"] = "--fetch-kev requires network access and cannot be used with --offline"
        print(f"secdiagram: {summary['error']}", file=sys.stderr)
        return 2
    if (args.run_trivy or args.fetch_kev) and not args.dry_run:
        from .external_setup import (
            KEV_URL,
            ExternalSetupError,
            confirm_action,
            fetch_kev,
            find_trivy,
            run_trivy_fs,
        )

        scans_dir = out / "scans"
        caution: list[str] = []
        if args.run_trivy:
            trivy_bin = find_trivy()
            mode_note = "offline DB (--skip-db-update --offline-scan)" if args.offline else "may update Trivy DB over HTTPS"
            caution.append(
                f"Run '{trivy_bin.as_posix() if trivy_bin else 'trivy'} fs --scanners vuln' on {root.as_posix()} "
                f"({mode_note}) -> {scans_dir.as_posix()}"
            )
        if args.fetch_kev:
            caution.append(f"Download CISA KEV JSON from {KEV_URL} -> {(scans_dir / 'kev.json').as_posix()}")
        if not confirm_action(caution, yes=args.yes):
            return fail("external scanner/feed action cancelled by user")
        try:
            if args.run_trivy:
                progress("external trivy scan")
                trivy_path, sbom_path = run_trivy_fs(root, scans_dir, offline=args.offline)
                if not args.trivy_report:
                    args.trivy_report = str(trivy_path)
                if not args.sbom:
                    args.sbom = str(sbom_path)
            if args.fetch_kev:
                progress("fetch CISA KEV")
                kev_path = scans_dir / "kev.json"
                fetch_kev(kev_path)
                args.advisory_db.append(str(kev_path))
        except ExternalSetupError as exc:
            return fail(str(exc))
    if args.dry_run:
        progress("discovery")
        try:
            repo = discover(root, args.include, args.exclude, skip_paths=[out, cache_dir] if cache_dir else [out],
                            max_files=args.max_files, max_file_bytes=args.max_file_bytes, max_total_bytes=args.max_total_bytes)
            if args.analysis_tier == "focused" and args.security:
                summary["focus_seeds"] = resolve_focus_files(
                    root, repo.rel_files, changed_since=args.changed_since, include=args.include
                )
        except (OSError, ValueError) as exc:
            return fail(f"{exc}; check --dir and read permissions")
        summary["plan"] = {"files": repo.rel_files, "skipped_paths": sorted(repo.skipped), "formats": args.format,
                           "stages": ["discovery", "parsing", "mapping", "threat analysis", "rendering", "report generation"],
                           "out": out.as_posix(), "cache": cache_dir.as_posix() if cache_dir else None}
        if not args.quiet:
            print(f"secdiagram: dry run ({args.analysis_tier}): {len(repo.rel_files)} selected files, {len(repo.skipped)} skipped paths; no files written")
            if args.verbose:
                for selected_path in repo.rel_files + sorted(repo.skipped):
                    print(f"  {selected_path}", file=sys.stderr)
        return 0

    try:
        result = run_analysis(
            AnalysisConfig(
                root=root,
                include=args.include,
                exclude=args.exclude,
                min_confidence=args.min_confidence,
                max_nodes=args.max_nodes,
                security=args.security,
                analysis_tier=args.analysis_tier,
                changed_since=args.changed_since,
                jobs=args.jobs,
                cache_dir=cache_dir,
                skip_paths=[out],
                progress=progress,
                max_files=args.max_files,
                max_file_bytes=args.max_file_bytes,
                max_total_bytes=args.max_total_bytes,
                guard=ResourceGuard.from_values(args.scan_timeout, args.max_memory_mb),
                sonarqube_report=(
                    _normalize_cli_path(args.sonarqube_report)
                    if args.sonarqube_report
                    else None
                ),
                trivy_report=_normalize_cli_path(args.trivy_report) if args.trivy_report else None,
                sbom=_normalize_cli_path(args.sbom) if args.sbom else None,
                xray_report=(
                    _normalize_cli_path(args.xray_report) if args.xray_report else None
                ),
                zap_report=(
                    _normalize_cli_path(args.zap_report) if args.zap_report else None
                ),
                nuclei_report=(
                    _normalize_cli_path(args.nuclei_report)
                    if args.nuclei_report
                    else None
                ),
                advisory_dbs=[
                    _normalize_cli_path(path) for path in args.advisory_db
                ],
            )
        )
    except (FileNotFoundError, NotADirectoryError) as exc:
        return fail(f"{exc}; check --dir and local input paths")
    except Exception as exc:  # pragma: no cover - defensive top-level guard
        return fail(f"analysis failed: {exc}; check input permissions, syntax and scan configuration")

    graph = result.graph
    summary["health"] = health_summary(result)
    graph.meta["health"] = summary["health"]
    summary["cache"] = result.cache_stats
    if result.analysis_tier == "focused":
        summary["focus_files"] = result.focus_files
    if args.timings:
        summary["stage_timings_ms"] = result.stage_timings_ms
    if not args.quiet and (args.analysis_tier != DEFAULT_ANALYSIS_TIER or args.timings):
        print(f"secdiagram: analysis tier {result.analysis_tier}", file=sys.stderr)
        if args.timings:
            timings = ", ".join(f"{stage}={elapsed:.3f} ms" for stage, elapsed in result.stage_timings_ms.items())
            print(f"secdiagram: {timings}", file=sys.stderr)
    diagnostics = graph.meta.get("diagnostics", [])
    for item in diagnostics if args.verbose else diagnostics[:20]:
        print(f"secdiagram: {item['path']}: {item['message']}. {item['hint']}", file=sys.stderr)
    if not args.verbose and len(diagnostics) > 20:
        print(f"secdiagram: {len(diagnostics) - 20} more diagnostics; use --verbose or --output json for details", file=sys.stderr)
    if args.verbose:
        for skipped_path in sorted(result.repo.skipped):
            print(f"secdiagram: skipped {skipped_path}", file=sys.stderr)
    if args.min_finding_confidence > 0:
        graph.findings = [
            finding
            for finding in graph.findings
            if finding.confidence >= args.min_finding_confidence
        ]
    graph.meta["finding_confidence_floor"] = args.min_finding_confidence
    if args.validate:
        validation_hla = build_high_level_architecture(root, graph)
        if not _validate_diagrams(graph, validation_hla, args):
            return 1
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return fail(f"cannot create output directory: {exc}; use --out with a writable directory")
    written: list[Path] = []

    baseline_mode = args.create_baseline or args.baseline is not None
    baseline_path = (
        _normalize_cli_path(args.baseline)
        if args.baseline
        else out / "security.baseline.json"
    )
    baseline_label = args.baseline if args.baseline else baseline_path.name
    active_suppressions: dict[str, dict[str, str]] = {}
    expired_suppressions: dict[str, dict[str, str]] = {}
    if baseline_mode:
        if args.create_baseline:
            count = write_baseline(graph, baseline_path)
            apply_baseline(graph, {finding.id for finding in graph.findings}, baseline_label)
            print(f"secdiagram: created baseline with {count} finding(s): {baseline_path}", file=sys.stderr)
            written.append(baseline_path)
        else:
            try:
                active_s, expired_s, legacy_ids, schema_v = load_suppressions(baseline_path, date.today().isoformat())
            except FileNotFoundError:
                print(
                    f"secdiagram: baseline file not found: {baseline_path} "
                    f"(no findings suppressed; create one with --create-baseline)",
                    file=sys.stderr,
                )
                ignore_baseline(graph, baseline_label)
            except (ValueError, OSError, json.JSONDecodeError) as exc:
                print(
                    f"secdiagram: ignoring malformed baseline ({exc}); "
                    "regenerate it with --create-baseline",
                    file=sys.stderr,
                )
                ignore_baseline(graph, baseline_label)
            else:
                if legacy_ids:
                    known, new = apply_baseline(graph, legacy_ids, baseline_label)
                    print(
                        f"secdiagram: baseline {baseline_label} suppresses {known} known finding(s); "
                        f"{new} new finding(s) remain",
                        file=sys.stderr,
                    )
                else:
                    active_suppressions, expired_suppressions = active_s, expired_s
                    apply_baseline(graph, set(active_s) | set(expired_s), baseline_label)
                    print(
                        f"secdiagram: governed baseline {baseline_label} (schema {schema_v}): "
                        f"{len(active_s)} active suppression(s), {len(expired_s)} expired (reactivated)",
                        file=sys.stderr,
                    )

    # Re-rank after confidence filtering and baseline suppression.
    score_findings(graph)
    # Policy layer: enforcement decisions. Runs when --policy is given, when
    # --fail-on block is used (implies strict), or when governed suppressions
    # are in play. Without any of these, findings stay informational and all
    # outputs are byte-identical to pre-policy runs.
    policy_mode = args.policy or ("strict" if args.fail_on == "block" else None)
    policy_summary = None
    if policy_mode or active_suppressions or expired_suppressions:
        policy_summary = apply_policy(
            graph,
            mode=policy_mode or "shadow",
            active_suppressions=active_suppressions,
            expired_suppressions=expired_suppressions,
            dependency_usage=result.dependency_usage,
        )
    threats = build_threat_model(graph)
    summarize_threat_model(graph, threats)
    meta = dict(graph.meta)
    meta.update(
        {
            "name": result.repo.name,
            "commit": result.repo.commit,
            "branch": result.repo.branch,
            "dirty": result.repo.dirty,
            "analysis": graph.meta.get("analysis", {}),
            "finding_confidence_floor": args.min_finding_confidence,
        }
    )
    if "security_baseline" in graph.meta:
        meta["security_baseline"] = graph.meta["security_baseline"]

    progress("rendering")
    hla = build_high_level_architecture(root, graph)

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
    highlevel_mermaid = highlevel_diagram(hla, options)
    request = ArtifactRequest(
        out=out,
        root=root,
        rel_files=result.repo.rel_files,
        graph=graph,
        hla=hla,
        meta=meta,
        options=options,
        threats=tuple(threats),
    )

    mermaid_text: str | None = None
    narrative_text: str | None = None

    progress("report generation")
    try:
        written.extend(emit_artifacts(request))
        if "vex" in args.format:
            path = out / "vex.json"
            path.write_text(render_vex(result), encoding="utf-8", newline="\n")
            written.append(path)

        image_formats: list[str] = []
        if args.image:
            image_formats.append(args.image.lower())
        if "image" in args.format:
            fmt = (args.image or args.image_format or "png").lower()
            if fmt not in image_formats:
                image_formats.append(fmt)
        for fmt in ("png", "svg", "pdf"):
            if fmt in args.format and fmt not in image_formats:
                image_formats.append(fmt)

        if image_formats:
            if mermaid_text is None:
                mermaid_text = detail_diagram(graph, hla, options)
            for fmt in image_formats:
                img_path = out / f"diagram.{fmt}"
                render_image(
                    mermaid_source=mermaid_text,
                    output_path=img_path,
                    image_format=fmt,
                    provider=args.image_provider,
                    endpoint=args.image_endpoint,
                    offline=args.offline,
                )
                written.append(img_path)

                hl_img_path = out / f"diagram-highlevel.{fmt}"
                render_image(
                    mermaid_source=highlevel_mermaid,
                    output_path=hl_img_path,
                    image_format=fmt,
                    provider=args.image_provider,
                    endpoint=args.image_endpoint,
                    offline=args.offline,
                )
                written.append(hl_img_path)

                if (graph.meta.get("taint_flows") or {}).get("count"):
                    taint_img_path = out / f"diagram-taint.{fmt}"
                    render_image(
                        mermaid_source=render_taint_mermaid(graph),
                        output_path=taint_img_path,
                        image_format=fmt,
                        provider=args.image_provider,
                        endpoint=args.image_endpoint,
                        offline=args.offline,
                    )
                    written.append(taint_img_path)

        if args.ollama:
            args.llm = True
            llm_provider = "ollama"
            llm_model = args.llm_model or args.ollama
        else:
            llm_provider = None
            llm_model = args.llm_model

        if args.llm:
            try:
                narrative_text = generate_narrative(
                    graph,
                    model=llm_model,
                    base_url=args.llm_base_url,
                    api_key=args.llm_api_key,
                    provider=llm_provider,
                    template=args.llm_template,
                    timeout=args.llm_timeout,
                    max_tokens=args.llm_max_tokens,
                    context_chars=args.llm_context_chars,
                )
            except NarrativeError as exc:
                return fail(str(exc))
            path = out / "NARRATIVE.md"
            path.write_text(narrative_text, encoding="utf-8", newline="\n")
            written.append(path)

        if args.security_report:
            report = build_security_report(
                graph,
                meta,
                fail_on=args.fail_on,
                reproduce=_security_reproduce_command(args),
                narrative=narrative_text,
                policy=graph.meta.get("policy"),
            )
            if args.security_report in {"md", "both"}:
                path = out / "SECURITY_REVIEW.md"
                path.write_text(
                    render_security_markdown(report),
                    encoding="utf-8",
                    newline="\n",
                )
                written.append(path)
            if args.security_report in {"html", "both"}:
                path = out / "security-report.html"
                path.write_text(
                    render_security_html(report),
                    encoding="utf-8",
                    newline="\n",
                )
                written.append(path)

        if "html" in args.format:
            mermaid_js_text: str | None = None
            if args.mermaid_js:
                bundle = _normalize_cli_path(args.mermaid_js)
                try:
                    mermaid_js_text = bundle.read_text(encoding="utf-8")
                except OSError as exc:
                    print(f"secdiagram: could not read mermaid bundle: {exc}", file=sys.stderr)
                    return 1
            if mermaid_text is None:
                mermaid_text = detail_diagram(graph, hla, options)
            report_detail = mermaid_text
            path = out / "report.html"
            path.write_text(
                render_html(
                    graph,
                    meta=meta,
                    hla=hla,
                    highlevel_mermaid=highlevel_mermaid,
                    detail_mermaid=report_detail,
                    narrative=narrative_text,
                    root=root,
                    mermaid_js=mermaid_js_text,
                    offline=args.offline,
                ),
                encoding="utf-8",
                newline="\n",
            )
            written.append(path)

        for exp_name, exporter in get_registered_exporters().items():
            if exp_name in args.format:
                try:
                    exp_result = exporter.export(graph, out)
                    if isinstance(exp_result, list):
                        written.extend(exp_result)
                    elif isinstance(exp_result, Path):
                        written.append(exp_result)
                except Exception as exc:  # plugin failure: report, keep other outputs, exit non-zero
                    plugin_errors = graph.meta.setdefault("plugin_errors", [])
                    plugin_errors.append(
                        {
                            "kind": "exporter",
                            "plugin": exp_name,
                            "error": f"{type(exc).__name__}: {redact_secrets(str(exc))[:300]}",
                        }
                    )

        lifecycle = load_lifecycle(args.lifecycle) if args.lifecycle else None
        snapshot: dict[str, Any] | None = None
        if args.evidence_snapshot or args.backlog:
            snapshot = build_evidence_snapshot(
                graph,
                report_files=_report_files(args),
                lifecycle=lifecycle,
            )
        if args.evidence_snapshot:
            assert snapshot is not None
            snapshot_path = write_evidence_snapshot(snapshot, out / "evidence-snapshots")
            written.append(snapshot_path)
        if args.backlog:
            assert snapshot is not None
            assert args.backlog_as_of is not None
            backlog = build_backlog(
                graph,
                as_of=args.backlog_as_of,
                owner=args.backlog_owner,
                link_base=args.backlog_link_base or args.link_base,
                lifecycle=lifecycle,
                reproduce=_security_reproduce_command(args),
                snapshot_id=snapshot["snapshot_id"],
            )
            written.append(
                _write_backlog_report(out, "backlog.json", render_backlog_json(backlog), root, result.repo.rel_files)
            )
            written.append(
                _write_backlog_report(out, "BACKLOG.md", render_backlog_markdown(backlog), root, result.repo.rel_files)
            )
            targets = ("jira", "gitlab", "github") if args.backlog == "all" else (args.backlog,)
            for target in targets:
                if target == "jira":
                    text = render_jira_issues(backlog)
                elif target == "gitlab":
                    text = render_gitlab_issues(backlog)
                else:
                    text = render_github_issues(backlog)
                written.append(
                    _write_backlog_report(out, f"{target}-issues.json", text, root, result.repo.rel_files)
                )
    except EvidenceSnapshotError as exc:
        return fail(f"could not preserve evidence snapshot: {exc}")
    except ArtifactEmissionError as exc:
        return fail(f"could not {exc.stage} output: {exc.cause}")
    except (OSError, ImageRenderError) as exc:
        return fail(f"could not write output: {exc}; check --out permissions; for offline images install local mmdc/Chromium or use --format mermaid")

    summary["written"] = sorted(path.as_posix() for path in written)
    if args.max_output_bytes:
        try:
            for written_path in written:
                check_output_size(written_path, args.max_output_bytes)
        except ResourceLimitError as exc:
            return fail(str(exc))
    if not args.quiet:
        health = summary["health"]
        print(f"secdiagram health: {health['files_parsed']} files parsed, {health['components_identified']} components, "
              f"{health['unresolved_references']} unresolved references, {len(health['skipped_paths'])} skipped paths")
        counts: dict[str, int] = {}
        for finding in graph.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        severity_text = ", ".join(f"{key}={counts[key]}" for key in ("critical", "high", "medium", "low", "info") if key in counts)
        baseline_info = ""
        if baseline_mode:
            info = graph.meta.get("security_baseline") or {}
            baseline_info = f", {info.get('known', 0)} known in baseline, {info.get('new', 0)} new"
        polyglot_bits = []
        if hla.languages:
            polyglot_bits.append(f"languages: {', '.join(sorted(hla.languages))}")
        if hla.frameworks:
            polyglot_bits.append(f"frameworks: {', '.join(sorted(hla.frameworks))}")
        polyglot_info = f" [{'; '.join(polyglot_bits)}]" if polyglot_bits else ""
        print(
            f"secdiagram: {result.python_files} Python files, {len(graph.nodes)} nodes, "
            f"{len(graph.edges)} edges, {len(graph.features)} features, {len(hla.subsystems)} subsystems, "
            f"{len(graph.findings)} findings"
            + (f" ({severity_text})" if severity_text else "")
            + (baseline_info if baseline_info else "")
            + polyglot_info
        )
        if result.cache_stats:
            parts = [
                f"{name} {stats['hits']} hit(s)/{stats['misses']} miss(es)"
                for name, stats in sorted(result.cache_stats.items())
            ]
            print("secdiagram: index cache " + ", ".join(parts), file=sys.stderr)
        if result.parse_errors:
            print(f"secdiagram: skipped {len(result.parse_errors)} file(s) with parse errors", file=sys.stderr)
        for path in written:
            print(f"  wrote {path}")

    plugin_failures = graph.meta.get("plugin_errors") or []
    for failure in plugin_failures:
        print(
            f"secdiagram: warning: {failure['kind']} plugin '{failure['plugin']}' failed: {failure['error']}",
            file=sys.stderr,
        )

    if policy_summary is not None:
        decision_bits = [f"{key}={value}" for key, value in sorted(policy_summary.decisions.items()) if value]
        print(
            f"secdiagram: policy {policy_summary.mode}: " + ", ".join(decision_bits or ["no findings"])
            + (f", {len(policy_summary.reactivated)} reactivated" if policy_summary.reactivated else ""),
            file=sys.stderr,
        )

    if args.fail_on == "block" or args.policy == "strict":
        if any(finding.enforcement == "block" and not finding.baseline for finding in graph.findings):
            return 2
    elif args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
        if any(
            SEVERITY_RANK.get(finding.severity, 0) >= threshold and not finding.baseline
            for finding in graph.findings
        ):
            return 2
    if plugin_failures:
        # Results are incomplete (a security provider may not have run), so a
        # clean exit would be a silent false negative in CI security gates.
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    """Keep JSON stdout a single versioned document, including failed scans."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "walkthrough":
        from .cli_walkthrough import walkthrough_main

        return walkthrough_main(argv[1:], main)
    machine = "--output=json" in argv or any(
        value == "--output" and index + 1 < len(argv) and argv[index + 1] == "json"
        for index, value in enumerate(argv)
    )
    summary: dict[str, Any] = {"schema_version": 1}

    def run() -> int:
        try:
            return _scan_main(argv, summary)
        except SystemExit as exc:
            if not machine:
                raise
            code = int(exc.code or 0)
            if code:
                summary["error"] = "Invalid command arguments; see stderr and --help."
            return code
        except (OSError, ValueError, MemoryError, RecursionError) as exc:
            summary["error"] = redact_secrets(f"scan failed: {exc}; check local inputs and output permissions; reduce --max-total-bytes or use --jobs 1 for resource failures")
            print(f"secdiagram: {summary['error']}", file=sys.stderr)
            return 1

    if not machine:
        return run()
    with contextlib.redirect_stdout(sys.stderr):
        code = run()
    if code == 1 and "error" not in summary:
        summary["error"] = "Scan could not complete; see stderr diagnostics."
    summary.update({"exit_code": code, "status": "ok" if code == 0 else "failed"})
    print(json.dumps(summary, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
