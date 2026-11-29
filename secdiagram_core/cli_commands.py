"""Subcommand entry points for ``secdiagram`` (server, studio, audit, threat-diff)."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any

from . import studio as studio_install
from .analyzer import AnalysisConfig, run_analysis
from .cli_parser import _normalize_cli_path
from .redaction import redact_secrets
from .risk import score_findings
from .threat_model import (
    DEFAULT_POLICY_YAML,
    attack_status_label,
    evaluate_attack,
    load_policy,
    parse_policy,
    policy_violations,
    render_attack_summary,
    summarize_attack,
)
from .threat_review import (
    diff_threat_snapshots,
    load_threat_snapshot,
    render_snapshot,
    render_threat_diff,
)


def server_main(argv: list[str] | None = None) -> int:
    """Dedicated entrypoint for secdiagram-server."""
    parser = argparse.ArgumentParser(
        prog="secdiagram-server",
        description="Run the secdiagram platform HTTP server and REST API daemon.",
    )
    parser.add_argument("--dir", default=".", help="repository directory to serve (default: .)")
    parser.add_argument("--host", default=None, help="host binding (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="port (default: 8080)")
    parser.add_argument("--user", default=None, help="HTTP Basic Auth username")
    parser.add_argument("--password", default=None, help="HTTP Basic Auth password")
    parser.add_argument("--read-only", action="store_true", default=False, help="disallow API-triggered scans")
    parser.add_argument(
        "--insecure-no-auth",
        action="store_true",
        default=False,
        help="allow unauthenticated access in loopback-only development mode",
    )
    parser.add_argument(
        "--max-request-bytes",
        type=int,
        default=None,
        metavar="BYTES",
        help="maximum accepted HTTP request body size (default: 1048576)",
    )
    parser.add_argument(
        "--rate-limit",
        type=int,
        default=None,
        metavar="N",
        help="maximum requests per client per minute (default: 240, 0 disables)",
    )
    parser.add_argument(
        "--max-concurrent-scans",
        type=int,
        default=None,
        metavar="N",
        help="maximum concurrent API-triggered scans (default: 1)",
    )
    parser.add_argument(
        "--scan-root",
        action="append",
        default=None,
        metavar="DIR",
        help="allowlisted scan directory (repeatable; default: served repository root)",
    )
    parser.add_argument(
        "--audit-log",
        default=None,
        metavar="FILE",
        help="append structured audit events to FILE (default: stderr)",
    )
    parser.add_argument(
        "--strict-port",
        action="store_true",
        default=False,
        help="fail if the specified port is already in use instead of choosing another port",
    )
    parser.add_argument("--config", default=None, help="configuration file path")
    args = parser.parse_args(argv)
    from .server import serve

    root = _normalize_cli_path(args.dir)
    cfg_path = _normalize_cli_path(args.config) if args.config else None
    return serve(
        root=root,
        host=args.host,
        port=args.port,
        auth_username=args.user,
        auth_password=args.password,
        read_only=args.read_only,
        config_path=cfg_path,
        insecure_no_auth=args.insecure_no_auth,
        max_request_bytes=args.max_request_bytes,
        rate_limit_per_minute=args.rate_limit,
        max_concurrent_scans=args.max_concurrent_scans,
        scan_roots=args.scan_root,
        audit_log=args.audit_log,
        strict_port=args.strict_port,
    )


def studio_main(argv: list[str] | None = None) -> int:
    """``secdiagram studio``: user-level installer, status, and Studio server."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "serve":
        return server_main(argv[1:])

    parser = argparse.ArgumentParser(
        prog="secdiagram studio",
        description=(
            "Install the user-level AI skill and serve the agentic Studio UI. "
            "The Studio is served by the hardened stdlib platform server."
        ),
    )
    sub = parser.add_subparsers(dest="command")

    install_parser = sub.add_parser("install", help="create the Studio home, venv, launchers, and agent skill")
    install_parser.add_argument("--home", type=Path, default=None, help="Studio home (default: ~/.secdiagram/studio)")
    install_parser.add_argument(
        "--project-root",
        type=Path,
        default=None,
        help="source checkout or default repository to serve (default: detected checkout or cwd)",
    )
    install_parser.add_argument("--no-venv", action="store_true", help="skip virtual environment creation")
    install_parser.add_argument("--force", action="store_true", help="update or repair an existing install")
    install_parser.add_argument("--profile", default="default", help="skill profile name (default: default)")
    install_parser.add_argument("--json", action="store_true", help="print machine-readable JSON")

    status_parser = sub.add_parser("status", help="show installer status")
    status_parser.add_argument("--home", type=Path, default=None, help="Studio home (default: ~/.secdiagram/studio)")
    status_parser.add_argument("--json", action="store_true", help="print machine-readable JSON")

    uninstall_parser = sub.add_parser("uninstall", help="remove managed Studio files")
    uninstall_parser.add_argument("--home", type=Path, default=None, help="Studio home (default: ~/.secdiagram/studio)")
    uninstall_parser.add_argument("--keep-venv", action="store_true", help="keep the private virtual environment")
    uninstall_parser.add_argument("--json", action="store_true", help="print machine-readable JSON")

    serve_parser = sub.add_parser(
        "serve",
        help="serve the Studio and REST API (forwards to secdiagram serve)",
        add_help=False,
    )
    serve_parser.add_argument("--dir", default=".", help="repository directory to serve (default: .)")

    args, unknown = parser.parse_known_args(argv)
    if args.command is None:
        parser.print_help()
        print("\nExamples:\n  secdiagram studio install\n  secdiagram studio serve --dir .", file=sys.stderr)
        return 0
    if args.command == "serve":
        return server_main(["--dir", args.dir, *unknown])
    if args.command == "install":
        try:
            result = studio_install.install(
                studio_install.InstallOptions(
                    home=args.home,
                    project_root=args.project_root,
                    create_venv=not args.no_venv,
                    force=args.force,
                    profile=args.profile,
                )
            )
        except studio_install.StudioError as exc:
            print(f"secdiagram studio: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
        else:
            print(f"secdiagram Studio installed at {result.home}")
            print(f"  project root: {result.project_root}")
            venv_state = "created" if result.venv_created else (
                "present" if result.manifest.get("venv") else "not created"
            )
            print(f"  virtualenv: {venv_state}")
            print(f"  skill: {(result.home / studio_install.SKILL_DIRNAME / 'SKILL.md').as_posix()}")
            print(f"  launcher: {(result.home / 'bin' / 'secdiagram-studio').as_posix()}")
            print(f"  next: secdiagram studio serve --dir {result.project_root}")
        return 0
    if args.command == "status":
        payload = studio_install.status(args.home)
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        elif not payload.get("installed"):
            print(f"secdiagram Studio is not installed (home: {payload.get('home')})")
            print("  install: secdiagram studio install")
        else:
            print(f"secdiagram Studio home: {payload.get('home')}")
            print(f"  version: {payload.get('version')} (current {payload.get('current_version')})")
            print(f"  healthy: {'yes' if payload.get('healthy') else 'no'}")
            print(f"  skill: {'present' if payload.get('skill_installed') else 'missing'}")
            print(f"  virtualenv: {'present' if payload.get('venv_present') else 'missing'}")
        return 0
    if args.command == "uninstall":
        try:
            uninstall_result = studio_install.uninstall(args.home, keep_venv=args.keep_venv)
        except studio_install.StudioError as exc:
            print(f"secdiagram studio: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(uninstall_result, indent=2, sort_keys=True))
        else:
            print(
                f"Removed {len(uninstall_result['removed'])} managed path(s) "
                f"from {uninstall_result['home']}"
            )
            if uninstall_result["skipped"]:
                print(
                    f"  skipped {len(uninstall_result['skipped'])} unmanaged path(s)",
                    file=sys.stderr,
                )
        return 0
    parser.print_help()
    return 0


def audit_main(argv: list[str] | None = None) -> int:
    """``secdiagram audit <dir>``: ATT&CK evaluation gated by policy.yaml."""
    parser = argparse.ArgumentParser(
        prog="secdiagram audit",
        description="Evaluate the parsed architecture against MITRE ATT&CK techniques and fail on policy violations.",
    )
    parser.add_argument("dir", nargs="?", default=".", help="repository directory to audit (default: .)")
    parser.add_argument(
        "--policy",
        default=None,
        metavar="FILE",
        help="audit policy file (default: <dir>/policy.yaml when present, else built-in defaults)",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        default=None,
        metavar="PATH",
        help="write the machine-readable audit result to PATH",
    )
    parser.add_argument("--trivy-report", metavar="PATH", help="read a local Trivy report")
    parser.add_argument("--sbom", metavar="PATH", help="read a local CycloneDX report")
    parser.add_argument("--offline", action="store_true", help="audit uses only local evidence")
    parser.add_argument("--quiet", action="store_true", help="print only violations or PASS")
    parser.add_argument("--dependency-review", metavar="PATH", help="apply local reviewed Dart symbol decisions")
    parser.add_argument("--advisory-db", action="append", default=[], metavar="PATH", help="read local advisory intelligence")
    parser.add_argument("--evidence-bundle", metavar="PATH", help="verify and consume a local evidence manifest")
    parser.add_argument("--require-evidence", action="store_true", help="exit 2 if the bundle is missing, stale or invalid")
    parser.add_argument("--evidence-as-of", type=date.fromisoformat, metavar="DATE", help="UTC reference date for reproducible freshness checks")
    parser.add_argument("--evidence-max-age", type=int, default=7, metavar="DAYS")
    args = parser.parse_args(argv)
    if args.evidence_max_age < 0:
        parser.error("--evidence-max-age must be nonnegative")
    if args.evidence_bundle and (args.trivy_report or args.sbom):
        parser.error("--evidence-bundle cannot be combined with individual reports")
    verified_reports = None
    evidence_status: dict[str, Any] = {"freshness": "missing"}
    if args.evidence_bundle:
        from datetime import datetime, timezone

        from .dependency_bundle import load_bundle

        try:
            verified_reports, evidence_status = load_bundle(
                _normalize_cli_path(args.evidence_bundle),
                as_of=args.evidence_as_of or (datetime.now(timezone.utc).date() if args.require_evidence else None),
                max_age=args.evidence_max_age, analysis_root=_normalize_cli_path(args.dir),
            )
        except (OSError, ValueError, RuntimeError):
            evidence_status = {"freshness": "invalid"}
    if args.evidence_bundle and evidence_status["freshness"] in {"invalid", "stale", "future"}:
        print(f"secdiagram: evidence bundle is {evidence_status['freshness']}", file=sys.stderr)
    root = _normalize_cli_path(args.dir)

    try:
        if args.policy:
            policy = load_policy(_normalize_cli_path(args.policy))
            policy_source = args.policy
        else:
            default_path = root / "policy.yaml"
            if default_path.exists():
                policy = load_policy(default_path)
                policy_source = str(default_path)
            else:
                policy = parse_policy(DEFAULT_POLICY_YAML)
                policy_source = "built-in defaults"
    except (ValueError, OSError) as exc:
        print(f"secdiagram: invalid audit policy ({exc})", file=sys.stderr)
        return 1

    try:
        result = run_analysis(AnalysisConfig(
            root=root, security=True,
            verified_dependency_reports=verified_reports,
            advisory_dbs=[_normalize_cli_path(path) for path in args.advisory_db],
            trivy_report=_normalize_cli_path(args.trivy_report) if args.trivy_report else None,
            sbom=_normalize_cli_path(args.sbom) if args.sbom else None,
        ))
    except (FileNotFoundError, NotADirectoryError) as exc:
        print(f"secdiagram: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - defensive top-level guard
        print(f"secdiagram: analysis failed: {exc}", file=sys.stderr)
        return 1

    if evidence_status.get("revision") and (
        evidence_status["revision"] != result.repo.commit or result.repo.dirty
    ):
        print("secdiagram: evidence bundle does not match the clean repository revision", file=sys.stderr)
        evidence_status["freshness"] = "revision_mismatch"

    graph = result.graph
    score_findings(graph)
    evals = evaluate_attack(graph, [
        finding for finding in graph.sorted_findings()
        if finding.source not in {"trivy", "cyclonedx"}
    ])
    violating = policy_violations(evals, policy)
    summarize_attack(graph, evals)

    dependency_reports = graph.meta.get("dependency_reports", [])
    for report in dependency_reports:
        if report["invalid_records"]:
            print(
                f"secdiagram: {report['source']} input has {report['invalid_records']} invalid record(s); coverage may be incomplete.",
                file=sys.stderr,
            )

    evidence_failed = args.require_evidence and (
        evidence_status["freshness"] != "current"
        or not dependency_reports
        or any(report["invalid_records"] for report in dependency_reports)
    )
    dependency_violations: list[dict[str, Any]] = []
    bundled_review = (verified_reports or {}).get("review")
    if (args.dependency_review or bundled_review is not None) and evidence_status["freshness"] != "revision_mismatch":
        from .dependency_gate import reviewed_dependency_violations

        try:
            dependency_violations = reviewed_dependency_violations(
                graph, bundled_review if bundled_review is not None else _normalize_cli_path(args.dependency_review),
            )
        except (OSError, ValueError, RuntimeError):
            print("secdiagram: invalid dependency review input", file=sys.stderr)
            return 2

    if args.json_out:
        payload = {
            "repository": result.repo.name,
            "policy": policy.to_dict(),
            "policy_source": policy_source,
            "pass": not violating and not evidence_failed and not dependency_violations,
            "dependency_violations": dependency_violations,
            "evidence": evidence_status,
            "evidence_required": args.require_evidence,
            "techniques": [evaluation.to_dict() for evaluation in evals],
            "dependency_reports": graph.meta.get("dependency_reports", []),
            "dependency_findings": [
                finding.to_dict() for finding in graph.findings
                if finding.source in {"trivy", "cyclonedx"}
            ],
            "violations": [evaluation.to_dict() for evaluation in violating],
        }
        path = _normalize_cli_path(args.json_out)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        except OSError as exc:
            print(f"secdiagram: could not write audit json: {exc}", file=sys.stderr)
            return 1

    if not args.quiet:
        print(render_attack_summary(evals, policy, violating), end="")

    if evidence_failed:
        print("secdiagram: audit requires a current, valid local evidence bundle", file=sys.stderr)
        return 2

    if dependency_violations:
        print(f"secdiagram: audit FAILED with {len(dependency_violations)} reviewed dependency violation(s)", file=sys.stderr)
        return 1
    if violating:
        print(
            f"secdiagram: audit FAILED against {policy_source}: "
            + ", ".join(
                f"{e.technique} {e.name} ({attack_status_label(e.status)})" for e in violating
            ),
            file=sys.stderr,
        )
        return 1
    if not args.quiet:
        print(f"secdiagram: audit PASS against {policy_source}", file=sys.stderr)
    return 0


def threat_diff_main(argv: list[str], summary: dict[str, Any] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secdiagram threat-diff",
        description="Compare two saved threat-model.json snapshots without executing or checking out source.",
    )
    parser.add_argument("before", help="older threat-model.json snapshot")
    parser.add_argument("after", help="newer threat-model.json snapshot")
    parser.add_argument("--format", choices=("md", "json"), default="md")
    parser.add_argument("--out", help="write diff to this file; otherwise print to stdout")
    parser.add_argument("--output", choices=("text", "json"), default="text", help="use the standard CI JSON console envelope")
    args = parser.parse_args(argv)
    before, after = _normalize_cli_path(args.before), _normalize_cli_path(args.after)
    output = _normalize_cli_path(args.out) if args.out else None
    if output and output.resolve() in {before.resolve(), after.resolve()}:
        parser.error("--out must differ from both input snapshots")
    try:
        diff = diff_threat_snapshots(load_threat_snapshot(before), load_threat_snapshot(after))
        if output and output.exists() and (output.samefile(before) or output.samefile(after)):
            raise ValueError("--out aliases an input snapshot; choose a separate output file")
        if summary is not None:
            summary["diff"] = diff
        text = render_snapshot(diff) if args.format == "json" else render_threat_diff(diff)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8", newline="\n")
        elif args.output != "json":
            print(text, end="")
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        message = redact_secrets(
            f"cannot compare threat snapshots: {exc}; provide readable threat-model.json files from the same schema"
        )
        if summary is not None:
            summary["error"] = message
        print(f"secdiagram: {message}", file=sys.stderr)
        return 1
    return 0
