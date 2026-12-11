"""Argument parser, path normalization, and output preflight helpers for ``secdiagram``."""

from __future__ import annotations

import argparse
import os
import re
from datetime import date
from pathlib import Path

from . import __version__
from .policy import POLICY_MODES
from .protocols import get_registered_exporters

FORMATS = {"json", "md", "mermaid", "sarif", "png", "svg", "pdf", "image", "html", "vex"}


def _parse_formats(value: str) -> list[str]:
    formats = []
    custom_exporters = get_registered_exporters()
    for item in value.split(","):
        item = item.strip().lower()
        if item == "markdown":
            item = "md"
        elif item in {"img", "picture"}:
            item = "image"
        elif item in {"web", "report"}:
            item = "html"
        if item and item not in FORMATS and item not in custom_exporters:
            raise argparse.ArgumentTypeError(f"unknown format: {item}")
        if item and item not in formats:
            formats.append(item)
    if not formats:
        raise argparse.ArgumentTypeError("at least one format is required")
    return formats


def _security_reproduce_command(args: argparse.Namespace) -> str:
    def quote(value: str) -> str:
        return f'"{value}"' if " " in value else value

    parts = ["secdiagram", "--dir", quote(args.dir)]
    if args.security_report:
        parts.extend(["--security-report", args.security_report])
    if args.sonarqube_report:
        parts.extend(["--sonarqube-report", quote(args.sonarqube_report)])
    for option in ("trivy_report", "sbom"):
        if value := getattr(args, option):
            parts.extend(["--" + option.replace("_", "-"), quote(value)])
    if args.xray_report:
        parts.extend(["--xray-report", quote(args.xray_report)])
    if args.zap_report:
        parts.extend(["--zap-report", quote(args.zap_report)])
    if args.nuclei_report:
        parts.extend(["--nuclei-report", quote(args.nuclei_report)])
    for advisory in args.advisory_db:
        parts.extend(["--advisory-db", quote(advisory)])
    if args.baseline:
        parts.extend(["--baseline", quote(args.baseline)])
    if args.fail_on != "none":
        parts.extend(["--fail-on", args.fail_on])
    return " ".join(parts)


def _normalize_cli_path(path_str: str) -> Path:
    p = Path(path_str).expanduser()
    if p.exists() or os.name == "nt":
        return p
    # Detect MSYS2 / Git Bash automatic POSIX-to-Windows path conversion inside Linux environments.
    m = re.match(
        r"^[a-zA-Z]:[/\\](?:Program Files[/\\]Git[/\\]|msys\d*[/\\]|cygwin\d*[/\\])?(.*)$",
        path_str,
        re.IGNORECASE,
    )
    if m:
        subpath = m.group(1).replace("\\", "/").strip("/")
        if subpath:
            candidate_abs = Path("/" + subpath)
            if candidate_abs.exists() or candidate_abs.parent.exists():
                return candidate_abs
            candidate_rel = Path(subpath)
            if candidate_rel.exists() or candidate_rel.parent.exists():
                return candidate_rel

        parts = Path(path_str.replace("\\", "/")).parts
        candidates = [Path("/" + "/".join(parts[i:])) for i in range(1, len(parts))]
        for cand in candidates:
            if cand.exists():
                return cand
        for cand in candidates:
            if cand.parent.exists() and cand.parent != Path("/"):
                return cand
    return p


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secdiagram",
        description="Build deterministic architecture, relationship, and security diagrams for a Python repository.",
        epilog=(
            "Start an offline guided scan: secdiagram walkthrough\n"
            "Compare saved threat models offline: secdiagram threat-diff BEFORE.json AFTER.json "
            "--format md|json [--out FILE]\n"
            "Install the user-level Studio and agent skill: secdiagram studio install\n"
            "Serve the agentic Studio: secdiagram studio serve --dir . --user analyst --password 'change-me'"
        ),
    )
    parser.add_argument("--dir", default=".", help="repository directory to analyze (default: .)")
    parser.add_argument("--dry-run", action="store_true", help="validate inputs and discover files without parsing, cache writes, rendering or network requests")
    parser.add_argument("--verbose", action="store_true", help="show detailed diagnostics and skipped paths on stderr")
    parser.add_argument("--output", choices=("text", "json"), default="text", help="console summary format; JSON stdout is suitable for CI (default: text)")
    parser.add_argument("--max-files", type=int, default=10000, help="maximum selected files; 0 disables (default: 10000)")
    parser.add_argument("--max-file-bytes", type=int, default=2097152, help="per-file input byte limit; 0 disables (default: 2097152)")
    parser.add_argument("--max-total-bytes", type=int, default=67108864, help="total selected input bytes; 0 disables (default: 67108864); bounds input, not process RSS")
    parser.add_argument("--scan-timeout", type=float, default=0, metavar="SECONDS", help="abort a scan after this many seconds; 0 disables (default: 0)")
    parser.add_argument("--max-memory-mb", type=int, default=0, metavar="MB", help="soft process memory ceiling in MiB; 0 disables (default: 0)")
    parser.add_argument("--max-output-bytes", type=int, default=0, metavar="BYTES", help="maximum size of each written output file; 0 disables (default: 0)")
    parser.add_argument(
        "--workspace",
        default=None,
        metavar="DIR",
        help=(
            "analyze multiple repos under DIR as a unified product workspace; "
            "each immediate subdirectory is treated as a separate microservice/repo"
        ),
    )
    parser.add_argument(
        "--role",
        action="append",
        default=[],
        metavar="REPO=ROLE",
        help=(
            "manually assign a role to a repo in the workspace (repeatable); "
            "roles: backend, frontend, gateway, worker, data-layer, infrastructure, library "
            "(e.g. --role user-service=backend --role web-app=frontend)"
        ),
    )
    parser.add_argument(
        "--out",
        default=None,
        help="output directory (default: <dir>/.secdiagram)",
    )
    parser.add_argument(
        "--format",
        default="json,md,mermaid",
        type=_parse_formats,
        help="comma-separated outputs: json, md, mermaid, sarif, html, png, svg, pdf (default: json,md,mermaid)",
    )
    parser.add_argument("--include", action="append", default=[], metavar="GLOB", help="include path glob")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="exclude path glob")
    parser.add_argument(
        "--min-confidence",
        type=float,
        default=0.5,
        help="drop call/inheritance edges below this confidence (default: 0.5)",
    )
    parser.add_argument(
        "--min-finding-confidence",
        type=float,
        default=0.0,
        metavar="SCORE",
        help="drop security findings below this confidence (0.0-1.0; default: 0.0)",
    )
    parser.add_argument(
        "--max-nodes",
        type=int,
        default=2000,
        help="cap the graph node count; 0 disables the cap (default: 2000)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=0,
        metavar="N",
        help="parallel indexer processes; 0 = auto, 1 = serial (default: 0)",
    )
    parser.add_argument(
        "--cache-dir",
        default=None,
        metavar="PATH",
        help="incremental index cache directory (default: <out>/cache)",
    )
    parser.add_argument(
        "--no-cache",
        dest="cache",
        action="store_false",
        default=True,
        help="disable the incremental index cache",
    )
    parser.add_argument(
        "--security",
        dest="security",
        action="store_true",
        default=True,
        help="enable the security and IaC overlay (default)",
    )
    parser.add_argument(
        "--no-security",
        dest="security",
        action="store_false",
        help="disable security findings and IaC analysis",
    )
    parser.add_argument(
        "--analysis-tier",
        choices=("instant", "focused", "deep"),
        default="deep",
        help=(
            "security depth: instant = architecture + cheap config/secret checks, "
            "focused = changed files plus direct dependencies, deep = full audit (default)"
        ),
    )
    parser.add_argument(
        "--changed-since",
        default=None,
        metavar="REV",
        help="scope --analysis-tier focused to files changed since REV; requires the focused tier",
    )
    parser.add_argument(
        "--timings",
        action="store_true",
        help="include stage timings in the console/JSON summary (not in deterministic artifacts)",
    )
    parser.add_argument(
        "--security-report",
        choices=("html", "md", "both"),
        default=None,
        help="write a standalone security review (security-report.html and/or SECURITY_REVIEW.md)",
    )
    parser.add_argument(
        "--sonarqube-report",
        default=None,
        metavar="PATH",
        help="import a SonarQube issues JSON export as security findings",
    )
    parser.add_argument("--trivy-report", metavar="PATH", help="import local Trivy JSON evidence")
    parser.add_argument("--sbom", metavar="PATH", help="import local CycloneDX JSON inventory")
    parser.add_argument(
        "--xray-report",
        default=None,
        metavar="PATH",
        help="import a JFrog Xray violations JSON export as dependency findings",
    )
    parser.add_argument(
        "--zap-report",
        default=None,
        metavar="PATH",
        help="import an OWASP ZAP Traditional JSON report as runtime findings and endpoint evidence",
    )
    parser.add_argument(
        "--nuclei-report",
        default=None,
        metavar="PATH",
        help="import Nuclei JSONL/JSON output as runtime findings and endpoint evidence",
    )
    parser.add_argument(
        "--advisory-db",
        action="append",
        default=[],
        metavar="PATH",
        help="validate imported CVEs against a local CISA KEV/NVD/OSV JSON file or directory (repeatable)",
    )
    parser.add_argument(
        "--evidence-snapshot",
        action="store_true",
        help=(
            "write an immutable, content-addressed canonical evidence snapshot under "
            "<out>/evidence-snapshots/ with SHA-256 hashes of imported reports"
        ),
    )
    parser.add_argument(
        "--backlog",
        choices=("jira", "gitlab", "github", "all"),
        default=None,
        help="export a remediation-ready backlog for Jira, GitLab, or GitHub (requires --backlog-as-of)",
    )
    parser.add_argument(
        "--backlog-as-of",
        type=date.fromisoformat,
        default=None,
        metavar="YYYY-MM-DD",
        help="reference date for deterministic priority-based due dates (required with --backlog)",
    )
    parser.add_argument(
        "--backlog-owner",
        default="unassigned",
        metavar="NAME",
        help="default backlog owner when a finding or lifecycle file does not name one (default: unassigned)",
    )
    parser.add_argument(
        "--backlog-link-base",
        default=None,
        metavar="URL",
        help="base URL for clickable source evidence links (defaults to --link-base)",
    )
    parser.add_argument(
        "--lifecycle",
        default=None,
        metavar="FILE",
        help=(
            "JSON lifecycle overrides keyed by finding id, dedupe key, or CVE: owner, due_date, "
            "ticket, fix_commit, verification_result, acceptance, and status"
        ),
    )
    parser.add_argument(
        "--run-trivy",
        action="store_true",
        help="opt-in: run 'trivy fs --scanners vuln' into <out>/scans/ and import Trivy JSON + CycloneDX SBOM",
    )
    parser.add_argument(
        "--fetch-kev",
        action="store_true",
        help="opt-in: download CISA KEV JSON into <out>/scans/kev.json and pass it as an advisory DB (disallowed with --offline)",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="confirm opt-in external scanner/feed actions (--run-trivy, --fetch-kev) non-interactively",
    )
    parser.add_argument(
        "--link-base",
        default=None,
        help="base URL for Mermaid node clicks, e.g. https://github.com/org/repo/blob/main",
    )
    parser.add_argument(
        "--llm",
        action="store_true",
        help="write NARRATIVE.md using an optional OpenAI-compatible endpoint",
    )
    parser.add_argument(
        "--ollama",
        nargs="?",
        const="qwen2.5-coder",
        default=None,
        metavar="MODEL",
        help="generate NARRATIVE.md using local/docker Ollama (default model: qwen2.5-coder)",
    )
    parser.add_argument(
        "--llm-model",
        default=None,
        help="LLM model name (e.g. qwen2.5-coder, qwen2.5:7b, gpt-4o-mini)",
    )
    parser.add_argument(
        "--llm-base-url",
        default=None,
        help="LLM API base URL (default: http://localhost:11434 for Ollama native API, https://api.openai.com/v1 for OpenAI)",
    )
    parser.add_argument(
        "--llm-api-key",
        default=None,
        help="LLM API key (optional for Ollama)",
    )
    parser.add_argument(
        "--llm-template",
        choices=["comprehensive", "threat-model", "remediation", "compliance"],
        default="comprehensive",
        help="security review prompt template: comprehensive (default), threat-model, remediation, compliance",
    )
    parser.add_argument(
        "--llm-timeout",
        type=float,
        default=None,
        help="LLM API request timeout in seconds (default: 300s for Ollama, 120s for cloud endpoints)",
    )
    parser.add_argument(
        "--llm-max-tokens",
        type=int,
        default=None,
        help="maximum completion tokens generated by the LLM (default: 1500 for Ollama)",
    )
    parser.add_argument(
        "--llm-context-chars",
        type=int,
        default=None,
        help="maximum graph evidence characters sent to the LLM (default: auto-sized to the model context)",
    )
    parser.add_argument(
        "--image",
        nargs="?",
        const="png",
        default=None,
        metavar="FORMAT",
        choices=["png", "svg", "pdf"],
        help="generate diagram image from diagram.mmd (formats: png, svg, pdf; default: png)",
    )
    parser.add_argument(
        "--to-image",
        dest="image",
        nargs="?",
        const="png",
        metavar="FORMAT",
        choices=["png", "svg", "pdf"],
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--image-format",
        choices=["png", "svg", "pdf"],
        default="png",
        help="default diagram image format when generating images (default: png)",
    )
    parser.add_argument(
        "--image-provider",
        choices=["auto", "local", "kroki", "mermaid.ink"],
        default="local",
        help="renderer: local (mmdc, default), auto (permits HTTP fallback), kroki, mermaid.ink",
    )
    parser.add_argument(
        "--image-endpoint",
        default=None,
        help="custom HTTP rendering endpoint URL for kroki or mermaid.ink",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="strictly offline mode: forbids external HTTP diagram rendering and requires local tools",
    )
    parser.add_argument(
        "--mermaid-js",
        default=None,
        metavar="PATH",
        help="inline a local mermaid.min.js bundle into the HTML report for fully offline diagram rendering",
    )
    parser.add_argument(
        "--diagram-detail",
        choices=["architecture", "full", "high-level", "overview"],
        default="architecture",
        help="diagram detail level: architecture (clean, human-friendly), full (every symbol), high-level (subsystem C4 overview) (default: architecture)",
    )
    parser.add_argument(
        "--high-level",
        action="store_true",
        help="generate high-level system overview diagram (subsystems, tiers & connections) as primary diagram",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help=(
            "check the canonical diagram model for quality issues (duplicates, orphans, cycles, "
            "dangling or duplicated relationships, tier inversions, rank skips) before rendering; "
            "exits 1 and skips rendering when error-severity issues are found"
        ),
    )
    parser.add_argument(
        "--max-diagram-nodes",
        type=int,
        default=150,
        help="maximum components displayed in Mermaid architecture diagrams; 0 for unlimited (default: 150)",
    )
    parser.add_argument(
        "--diagram-direction",
        choices=["LR", "TB"],
        default="LR",
        help="diagram layout direction: LR (horizontal), TB (vertical) (default: LR)",
    )
    parser.add_argument(
        "--diagram-theme",
        choices=["modern", "classic"],
        default="modern",
        help="diagram visual theme: modern, classic (default: modern)",
    )
    parser.add_argument(
        "--fail-on",
        type=str.lower,
        choices=["critical", "high", "medium", "low", "info", "block", "none"],
        default="none",
        help="exit with code 2 when a finding at or above this severity exists; 'block' fails on policy block decisions (implies --policy strict)",
    )
    parser.add_argument(
        "--policy",
        type=str.lower,
        choices=list(POLICY_MODES),
        default=None,
        help=(
            "enforcement policy mode: shadow (record decisions, never fail CI), "
            "report-only (record and surface in reports), strict (block decisions fail CI; exit 2)"
        ),
    )
    parser.add_argument(
        "--baseline",
        default=None,
        metavar="FILE",
        help="suppress findings listed in this baseline file so CI fails only on new findings",
    )
    parser.add_argument(
        "--create-baseline",
        action="store_true",
        help="write security.baseline.json from the current scan (path from --baseline, default <out>/security.baseline.json)",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="launch the interactive platform HTTP server and REST API daemon",
    )
    parser.add_argument(
        "--server-port",
        type=int,
        default=None,
        metavar="PORT",
        help="port for the platform HTTP server (default: 8080)",
    )
    parser.add_argument(
        "--server-host",
        default=None,
        metavar="HOST",
        help="host binding for the platform server (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--server-user",
        default=None,
        metavar="USER",
        help="username for platform HTTP Basic Authentication",
    )
    parser.add_argument(
        "--server-pass",
        default=None,
        metavar="PASS",
        help="password for platform HTTP Basic Authentication",
    )
    parser.add_argument(
        "--server-read-only",
        action="store_true",
        default=False,
        help="disallow re-scans via the platform REST API",
    )
    parser.add_argument(
        "--server-insecure-no-auth",
        action="store_true",
        default=False,
        help="allow unauthenticated access in loopback-only development mode (never for remote binds)",
    )
    parser.add_argument(
        "--server-max-request-bytes",
        type=int,
        default=None,
        metavar="BYTES",
        help="maximum accepted HTTP request body size (default: 1048576)",
    )
    parser.add_argument(
        "--server-rate-limit",
        type=int,
        default=None,
        metavar="N",
        help="maximum requests per client per minute (default: 240, 0 disables)",
    )
    parser.add_argument(
        "--server-max-concurrent-scans",
        type=int,
        default=None,
        metavar="N",
        help="maximum concurrent API-triggered scans (default: 1)",
    )
    parser.add_argument(
        "--server-scan-root",
        action="append",
        default=None,
        metavar="DIR",
        help="allowlisted scan directory (repeatable; default: served repository root)",
    )
    parser.add_argument(
        "--server-audit-log",
        default=None,
        metavar="FILE",
        help="append structured audit events to FILE (default: stderr)",
    )
    parser.add_argument(
        "--server-strict-port",
        action="store_true",
        default=False,
        help="fail if the server port is already in use instead of choosing another port",
    )
    parser.add_argument(
        "--config",
        default=None,
        metavar="FILE",
        help="path to secdiagram configuration JSON file",
    )
    parser.add_argument("--quiet", action="store_true", help="suppress the summary")
    parser.add_argument("--version", action="version", version=f"secdiagram {__version__}")
    return parser
