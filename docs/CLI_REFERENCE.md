# 📖 CLI Reference Manual

`secdiagram` provides a deterministic command-line interface for architecture discovery, security analysis, and diagram rendering.

Use `secdiagram walkthrough` for an interactive, offline scan of the bundled
example or a repository of your choice. Architecture uses the instant tier.
Security evidence and combined reports use the deep tier.

## Analysis tiers

- `--analysis-tier deep` (default) runs the full analysis.
- `--analysis-tier instant` builds the architecture and runs IaC, configuration,
  and credential checks while skipping deep SAST and security providers.
- `--analysis-tier focused` scopes deep source checks to changed files and
  direct graph neighbors within the discovered scope. It uses working-tree
  changes by default. Use `--changed-since REV` to select another Git revision.
  Use `--include` to select a scope when Git changes are unavailable.

Use `--dry-run --output json` to see the tier and focused seed files. Add
`--timings` to include per-stage elapsed milliseconds in a run summary.
Timings are excluded from graph and report artifacts.

See [runtime prerequisites and evidence coverage](RUNTIME_PREREQUISITES.md) for
filesystem access, offline operation, and external evidence collection.

Rust `.rs` files and Cargo projects use the same scan, output, filtering and
offline options as other languages. See [Rust support](RUST_SUPPORT.md) for
Axum/Actix route patterns, security rules and lexical coverage limits.

---

## 1. Synopsis

```text
secdiagram [-h] [--dir DIR] [--out OUT] [--format FORMAT]
           [--include GLOB] [--exclude GLOB]
           [--min-confidence MIN_CONFIDENCE] [--max-nodes MAX_NODES]
           [--jobs N] [--cache-dir PATH] [--no-cache]
           [--dry-run] [--verbose] [--output {text,json}] [--config FILE]
           [--max-files N] [--max-file-bytes N] [--max-total-bytes N]
           [--min-finding-confidence SCORE]
           [--security] [--no-security]
           [--security-report {html,md,both}]
           [--sonarqube-report PATH] [--xray-report PATH]
           [--zap-report PATH] [--nuclei-report PATH]
           [--advisory-db PATH]
           [--evidence-snapshot]
           [--backlog {jira,gitlab,github,all}] [--backlog-as-of YYYY-MM-DD]
           [--backlog-owner NAME] [--backlog-link-base URL] [--lifecycle FILE]
           [--link-base LINK_BASE]
           [--image [FORMAT]] [--image-format {png,svg,pdf}]
           [--image-provider {auto,local,kroki,mermaid.ink}]
           [--image-endpoint IMAGE_ENDPOINT] [--offline]
           [--diagram-detail {architecture,full,high-level,overview}]
           [--high-level]
           [--max-diagram-nodes MAX_DIAGRAM_NODES]
           [--diagram-direction {LR,TB}]
           [--diagram-theme {modern,classic}]
           [--ollama [MODEL]] [--llm] [--llm-model LLM_MODEL]
           [--llm-base-url LLM_BASE_URL] [--llm-api-key LLM_API_KEY]
           [--llm-template {comprehensive,threat-model,remediation,compliance}]
           [--llm-timeout LLM_TIMEOUT] [--llm-max-tokens LLM_MAX_TOKENS]
           [--llm-context-chars LLM_CONTEXT_CHARS]
            [--fail-on {critical,high,medium,low,info,block,none}]
            [--policy {shadow,report-only,strict}]
            [--baseline FILE] [--create-baseline]
           [--quiet] [--version]
```

---

## 2. Options Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--dir DIR` | `.` | Target repository directory to inspect |
| `--out OUT` | `<dir>/.secdiagram` | Output directory for all generated artifacts |
| `--format FORMAT` | `json,md,mermaid` | Comma-separated outputs: `json` (`graph.json`), `md` (`ARCHITECTURE.md`, plus `THREAT_MODEL.md` when security analysis is on), `mermaid` (`diagram.mmd`, `diagram-highlevel.mmd`, `diagram-taint.mmd`), `sarif`, `vex`, `html`, `png`, `svg`, `pdf`. Security-enabled `json` or `md` also writes `threat-model.json`. |
| `--high-level` | `false` | Generate high-level system overview diagram (`secdiagram.com` style) as primary diagram |
| `--diagram-detail` | `architecture` | Visual detail level: `architecture`, `full`, `high-level`, `overview` |
| `--image [FORMAT]` | `png` | Render visual diagrams to image (`png`, `svg`, `pdf`) |
| `--image-format` | `png` | Format when `--image` is specified without arguments: `png`, `svg`, `pdf` |
| `--image-provider` | `local` | Local `mmdc` by default. Explicit `auto` permits HTTP fallback; `kroki` and `mermaid.ink` explicitly select HTTP services |
| `--image-endpoint URL` | `None` | Custom HTTP endpoint for private Kroki instances |
| `--offline` | `false` | Enforce strictly offline execution; forbids external HTTP calls |
| `--max-diagram-nodes N`| `150` | Maximum components displayed in diagram; `0` for unlimited |
| `--diagram-direction` | `LR` | Diagram orientation: `LR` (horizontal) or `TB` (top-to-bottom) |
| `--diagram-theme` | `modern` | Visual theme palette: `modern` (Tailwind) or `classic` |
| `--validate` | `false` | Validate the canonical diagram model before rendering (`DQ001`-`DQ010`): duplicate ids/labels, orphans, cycles, self-loops, dangling or duplicated relationships, tier inversions, rank skips, and unlabeled edges. Prints a deterministic report and exits `1` without writing artifacts when error-severity issues are found |
| `--include GLOB` | `None` | Filter source files to include (repeatable) |
| `--exclude GLOB` | `None` | Patterns to exclude during analysis (repeatable) |
| `--link-base URL` | `None` | Prefix for clickable source links (e.g. `https://github.com/org/repo/blob/main`) |
| `--jobs N` | `0` (auto) | Parallel indexer processes; `0` auto-tunes, `1` forces serial execution |
| `--cache-dir PATH` | `<out>/cache` | Incremental per-file index cache keyed by content hash |
| `--no-cache` | `false` | Disable the index cache for this run |
| `--dry-run` | `false` | Validate local inputs and discover selected paths; no parsing, cache/output writes, image rendering or narrative requests |
| `--verbose` | `false` | Detailed diagnostics and skipped paths on stderr |
| `--output text\|json` | `text` | Console summary format, separate from artifact `--format`; JSON stdout contains one versioned document |
| `--config FILE` | none | Scan settings JSON; explicit CLI options override file values. In server mode this selects the separate server configuration schema |
| `--max-files N` | `10000` | Maximum selected files; `0` disables |
| `--max-file-bytes N` | `2097152` | Maximum bytes per selected file; `0` disables. Individual indexers also retain their own safety limits |
| `--max-total-bytes N` | `67108864` | Total selected input byte budget; `0` disables. Input budget, not a process RSS cap |
| `--security / --no-security` | enabled | Toggle SAST security rules and IaC configuration checks |
| `--security-report {html,md,both}` | `none` | Write a standalone `security-report.html` and/or `SECURITY_REVIEW.md`, including the architecture security scorecard, control posture, critical attack paths, design risks, and coverage confidence |
| `--sonarqube-report PATH` | `none` | Import a SonarQube issues JSON export as security findings |
| `--xray-report PATH` | `none` | Import JFrog Xray violations JSON as dependency findings |
| `--zap-report PATH` | `none` | Import an OWASP ZAP Traditional JSON report as runtime findings and endpoint evidence. Reports are correlated with static routes; no scanner process or network target is used |
| `--nuclei-report PATH` | `none` | Import Nuclei JSONL/JSON output as runtime findings and endpoint evidence. HTTP observations annotate matched endpoint nodes and `graph.meta.runtime_analysis` |
| `--advisory-db PATH` | `none` | Validate imported CVEs against a local CISA KEV/NVD/OSV JSON file or directory (repeatable) |
| `--evidence-snapshot` | `false` | Write an immutable, content-addressed canonical evidence snapshot to `<out>/evidence-snapshots/<snapshot_id>.json`, including SHA-256 hashes of imported reports |
| `--backlog {jira,gitlab,github,all}` | `none` | Export a remediation backlog (`backlog.json`, `BACKLOG.md`) plus import-ready tracker payloads. Requires `--backlog-as-of` |
| `--backlog-as-of YYYY-MM-DD` | `none` | Reference date for deterministic priority due dates (P0 +3d, P1 +7d, P2 +30d, P3 +90d) |
| `--backlog-owner NAME` | `unassigned` | Default owner when the finding or lifecycle file does not name one |
| `--backlog-link-base URL` | `--link-base` | Base URL for clickable source evidence links in backlog items |
| `--lifecycle FILE` | `none` | JSON overrides keyed by finding id, dedupe key, correlation key, or CVE: owner, due date, ticket, fix commit, verification result, acceptance, and status |
| `--min-confidence SCORE` | `0.5` | Drop call/inheritance edges below this confidence (`0.0`-`1.0`) |
| `--min-finding-confidence SCORE` | `0.0` | Drop security findings below this confidence (`0.0`-`1.0`) |
| `--fail-on SEVERITY` | `none` | Return exit code `2` if findings meet or exceed severity threshold: `critical`, `high`, `medium`, `low`, `info`, `block` (policy block decisions; implies `--policy strict`), `none` |
| `--policy MODE` | `None` (informational) | Enforcement policy layer separating detection from CI impact: `shadow` (record decisions, never fail CI), `report-only` (record and surface in reports), `strict` (block decisions fail CI with exit code `2`). Decisions combine severity, decision confidence (>= 0.90), evidence quality, reachability, exposure, and mitigation status; LLM-produced findings never block |
| `--baseline FILE` | `none` | Suppress findings listed in baseline so CI fails only on NEW findings |
| `--create-baseline` | `false` | Generate `security.baseline.json` from the current scan and exit `0` |
| `--ollama [MODEL]` | `qwen2.5-coder` | Generate AI review using local Ollama (`qwen2.5-coder`, `qwen2.5:7b`, etc.) |
| `--llm` | `false` | Enable LLM narrative review generation |
| `--llm-model MODEL` | `qwen2.5-coder` | Target LLM model name |
| `--llm-base-url URL` | Ollama default | Base URL for LLM provider (Ollama or OpenAI-compatible) |
| `--llm-api-key KEY` | `None` | API key for OpenAI-compatible endpoints |
| `--llm-template` | `comprehensive` | Prompt profile: `comprehensive`, `threat-model`, `remediation`, `compliance` |
| `--llm-timeout N` | `300s` | Network timeout in seconds for LLM generation |
| `--llm-max-tokens N` | `1500` | Maximum completion tokens generated by the model |
| `--llm-context-chars N` | auto | Maximum graph evidence characters sent to the LLM |
| `--quiet` | `false` | Suppress console summary output |
| `--version` | — | Display program version and exit |

---

## 3. Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | **Success**: Analysis completed without errors, and no `--fail-on` security threshold or strict-policy block decision was violated. Also returned on `--help`, `--version`, or `--create-baseline`. |
| `1` | **Execution Error**: Fatal runtime error, invalid argument combination, missing required file, or unhandled exception. Also returned when `--validate` reports an error-severity diagram issue; rendering is skipped and no artifacts are written. |
| `2` | **Security Violation**: Active security or IaC findings met or exceeded the threshold defined in `--fail-on` (e.g. `--fail-on high`), or a strict-policy run (`--policy strict` / `--fail-on block`) produced at least one `block` enforcement decision. |

---

## 4. Common CLI Recipes

### Offline preview, diagnostics and CI coverage

```bash
secdiagram --dir . --offline --dry-run --verbose
secdiagram --dir . --offline --output json --format json,sarif --fail-on high > scan-summary.json
secdiagram --dir . --include 'src/*' --exclude 'archive/**' --jobs 1 --max-total-bytes 33554432
```

Normal runs emit discovery, parsing, mapping, threat analysis, rendering and report
generation stages on stderr. `--quiet` suppresses progress and the human summary;
`--output json` still emits its JSON document. Fatal diagnostics stay on stderr.
`--offline` blocks image HTTP providers and narrative HTTP requests, including Ollama;
omit narrative flags for fully offline analysis. Core analysis requires no configuration.

JSON summaries have `schema_version: 1`, `status`, `exit_code`, `dry_run`, and
`stages`. Completed analyses also include `health`, `cache`, and `written`.
Dry runs include a `plan` of selected files, skipped paths and intended stages.
Fatal failures include `error`; argument errors return `2`, execution errors `1`,
and security gates retain exit `2`. Check `health.complete` separately: recoverable
parse failures, unsupported languages, ambiguous modules or resource skips can
produce partial results with exit `0`. Coverage is static and heuristic, not a
guarantee that all runtime relationships were resolved.

`health` includes `files_discovered` (selected files after filters and limits),
`files_parsed` (successful architecture indexes), detected `languages` with file
counts, `components_identified` (graph nodes), `unresolved_references`,
`skipped_paths`, `parse_errors`, `graph_truncated`, `complete` and actionable
`diagnostics` (`code`, `path`, `message`, `hint`). Ignored directories are reported
as directory entries; Git-ignored files are not enumerated.

Scan configuration example:

```json
{"include": ["src/*"], "exclude": ["archive/**"], "jobs": 1,
 "max_files": 10000, "max_file_bytes": 2097152,
 "max_total_bytes": 67108864, "max_nodes": 2000, "security": true}
```

These are the accepted scan configuration keys; missing, malformed or unknown
settings produce an actionable error. The new console controls apply to `--dir`
scans. For workspace projects, scan each project separately to use these controls.

Discovery selects paths in deterministic order and records skipped files with
reasons. Directory exclusion patterns such as `archive/**` prune non-Git walks.
Limits bound input retained by indexers; ASTs, graphs, caches and worker processes
consume additional memory. Use `--jobs 1`, a lower input budget and tighter path
filters on constrained machines. The existing content-hash cache reuses Python
and Java indexes, safely ignores stale/corrupt entries, and never executes cached
code. Cache hit/miss counters appear only in console telemetry, preserving
deterministic artifact bytes.

### Standard Architecture Scan with PNG Images
```bash
secdiagram --dir . --image
```

### High-Level System Overview for Executive Architecture Reviews
```bash
secdiagram --dir . --high-level --image svg
```

### Diagram Model Validation Gate
```bash
secdiagram --dir . --validate --format mermaid,json
```

Fails the build when the canonical diagram model contains structural errors
such as dependency cycles or dangling relationships, so broken diagrams never
reach documentation or pull requests.

The gate covers the selected primary diagram and its high-level companion,
including workspace scans. Detailed modes check the same node collapsing,
filters and caps used by rendering. On failure, existing baselines and reports
remain unchanged, and no new baseline or workspace manifest is written.
Incremental index caches can still be updated during analysis.

### Strict CI Pipeline with SARIF Export and Failure on High Vulnerabilities
```bash
secdiagram --dir . --format sarif,json,html --fail-on high --baseline .secdiagram/security.baseline.json
```

### High-Confidence Policy Rollout (shadow, then strict)
```bash
# Step 1: record enforcement decisions without affecting CI
secdiagram --dir . --policy shadow --format sarif,json

# Step 2: fail CI only on evidence-backed block decisions
secdiagram --dir . --policy strict --format sarif,json
```

### Review credential candidates and suppress reviewed findings

The architecture report groups generic credential assignments under
**Credential assignments to review**. JSON and SARIF carry the triage tier and
its explanation. Provider-format matches can rank higher, and their current
validity remains unknown. In Studio, **False positive** records a local decision
and moves the finding out of the active queue while the recorded evidence matches.

For CI, generate a draft with `secdiagram --dir . --offline --create-baseline
--baseline security.baseline.json`. Keep only reviewed entries and fill in the
reason, owner, approver, ticket, and expiry. Pass the reviewed file explicitly to
the scan using `--baseline security.baseline.json`. The draft initially lists
current findings, so review its contents before enabling it in CI.

### External Scanner Ingestion with CycloneDX VEX Export
```bash
secdiagram --dir . --sonarqube-report sonar.json --xray-report xray.json --format vex
```

### Runtime DAST Evidence Correlation
```bash
# Import ZAP and Nuclei output; runtime requests are matched to static endpoints
secdiagram --dir . --zap-report zap.json --nuclei-report nuclei.jsonl \
  --security-report both --format json,sarif
```

Runtime-confirmed critical/high findings carry `runtimeConfirmed` in SARIF and can satisfy the strict policy reachability gate; endpoints observed at runtime are annotated in `graph.json` under `runtime_observed` and summarized in `meta.runtime_analysis`.

### Evidence Snapshots and Remediation Backlog

```bash
secdiagram --dir . --offline \
  --sonarqube-report sonar.json --trivy-report trivy.json --sbom sbom.cdx.json \
  --zap-report zap.json --nuclei-report nuclei.jsonl \
  --evidence-snapshot --backlog all --backlog-as-of 2026-01-01 \
  --backlog-owner security-team \
  --link-base https://github.com/org/repo/blob/main \
  --lifecycle lifecycle.json
```

Every scanner input is normalized into one canonical finding record with a stable
`dedupe_key` and a cross-source `correlation_key`. The evidence state is explicit:
`unverified`, `static_corroborated`, `runtime_observed`, `advisory_corroborated`,
`accepted`, `fixed`, or `retest_required`. Lifecycle stages (`discovered`,
`correlated`, `verified`, `risk_ranked`, `assigned`, `remediated`, `retested`,
`closed`) show how far each item has progressed.

`--evidence-snapshot` writes `evidence-snapshots/<snapshot_id>.json`. The snapshot
id is derived from the repository commit, configuration hash, canonical findings,
and report SHA-256 hashes, so re-running the same inputs reproduces the same file.
Snapshots are write-once: a changed payload with an existing id is rejected.

`--backlog` writes `backlog.json`, `BACKLOG.md`, and the selected tracker payloads
(`jira-issues.json`, `gitlab-issues.json`, `github-issues.json`). No tracker API is
called; the JSON files are import-ready offline. Due dates require an explicit
`--backlog-as-of` reference date so output stays byte-for-byte deterministic.
`--lifecycle` is optional and accepts either a flat object or a
`{"version": 1, "findings": {...}}` wrapper. Example:

```json
{
  "finding-1": {
    "owner": "alice",
    "ticket": {"id": "SEC-42", "url": "https://tracker/SEC-42", "provider": "jira"},
    "fix_commit": "cafebabe",
    "verification_result": "passed",
    "retested_at": "2026-02-01"
  },
  "CVE-2026-0001": {"acceptance_reason": "Mitigated by WAF", "acceptance_expires": "2026-06-30"}
}
```

The backlog is a trace, not a replacement for the scanners: an item still cites
the original source, rule id, location, sink, risk decision, and evidence links.

### Scale-Optimized Monorepo Analysis with Shared Cache
```bash
secdiagram --dir /path/to/monorepo --jobs 8 --cache-dir ~/.cache/secdiagram
```

### Continuous Threat Modeling Audit (ATT&CK Policy Gate)
```bash
secdiagram audit /path/to/repo --policy policy.yaml --json audit-result.json
```

Evaluates the parsed architecture against MITRE ATT&CK techniques (e.g. `T1190`
Exploit Public-Facing Application, `T1040` Network Sniffing, `T1552` Unsecured
Credentials) with evidence from the scan, prints a technique/mitigation summary,
and exits `1` when the policy thresholds in `policy.yaml` are violated so
CI/CD can block the build. When `--policy` is omitted, `<dir>/policy.yaml` is
used when present, otherwise built-in defaults. `--json` writes a
deterministic machine-readable result (`policy`, `techniques`, `violations`,
`pass`).

---

## 5. `secdiagram audit` Subcommand

```text
secdiagram audit [DIR] [--policy FILE] [--json PATH] [--quiet]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `DIR` | `.` | Repository directory to audit |
| `--policy FILE` | `<dir>/policy.yaml` if present, else built-in | Audit policy file (restricted YAML dialect; see `policy.yaml`) |
| `--json PATH` | `None` | Write deterministic machine-readable audit result |
| `--quiet` | `false` | Print only the violation line or PASS |

Exit codes: `0` policy satisfied, `1` policy violated or execution error.

## 6. `secdiagram threat-diff` Subcommand

```text
secdiagram threat-diff BEFORE.json AFTER.json [--format md|json] [--out FILE] [--output text|json]
```

Compares saved `threat-model.json` artifacts offline. The default Markdown diff
shows added/removed/changed records with source evidence, verification steps and
analysis coverage changes. `--format json` emits the raw comparison; `--output
json` emits the standard CI console envelope containing `diff`. Without `--out`,
output goes to stdout. Input snapshots cannot be overwritten.

Exit codes: `0` comparison completed (including differences), `1` unreadable or
invalid snapshots, `2` invalid arguments. Removed records are not proof of fixes.
See [Threat modeling](THREAT_MODELING.md) for identity and coverage limitations.

## 7. `secdiagram studio` Subcommand

```text
secdiagram studio install [--home DIR] [--project-root DIR] [--no-venv] [--force] [--profile NAME] [--json]
secdiagram studio status  [--home DIR] [--json]
secdiagram studio uninstall [--home DIR] [--keep-venv] [--json]
secdiagram studio serve   [--dir DIR] [server flags...]
```

Installs a user-level Studio home with a private virtual environment, portable launchers, and the `secdiagram-diagramming` agent skill. `serve` forwards to `secdiagram serve` and exposes the Studio at `/studio`. The default home is `~/.secdiagram/studio`; set `SECDIAGRAM_STUDIO_HOME` to override it. Installer writes are CLI-only. See [Agentic Studio](STUDIO.md).

See [Dependency risk correlation](DEPENDENCY_RISK_CORRELATION.md) for offline Pub inventory, --trivy-report and --sbom.
