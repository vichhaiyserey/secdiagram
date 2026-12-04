# Packaging MVP — VS Code Extension & Desktop Scope

This document defines the first, deliberately small, packaging target for
`secdiagram`. It is the contract every later packaging change is measured
against: *Small but Gold* — minimal footprint, zero runtime dependencies,
deterministic output.

## 1. Goals

- Ship a **VSIX** extension that runs the existing standard-library engine
  unchanged on the user's machine.
- Provide a **desktop** entry point (CLI + local Studio server) with the same
  behavior as the Python package.
- Keep analysis **offline-first**: no mandatory network calls, no telemetry,
  no code execution on analyzed repositories.
- Produce **byte-for-byte deterministic** artifacts so extension features can
  cache, diff, and trust outputs.

## 2. Non-goals (MVP)

- No bundled Python interpreter is downloaded at runtime. The extension uses a
  user-selected Python 3.10+ interpreter (auto-detected, overridable).
- No remote analysis, cloud sync, or account system.
- No automatic image rendering service. PNG/SVG/PDF require a locally
  installed `mmdc`/Chromium or an explicitly opted-in renderer.
- No LLM features enabled by default. `--llm`/`--ollama` remain opt-in and are
  disabled in offline/packaged defaults unless the user configures a local
  endpoint.
- No marketplace-specific telemetry.

## 3. Supported platforms

| Platform | Architecture | Status |
|---|---|---|
| Windows 10/11 | x64, arm64 | Supported |
| macOS 12+ | x64, arm64 | Supported |
| Linux (glibc) | x64, arm64 | Supported |

Python 3.10–3.15 is supported. The extension must fail with an actionable
message — never a stack trace — when no suitable interpreter is found.

## 4. Extension surface (MVP commands)

| Command | CLI equivalent | Notes |
|---|---|---|
| `secdiagram: Analyze Workspace` | `secdiagram --dir <folder> --format json,md,mermaid,sarif` | Writes to `<folder>/.secdiagram`. |
| `secdiagram: Analyze (High-Level)` | `secdiagram --dir <folder> --high-level --image` | Image optional. |
| `secdiagram: Audit (ATT&CK Gate)` | `secdiagram audit <folder>` | Exit code 1 = policy violation. |
| `secdiagram: Doctor` | `secdiagram doctor --json` | Environment/diagnostic check. |
| `secdiagram: Export Schema` | `secdiagram schema --list` | Machine-readable output contracts. |

The extension invokes the CLI as a subprocess with a **JSON console envelope**
(`--output json`) so results are machine-parseable and stable.

## 5. Machine-readable contracts

All machine-readable outputs are versioned and validated against published
JSON Schemas (see `schemas/` and `secdiagram schema`):

| Artifact | Schema |
|---|---|
| `graph.json` | `graph.schema.json` |
| `security.sarif` | `sarif.schema.json` |
| `threat-model.json` | `threat-model.schema.json` |
| `audit.json` | `audit.schema.json` |
| `workspace.json` | `workspace.schema.json` |
| `vex.json` | `vex.schema.json` |
| `backlog.json` | `backlog.schema.json` |
| `evidence-snapshots/*.json` | `evidence-snapshot.schema.json` |
| CLI stdout envelope | `cli-envelope.schema.json` |

A schema change that removes or retypes a field is a **breaking change** and
requires a `SCHEMA_VERSION` bump.

## 6. Resource limits (packaged defaults)

The extension always passes explicit limits so a hostile or huge workspace
cannot exhaust the editor:

| Limit | CLI flag | Packaged default |
|---|---|---|
| File count | `--max-files` | 10000 |
| Per-file size | `--max-file-bytes` | 2 MiB |
| Total input | `--max-total-bytes` | 64 MiB |
| Scan timeout | `--scan-timeout` | 300 s |
| Memory ceiling | `--max-memory-mb` | 1024 MiB |
| Output size | `--max-output-bytes` | 64 MiB |

`0` disables an individual limit. Limits are enforced deterministically and
produce a clear, redacted error plus exit code `1` (or `2` for CLI usage
errors).

## 7. Security requirements

- **Path safety**: analysis and output paths are confined to the selected
  workspace. Symlinks escaping the root are skipped. Report filenames are
  fixed/derived, never attacker-controlled.
- **Redaction**: credentials, tokens, private keys, cookies, authorization
  headers, and source snippets are redacted before leaving the process
  (reports, logs, JSON errors).
- **No execution**: analyzed code is parsed, never imported or executed.
- **DAST ingestion** is disabled in packaged builds until the security review
  is complete and all P1 findings are remediated.
- **Permissions**: the extension never requests broad workspace write access;
  it writes only to the configured output directory.

## 8. Determinism guarantees

- Repeated analysis of the same clean revision produces identical
  `graph.json`, `security.sarif`, `ARCHITECTURE.md`, `diagram.mmd`, and
  `report.html` bytes.
- Outputs are normalized to `\n` and POSIX path separators.
- Contract tests run every output twice and assert byte equality.

## 9. Release gates

Before a VSIX/desktop build is published:

1. `python -m unittest discover -s tests -v` passes on Linux and Windows.
2. `ruff check .`, `mypy`, and `python -m bandit -r secdiagram_core -lll` pass.
3. `secdiagram doctor` reports no blocking failures.
4. All P0/P1 DAST-ingestion findings are closed.
5. JSON Schemas validate the generated artifacts in CI.

## 10. Out of scope for MVP (tracked separately)

- Marketplace publishing automation and code signing.
- Bundled `mmdc`/Chromium binaries.
- Remote/CI-hosted analysis.
- Multi-root workspace orchestration beyond `--workspace`.
