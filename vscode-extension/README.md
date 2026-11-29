# secdiagram for VS Code

Offline-first deterministic architecture diagrams, SAST, SCA correlation, and MITRE ATT&CK audit gates powered by the `secdiagram` engine.

## Commands

- **secdiagram: Analyze Workspace** — Generates `graph.json`, `ARCHITECTURE.md`, `diagram.mmd`, `diagram-highlevel.mmd`, `security.sarif`, and populates the Problems panel.
- **secdiagram: Analyze (High-Level)** — Generates a high-level C4 subsystem overview and `report.html`.
- **secdiagram: Audit (ATT&CK Gate)** — Evaluates MITRE ATT&CK techniques against `policy.yaml`.
- **secdiagram: Doctor** — Validates Python 3.10+, workspace permissions, policy syntax, and optional tools.
- **secdiagram: Export Schema** — Lists and exports published JSON Schemas (`secdiagram schema`).
- **secdiagram: Full Scan (Trivy + CISA KEV)** — Consent-gated scan that runs `trivy fs --scanners vuln` and fetches CISA KEV before generating `report.html` and `security-report.html`.

## Requirements

- Python 3.10+ with `secdiagram` installed (or run inside the `secdiagram` repository). Override the interpreter via `secdiagram.pythonPath`.
