# Changelog

## 0.6.0

This release expands analysis depth control, evidence handling, and CI policy
benchmarking while preserving the standard-library runtime and deterministic
output contract.

- Adds tiered analysis (`--analysis-tier deep|instant|focused`) with dry-run
  tier reporting, focused changed-file scope, and optional per-stage timings.
- Adds `secdiagram walkthrough`, a guided offline CLI walkthrough for trying the
  example or analyzing a repository.
- Preserves evidence occurrences in immutable snapshots and updates scorecards
  with complete discovery coverage and skip reasons.
- Improves flow-sensitive SQLite analysis by separating SQL text from bound
  parameters.
- Abstains when runtime route attribution is ambiguous instead of selecting an
  arbitrary endpoint.
- Adds shadow policy decision benchmarking (`scripts/benchmark_policy.py`) with
  regression fixtures for unique and ambiguous runtime routes.
- Correlates Trivy advisories with the matching CycloneDX component and version.
- Keeps SARIF, VEX, graph, and Markdown outputs versioned and reproducible and
  refreshes the published JSON schemas for 0.6.0.

## 0.5.0

See the repository history for the previous release.
