# Glossary

Domain terms used across `secdiagram`. Architectural words follow the deep-module
vocabulary described in `AGENTS.md` (module, interface, implementation, depth,
deep, shallow, seam, adapter, leverage, locality).

## Artifact emission

The single module (`secdiagram_core/artifacts.py`) that turns a finished analysis
into the selected output files. It owns the format-to-filename mapping, rendering,
path preflight, writing, and output-size checks, and returns the ordered paths it
wrote. Callers (single-repo and workspace CLI modes) cross one interface; they do
not render or write artifacts themselves.

## Artifact

One output file produced by artifact emission (for example `graph.json`,
`ARCHITECTURE.md`, `security.sarif`, `workspace.json`). An artifact is identified
by its relative filename and its rendered content; emission order is fixed by the
module's catalogue so output is deterministic.
