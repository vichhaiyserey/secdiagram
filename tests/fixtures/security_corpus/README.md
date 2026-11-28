# Analyzer precision corpus

The test reuses selected source and configuration files from `sample_app`,
`sample_java` and `polyglot`, along with a clean control in this directory.
Labels live in `tests/test_analysis_trust.py`. They cover Python, Java, C#,
JavaScript/TypeScript, PHP, Go, Dart, Rust and Dockerfile checks.

A match uses the expected category and primary evidence line in the labeled file.
Duplicate hits for that tuple count once. Findings elsewhere in the fixture are
outside the benchmark. Unexpected hits in a labeled file count as false positives.
Missing labels count as false negatives. The fixtures are read as static input.
