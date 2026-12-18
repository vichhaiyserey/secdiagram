# Container Image Security Baseline

This document records the contextual reachability and exploitability analysis
required by Rule 7 of `AGENTS.md` for the `vserey/secdiagram` image. It is
reviewed on every release and superseded whenever a newer scan is published.

## Integration candidate under review

| Field | Value |
| --- | --- |
| Package version | `0.6.0` on the release branch |
| Base images | `python:3.15.2-alpine3.24@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd`, `node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5` |
| Runtime user | `secdiagram` (`uid 10001`, `gid 10001`), non-root |
| Default command | `secdiagram --dir .` (one-shot CLI) |
| Scan command | `trivy image --severity CRITICAL,HIGH --scanners vuln,secret --ignorefile .trivyignore.yaml --exit-code 1 secdiagram:verify` |
| Scan date | 2026-12-18 (Trivy 0.76.0; current database at verification) |

## Result summary

- **CRITICAL/HIGH findings: 0** (fixable: 0, unfixed: 0).
- `.trivyignore.yaml` therefore contains **no exceptions** (`vulnerabilities: []`).
  The image passes the blocking Trivy gate with an empty baseline.
- Runtime pip, ensurepip and setuptools: absent. Offline Studio private-environment
  creation and the generated launcher are verified in the candidate image.
- The 0.6.0 rebuild applies current Alpine security revisions via `apk upgrade`
  and clears the 12 fixable HIGH findings (busybox, cups-libs, dbus-libs,
  sqlite-libs) reported against the published 0.5.0 image in issue #119.

### Python 3.15 bootstrap-tool remediation (#90 / PR #84)

The original digest-pinned Python 3.15 image ships pip 26.2.2 with vendored
msgpack 1.1.2, urllib3 2.7.0 and a setuptools 70.3.0 component. Its recorded
Trivy scan reports CVE-2026-114613, GHSA-6v7p-g79w-8964, CVE-2026-97687,
CVE-2026-97689 and CVE-2025-47273 as High. The same five findings were reproduced
on the exact official base image before remediation.

Pip 26.3 refreshes msgpack and urllib3 but retains the setuptools component.
The runtime does not need a package manager: after using exact-pinned pip 26.3
to install secdiagram, the Docker build uninstalls pip and removes ensurepip,
including its archived pip wheel. Studio uses `venv --without-pip`, so it retains
private-environment installation without restoring those components. No scanner
ignore, disabled analyzer, altered vendor SBOM or reachability exception is used.

Docker and release gates run `scripts/verify_container_runtime.py` with network
access disabled. It requires UID 10001, absence of the bootstrap modules, an
actual package-mode Studio install, a pip-free private interpreter and successful
help output from the generated launcher. Windows/Ubuntu unit jobs cover Python
3.10–3.15, including a real private environment and CLI execution.

### Why the findings disappeared

The previous Debian 13.7 (`python:3.12-slim`) image reported 493 CRITICAL/HIGH
findings (226 distinct CVEs, 1 CRITICAL) with **no fixed package version
available from Debian**: `chromium` 346, krb5 56, util-linux 36, `libxml2` 8,
plus `git`, `curl`, `libsqlite3-0`, `libexpat1`, `libcups2t64`, `libtiff6`.
Those could only be tolerated through a Rule 7 baseline.

Alpine Linux's stable release process publishes security fixes as package
revision bumps instead of holding them back for a point release. The image now:

1. Builds `FROM python:3.15.2-alpine3.24` (digest-pinned) and
   `FROM node:24-alpine` (digest-pinned) for the Mermaid CLI builder stage.
2. Runs `apk upgrade --no-cache` **before** installing `git`,
   `ca-certificates`, `chromium`, `font-freefont`, and `libstdc++`, so the
   latest stable security revisions are applied.
3. Verifies the result with the blocking Trivy gate. Runtime layers are refreshed
   in CI so cached layers cannot skip the OS package security updates.

A bonus of the musl/Alpine base is that `secdiagram` has **zero Python runtime
dependencies** (pure Python), so no glibc-specific wheels are required. Additional
Python tooling belongs in a separate developer environment or build stage; the
final secdiagram runtime does not ship pip.

## Triage policy

The image gate (`.github/workflows/docker.yml`, `release.yml`,
`image-scan.yml`) fails on any CRITICAL/HIGH finding that is not covered by the
reviewed, expiring baseline in `.trivyignore.yaml`.

| Tier | Condition | Gate action |
| --- | --- | --- |
| P0 | Any finding with a fixed package version available | **Block** — patch the base image or dependency |
| P0 | CRITICAL/HIGH in a core runtime package (`python3`, `musl`, OpenSSL/`libcrypto3`, zlib, expat, sqlite, `node`, `chromium`, `libxml2`, `git`, `krb5-libs`) | **Block** unless reachability is proven and recorded |
| P1 | CRITICAL/HIGH, unfixed upstream, proven not loaded/executed on the CLI or render path | **Allow** via a baseline entry with statement + expiry |
| P2 | Upstream `fix_deferred` / `will_not_fix` | **Monitor** and re-review each release |

Baseline entries are generated by `scripts/refresh_image_baseline.py` from a
Trivy JSON report. The script refuses to baseline fixable findings. Every entry
carries a `statement` and an `expired_at` date; once expired, Trivy stops
ignoring it and the gate blocks until the finding is re-triaged. The current
baseline is empty and expires on **2027-02-16** (re-review deadline; no entries
are ignored).

## Reachability and exploitability analysis

1. **Execution path.** The image entrypoint is the `secdiagram` Python CLI. The
   analysis pipeline uses only Python's `ast` and static manifest parsing; it
   never executes analyzed repository code (`AGENTS.md` Rule 3). Standard-library
   operations can load CPython's native libraries, including expat, zlib and
   OpenSSL. Discovery may invoke git; local image rendering invokes Node/mmdc
   and Chromium. Their security updates remain required.
2. **Chromium scope.** Chromium is spawned only by `mmdc` for local Mermaid
   rendering, as unprivileged `uid 10001`. It renders Mermaid text produced by
   the deterministic analyzer and never navigates to external URLs. Diagram
   labels can contain identifiers taken from the analyzed (untrusted)
   repository, so renderer memory-safety bugs would be reachable when the user
   explicitly requests image output; this is why the image must ship a fully
   patched Chromium and why the container runs `--no-sandbox` only inside an
   otherwise unprivileged, one-shot container. The Alpine package is currently
   at 0 CRITICAL/HIGH findings.
3. **Attack surface and ingress.** The default image command is a one-shot CLI;
   it opens no listening sockets or network daemons. The optional `serve`
   command is never started by `ENTRYPOINT`/`CMD` and requires an explicit user
   invocation. There is no unauthenticated network service exposed by default.
4. **Privilege and sandboxing.** The container runs as non-root
   `uid 10001`/`gid 10001`, writes only to the mounted `/repo` volume and
   ephemeral `/tmp`, and can be launched with `--cap-drop=ALL`. Non-root execution
   does not prove a vulnerability unreachable: writable repository/output mounts
   remain in scope for impact, and container isolation does not protect their contents.
5. **Input trust.** Repositories analyzed by `secdiagram` are treated as
   untrusted data and are never imported, compiled, or evaluated. The analyzer
   is offline-first; remote rendering and LLM calls are opt-in.

## Maintenance

- Every release rebuilds from the pinned digests, re-runs `apk upgrade`, and
  re-scans. A newly disclosed Alpine or Chromium CVE with a published fix is
  resolved automatically by the rebuild.
- The weekly `image-scan.yml` workflow re-scans the published `latest` tag and
  opens or refreshes a tracking issue when an unclassified or fixable finding
  appears.
- If an unfixed CRITICAL/HIGH reappears, either prove non-reachability and add a
  reviewed, expiring baseline entry with this document updated, or do not
  publish the image.

## History

- `0.2.0`: six *fixable* HIGH findings (apt, zlib/minizip).
- `0.2.1`/`0.3.2` Debian base: 0 fixable, 226 distinct unfixed CVEs baselined
  under Rule 7 (Chromium, krb5, util-linux, `libxml2`, `git`, …).
- `0.3.3`: Alpine base migration removes all 493 CRITICAL/HIGH findings;
  the baseline is empty.
- `0.4.0`: Agentic Studio and accessibility release; rebuilt from the pinned
  Alpine digests, 0 CRITICAL/HIGH vulnerabilities and 0 secrets, empty baseline.
- `0.5.0`: published image later reported 12 fixable HIGH Alpine findings in
  the weekly scan (#119); resolved by patching, not baselining.
- `0.6.0`: rebuilt from the pinned Alpine digests with current `apk upgrade`
  revisions; 0 CRITICAL/HIGH vulnerabilities and 0 secrets, empty baseline.
