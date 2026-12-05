# Getting started with secdiagram

Run an offline scan, read the architecture and findings, then triage a finding in Studio.

## 1. Choose a repository

Use Python 3.10 or newer. Run the examples from the secdiagram checkout and replace `PATH_TO_PROJECT` with the directory containing the project you want to inspect. If secdiagram is already installed, replace `python secdiagram.py` with `secdiagram`.

Give secdiagram read access to the project and write access to your reports directory. Start at the project root so the scan can find source files, manifests, lockfiles, and deployment configuration together. A prebuilt container is also available.

## 2. Run your first scan

```bash
python secdiagram.py --dir "PATH_TO_PROJECT" --out "scan-reports" --offline --format json,md,mermaid,sarif
```

This writes reports to `scan-reports` in your current directory. The source is analyzed statically, with no project build or package installation. Omit `--out` to write under the target repository's `.secdiagram/` directory.

Open these files in this order:

- **ARCHITECTURE.md** gives you the system overview and prioritized findings.
- **diagram-highlevel.mmd** describes the system at a glance. **diagram.mmd** shows detailed relationships. Open either in a Mermaid viewer.
- **graph.json** contains machine-readable components, relationships, findings, and scan coverage.
- **security.sarif** contains findings for compatible editors and code-scanning tools.

## 3. Read a finding in context

Check the scan health summary for skipped paths, parse errors, and unsupported source. If a scan is incomplete, narrow the scope or resolve the reported input problem before drawing conclusions.

Start with **Fix first** in the architecture report. Open the cited file and line, then check whether the finding affects a real application path. Review **Credential assignments to review** separately. A generic credential-like assignment needs context. A recognized credential format is stronger evidence, and its current validity remains unknown.

## 4. Investigate in Studio

For a local practice session, start Studio on loopback. Use the authenticated setup in the Studio guide for normal operation.

```bash
python secdiagram.py studio serve --dir "PATH_TO_PROJECT" --insecure-no-auth
```

Open [Studio on loopback](http://127.0.0.1:8080/studio). In **Investigate**, select a finding to highlight related architecture and see its evidence. Select a diagram component to filter the finding queue. Choose **Overview** above the canvas to clear the diagram filter.

To record a false positive, select the evidence, choose **False positive**, enter a reason, and save. The finding moves to **Dismissed and historical** while the recorded evidence matches. Reopen it by choosing **Investigating**. Decisions require a writable Studio session and are saved in the target repository.

Use **Download Markdown** or **Download JSON** to share an assessment handoff. CI suppression uses a separately reviewed baseline with an owner, approver, ticket, reason, and expiry.

## 5. Add optional capabilities

- **Image exports** use local Mermaid CLI and Chromium. The secdiagram container bundles both. Add `--image png` once a local renderer is available.
- **Dependency evidence** comes from a separately generated Trivy JSON report. Add `--trivy-report trivy.json` to the scan command. Add `--advisory-db kev.json` to corroborate matching findings against a local CISA KEV snapshot.
- **AI review** uses an explicitly configured model. For a fully offline CLI scan, keep `--offline` and omit AI options.

### Recommended: Higher-confidence security scans with Trivy and CISA KEV

`secdiagram` runs purely static analysis out of the box and never executes external scanners. For higher confidence on third-party dependencies and actively exploited CVEs, we **recommend** (optionally) pairing `secdiagram` with **Trivy** and the **CISA Known Exploited Vulnerabilities (KEV)** catalog.

**Prerequisites (for generating the external inputs):**
- An active **internet connection** (or an internal mirror) to download and update the `trivy` binary, Trivy's vulnerability database, and the CISA KEV JSON feed.
- Permission in your environment to install `trivy` (e.g., via `winget`, `brew`, `apt`, or container) and run it against your project directory.

**Recommended workflow:**

1. Generate the Trivy vulnerability report and CycloneDX SBOM:

```bash
trivy fs --scanners vuln --format json --output trivy.json "PATH_TO_PROJECT"
trivy fs --scanners vuln --format cyclonedx --output sbom.cdx.json "PATH_TO_PROJECT"
```

2. Download the CISA KEV catalog (refresh periodically):

```bash
curl -sSL https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json -o kev.json
```

3. Run `secdiagram` offline with those reports imported:

```bash
python secdiagram.py --dir "PATH_TO_PROJECT" --out "scan-reports" --offline \
  --format json,md,mermaid,sarif,html,vex --security-report both \
  --trivy-report trivy.json --sbom sbom.cdx.json --advisory-db kev.json
```

This correlates Trivy CVEs and SBOM components with your parsed code, flags any KEV-exploited vulnerabilities, and outputs `report.html` and `security-report.html` alongside `ARCHITECTURE.md` and `security.sarif`.

## 6. Fix common setup problems

- **The path is missing.** Check the working directory and quote paths containing spaces.
- **Reports cannot be written.** Set `--out` to a directory you can write to.
- **Studio cannot start.** If the default port is busy, add `--port 8081` and open the corresponding loopback URL.
- **Studio shows read-only.** Use a writable session and grant write access to the target repository's `.secdiagram/studio/` directory.
- **Image rendering is unavailable.** Open the Mermaid files in a viewer or use the prebuilt container for local rendering.

## More help

- [Runtime prerequisites and evidence coverage](RUNTIME_PREREQUISITES.md)
- [CLI reference and governed baselines](CLI_REFERENCE.md)
- [Studio setup and investigation](STUDIO.md)
- [Dependency reports and evidence freshness](DEPENDENCY_RISK_CORRELATION.md)
