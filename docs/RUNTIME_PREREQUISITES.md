# Runtime prerequisites and evidence coverage

## Baseline offline analysis

Use Python 3.10 or newer with secdiagram. The core uses the Python standard
library. You can run `python secdiagram.py` directly from a checkout or use an
installed `secdiagram` command. Installing from source with pip may require a
locally available copy of the pinned build backend in an air-gapped environment.
The prebuilt container includes Python and the local image renderer.

Give the process read access to the target repository and write access to the
output directory. Keep the checkout read-only when practical and point `--out`
at a writable reports directory. Git on `PATH` improves Git-aware discovery.
Project compilers, SDKs, language package managers, and vulnerability databases
are unnecessary for a baseline scan.

```sh
secdiagram --dir /path/to/repository --out /path/to/reports \
  --offline --format json,md,mermaid,sarif
```

Scan from the project root or use `--workspace` for multiple repositories.
Provide source files, committed manifests and lockfiles, and infrastructure and
deployment definitions where available. Review the CLI health summary for
skipped paths, partial indexes, parse errors, and unsupported source. Language
and security-rule coverage vary by ecosystem. See the
[supported ecosystems table](../README.md#-supported-ecosystems) and
[CLI coverage guidance](CLI_REFERENCE.md#offline-preview-diagnostics-and-ci-coverage).

## Optional tools and permissions

| Capability | What the operator needs |
| --- | --- |
| Studio | A browser and access to the authenticated loopback server, which defaults to `127.0.0.1:8080`. Use a local writable `.secdiagram/studio/` directory under the served repository to save investigations and edits. Read-only mode supports inspection and assessment downloads. The optional Studio installer also needs write access to its per-user installation directory. See the [Studio guide](STUDIO.md). |
| Diagram images | For local Mermaid PNG, SVG, or PDF rendering, make `mmdc` available on `PATH` and allow its Chromium process to run with writable temporary storage. The prebuilt container ships both and runs as UID/GID 10001. Grant that account access to its input and output mounts. Studio’s native SVG architecture canvas and Mermaid text exports work without Chromium on the server. Optional HTTP image providers receive diagram data and require explicit selection and permitted network access. See the [container guide](CONTAINER_AND_COMPOSE.md) and [image options](CLI_REFERENCE.md). |
| AI review | Allow access to a running Ollama model or explicitly configure a compatible remote provider for supported reviews. Studio’s finding-specific draft uses local Ollama. The scan CLI’s `--offline` flag blocks narrative HTTP requests, including Ollama. See the [Studio AI guide](STUDIO.md#5-local-ai-reviews) and [CLI reference](CLI_REFERENCE.md). |
| Repository maintenance | Use Git, authenticated GitHub CLI access, and relevant repository and Projects v2 permissions when tracking and integrating changes to secdiagram itself. See [task tracking setup](TASK_TRACKING.md). |

## Fresh vulnerability and runtime evidence

Keep evidence generation separate from secdiagram. On an approved scanner host
or CI runner, generate reports for the exact source revision or image digest
under review. Transfer the resulting local files to the analysis environment.

| Input | What it adds |
| --- | --- |
| Trivy JSON via `--trivy-report` | Component and version vulnerability evidence from an external scan. Refresh the compatible Trivy database in the scanner job using an approved mirror or cache. secdiagram reads the report JSON directly. [Trivy database management](https://trivy.dev/docs/latest/guide/configuration/db/) |
| CycloneDX JSON via `--sbom` | Component inventory and vulnerability records carried by the supplied document. Detailed package-to-code correlation and the reviewed-symbol gate are currently scoped to Pub/Dart. See [dependency risk correlation](DEPENDENCY_RISK_CORRELATION.md). |
| CISA KEV, OSV, or NVD JSON via `--advisory-db` | Advisory corroboration for matching findings. KEV identifies matching CVEs with evidence of known exploitation. Use an up-to-date snapshot and record its date. See the [reviewed-symbol gate](DEPENDENCY_RISK_CORRELATION.md#reviewed-symbol-gate) and [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). |
| ZAP, Nuclei, SonarQube, or Xray exports | Runtime observations or findings collected by another tool. Generate those exports separately and import them with the corresponding report option. See the [CLI reference](CLI_REFERENCE.md). |

The scan CLI accepts these inputs for enriched assessments. The audit command
accepts dependency reports and advisory evidence. Studio’s built-in repository
scan runs the native static analyzer. Use CLI or CI to generate the enriched
artifacts and Studio to investigate findings from its built-in scan.

For repeatable CI, record the source revision or image digest, scanner version,
database snapshot date, and hashes of the evidence files. Distribute the
evidence manifest through a trusted channel. Where policy requires current
evidence, use the strict audit gate and choose a freshness window. The manifest
hashes verify that the transferred files match. The declared dates and scanner
coverage still depend on the evidence producer. See the
[evidence bundle format and freshness checks](DEPENDENCY_RISK_CORRELATION.md).

```sh
secdiagram audit /path/to/repository --offline --evidence-bundle evidence.json \
  --require-evidence --evidence-max-age 7 --json audit-result.json
```
