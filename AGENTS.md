# AGENTS.md — AI Agent Operating Manual & Safety Guardrails

This document establishes the mandatory operational boundaries, architectural constraints, and verification protocols for autonomous AI coding assistants (such as Antigravity, Claude, Copilot, Cursor, and Windsurf) working within the `secdiagram` repository.

All AI agents operating on this codebase **MUST** read, understand, and adhere to these guidelines.

---

## 🎯 1. Core Mission & Philosophy

`secdiagram` is a lightweight, high-performance, deterministic static analysis engine that generates:
- **Human-friendly system architecture diagrams** (`secdiagram.com` and C4 style) in Mermaid, PNG, SVG, and PDF.
- **Detailed architectural relationship graphs** (modules, classes, methods, endpoints, database schemas, queues).
- **SAST security overlays & threat models** citing exact `path:line` references, exportable to OASIS SARIF v2.1.0.
- **MITRE ATT&CK audit gates** (`secdiagram audit <dir>`) that evaluate the parsed architecture against ATT&CK techniques and fail CI/CD with exit code 1 when a `policy.yaml` gate is violated.
- **Evidence-grounded AI architectural narratives** via local Ollama or OpenAI endpoints without hallucinations.

The guiding motto is: ***Small but Gold*** — minimal footprint, zero runtime bloat, maximum reliability.

---

## ⛔ 2. Absolute Non-Negotiable Constraints

Agents must **NEVER** violate these 8 cardinal rules:

### Rule 1: Zero External Runtime Dependencies
- **Constraint**: `secdiagram`'s core package **must remain 100% standard library**.
- **Action**: Never add any third-party package to `dependencies = []` in `pyproject.toml`.
- **Allowed Exception**: Tooling required purely for developer workflows (such as `ruff`, `mypy`, `bandit`, `pip-audit`, `coverage`) belongs exclusively in `[project.optional-dependencies] dev`.
- **Runtime implementation**: Use standard library modules (`ast`, `urllib`, `dataclasses`, `hashlib`, `json`, `pathlib`, `re`, `shutil`, `tempfile`, `subprocess`).
- **Supply-chain pinning**: All non-runtime tooling must be exact-pinned (`==`) in `pyproject.toml`; CI must pin pip/build tool versions; GitHub Actions must use full commit SHAs with version comments; container and Compose images must use exact tags plus `@sha256:` digests; npm dependencies must be installed from the committed `docker/mermaid/package-lock.json` via `npm ci`. Never use `latest`, version ranges, or floating action tags.

### Rule 2: Strict Determinism
- **Constraint**: The exact same codebase analyzed multiple times must produce byte-for-byte identical output (`diagram.mmd`, `diagram-highlevel.mmd`, `graph.json`, `security.sarif`, `ARCHITECTURE.md`).
- **Action**:
  - Never iterate over unordered `set` or dictionary keys when writing diagram elements, markdown, or JSON.
  - Always use `stable_id(*parts)` from `secdiagram_core.model` to generate IDs.
  - Sort lists and keys deterministically before output serialization.

### Rule 3: Zero Code Execution on Analyzed Repositories
- **Constraint**: `secdiagram` is designed to analyze potentially untrusted third-party repositories.
- **Action**:
  - **NEVER** use `eval()`, `exec()`, `compile()`, or `importlib.import_module()` to inspect code.
  - All source analysis must be performed strictly via AST parsing (`ast.parse`) and static regex/manifest parsing.
  - Treat all inspected code as untrusted data.

### Rule 4: 100% Offline-First Architecture
- **Constraint**: The CLI and analysis pipeline must execute seamlessly on air-gapped systems without internet access.
- **Action**:
  - Never make hardcoded, mandatory network requests during core analysis.
  - Image rendering fallbacks (Kroki, mermaid.ink) and LLM narratives must be strictly optional opt-in features with graceful local error handling.
  - Respect the `--offline` flag everywhere.

### Rule 5: Zero Secret Leaks & Rigorous Pre-Commit Hygiene
- **Constraint**: Never introduce or commit real API keys, credentials, tokens, passwords, private keys, or `.env` files into source code, test fixtures, documentation, or commit messages.
- **Action**:
  - In unit tests and fixtures, use obvious mock placeholders (e.g. `mock_token_12345`, `dummy-api-key`).
  - Never edit or bypass `.gitignore` or `.dockerignore` to force-track ignored or sensitive files.
  - Run a secret pattern scan before committing.

### Rule 6: Promote Through `develop` — `main` Is Release-Only
- **Constraint**: `main` is the stable, release-ready branch. Autonomous AI agents must **NEVER** push direct commits to `main` (or `master`) and must **NEVER** merge a feature branch directly into `main`. All verified feature work must land on `develop` via a feature-branch merge.
- **Action**:
  - Treat `develop` as the integration branch and keep it current with `main`.
  - Create feature branches from `develop`, commit the work, and push them to `origin`.
  - Create or select the tracking issue first, move it to `In Progress` with `python scripts/taskctl.py start <issue>`, and move it to `In Review` when the pull request opens.
  - After the full verification suite passes, **do not leave completed work uncommitted**: merge the verified feature branch into `develop` locally and push `develop`. This default commit-and-merge step is pre-authorized for verified work; it does not require a separate user request.
  - After the merge is verified, close the task with `python scripts/taskctl.py done <issue> --evidence-file <file>` and refresh the cache with `python scripts/taskctl.py sync`.
  - Push `develop` only as the result of a clean local feature-branch merge or the automated `develop-sync.yml` main sync.
  - Open additional Pull Requests against `develop` when human review is required.
  - Merge `develop` into `main` only when a release is ready; release tags belong on `main`.
  - After a release, sync `main` back into `develop` (the `develop-sync.yml` workflow automates this and fails loudly on conflicts).

### Rule 7: Mandatory Container Image Vulnerability Gating & Reachability Analysis
- **Constraint**: Autonomous AI agents must **NEVER** build, release, or push container images to Docker Hub (`vserey/secdiagram`) or any distribution registry with unresolved **CRITICAL** or **HIGH** severity image vulnerabilities.
- **Action**:
  - Prior to initiating, approving, or committing release workflows or container pushes to `vserey/secdiagram`, agents must ensure that all Critical and High severity vulnerabilities discovered in container scanning (e.g. via Trivy) are fully resolved.
  - **Hard Blocking Default**: If any Critical or High vulnerability is detected, pushing the image is **strictly blocked** by default. Agents must never bypass this gate blindly with `exit-code: 0`, `--ignore-unfixed`, or unverified suppressions.
  - **Permitted Exception (Contextual Reachability & Exploitability Analysis)**:
    If an upstream fix is unavailable from base image distributors (e.g., Debian or Node upstream CVEs) and cannot be resolved through dependency updates or image hardening, the push may ONLY proceed if the agent performs and documents a formal **Contextual Reachability and Exploitability Analysis** demonstrating with certainty that the vulnerability is **not actually reachable and not exploitable** in `secdiagram`'s container environment:
    1. **Execution Path & Call Flow**: Prove the vulnerable function, binary, or package is never loaded, imported, or executed by `secdiagram` CLI, the platform server, or Mermaid CLI.
    2. **Attack Surface & Ingress**: Confirm that the container does not expose listening services, open network daemons, or untrusted external inputs to the affected library.
    3. **Privilege & Sandboxing**: Verify that running as unprivileged user `secdiagram` (`uid 10001`) with read-only/volume mounts prevents exploitation or privilege escalation.
    4. **Audit Trail Documentation**: Record the formal analysis citing specific CVE ID, affected package/version, CVSS score, reachability rationale, non-exploitability proof, and upstream tracking issue in a documented security audit or baseline before allowing the push to proceed.

### Rule 7.1: Three-Tier Vulnerability Remediation Workflow

Every CRITICAL/HIGH scan result must be triaged through this decision tree. Do not skip tiers and never jump straight to suppression. Fix first; only document a suppression when the vulnerability is provably unreachable and no upstream fix exists.

```mermaid
flowchart TD
    Scan["Run Scans (Trivy image/fs, pip-audit, Bandit)"] --> Identify{"Critical / High Found?"}
    Identify -- No --> Pass["Pass Verification"]
    Identify -- Yes --> FixAvail{"Is an Upstream Fix Available?"}

    FixAvail -- Yes --> CheckImpact{"Does Fix Have Breaking Impact?"}
    CheckImpact -- No --> Tier1["Tier 1: Fix Immediately (Zero-Impact)<br/>- Bump base @sha256 digest<br/>- npm lockfile update<br/>- apk security upgrade"]
    Tier1 --> Verify["Run Verification Suite & Tests"]
    Verify --> Pass

    CheckImpact -- Yes --> Tier2["Tier 2: Fix Where Feasible (Managed Impact)<br/>- Refactor / replace dependency<br/>- Update code & fixtures<br/>- Verify compatibility"]
    Tier2 --> Verify

    FixAvail -- No --> Tier3["Tier 3: Assess, Report & Action Plan<br/>1. Contextual Reachability Analysis<br/>2. Document in .trivyignore.yaml<br/>3. Action Plan (upstream tracker + expiry)"]
    Tier3 --> Exploitable{"Reachable & Exploitable?"}
    Exploitable -- Yes --> Block["Hard Block: Push Rejected"]
    Exploitable -- No --> DocumentedPass["Pass Gate with Documented, Expiring Baseline Entry"]
```

**Tier 1 — Fix Where No Impact (Immediate Zero-Risk Remediation)**
- **When**: A patch exists and applying it introduces zero breaking changes, zero API regressions, and preserves the zero-runtime-dependency rule.
- **Agent actions**:
  1. **Base image bumps**: Update `@sha256:` digest pins in `Dockerfile` / `docker-compose.yml` to the latest official vendor release.
  2. **OS package security upgrades**: Keep container build layers on security-only updates (e.g. `apk upgrade --no-cache`), never broad distro upgrades.
  3. **Dev/lockfile dependency upgrades**: Bump exact `==` pins in `pyproject.toml` `[dev]`, or update `package.json` and regenerate the committed lockfile before running `npm ci`.
  4. **Verification**: Run unit tests, `ruff`, `mypy`, `bandit`, and container smoke tests. If clean, commit immediately.

**Tier 2 — Fix Where Feasible (Managed Impact Remediation)**
- **When**: A fix exists but requires minor architectural adjustment, removing a redundant package, or updating fixtures.
- **Agent actions**:
  1. **Attack surface reduction**: If a vulnerable utility/tool is not strictly required at runtime (e.g. build packages or test utilities left in the final image stage), remove it from the runtime image rather than patching it.
  2. **Refactoring**: If a library method has a known vulnerability sink, refactor to a safe stdlib alternative or sanitize input before the sink.
  3. **Regression validation**: Prove zero functional regression across unit tests, graph builder, and image rendering.

**Tier 3 — Assess, Report & Action Plan (When No Upstream Fix Exists)**
- **When**: No vendor patch is available yet (e.g. upstream Alpine/Node base image CVE), or fixing would break core functionality without an upstream resolution.
- **Agent actions**:
  1. **Formal contextual reachability & exploitability assessment**:
     - *Execution call graph*: Prove whether the vulnerable function/binary is ever loaded or called by the secdiagram CLI, server, or Mermaid CLI.
     - *Ingress & attack surface*: Verify whether any network ports are listening or exposed to untrusted traffic.
     - *Privilege & boundary*: Confirm that running as non-root user `secdiagram` (uid 10001) prevents exploitation or privilege escalation.
     - *Verdict*: If reachable/exploitable, hard-block the push. If proven unreachable, proceed to step 2.
  2. **Report in the governed baseline (`.trivyignore.yaml`)**: Regenerate via `scripts/refresh_image_baseline.py` from a Trivy JSON report. Each entry must carry a `statement` (CVE, affected package/version, reachability rationale, exploitability proof) and a future `expired_at`. Fixable findings are rejected by the generator and always block the gate.
  3. **Action plan & upstream tracking**: Record the upstream tracking URL (Alpine/Debian Security Tracker, NVD, GitHub Advisory), set a defined review expiry, refresh `docs/IMAGE_SECURITY_BASELINE.md`, and include the assessment summary in the PR description and commit notes.

### Rule 8: Mandatory Task Tracking (Init -> Progress -> Done)
- **Constraint**: Every non-trivial change must be tracked on GitHub Issues and the Projects v2 board. GitHub is the source of truth; the local cache under `.secdiagram/tasks/` is a read-only, gitignored snapshot.
- **Action**:
  - Before editing code, create or select a task with `python scripts/taskctl.py new ...` (or link an existing issue).
  - Move the task through the lifecycle with `start`, `block --reason`, `unblock`, `review`, and `done --evidence-file`.
  - Record the verification evidence (tests, lint, types, SAST, container, Trivy) in the issue before closing it.
  - Link the pull request with `Closes #N`; the `tasks-pr-check.yml` workflow fails without a linked issue.
  - Run `python scripts/taskctl.py sync` after status changes. Never edit or commit `.secdiagram/tasks/`.
  - If `gh` is unavailable or unauthenticated, stop and ask the user rather than creating an untracked workflow.

---

## 🗺️ 3. Repository Architecture Map

When implementing fixes or enhancements, modify only the relevant modules:

| Module | Responsibility | Key Interfaces / Functions |
|---|---|---|
| [`secdiagram_core/discover.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/discover.py) | Repository enumeration, `.gitignore` parsing, polyglot manifest detection | `discover_repo()`, `RepoContext` |
| [`secdiagram_core/ast_index.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/ast_index.py) | Python AST parsing for definitions, routes, calls, tasks, type annotations | `index_repo()`, `FileIndex`, `DefRec`, `CallRec` |
| [`secdiagram_core/java_index.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/java_index.py) | Stdlib-only Java/Spring lexical indexer, DI/call graph edges, and Java SAST heuristics | `index_java()`, `build_java_graph()`, `analyze_java_security()` |
| [`secdiagram_core/polyglot_index.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/polyglot_index.py) | Stdlib-only lexical indexer for C#/.NET, JavaScript/TypeScript, PHP and Go: routes, classes, DI, call/import edges | `index_polyglot()`, `build_polyglot_graph()`, `PolyglotIndex` |
| [`secdiagram_core/polyglot_security.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/polyglot_security.py) | Function-scoped taint SAST rules for C#, JS/TS, PHP and Go | `analyze_polyglot_security()`, `RULES` |
| [`secdiagram_core/taint_flows.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/taint_flows.py) | Language-neutral taint flows (hop, node, role) and the attack-path Mermaid diagram | `build_taint_flows()`, `annotate_flows()`, `render_taint_mermaid()` |
| [`secdiagram_core/misconfig.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/misconfig.py) | Web/API misconfiguration rules (JWT, CORS, CSRF, cookies, XXE, randomness) for C#, JS/TS, PHP, Go, Java | `analyze_misconfig()`, `RULES` |
| [`secdiagram_core/risk.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/risk.py) | Risk score per finding (impact x exposure x evidence x confidence x KEV), P0-P3 | `score_findings()`, `endpoint_exposure()` |
| [`secdiagram_core/exploitability.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/exploitability.py) | Evidence-based exploitability triage: CWE impact class, provenance, reachability, mitigation, deployment context, recommended action | `assess_finding()`, `assess_graph()`, `impact_class()` |
| [`secdiagram_core/threat_model.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/threat_model.py) | Evidence-backed STRIDE threat model per trust boundary; MITRE ATT&CK evaluation + audit policy gate | `build_threat_model()`, `render_threat_model()`, `evaluate_attack()`, `policy_violations()` |
| [`secdiagram_core/architecture_scorecard.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/architecture_scorecard.py) | Architecture security verdict, facts-vs-judgments, control posture, critical attack paths, design risks, coverage confidence | `build_architecture_scorecard()`, `ArchitectureScorecard`, `CoverageConfidence`, `ScorecardVerdict` |
| [`secdiagram_core/resolver.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/resolver.py) | Qualified symbol resolution, star-import handling, re-exports | `Resolver`, `Resolution` |
| [`secdiagram_core/graph_builder.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/graph_builder.py) | Assembly of dependency graph, node pruning, edge deduplication | `GraphBuilder`, `BuildStats` |
| [`secdiagram_core/high_level.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/high_level.py) | C4 subsystem compiler, tiering (Ingress, Gateway, Services, Data, External) | `build_high_level_architecture()`, `render_mermaid_highlevel()` |
| [`secdiagram_core/security.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/security.py) | SAST heuristics: taint tracking, SQLi, command injection, secret patterns | `analyze()`, `Finding` |
| [`secdiagram_core/iac.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/iac.py) | Infrastructure-as-Code audits: Dockerfile, Compose, GitHub Actions, GitLab CI, Jenkinsfile, K8s, Terraform | `analyze_iac()`, `IacResult` |
| [`secdiagram_core/yaml_lite.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/yaml_lite.py) | Stdlib-only indentation-aware YAML skeleton parser for IaC analyzers (block scalars, multi-doc, Helm markers) | `parse_yaml()`, `iter_nodes()`, `walk()` |
| [`secdiagram_core/render_mermaid.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/render_mermaid.py) | Detailed Mermaid diagram generation, node shape styling | `render_mermaid()` |
| [`secdiagram_core/render_image.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/render_image.py) | PNG/SVG/PDF rendering via local `mmdc`, Kroki, or mermaid.ink | `render_image()`, `ImageRenderError` |
| [`secdiagram_core/render_sarif.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/render_sarif.py) | OASIS SARIF v2.1.0 security report generation | `render_sarif()` |
| [`secdiagram_core/baseline.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/baseline.py) | Security baseline: load/write/deterministically suppress known findings | `load_baseline()`, `write_baseline()`, `apply_baseline()` |
| [`secdiagram_core/render_markdown.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/render_markdown.py) | Markdown architecture report with citations | `render_markdown()` |
| [`secdiagram_core/render_json.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/render_json.py) | Full structured graph JSON serializer | `render_json()` |
| [`secdiagram_core/llm.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/llm.py) | Structured prompt templates & streaming/request handling for Ollama/OpenAI | `generate_narrative()`, `NarrativeError` |
| [`secdiagram_core/agentic.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/agentic.py) | Five-phase SDLC state machine, evidence gates, and handoff artifacts | `SdlcState`, `apply_action()`, `write_handoff()` |
| [`secdiagram_core/diagram_edit.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/diagram_edit.py) | Validated diagram overrides: renames, hidden nodes, direction, theme | `DiagramOverrides`, `apply_overrides()`, `save_overrides()` |
| [`secdiagram_core/studio.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/studio.py) | User-level Studio installer, portable launchers, agent skill, safe uninstall | `install()`, `status()`, `uninstall()`, `skill_manifest()` |
| [`secdiagram_core/studio_ui.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/studio_ui.py) | Embedded offline Studio HTML/CSS/JS asset delivery | `render_studio_html()`, `read_asset()`, `StudioAssetError` |
| [`secdiagram_core/studio_ui/`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/studio_ui) | Self-contained Studio SPA assets (HTML, CSS, JavaScript) | `index.html`, `app.css`, `app.js` |
| [`secdiagram_core/server.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/server.py) | Hardened stdlib HTTP server, REST/Studio routes, auth, rate limits, audit logging | `create_server()`, `serve()`, `BasicAuthenticator`, `RateLimiter` |
| [`secdiagram_core/artifacts.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/artifacts.py) | CLI artifact emission seam: catalogue, render, preflight, write, output-size checks | `emit_artifacts()`, `ArtifactRequest`, `ArtifactOptions`, `RenderedDocument`, `ArtifactEmissionError` |
| [`secdiagram_core/cli.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/cli.py) | CLI argument parser, pipeline orchestration, exit codes | `main()`, `build_parser()` |
| [`secdiagram_core/model.py`](file:///C:/Users/Lenovo/projects/secdiagram/secdiagram_core/model.py) | Data models: `Graph`, `Node`, `Edge`, `Finding`, `Loc`, `stable_id` | `stable_id()`, `SEVERITY_RANK` |

---

## 🧪 4. Required Agent Verification Steps

Before declaring any coding task complete or committing changes, AI agents **MUST** execute the following verification steps in sequence:

### Step 0: Confirm Task Tracking
```bash
python scripts/taskctl.py start <issue>
```
- **Requirement**: The change has an open GitHub issue with `type:*` and `priority:*` labels and the task is `In Progress` before code is edited.

### Step 1: Run Full Unit Test Suite
```bash
python -m unittest discover -s tests -v
```
- **Requirement**: The full test suite (currently 210+ tests) must pass with exit code `0`.
- If new functionality was added, corresponding unit tests must be added in `tests/test_*.py`.
- **Cross-platform requirement (see CONTRIBUTING.md "Cross-Platform Unit Test Requirements")**:
  - Never construct or combine `pathlib.Path` objects inside an `os.name` mock (pathlib dispatches its flavour class from `os.name`; mocking it on Windows raises `UnsupportedOperation`).
  - Never assert platform-native path separators (`\`) in test expectations; runtime output is normalized to forward slashes for determinism.
  - CI runs the unit-test matrix on `ubuntu-latest` **and** `windows-latest` for every supported Python version; tests that fail on either OS are merge blockers, not local-only issues.

### Step 2: Verify Code Quality & Type Safety
```bash
# Lint checks
ruff check .

# Static type analysis
mypy
```
- **Requirement**: Zero lint errors and zero type errors.

### Step 3: Run Static Application Security Testing (SAST)
```bash
python -m bandit -r secdiagram_core -lll
```
- **Requirement**: Zero high/critical severity findings.

### Step 4: Run Containerized Build & Smoke Test Verification
```bash
# Build local candidate image
docker build -t secdiagram:verify .

# Smoke test CLI help and offline diagram generation
docker run --rm secdiagram:verify --help
docker run --rm -v "${PWD}:/repo" secdiagram:verify --dir /repo/tests/fixtures/sample_app --out /tmp/verify-out --format mermaid --image png --no-security
```
- **Requirement**: Container image builds cleanly without errors; CLI executes correctly as non-root user `secdiagram` (`uid 10001`); headless Chromium and Mermaid CLI render diagrams offline.

### Step 5: Run Container Image Vulnerability Scan with Trivy
```bash
trivy image --severity CRITICAL,HIGH --ignorefile .trivyignore.yaml --exit-code 1 secdiagram:verify
```
- **Requirement**: Zero unresolved Critical or High vulnerabilities. In accordance with Rule 7, any unfixable upstream base image CVE must have a documented Contextual Reachability Analysis confirming that the finding is neither reachable nor exploitable in `secdiagram` before publication or release. The reviewed, expiring baseline lives in `.trivyignore.yaml` and is refreshed with `scripts/refresh_image_baseline.py`; a new unassessed finding fails the gate (CI uses `exit-code: "1"`), so extend the baseline only after completing a Tier 3 assessment. Otherwise, the image is blocked from publication.

### Step 6: Verify Git Working Tree
```bash
git status
git diff
```
- **Requirement**: Ensure no unintended files (such as `.coverage`, cache directories, test image dumps, or `.env` files) were modified or staged.

---

## 🔒 5. Security & Secure Coding Rules for Agents

1. **Non-Cryptographic Hashing**:
   Whenever calling `hashlib.sha1` or `hashlib.md5` for deterministic identifier generation (e.g. in `stable_id`), you must pass `usedforsecurity=False` to prevent Bandit `B324` / FIPS alerts:
   ```python
   digest = hashlib.sha1(data.encode("utf-8"), usedforsecurity=False).hexdigest()
   ```

2. **Safe Path Normalization & Traversal Prevention**:
   - Always resolve paths safely against the repo root:
     ```python
     target = (root / rel_path).resolve()
     if not str(target).startswith(str(root.resolve())):
         # Path escapes root directory - skip safely!
     ```
   - Never allow absolute paths from untrusted user configurations to escape root.

3. **Subprocess Execution**:
   - Never use `shell=True` in `subprocess.run` or `subprocess.Popen`.
   - Pass arguments strictly as a `list[str]`.
   - Always specify a reasonable `timeout` (e.g. `timeout=30`).

4. **Network Requests**:
   - All HTTP requests via `urllib.request.urlopen` must set an explicit `timeout`.
   - Catch specific exceptions (`urllib.error.HTTPError`, `urllib.error.URLError`, `TimeoutError`).
   - Do not leak authorization tokens or credentials in exception error messages.

5. **Python Typing Conventions (PEP 585 & PEP 604)**:
   - Target Python 3.10+.
   - Use `|` for unions: `str | None` instead of `Optional[str]`.
   - Use built-in generic collections: `list[T]`, `dict[K, V]`, `set[T]`.
   - Import abstract collection types from `collections.abc` (`Iterable`, `Mapping`, `Sequence`), **never** from `typing`.

6. **Container Image Security & Vulnerability Gating**:
   - Always build containers using minimal, hardened base layers (`python:*-alpine`, `node:*-alpine`) with exact `@sha256:` digest pins, and run `apk upgrade --no-cache` before installing packages so stable-branch security revisions are applied.
   - Enforce non-root execution (`USER secdiagram`, UID 10001) and drop unnecessary capabilities.
   - Never suppress or ignore Critical or High image CVEs without a comprehensive, documented contextual reachability evaluation.
   - **Contextual Reachability & Exploitability Analysis Protocol**:
     - *Reachability*: Determine whether the vulnerable symbol or library is dynamically loaded or statically linked in any path reachable by user inputs or execution commands.
     - *Triggerability*: Assess whether inputs supplied to `secdiagram` (e.g., analyzed source repositories, CLI arguments) can flow into the vulnerable component.
     - *Network Exposure*: Confirm that no unauthenticated network services expose the vulnerable component to untrusted traffic.
     - *Documentation*: Record all findings, justifications, and verification steps in project security documentation, audit notes, or inline scanner configurations prior to container publication.
   - **Three-Tier Execution Framework** (full decision tree in Rule 7.1):
     - *Tier 1 — Fix where no impact*: Bump base image digests, apply security-only OS package upgrades, and update dev/lockfile pins when the change is zero-impact. Verify with tests, lint, type checks, SAST, and container smoke tests, then commit.
     - *Tier 2 — Fix where feasible*: Remove non-runtime packages from the final image, refactor around vulnerable sinks, update fixtures, and prove zero functional regression.
     - *Tier 3 — Assess, report & action plan*: When no upstream fix exists, perform the formal reachability/exploitability assessment. If reachable and exploitable, hard-block publication. If provably unreachable, document the CVE in `.trivyignore.yaml` with the auditable rationale, upstream tracker, and expiry, then allow the gate to pass.
   - **`.trivyignore.yaml` Discipline**: Every entry must contain a CVE, affected package/version, reachability analysis, exploitability proof, action plan, upstream tracker URL, and a future `expired_at`. Regenerate with `scripts/refresh_image_baseline.py` rather than editing by hand; never delete an entry without re-running the assessment, and never list a reachable or exploitable CVE.

---

## 📝 6. Branching, Commit & Pull Request Conventions for Agents

When creating branches, committing changes, or pushing on behalf of the user, AI agents must:

1. **Branch Roles & Promotion (Feature → `develop` → `main`)**:
   - `main` is the stable, release-ready branch. It receives only release merges from `develop` via Pull Request.
   - `develop` is the integration branch. It must always contain the latest `main` and all verified feature merges.
   - Feature branches are short-lived and branch from `develop` (use `main` only for an urgent hotfix).
   - **NEVER** commit directly to `main`, and **NEVER** merge a feature branch directly into `main`.
   - Feature work may enter `develop` only through a verified feature-branch merge (never by editing `develop` in place).
   - Check the active branch with `git branch --show-current` before committing.
   - Standard branch naming prefixes:
     - `feat/<feature-name>` for new capabilities or analyzers.
     - `fix/<bug-or-alert-name>` for bug fixes or security remediations.
     - `ci/<workflow-name>` for CI/CD workflow updates.
     - `docs/<doc-update>` for documentation updates.
     - `refactor/<module-name>` for refactoring without functional changes.

2. **Feature Development, Verification, and Local Merge into `develop`**:
   ```bash
   git fetch origin
   git checkout develop
   git merge --ff-only origin/develop
   git checkout -b <prefix>/<descriptive-name>
   # implement, test, and commit
   git push -u origin <prefix>/<descriptive-name>
   ```
   - Before merging, update the feature branch from the latest `develop` and run the full verification suite.
   - **Mandatory final step**: once all verification gates pass and the branch is clean, commit any remaining intended files, merge the feature branch into `develop`, and push `develop`. Do not stop with verified work left uncommitted or unmerged unless the user explicitly asks to pause.
   - Merge locally with a merge commit, resolve any conflicts on the feature branch, and never commit conflict markers:
     ```bash
     git fetch origin
     git checkout develop
     git merge --ff-only origin/develop
     git merge --no-ff <prefix>/<descriptive-name>
     python -m unittest discover -s tests -v
     python -m ruff check .
     mypy
     python -m bandit -r secdiagram_core -lll
     python scripts/taskctl.py validate --offline
     docker build -t secdiagram:verify .
     docker run --rm secdiagram:verify --help
     trivy image --severity CRITICAL,HIGH --ignorefile .trivyignore.yaml --exit-code 1 secdiagram:verify
     git push origin develop
     ```
   - Open a Pull Request targeting `develop` when human review is required.
   - Never force-push `main`, `develop`, or any shared branch.

3. **Release Promotion (`develop` → `main`)**:
   - Merge `develop` into `main` only when the release is ready and all CI gates pass.
   - Verify that container image scanning meets the Rule 7 threshold (all Critical and High CVEs resolved or proven unreachable/unexploitable via contextual analysis) before tagging releases that trigger Docker Hub pushes to `vserey/secdiagram`.
   - Use a Pull Request from `develop` to `main`; do not push directly to `main`.
   - Tag releases on `main` only after the release merge is verified. Tagging is a human release action; agents must not create or push tags unless explicitly instructed.
   - Immediately sync `main` back into `develop` after a release so `develop` remains the latest integration branch.

4. **Follow Conventional Commits**:
   - `feat:` for new capabilities or analyzers.
   - `fix:` for bug fixes.
   - `ci:` for CI/CD workflow updates.
   - `docs:` for documentation updates.
   - `test:` for test additions or refactoring.
   - `refactor:` for code restructuring without behavioral change.
5. **Provide a Meaningful Multi-Line Description**:
   Summarize the specific technical changes, impacted modules, and test results.
6. **Never include AI internal metadata or conversational artifacts** inside commit messages.