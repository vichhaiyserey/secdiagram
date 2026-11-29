# Agentic Studio & AI-Skill Installer

`secdiagram studio` combines a user-level installer, a portable agent skill, and a hardened
browser workspace for architecture and security reviews. It follows the deployment shape of
Unsloth Studio -- a per-user home, a private virtual environment, and local launch scripts --
while preserving secdiagram's core guarantee: **the runtime is Python standard library only**.

See [runtime prerequisites and evidence coverage](RUNTIME_PREREQUISITES.md) for
permissions, local rendering, model access, and the scope of Studio scans.

The Studio UI is a dependency-free HTML/CSS/JavaScript single-page app. It is served by the
existing hardened platform server, so there is no FastAPI, React, npm runtime, or CDN request
in the analysis path.

---

## 1. Install the Studio and Agent Skill

```bash
# Create ~/.secdiagram/studio with a private venv, launchers, and the skill:
secdiagram studio install

# Explicit locations (useful for containers and air-gapped operators):
secdiagram studio install --home /opt/secdiagram-studio --project-root /opt/secdiagram

# Skip venv creation when the host already provides Python:
secdiagram studio install --no-venv

# Inspect or remove managed files:
secdiagram studio status --json
secdiagram studio uninstall --keep-venv
```

`SECDIAGRAM_STUDIO_HOME` overrides the default home. The installer writes only inside that
home and records every managed file with its size and SHA-256 in `manifest.json`. It never
edits the analyzed repository. Uninstall skips paths that escape the home directory or that
were not recorded in the manifest.

Private environments use `venv --without-pip`: Studio and the generated launchers
need only Python's standard library and the existing secdiagram package. Creating
the environment does not bootstrap package managers or download dependencies.
This also works in the minimal container, which removes build-only pip and
ensurepip after installation.

Installed layout:

```text
~/.secdiagram/studio/
  manifest.json
  project-root.txt
  README.md
  bin/secdiagram-studio        # POSIX
  bin/secdiagram-studio.cmd    # Windows CMD
  bin/secdiagram-studio.ps1    # PowerShell
  skills/secdiagram-diagramming/
    SKILL.md
    skill.json
  venv/                        # unless --no-venv
```

The skill is deliberately portable: point any compatible agent at `SKILL.md` and `skill.json`,
or copy the directory into your agent's skills folder. The manifest lists deterministic
commands, expected artifacts, and the project's safety guardrails.

---

## 2. Launch the Studio

```bash
# Authenticated loopback server (recommended):
secdiagram studio serve --dir . --user analyst --password 'change-me'

# Local-only development without authentication (explicitly insecure):
secdiagram studio serve --dir . --insecure-no-auth
```

Open `http://127.0.0.1:8080/studio`. `studio serve` forwards all flags to `secdiagram serve`,
so authentication, rate limiting, request caps, read-only mode, audit logging, and scan-root
containment behave exactly as documented in [SERVER_API.md](SERVER_API.md).

The installer itself is **CLI-only**. The HTTP API exposes read-only installer status and
rejects installer writes with `403 Forbidden`.

---

## 3. Studio Workspace

| Panel | Purpose |
| :--- | :--- |
| **Overview** | Repository summary, node/edge/finding counts, severity profile, pipeline status, artifact names, and quick actions. |
| **Diagram** | Render architecture, high-level C4, overview, or attack-path diagrams. Rename or hide nodes, choose direction/theme, inspect Mermaid source, and render a local SVG. Node loading is bounded and searchable. |
| **SDLC** | Drive the five phases with separate evidence and note fields, block/unblock, save notes/evidence, and preview the next agent handoff. |
| **AI Review** | Request an evidence-grounded narrative from local Ollama or an OpenAI-compatible endpoint with an explicit provider, model, template, and base URL. |
| **Installer** | Read-only view of the user-level Studio home, package/source mode, skill, launcher, and virtualenv status. |

Edits are stored separately from the analysis:

- `.secdiagram/studio/diagram-overrides.json` -- renames, hidden nodes, direction, theme.
- `.secdiagram/studio/sdlc.json` -- phase status, evidence, and notes.
- `.secdiagram/studio/HANDOFF.md` and `handoff.json` -- only written after every phase is done.

The source graph is never mutated. Re-running the analysis and re-applying the overrides
produces the same edited graph.

The component editor loads nodes lazily when the Diagram tab opens. `/api/v1/studio/nodes`
supports `limit`, `offset`, and `q`, returns `total`, and the UI displays when results are
truncated. Filters are debounced and sent to the server. Unsaved diagram edits and SDLC note/
evidence drafts survive tab switches and rescans in the same browser session, prompt before a
reset or page unload, and stale rendered previews are cleared when diagram options change.

Installer launchers default to the repository recorded during `studio install`. Source
checkouts use the checkout on `PYTHONPATH`; pip-installed packages point `PYTHONPATH` at the
installed package parent instead. Pass `--user`/`--password` to `studio serve`, or set
`SECDIAGRAM_AUTH_USER` and `SECDIAGRAM_AUTH_PASS`.

---

### Finding investigations

Studio opens in **Investigate**. Filter the queue by title, severity, or status. Select
a finding to review the source references, affected routes and assets, recorded
data flow, and the suggested playbook for its evidence type.

The architecture canvas focuses on components related to the selected finding.
Select a diagram component to filter the queue, or choose **Overview** to clear
the component filter. The SVG uses four lanes and reports omitted components,
shortened labels, and crossing edge pairs. Full labels and source locations are
available in node and relationship tooltips. **Download SVG** exports the current
view. The **Diagram** tab still provides the existing Mermaid views and exports.

1. Start the investigation with a note describing what you will verify.
2. Add evidence-backed notes as you review the finding. Select citations and
   explain your reasoning before confirming it or marking it as a false positive.
3. For a confirmed finding, record remediation verification before marking it
   resolved, or document the reason for accepting the risk.
4. Download the Markdown handoff for review or the JSON assessment for tooling.
   Both report the recorded decisions and flag cases whose scan evidence changed
   or disappeared.

For a false positive, select the cited location, choose **False positive**,
explain the decision, and save. A saved disposition hides that finding from
**Active findings** while its recorded evidence matches. **Dismissed and
historical** shows previous decisions. Choose **Investigating** to reopen a
case. Changed evidence returns to the active queue for review.

Studio decisions apply to the repository’s investigation queue. For CI
suppression, review the finding fingerprint in a governed
[`--baseline` file](CLI_REFERENCE.md) and record an owner, reason, approval,
and expiry. Keep eligible findings visible in audit output.

Decisions are stored in `.secdiagram/studio/investigations.json` under the served
repository, including attribution, timestamps, and selected citations. A stale
save requires reloading the finding. A missing finding remains visible in the
queue as a historical case. Read-only Studio sessions can inspect and export cases.

**Draft with local Ollama** sends the selected finding's redacted title,
recommendation, and up to five source references to Ollama on loopback. Studio
checks the returned citation references against that evidence. Review the
draft's claims before using them in a decision note. Draft generation is optional
and requires a running local Ollama model.

## 4. SDLC Phase Handoff

The Studio treats an engagement as a deterministic state machine:

1. **Discover** -- inventory languages, manifests, and entry points (`graph.json`).
2. **Model** -- compile the architecture and C4 diagrams.
3. **Secure** -- run SAST, IaC, risk scoring, threat modeling, and policy gates.
4. **Review** -- attach narrative and reviewer sign-off.
5. **Handoff** -- package artifacts and a machine-readable handoff.

A phase can start only when every previous phase is `done`. A handoff write is refused with
`409 Conflict` until all five phases are complete. Evidence is bounded, deduplicated, and
recorded per phase.

The handoff payload includes:

- phase status, evidence, notes, and expected artifacts;
- severity counts and the highest-ranked findings with `path:line` references;
- SHA-256 records for known artifacts in `.secdiagram/`;
- explicit next actions for the receiving agent.

`HANDOFF.md` is stable Markdown; `handoff.json` is sorted JSON. Both can be attached directly
to a change request or consumed by CI.

---

## 5. Local AI Reviews

The AI panel supports:

- `provider=ollama` with a local base URL such as `http://127.0.0.1:11434`;
- `provider=openai` with `https://api.openai.com` (or a private OpenAI-compatible endpoint);
- templates `comprehensive`, `threat-model`, `remediation`, and `compliance`.

The server rejects link-local targets such as `169.254.169.254`, accepts only loopback/private
addresses and OpenAI hosts, and never logs the API key. Use the CLI for any other endpoint.
Narratives are optional: the Studio remains fully useful offline with static analysis only.

---

## 6. Security Model

- Authentication is required unless `--insecure-no-auth` is used on loopback.
- State-changing POSTs reject cross-origin `Origin` values.
- Request bodies are bounded; installer writes are unavailable over HTTP.
- Overrides are capped at 1 MiB and 5,000 entries, with strict schema validation.
- Studio HTML/assets use a strict route-specific CSP: no inline scripts, no CDN scripts, and
  `img-src 'self' data: blob:` for the local SVG preview. The classic report keeps the broader
  CSP it needs for its inline Mermaid bootstrap.
- Image rendering uses local `mmdc`; if it is missing the endpoint returns `503` instead of
  silently calling a remote service.
- The analyzed repository is parsed statically. No repository code is imported or executed.

---

## 7. Keyboard and Accessibility

The Studio is designed to be usable without a mouse:

- Press `Tab` once to reveal **Skip to content**; `Enter` moves focus to the main workspace.
- Section tabs support `Tab`, `Shift+Tab`, arrow keys, `Home`, and `End`. Selecting a tab
  updates `aria-selected`, the visible panel, and the document title.
- Every input, select, textarea, and generated node control has an accessible name.
- Async actions set `aria-busy`; results and failures are announced through polite and
  assertive live regions, not only through the visual toast.
- The diagram preview, Mermaid source, component list, handoff preview, AI narrative, and
  skill preview are keyboard-focusable scroll regions.
- Toggle buttons expose `aria-expanded`; the SDLC progress bar exposes progressbar values.
- Status is never communicated by color alone; every state also has text.
- `prefers-reduced-motion` disables panel fades, progress transitions, and button movement.
- Narrow layouts wrap toolbars and long paths, and code/diagram panels scroll instead of
  truncating content.

Accessibility changes are checked with static asset tests, but no screen-reader
certification is implied. Validate changes with the assistive technology you support.

---

## 8. Verification

```bash
python -m unittest tests.test_agentic tests.test_diagram_edit \
  tests.test_studio_installer tests.test_studio_server tests.test_server \
  tests.test_studio_ui_accessibility -v
node --check secdiagram_core/studio_ui/app.js
```

CI runs the same JavaScript syntax check. The tests cover phase gates, deterministic
state/handoff files, override validation and non-mutation, hidden-node editing, installer
containment/idempotency/package mode, bounded and filtered node loading, concurrent bootstrap
analysis, strict Studio CSP, Studio asset serving, read-only mode, origin rejection, SSRF
rejection, the complete phase flow through the REST API, and the Studio's landmark, tab,
labelling, live-region, focus, and reduced-motion hooks.
