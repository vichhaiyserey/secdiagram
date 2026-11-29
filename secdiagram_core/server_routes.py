"""HTTP GET and POST route handlers for the secdiagram platform server."""

from __future__ import annotations

import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import __version__, agentic, investigation, studio_ui
from . import studio as studio_install
from .assessment import rule_id
from .diagram_edit import (
    DiagramOverrideError,
    DiagramOverrides,
    clear_overrides,
    summarize_overrides,
)
from .diagram_edit import save_overrides as save_diagram_overrides
from .high_level import build_high_level_architecture, render_mermaid_highlevel
from .llm import NarrativeError, generate_narrative
from .model import Finding
from .redaction import redact_secrets
from .render_image import ImageRenderError, render_image
from .render_json import render_json
from .render_mermaid import render_mermaid
from .render_sarif import render_sarif
from .server_state import (
    _ALLOWED_DIRECTIONS,
    _ALLOWED_LLM_PROVIDERS,
    _ALLOWED_LLM_TEMPLATES,
    _ALLOWED_THEMES,
    _PRIORITY_ORDER,
    STUDIO_DIR_REL,
    STUDIO_SECURITY_HEADERS,
    PlatformState,
    _assessment_counts,
    _is_within,
    _llm_base_url_allowed,
    _query_choice,
    _sdlc_payload,
    _sev_counts,
    _studio_skill_payload,
)
from .studio_diagram import render_studio_svg
from .taint_flows import render_taint_mermaid
from .threat_model import render_threat_model


def handle_get(self: Any) -> None:
    if not self._check_rate_limit():
        return
    if not self._check_auth():
        return

    parsed = urlsplit(self.path)
    path = parsed.path.rstrip("/") or "/"
    query = parse_qs(parsed.query)
    state: PlatformState = self.platform_server.platform_state

    # 1. UI Root
    if path in {"/", "/app"}:
        try:
            html = state.get_html_report()
            self._send_text(200, html, "text/html; charset=utf-8")
        except Exception as exc:
            self.platform_server.audit.log("report_failed", remote=self._client_key(), error=type(exc).__name__)
            self._send_json(500, {"error": "InternalServerError", "message": "The report could not be generated."})
        return

    # 2. Studio single-page app and static assets
    if path in {"/studio", "/studio/index.html"}:
        try:
            self._send_text(
                200,
                studio_ui.render_studio_html(),
                "text/html; charset=utf-8",
                security_headers=STUDIO_SECURITY_HEADERS,
            )
        except studio_ui.StudioAssetError:
            self._send_json(500, {"error": "InternalServerError", "message": "Studio UI assets are missing."})
        return
    if path.startswith("/studio/"):
        name = path[len("/studio/"):]
        try:
            content_type, content = studio_ui.read_asset(name)
        except studio_ui.StudioAssetError:
            self._send_json(404, {"error": "NotFound", "message": f"Studio asset '{name}' does not exist."})
            return
        self._send_text(
            200,
            content,
            content_type,
            security_headers=STUDIO_SECURITY_HEADERS,
        )
        return

    # 3. REST API v1
    if path == "/api/v1/health":
        last_dt = (
            datetime.fromtimestamp(state.last_scan_timestamp, tz=timezone.utc).isoformat()
            if state.last_scan_timestamp else None
        )
        self._send_json(200, {
            "status": "ok",
            "version": __version__,
            "repo": state.root.name,
            "read_only": state.config.server.read_only,
            "auth_mode": state.config.server.auth_mode,
            "last_scan": last_dt,
        })
        return

    if path == "/api/v1/config":
        self._send_json(200, state.config.safe_dict())
        return

    if path == "/api/v1/summary":
        analysis = state.get_analysis()
        graph = analysis.graph
        self._send_json(200, {
            "name": analysis.repo.name,
            "commit": analysis.repo.commit,
            "branch": analysis.repo.branch,
            "nodes_count": len(graph.nodes),
            "edges_count": len(graph.edges),
            "findings_count": len(graph.findings),
            "features_count": len(graph.features),
            "severities": _sev_counts(graph),
            "assessment": _assessment_counts(graph),
            "languages": graph.meta.get("languages", {}),
            **({"swift": graph.meta["swift"]} if "swift" in graph.meta else {}),
            "coverage": {
                "languages": graph.meta.get("languages", {}),
                "security_languages": graph.meta.get("security_languages", []),
                "unsupported_security_languages": graph.meta.get(
                    "unsupported_security_languages", []
                ),
            },
        })
        return

    if path == "/api/v1/graph":
        analysis = state.get_analysis()
        self._send_text(200, render_json(analysis.graph), "application/json; charset=utf-8")
        return

    if path == "/api/v1/sarif":
        analysis = state.get_analysis()
        self.platform_server.audit.log("sarif_download", remote=self._client_key(), user=self._auth_username() or "anonymous")
        self._send_text(200, render_sarif(analysis.graph), "application/json; charset=utf-8")
        return

    if path == "/api/v1/findings":
        analysis = state.get_analysis()
        findings: list[Finding] = list(analysis.graph.findings)

        # Filtering query parameters
        sev_filter = query.get("severity")
        if sev_filter:
            allowed_sevs = {s.lower() for s in sev_filter}
            findings = [f for f in findings if f.severity.lower() in allowed_sevs]

        cat_filter = query.get("category")
        if cat_filter:
            allowed_cats = {c.lower() for c in cat_filter}
            findings = [f for f in findings if f.category.lower() in allowed_cats]

        min_conf = query.get("min_confidence")
        if min_conf:
            try:
                conf_floor = float(min_conf[0])
                findings = [f for f in findings if f.confidence >= conf_floor]
            except ValueError:
                pass

        priority_filter = {p.upper() for p in query.get("priority", [])}
        if priority_filter:
            findings = [
                f for f in findings
                if str((f.assessment or {}).get("priority")
                       or (f.metadata.get("risk") or {}).get("priority", "P3")).upper()
                in priority_filter
            ]

        level_filter = {level.lower() for level in query.get("assessment_level", [])}
        if level_filter:
            findings = [
                f for f in findings
                if str((f.assessment or {}).get("level")
                       or f.exploitability or "informational").lower()
                in level_filter
            ]

        reach_filter = {reach.lower() for reach in query.get("reachability", [])}
        if reach_filter:
            findings = [
                f for f in findings
                if str((f.assessment or {}).get("reachability")
                       or f.reachability or "unknown").lower()
                in reach_filter
            ]

        rule_filter = {rule for rule in query.get("rule", [])}
        if rule_filter:
            findings = [
                f for f in findings
                if str((f.rule or {}).get("id") or rule_id(f)) in rule_filter
            ]

        suppressed_filter = (query.get("suppressed") or [""])[0].lower()
        if suppressed_filter in {"1", "true", "yes"}:
            findings = [
                f for f in findings
                if f.baseline or f.enforcement == "suppressed"
            ]
        elif suppressed_filter in {"0", "false", "no"}:
            findings = [
                f for f in findings
                if not f.baseline and f.enforcement != "suppressed"
            ]

        findings.sort(key=lambda f: (
            _PRIORITY_ORDER.get(
                str((f.assessment or {}).get("priority")
                    or (f.metadata.get("risk") or {}).get("priority", "P3")),
                3,
            ),
            -float((f.metadata.get("risk") or {}).get("score", 0.0)),
            f.id,
        ))
        self._send_json(200, {
            "total": len(findings),
            "findings": [f.to_dict() for f in findings],
        })
        return

    if path == "/api/v1/rules":
        analysis = state.get_analysis()
        rules: dict[str, dict[str, Any]] = {}
        for finding in analysis.graph.sorted_findings():
            descriptor = finding.rule or {}
            rid = str(descriptor.get("id") or rule_id(finding))
            entry = rules.setdefault(
                rid,
                {
                    "id": rid,
                    "name": descriptor.get("name", f"secdiagram/{finding.category}"),
                    "category": descriptor.get("category", finding.category),
                    "cwe": descriptor.get("cwe", finding.cwe),
                    "owasp": list(descriptor.get("owasp", [])),
                    "help_uri": descriptor.get("help_uri"),
                    "source": descriptor.get("source", finding.source),
                    "count": 0,
                    "severities": {},
                    "finding_ids": [],
                },
            )
            entry["count"] += 1
            severity = finding.severity.lower()
            entry["severities"][severity] = entry["severities"].get(severity, 0) + 1
            entry["finding_ids"].append(finding.id)
        ordered = [rules[key] for key in sorted(rules)]
        self._send_json(200, {"total": len(ordered), "rules": ordered})
        return

    if path == "/api/v1/threat-model":
        analysis = state.get_analysis()
        self._send_text(200, render_threat_model(analysis.graph), "text/markdown; charset=utf-8")
        return

    if path == "/api/v1/diagram":
        analysis = state.get_analysis()
        detail = query.get("detail", ["architecture"])[0]
        if detail == "taint":
            diagram_text = render_taint_mermaid(analysis.graph)
        elif detail in {"high-level", "overview"}:
            hla = build_high_level_architecture(state.root, analysis.graph)
            diagram_text = render_mermaid_highlevel(
                hla,
                direction=state.config.analysis.diagram_direction,
                theme=state.config.analysis.diagram_theme,
            )
        else:
            diagram_text = render_mermaid(
                analysis.graph,
                detail=detail,
                direction=state.config.analysis.diagram_direction,
                theme=state.config.analysis.diagram_theme,
            )
        self._send_text(200, diagram_text, "text/plain; charset=utf-8")
        return

    # 4. Studio API
    if path == "/api/v1/studio/status":
        analysis = state.get_analysis()
        overrides = state.get_overrides()
        sdlc = state.get_sdlc()
        self._send_json(200, {
            "installer": studio_install.status(),
            "studio_dir": STUDIO_DIR_REL.as_posix(),
            "sdlc": _sdlc_payload(sdlc),
            "overrides": summarize_overrides(overrides, analysis.graph),
            "capabilities": {
                "local_svg": bool(shutil.which("mmdc")),
                "llm_providers": sorted(_ALLOWED_LLM_PROVIDERS),
                "offline_first": True,
                "static_analysis_only": True,
            },
        })
        return

    if path == "/api/v1/studio/sdlc":
        self._send_json(200, _sdlc_payload(state.get_sdlc()))
        return

    if path == "/api/v1/studio/investigations":
        graph = state.get_analysis().graph
        try:
            cases = investigation.load(state.root)["cases"]
            report_format = query.get("report", [""])[0]
            finding_id = query.get("id", [""])[0]
            if report_format in {"json", "md"}:
                report = investigation.handoff(graph, cases)
                if report_format == "md":
                    self._send_text(200, investigation.markdown(report), "text/markdown; charset=utf-8")
                else:
                    self._send_json(200, report)
            elif finding_id:
                view = investigation.detail(graph, cases, finding_id)
                view["read_only"] = state.config.server.read_only
                self._send_json(200, view)
            else:
                offset = max(0, int(query.get("offset", ["0"])[0]))
                search = query.get("q", [""])[0].strip().lower()[:200]
                component = query.get("component", [""])[0]
                scope = query.get("scope", ["active"])[0]
                if scope not in {"active", "dismissed", "all"}:
                    raise ValueError("Choose active, dismissed, or all findings.")
                self._send_json(200, investigation.queue(graph, cases, offset, 30, search, component, scope))
        except KeyError:
            self._send_json(404, {"error": "NotFound", "message": "Finding is unavailable."})
        except (OSError, ValueError) as exc:
            self._send_json(400, {"error": "InvestigationUnavailable", "message": redact_secrets(str(exc))})
        return

    if path == "/api/v1/studio/architecture.svg":
        graph = state.get_analysis().graph
        finding_id = query.get("finding", [""])[0]
        component = query.get("component", [""])[0]
        selected_finding = next((item for item in graph.findings if item.id == finding_id), None) if finding_id else None
        self._send_bytes(200, render_studio_svg(graph, selected_finding, component).encode("utf-8"), "image/svg+xml")
        return

    if path == "/api/v1/studio/overrides":
        overrides = state.get_overrides()
        self._send_json(200, {
            "overrides": overrides.to_dict(),
            "summary": summarize_overrides(overrides, state.get_analysis().graph),
        })
        return

    if path == "/api/v1/studio/nodes":
        # Return the unedited graph so hidden nodes remain editable in the
        # Studio; overrides are applied when rendering the diagram.
        try:
            limit = int(query.get("limit", ["400"])[0])
        except ValueError:
            limit = 400
        try:
            offset = int(query.get("offset", ["0"])[0])
        except ValueError:
            offset = 0
        limit = max(1, min(limit, 1000))
        offset = max(0, offset)
        needle = (query.get("q", [""])[0] or "").strip().lower()[:200]
        graph = state.get_analysis().graph
        nodes: list[dict[str, Any]] = []
        for node in sorted(
            graph.nodes.values(),
            key=lambda item: (
                item.feature or "",
                item.kind,
                item.qualname,
                item.path or "",
                item.id,
            ),
        ):
            haystack = " ".join(
                part for part in (node.id, node.name, node.kind, node.qualname, node.path, node.feature) if part
            ).lower()
            if needle and needle not in haystack:
                continue
            nodes.append({
                "id": node.id,
                "name": node.name,
                "kind": node.kind,
                "qualname": node.qualname,
                "path": node.path,
                "line": node.line,
                "feature": node.feature,
            })
        total = len(nodes)
        page = nodes[offset: offset + limit]
        self._send_json(200, {
            "total": total,
            "returned": len(page),
            "limit": limit,
            "offset": offset,
            "nodes": page,
        })
        return

    if path == "/api/v1/studio/diagram":
        detail = (query.get("detail", ["architecture"])[0] or "architecture").strip()
        if detail not in {"architecture", "high-level", "overview", "taint"}:
            self._send_json(400, {
                "error": "BadRequest",
                "message": "detail must be architecture, high-level, overview, or taint.",
            })
            return
        direction = _query_choice(query, "direction", _ALLOWED_DIRECTIONS)
        theme = _query_choice(query, "theme", _ALLOWED_THEMES)
        self._send_text(
            200,
            state.render_studio_diagram(detail, direction=direction, theme=theme),
            "text/plain; charset=utf-8",
        )
        return

    if path == "/api/v1/studio/render":
        detail = (query.get("detail", ["high-level"])[0] or "high-level").strip()
        if detail not in {"architecture", "high-level", "overview", "taint"}:
            self._send_json(400, {"error": "BadRequest", "message": "Unsupported diagram detail."})
            return
        image_format = (query.get("format", ["svg"])[0] or "svg").strip().lower()
        if image_format not in {"svg", "png"}:
            self._send_json(400, {"error": "BadRequest", "message": "format must be svg or png."})
            return
        direction = _query_choice(query, "direction", _ALLOWED_DIRECTIONS)
        theme = _query_choice(query, "theme", _ALLOWED_THEMES)
        source = state.render_studio_diagram(detail, direction=direction, theme=theme)
        try:
            with tempfile.TemporaryDirectory(prefix="secdiagram-studio-") as tmp:
                output = Path(tmp) / f"diagram.{image_format}"
                (getattr(sys.modules.get("secdiagram_core.server"), "render_image", render_image) if "secdiagram_core.server" in sys.modules else render_image)(
                    source,
                    output,
                    image_format=image_format,
                    provider="local",
                    timeout=30.0,
                    offline=True,
                )
                image_payload = output.read_bytes()
        except (ImageRenderError, OSError, ValueError) as exc:
            self.platform_server.audit.log(
                "studio_render_failed", remote=self._client_key(), error=type(exc).__name__
            )
            self._send_json(503, {
                "error": "RenderUnavailable",
                "message": redact_secrets(str(exc)),
            })
            return
        content_type = "image/svg+xml" if image_format == "svg" else "image/png"
        self._send_bytes(200, image_payload, content_type)
        return

    if path == "/api/v1/studio/handoff":
        sdlc = state.get_sdlc()
        graph = state.get_analysis().graph
        handoff_payload = agentic.build_handoff(
            sdlc,
            repo_name=state.root.name,
            graph=graph,
            out_dir=state.root / ".secdiagram",
        )
        self._send_text(
            200,
            agentic.render_handoff_markdown(handoff_payload),
            "text/markdown; charset=utf-8",
        )
        return

    if path == "/api/v1/studio/skill":
        self._send_json(200, _studio_skill_payload())
        return

    if path == "/api/v1/studio/brief":
        phase = (query.get("phase", [""])[0] or "").strip()
        try:
            markdown = agentic.render_phase_brief(
                state.get_sdlc(), phase, repo_name=state.root.name
            )
        except agentic.SdlcError as exc:
            self._send_json(400, {"error": "BadRequest", "message": str(exc)})
            return
        self._send_text(200, markdown, "text/markdown; charset=utf-8")
        return

    # 404 Not Found
    self._send_json(404, {"error": "NotFound", "message": f"Endpoint '{path}' does not exist."})

def handle_post(self: Any) -> None:
    if not self._check_rate_limit():
        return
    if not self._check_auth():
        return
    if not self._check_origin():
        return

    parsed = urlsplit(self.path)
    path = parsed.path.rstrip("/") or "/"
    state: PlatformState = self.platform_server.platform_state

    if path == "/api/v1/studio/investigations":
        body_ok, body = self._read_json_body()
        if not body_ok:
            return
        if state.config.server.read_only:
            self._send_json(403, {"error": "Forbidden", "message": "Assessment state is read-only."})
            return
        try:
            with state.investigation_lock:
                graph = state.get_analysis().graph
                updated = investigation.record(
                    state.root, graph, investigation.load(state.root), body,
                    self._auth_username() or "anonymous",
                )
        except KeyError:
            self._send_json(404, {"error": "NotFound", "message": "Finding is unavailable."})
            return
        except investigation.InvestigationConflict as exc:
            self._send_json(409, {"error": "Conflict", "message": str(exc)})
            return
        except (OSError, investigation.InvestigationError) as exc:
            self._send_json(400, {"error": "InvestigationUnavailable", "message": redact_secrets(str(exc))})
            return
        self.platform_server.audit.log(
            "studio_investigation", remote=self._client_key(), user=self._auth_username() or "anonymous",
            finding=updated["id"], disposition=updated["status"],
        )
        self._send_json(200, updated)
        return

    if path == "/api/v1/studio/investigations/draft":
        body_ok, body = self._read_json_body()
        if not body_ok:
            return
        finding_id = body.get("id")
        if not isinstance(finding_id, str):
            self._send_json(400, {"error": "BadRequest", "message": "Choose a finding to review."})
            return
        try:
            graph = state.get_analysis().graph
            view = investigation.detail(graph, {}, finding_id)
            basis = view["current"]
            if body.get("fingerprint") != basis["fingerprint"]:
                self._send_json(409, {"error": "Conflict", "message": "Scan evidence changed. Reload the finding."})
                return
            srv_mod = sys.modules.get("secdiagram_core.server")
            gen_fn = getattr(srv_mod, "generate_narrative", generate_narrative) if srv_mod else generate_narrative
            text = redact_secrets(gen_fn(
                investigation.draft_graph(basis), provider="ollama", base_url="http://127.0.0.1:11434",
                template="investigation", timeout=90, max_tokens=650,
            ))[:8000]
            citations = investigation.check_draft(text, basis)
        except KeyError:
            self._send_json(404, {"error": "NotFound", "message": "Current finding is unavailable."})
            return
        except (NarrativeError, OSError, TimeoutError, ValueError) as exc:
            self._send_json(502, {"error": "DraftUnavailable", "message": redact_secrets(str(exc))})
            return
        self._send_json(200, {"draft": text, "citations": citations, "fingerprint": basis["fingerprint"]})
        return

    if path == "/api/v1/studio/sdlc":
        body_ok, body = self._read_json_body()
        if not body_ok:
            return
        if state.config.server.read_only:
            self._send_json(403, {
                "error": "Forbidden",
                "message": "Platform is running in read-only mode; SDLC state cannot be changed.",
            })
            return
        action = body.get("action")
        phase = body.get("phase")
        evidence = body.get("evidence")
        note = body.get("note")
        if evidence is not None and not isinstance(evidence, str):
            self._send_json(400, {"error": "BadRequest", "message": "evidence must be a string."})
            return
        if note is not None and not isinstance(note, str):
            self._send_json(400, {"error": "BadRequest", "message": "note must be a string."})
            return
        sdlc = state.get_sdlc()
        try:
            agentic.apply_action(
                sdlc,
                str(action),
                str(phase),
                evidence=evidence,
                note=note,
            )
        except agentic.SdlcError as exc:
            self._send_json(400, {"error": "BadRequest", "message": str(exc)})
            return
        try:
            agentic.save_state(state.root, sdlc)
        except (OSError, agentic.SdlcError) as exc:
            self._send_json(500, {"error": "StateWriteFailed", "message": redact_secrets(str(exc))})
            return
        self.platform_server.audit.log(
            "studio_sdlc",
            remote=self._client_key(),
            user=self._auth_username() or "anonymous",
            action=str(action),
            phase=str(phase),
        )
        self._send_json(200, {"status": "ok", "state": _sdlc_payload(sdlc)})
        return

    if path == "/api/v1/studio/overrides":
        body_ok, body = self._read_json_body()
        if not body_ok:
            return
        if state.config.server.read_only:
            self._send_json(403, {
                "error": "Forbidden",
                "message": "Platform is running in read-only mode; diagram edits cannot be changed.",
            })
            return
        if body.get("action") == "reset":
            try:
                clear_overrides(state.root)
            except (DiagramOverrideError, OSError) as exc:
                self._send_json(500, {
                    "error": "StateWriteFailed",
                    "message": redact_secrets(str(exc)),
                })
                return
            overrides = DiagramOverrides()
        else:
            try:
                overrides = DiagramOverrides.from_dict(body)
                save_diagram_overrides(state.root, overrides)
            except DiagramOverrideError as exc:
                self._send_json(400, {"error": "BadRequest", "message": str(exc)})
                return
            except OSError as exc:
                self._send_json(500, {"error": "StateWriteFailed", "message": redact_secrets(str(exc))})
                return
        self.platform_server.audit.log(
            "studio_overrides",
            remote=self._client_key(),
            user=self._auth_username() or "anonymous",
            renames=len(overrides.renames),
            hidden=len(overrides.hidden),
        )
        self._send_json(200, {
            "status": "ok",
            "overrides": overrides.to_dict(),
            "summary": summarize_overrides(overrides, state.get_analysis().graph),
        })
        return

    if path == "/api/v1/studio/generate":
        body_ok, body = self._read_json_body()
        if not body_ok:
            return
        provider = str(body.get("provider", "ollama") or "ollama").strip().lower()
        if provider not in _ALLOWED_LLM_PROVIDERS:
            self._send_json(400, {
                "error": "BadRequest",
                "message": "provider must be ollama or openai.",
            })
            return
        template = str(body.get("template", "comprehensive") or "comprehensive").strip()
        if template not in _ALLOWED_LLM_TEMPLATES:
            self._send_json(400, {
                "error": "BadRequest",
                "message": "template must be one of " + ", ".join(sorted(_ALLOWED_LLM_TEMPLATES)) + ".",
            })
            return
        model_value = body.get("model")
        if model_value is not None and (not isinstance(model_value, str) or len(model_value) > 200):
            self._send_json(400, {"error": "BadRequest", "message": "model must be a string up to 200 characters."})
            return
        base_value = body.get("base_url")
        if base_value is not None:
            if not isinstance(base_value, str) or len(base_value) > 500:
                self._send_json(400, {"error": "BadRequest", "message": "base_url must be a string up to 500 characters."})
                return
            if base_value.strip() and not _llm_base_url_allowed(base_value.strip()):
                self._send_json(400, {
                    "error": "BadRequest",
                    "message": (
                        "base_url must target loopback, a private address, or an OpenAI host; "
                        "use the CLI for other endpoints."
                    ),
                })
                return
        try:
            srv_mod = sys.modules.get("secdiagram_core.server")
            gen_fn = getattr(srv_mod, "generate_narrative", generate_narrative) if srv_mod else generate_narrative
            narrative = gen_fn(
                state.get_analysis().graph,
                model=model_value.strip() if isinstance(model_value, str) and model_value.strip() else None,
                base_url=base_value.strip() if isinstance(base_value, str) and base_value.strip() else None,
                provider=provider,
                template=template,
                timeout=120.0,
            )
        except (NarrativeError, OSError, TimeoutError, ValueError) as exc:
            self.platform_server.audit.log(
                "studio_llm_failed", remote=self._client_key(), error=type(exc).__name__
            )
            self._send_json(502, {
                "error": "NarrativeUnavailable",
                "message": redact_secrets(str(exc)),
            })
            return
        self.platform_server.audit.log(
            "studio_llm",
            remote=self._client_key(),
            user=self._auth_username() or "anonymous",
            provider=provider,
            template=template,
        )
        self._send_json(200, {"status": "ok", "narrative": narrative})
        return

    if path == "/api/v1/studio/handoff":
        body_ok, body = self._read_json_body()
        if not body_ok:
            return
        write_requested = bool(body.get("write", False))
        sdlc = state.get_sdlc()
        graph = state.get_analysis().graph
        if not write_requested:
            payload = agentic.build_handoff(
                sdlc,
                repo_name=state.root.name,
                graph=graph,
                out_dir=state.root / ".secdiagram",
            )
            self._send_text(
                200,
                agentic.render_handoff_markdown(payload),
                "text/markdown; charset=utf-8",
            )
            return
        if state.config.server.read_only:
            self._send_json(403, {
                "error": "Forbidden",
                "message": "Platform is running in read-only mode; handoff files cannot be written.",
            })
            return
        try:
            md_path, json_path = agentic.write_handoff(
                state.studio_dir,
                sdlc,
                repo_name=state.root.name,
                graph=graph,
                artifact_dir=state.root / ".secdiagram",
            )
        except agentic.HandoffBlocked as exc:
            self._send_json(409, {"error": "HandoffBlocked", "message": str(exc)})
            return
        except (OSError, agentic.SdlcError) as exc:
            self._send_json(500, {"error": "HandoffWriteFailed", "message": redact_secrets(str(exc))})
            return
        self.platform_server.audit.log(
            "studio_handoff",
            remote=self._client_key(),
            user=self._auth_username() or "anonymous",
        )
        self._send_json(200, {
            "status": "ok",
            "markdown": md_path.read_text(encoding="utf-8"),
            "files": [
                str(md_path.relative_to(state.root).as_posix()),
                str(json_path.relative_to(state.root).as_posix()),
            ],
        })
        return

    if path == "/api/v1/studio/installer":
        body_ok, _body = self._read_json_body()
        if not body_ok:
            return
        self._send_json(403, {
            "error": "Forbidden",
            "message": "The installer performs writes and is available only through `secdiagram studio install`.",
        })
        return

    if path == "/api/v1/scan":
        body_ok, body = self._read_json_body()
        if not body_ok:
            return

        requested = body.get("path") or body.get("root") or body.get("dir")
        if requested is not None:
            if not isinstance(requested, str) or not requested.strip():
                self._send_json(400, {"error": "BadRequest", "message": "Scan path must be a non-empty string."})
                return

            root_text = str(state.root.resolve())
            requested_expanded = str(Path(requested).expanduser())
            requested_normalized = str(Path(requested_expanded))

            if requested_normalized != root_text:
                self.platform_server.audit.log(
                    "scan_rejected",
                    remote=self._client_key(),
                    scan_path=requested,
                    reason="path_not_allowlisted",
                )
                self._send_json(
                    403,
                    {
                        "error": "Forbidden",
                        "message": "The requested scan path is not allowlisted.",
                    },
                )
                return

            try:
                candidate = Path(requested_normalized).resolve()
            except (OSError, ValueError):
                candidate = None
            allowlisted = (
                candidate is not None
                and candidate == state.root
                and any(_is_within(candidate, allowed) for allowed in state.allowed_scan_roots)
            )
            if not allowlisted:
                self.platform_server.audit.log(
                    "scan_rejected",
                    remote=self._client_key(),
                    scan_path=requested,
                    reason="path_not_allowlisted",
                )
                self._send_json(
                    403,
                    {
                        "error": "Forbidden",
                        "message": "The requested scan path is not allowlisted.",
                    },
                )
                return

        if state.config.server.read_only:
            self.platform_server.audit.log(
                "scan_rejected", remote=self._client_key(), user=self._auth_username() or "anonymous",
                reason="read_only",
            )
            self._send_json(403, {
                "error": "Forbidden",
                "message": "Platform is running in read-only mode; scans cannot be triggered via API.",
            })
            return

        self.platform_server.audit.log(
            "scan_requested", remote=self._client_key(), user=self._auth_username() or "anonymous"
        )
        if not self.platform_server.scan_manager.try_acquire():
            self.platform_server.audit.log(
                "scan_rejected", remote=self._client_key(), reason="concurrency_limit"
            )
            self._send_json(
                429,
                {"error": "TooManyRequests", "message": "Another scan is already running. Retry later."},
                extra_headers={"Retry-After": "5"},
            )
            return
        try:
            result = state.rescan()
            self.platform_server.audit.log(
                "scan_succeeded",
                remote=self._client_key(),
                nodes=len(result.graph.nodes),
                edges=len(result.graph.edges),
                findings=len(result.graph.findings),
            )
            self._send_json(200, {
                "status": "success",
                "message": "Repository re-scanned successfully.",
                "nodes_count": len(result.graph.nodes),
                "edges_count": len(result.graph.edges),
                "findings_count": len(result.graph.findings),
            })
        except Exception as exc:
            self.platform_server.audit.log(
                "scan_failed", remote=self._client_key(), error=type(exc).__name__
            )
            self._send_json(500, {"error": "ScanFailed", "message": "The scan could not be completed."})
        finally:
            self.platform_server.scan_manager.release()
        return

    self._send_json(404, {"error": "NotFound", "message": f"Endpoint '{path}' does not exist."})

