"""Repository-local finding reviews, evidence snapshots, and handoff reports."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any

from .agentic import _atomic_write
from .model import Finding, Graph, Loc, stable_id
from .redaction import redact_secrets
from .risk import risk_sort_key
from .studio_diagram import component_ids

STATE_PATH = Path(".secdiagram/studio/investigations.json")
MAX_STATE_BYTES = 8 * 1024 * 1024
TRANSITIONS = {
    "open": ("investigating", "false_positive"),
    "investigating": ("investigating", "confirmed", "false_positive"),
    "confirmed": ("investigating", "resolved", "accepted"),
    "false_positive": ("investigating",),
    "resolved": ("investigating",),
    "accepted": ("investigating",),
}
PLAYBOOKS = {
    "flow": ("Review the entry point and its authentication marker.",
             "Follow the recorded source and sink. Check validation and authorization along the trace.",
             "Document the affected component and verification of the proposed fix."),
    "dependency": ("Verify the package and resolved version in the inventory.",
                   "Check advisory applicability and recorded reachability.",
                   "Record upgrade or exception evidence and verify the resulting version."),
    "configuration": ("Review the cited setting and applicable deployment scope.",
                      "Check for compensating controls in the effective configuration.",
                      "Document the disposition and how to verify the change."),
}


class InvestigationError(ValueError):
    """Invalid investigation state or action."""


class InvestigationConflict(InvestigationError):
    """The client used an outdated revision or evidence snapshot."""


def _path(root: Path) -> Path:
    path = root / STATE_PATH
    if not path.resolve().is_relative_to(root.resolve()):
        raise InvestigationError("Investigation state must be inside the served repository.")
    return path


def load(root: Path) -> dict[str, Any]:
    path = _path(root)
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        return {"schema_version": 1, "cases": {}}
    if len(raw) > MAX_STATE_BYTES:
        raise InvestigationError("Investigation state exceeds the size limit.")
    try:
        data = json.loads(raw)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise InvestigationError("Investigation state is unreadable.") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1 or not isinstance(data.get("cases"), dict):
        raise InvestigationError("Unsupported investigation state.")
    for case in data["cases"].values():
        if (
            not isinstance(case, dict) or not isinstance(case.get("status"), str)
            or case["status"] not in TRANSITIONS
            or type(case.get("revision")) is not int or not isinstance(case.get("snapshot"), dict)
            or not isinstance(case.get("history"), list) or not case["history"]
            or not all(isinstance(event, dict) for event in case["history"])
        ):
            raise InvestigationError("Invalid investigation case.")
        basis = case["snapshot"]
        if not all(isinstance(basis.get(key), str) for key in ("fingerprint", "title", "category", "severity")):
            raise InvestigationError("Invalid investigation snapshot.")
        if not isinstance(basis.get("evidence"), list) or not all(isinstance(ref, str) for ref in basis["evidence"]):
            raise InvestigationError("Invalid investigation evidence.")
        for event in case["history"]:
            if (
                not all(isinstance(event.get(key), str) for key in ("to", "actor", "note", "time"))
                or not isinstance(event.get("evidence"), list)
                or not all(isinstance(ref, str) for ref in event["evidence"])
            ):
                raise InvestigationError("Invalid investigation history.")
    return data


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return redact_secrets(value) if isinstance(value, str) else value


def snapshot(graph: Graph, finding: Finding) -> dict[str, Any]:
    context = finding.metadata.get("application_context") or {}
    inventory = graph.meta.get("application") or {}
    refs = sorted({loc.ref for loc in [*finding.evidence, *finding.trace] if loc.path and loc.line > 0})
    flow = context.get("data_flow") or {}
    refs = sorted(set(refs) | {
        f"{loc['path']}:{loc['line']}" for hop in flow.get("hops", [])
        if (loc := hop.get("location")) and loc.get("path") and loc.get("line", 0) > 0
    })
    selected = {
        "title": finding.title, "category": finding.category, "severity": finding.severity,
        "recommendation": finding.recommendation, "evidence": refs,
        "commit": graph.meta.get("commit"), "config_hash": graph.meta.get("config_hash"),
        "risk": finding.metadata.get("risk", {}),
        **({"credential_triage": finding.metadata["credential_triage"]} if "credential_triage" in finding.metadata else {}),
        "validation": finding.provenance.get("validation", {}),
        "routes": [row for row in inventory.get("apis", []) if row["id"] in context.get("api_ids", [])],
        "assets": [row for row in inventory.get("assets", []) if row["id"] in context.get("asset_ids", [])],
        "boundaries": [
            row for row in inventory.get("trust_boundaries", []) if row["id"] in context.get("boundary_ids", [])
        ],
        "flow": flow,
    }
    selected = _redact(selected)
    selected["fingerprint"] = stable_id(
        "investigation-evidence", json.dumps(selected, sort_keys=True, ensure_ascii=True),
    )
    return selected


def detail(graph: Graph, cases: dict[str, Any], finding_id: str) -> dict[str, Any]:
    finding = next((item for item in graph.findings if item.id == finding_id), None)
    case = cases.get(finding_id)
    if finding is None and case is None:
        raise KeyError(finding_id)
    current = snapshot(graph, finding) if finding else None
    if current is not None:
        basis = current
    elif case is not None:
        basis = case["snapshot"]
    else:
        raise KeyError(finding_id)
    status = case["status"] if case else "open"
    playbook = "dependency" if basis["category"] == "dependency" or (finding and finding.source in {
        "trivy", "cyclonedx", "xray",
    }) else "flow" if basis.get("flow") else "configuration"
    return {
        "id": finding_id, "status": status, "revision": case["revision"] if case else 0,
        "current": current, "recorded": case["snapshot"] if case else None,
        "stale": bool(case and (not current or current["fingerprint"] != case["snapshot"]["fingerprint"])),
        "history": case["history"] if case else [], "playbook": PLAYBOOKS[playbook],
        "transitions": TRANSITIONS[status] if current or status == "confirmed" else ("investigating",),
    }


def queue(
    graph: Graph, cases: dict[str, Any], offset: int, limit: int, query: str,
    component: str = "", scope: str = "active",
) -> dict[str, Any]:
    dismissed = {"false_positive", "accepted", "resolved"}
    rows = [
        {"id": finding.id, "title": redact_secrets(finding.title), "severity": finding.severity,
         "status": cases.get(finding.id, {}).get("status", "open"), "current": True,
         "tier": (finding.metadata.get("credential_triage") or {}).get("tier"),
         "dismissed": (
             cases.get(finding.id, {}).get("status") in dismissed
             and cases[finding.id]["snapshot"]["fingerprint"] == snapshot(graph, finding)["fingerprint"]
         )}
        for finding in sorted(graph.findings, key=risk_sort_key)
        if not component or component in component_ids(finding)
    ]
    active = {row["id"] for row in rows}
    rows.extend(
        {"id": key, "title": case["snapshot"]["title"], "severity": case["snapshot"]["severity"],
         "status": case["status"], "current": False, "dismissed": True}
        for key, case in sorted(cases.items()) if not component and key not in active
    )
    matched = [
        row for row in rows
        if (scope == "all" or row["dismissed"] == (scope == "dismissed"))
        and query in f"{row['title']} {row['severity']} {row['status']}".lower()
    ]
    return {"total": len(matched), "offset": offset, "items": matched[offset:offset + limit]}


def record(root: Path, graph: Graph, data: dict[str, Any], request: dict[str, Any], actor: str) -> dict[str, Any]:
    finding_id = request.get("id")
    if not isinstance(finding_id, str):
        raise InvestigationError("Choose a finding to review.")
    view = detail(graph, data["cases"], finding_id)
    revision = request.get("revision")
    basis = view["current"] or view["recorded"]
    if type(revision) is not int or revision != view["revision"] or request.get("fingerprint") != basis["fingerprint"]:
        raise InvestigationConflict("The case or scan evidence changed. Reload before saving.")
    status, note, refs = request.get("status"), request.get("note"), request.get("evidence")
    if status not in view["transitions"]:
        raise InvestigationError("That finding status transition is unavailable.")
    if not isinstance(note, str) or not note.strip() or len(note) > 4000:
        raise InvestigationError("Supply a review note of 1 to 4000 characters.")
    if (
        not isinstance(refs, list) or len(refs) > 40
        or any(not isinstance(ref, str) or ref not in basis["evidence"] for ref in refs)
    ):
        raise InvestigationError("Select up to 40 evidence references from the displayed snapshot.")
    if status != "investigating" and not refs:
        raise InvestigationError("Select evidence before recording a disposition.")
    event = {
        "from": view["status"], "to": status, "note": redact_secrets(note.strip()),
        "evidence": sorted(set(refs)), "fingerprint": basis["fingerprint"], "commit": basis.get("commit"),
        "actor": redact_secrets(actor), "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    data["cases"][finding_id] = {
        "status": status, "revision": revision + 1,
        "snapshot": basis, "history": [*view["history"], event],
    }
    content = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if len(content.encode("utf-8")) > MAX_STATE_BYTES:
        raise InvestigationError("Investigation state exceeds the size limit.")
    path = _path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(path, content)
    return detail(graph, data["cases"], finding_id)


def handoff(graph: Graph, cases: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": 1, "repository": redact_secrets(str(graph.meta.get("name") or "Repository")),
        "commit": graph.meta.get("commit"), "detected_findings": len(graph.findings),
        "tracked_findings": len(cases),
        "cases": [detail(graph, cases, finding_id) for finding_id in sorted(cases)],
    }


def draft_graph(basis: dict[str, Any]) -> Graph:
    refs = []
    for ref in basis["evidence"][:5]:
        path, _, line = ref.rpartition(":")
        if path and line.isdecimal() and len(line) < 10:
            refs.append(Loc(path, int(line)))
    if not refs:
        raise InvestigationError("The finding has no citable evidence.")
    return Graph(findings=[Finding(
        basis["fingerprint"], basis["category"], basis["severity"], basis["title"],
        "Review the recorded evidence and explain its impact and limitations.",
        evidence=refs[:5], recommendation=basis.get("recommendation", ""),
    )])


def check_draft(text: str, basis: dict[str, Any]) -> list[str]:
    citations = sorted(set(re.findall(r"\[\[([^\[\]\r\n]+)\]\]", text)))
    if not citations or set(citations) - set(basis["evidence"][:5]):
        raise InvestigationError("The draft needs valid evidence citations. Try generating it again.")
    return citations


def markdown(report: dict[str, Any]) -> str:
    def plain(value: Any) -> str:
        text = escape(" ".join(str(value).split()), quote=False).replace("`", "'")
        return re.sub(r"([\\\[\]*_])", r"\\\1", text)

    lines = ["# Security assessment handoff", "", plain(report["repository"]), "",
             f"{report['tracked_findings']} cases tracked across {report['detected_findings']} current findings.", ""]
    for case in report["cases"]:
        basis = case["recorded"]
        lines.extend([f"## {plain(basis['title'])}", "", f"Disposition **{case['status']}**."])
        if case["stale"]:
            lines.append("Recorded evidence differs from the current scan or the finding is absent.")
        if recommendation := basis.get("recommendation"):
            lines.append(plain(recommendation))
        if risk := basis.get("risk"):
            lines.append(f"Risk {plain(risk.get('priority', ''))} {plain(risk.get('score', ''))}.")
        for route in basis.get("routes", []):
            lines.append(f"- Route {plain(route['method'])} {plain(route['path'])} with {plain(route['authentication'])} auth.")
        for asset in basis.get("assets", []):
            lines.append(f"- {plain(asset['kind']).title()} asset {plain(asset['name'])}.")
        lines.append("")
        for event in case["history"]:
            refs = ", ".join(f"`{plain(ref)}`" for ref in event["evidence"])
            lines.append(f"- {plain(event['time'])} · {plain(event['to'])} · {plain(event['actor'])} · {plain(event['note'])}")
            if refs:
                lines.append(f"  Evidence {refs}.")
        lines.append("")
    return "\n".join(lines) + "\n"
