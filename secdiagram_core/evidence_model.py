"""Canonical finding schema, evidence states, lifecycle, and immutable snapshots.

Every scanner input (SAST, SCA, DAST, IaC, secret, runtime) is normalized into a
single evidence record. Records are correlated across tools with deterministic
keys so a backlog item can cite every source, risk decision, ticket, fix commit,
and retest result without opening each scanner separately.

The module is deliberately additive: existing finding fields keep their meaning
and ``schema_version`` stays ``1``. Consumers detect the richer contract through
``schema_features`` or the ``model`` field on the emitted documents.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Mapping, Sequence
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION, __version__
from .model import SEVERITY_RANK, Finding, Graph, Loc, stable_id
from .path_safety import UnsafePathError, ensure_safe_output

CANONICAL_MODEL = "canonical-finding/v1"
SNAPSHOT_MODEL = "evidence-snapshot/v2"
_LEGACY_SNAPSHOT_MODEL = "evidence-snapshot/v1"
LIFECYCLE_MODEL = "finding-lifecycle/v1"

EVIDENCE_STATES = (
    "unverified",
    "static_corroborated",
    "runtime_observed",
    "advisory_corroborated",
    "accepted",
    "fixed",
    "retest_required",
)
LIFECYCLE_STAGES = (
    "discovered",
    "correlated",
    "verified",
    "risk_ranked",
    "assigned",
    "remediated",
    "retested",
    "closed",
)
FINDING_TYPES = ("sast", "sca", "dast", "iac", "secret", "runtime")

_EVIDENCE_RANK = {state: index for index, state in enumerate(EVIDENCE_STATES)}
_SCA_SOURCES = frozenset({"trivy", "cyclonedx", "xray"})
_DAST_SOURCES = frozenset({"zap", "nuclei"})
_IAC_CATEGORIES = frozenset({"container", "ci", "cloud", "iac", "supply-chain", "supply_chain"})
_VERIFIED_STATES = frozenset(
    {"static_corroborated", "runtime_observed", "advisory_corroborated"}
)
_CLOSED_RESULTS = frozenset({"passed", "fixed", "success", "succeeded", "clean"})
_CVE_RE = re.compile(r"^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$", re.I)
_METADATA_KEYS = (
    "rule_id",
    "package",
    "version",
    "resolved_version",
    "fixed_version",
    "fixed_versions",
    "fixed_in_inventory",
    "target",
    "target_type",
    "report",
    "cves",
    "component_ref",
    "status_code",
    "method",
    "param",
    "url",
    "tags",
    "template_id",
    "plugin_id",
    "sink",
    "endpoint",
    "environment",
    "owner",
    "ticket",
    "fix_commit",
    "fix_reference",
    "verification_command",
    "verification_result",
    "retested_at",
    "acceptance_reason",
    "acceptance_expires",
    "lifecycle_status",
    "validation",
    "runtime",
    "runtime_confirmed",
    "runtime_sources",
)


class EvidenceSnapshotError(ValueError):
    """Raised when a snapshot cannot be written, loaded, or verified."""


def _text(value: Any, limit: int = 1024) -> str:
    if value is None:
        return ""
    text = str(value).replace("\x00", " ").strip()
    return text[:limit]


def _normalize_path(value: Any) -> str:
    path = _text(value).replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


def _selected_metadata(finding: Finding) -> dict[str, Any]:
    metadata: dict[str, Any] = {}
    for key in _METADATA_KEYS:
        if key not in finding.metadata:
            continue
        value = finding.metadata[key]
        if value in (None, "", []):
            continue
        if isinstance(value, set):
            value = sorted(str(item) for item in value)
        elif isinstance(value, list):
            value = [item for item in value if item not in (None, "")]
        metadata[key] = value
    return metadata


def _runtime(finding: Finding) -> dict[str, Any]:
    runtime = finding.metadata.get("runtime")
    return dict(runtime) if isinstance(runtime, Mapping) else {}


def finding_type(finding: Finding) -> str:
    """Classify a finding as SAST, SCA, DAST, IaC, secret, or runtime."""
    if finding.source in _DAST_SOURCES:
        return "dast"
    if finding.source in _SCA_SOURCES or finding.category in {"dependency", "supply-chain", "supply_chain"}:
        return "sca"
    if finding.category == "secret":
        return "secret"
    if finding.category in _IAC_CATEGORIES:
        return "iac"
    if finding.category == "runtime" or finding.metadata.get("runtime_confirmed"):
        return "runtime"
    return "sast"


def _endpoint(finding: Finding, graph: Graph | None) -> str:
    for key in ("endpoint", "matched_route", "route"):
        value = _text(finding.metadata.get(key))
        if value:
            return value
    runtime = _runtime(finding)
    if runtime:
        method = _text(runtime.get("method"), 16).upper()
        path = _normalize_path(runtime.get("path"))
        if method or path:
            return f"{method} {path}".strip()
    if graph is not None and finding.node_id:
        node = graph.nodes.get(finding.node_id)
        if node is not None:
            routes = node.attrs.get("routes")
            if isinstance(routes, list):
                for route in routes:
                    if isinstance(route, Mapping):
                        method = _text(route.get("method"), 16).upper()
                        path = _normalize_path(route.get("path"))
                        if method or path:
                            return f"{method} {path}".strip()
            if node.kind == "endpoint":
                return _text(node.qualname)
    return ""


def _component(finding: Finding, graph: Graph | None) -> dict[str, str] | None:
    name = _text(finding.metadata.get("package"), 200)
    version = _text(finding.metadata.get("version"), 80)
    ecosystem = _text(finding.metadata.get("ecosystem"), 80)
    purl = ""
    if graph is not None and finding.node_id:
        node = graph.nodes.get(finding.node_id)
        if node is not None and node.kind == "dependency":
            name = name or _text(node.name, 200)
            version = version or _text(node.attrs.get("version"), 80)
            ecosystem = ecosystem or _text(node.attrs.get("ecosystem"), 80)
            purl = _text(node.attrs.get("purl"), 500)
    if not name:
        return None
    component = {"name": name, "version": version}
    if ecosystem:
        component["ecosystem"] = ecosystem
    if purl:
        component["purl"] = purl
    return component


def _vulnerability_id(finding: Finding) -> str:
    candidates = [finding.external_id, *_list_text(finding.metadata.get("cves"))]
    for candidate in candidates:
        value = _text(candidate, 200)
        if value and _CVE_RE.match(value):
            return value.upper() if value.upper().startswith("CVE-") else "GHSA-" + value[5:].lower()
    return ""


def _list_text(value: Any) -> list[str]:
    if isinstance(value, list):
        return [_text(item, 200) for item in value if _text(item, 200)]
    return []


def _sink(finding: Finding) -> dict[str, Any] | None:
    raw = finding.metadata.get("sink")
    if isinstance(raw, Mapping):
        path = _normalize_path(raw.get("path"))
        if path:
            return {"path": path, "line": int(raw.get("line") or 0)}
    if isinstance(raw, str) and raw:
        return {"path": _normalize_path(raw.split(":", 1)[0]), "line": 0}
    trace = finding.trace[-1] if finding.trace else (finding.evidence[-1] if finding.evidence else None)
    return _loc_dict(trace) if trace is not None else None


def _loc_dict(loc: Loc) -> dict[str, Any]:
    return {
        "path": _normalize_path(loc.path),
        "line": max(0, int(loc.line)),
        "col": max(0, int(loc.col)),
    }


def _environment(finding: Finding, default: str) -> str:
    return _text(finding.metadata.get("environment"), 80) or _text(default, 80)


def _evidence_state(finding: Finding) -> str:
    status = _text(finding.metadata.get("lifecycle_status"), 40).lower()
    if finding.baseline or finding.enforcement == "suppressed" or status == "accepted":
        return "accepted"
    if finding.metadata.get("fixed_in_inventory") or status == "fixed":
        return "fixed"
    if status == "retest_required" or (
        finding.metadata.get("fix_commit") and not finding.metadata.get("verification_result")
    ):
        return "retest_required"
    if finding.source in _DAST_SOURCES or finding.metadata.get("runtime_confirmed") or _runtime(finding):
        return "runtime_observed"
    validation = finding.metadata.get("validation")
    if isinstance(validation, Mapping) and (
        validation.get("sources") or validation.get("known_exploited")
    ):
        return "advisory_corroborated"
    if finding.trace or len(finding.evidence) >= 2:
        return "static_corroborated"
    return "unverified"


def _risk(finding: Finding) -> dict[str, Any]:
    assessment = finding.assessment if isinstance(finding.assessment, Mapping) else {}
    risk = finding.metadata.get("risk")
    risk = risk if isinstance(risk, Mapping) else {}
    exploit = finding.metadata.get("exploitability")
    exploit = exploit if isinstance(exploit, Mapping) else {}
    priority = _text(assessment.get("priority") or risk.get("priority"), 8) or "P3"
    score = float(assessment.get("score") or risk.get("score") or 0.0)
    return {
        "priority": priority,
        "score": round(score, 2),
        "severity": finding.severity,
        "reachability": _text(assessment.get("reachability") or finding.reachability, 80),
        "exposure": _text(assessment.get("exposure") or finding.exposure, 80),
        "exploitability": _text(
            finding.exploitability or assessment.get("level") or exploit.get("level"), 40
        ),
        "confidence": round(float(finding.confidence_score or finding.confidence), 4),
        "decision": _text(
            assessment.get("recommended_action") or exploit.get("recommended_action"), 80
        )
        or "investigate",
        "blocking": bool(assessment.get("blocking") or finding.enforcement == "block"),
    }


def _dedupe_parts(finding: Finding, environment: str) -> tuple[str, ...]:
    component = _component(finding, None) or {}
    sink = _sink(finding) or {}
    primary = finding.evidence[0] if finding.evidence else None
    kind = finding_type(finding)
    raw_sink = finding.metadata.get("sink")
    sink_column = raw_sink.get("col") if isinstance(raw_sink, Mapping) else None
    column = sink_column or (primary.col if primary is not None else 0)
    occurrence = (
        (
            str(sink.get("line") or (primary.line if primary else 0)),
            str(max(0, int(column or 0))),
            finding.category,
        )
        if kind in {"sast", "iac", "secret"}
        else ()
    )
    return (
        kind,
        _vulnerability_id(finding),
        _text(finding.cwe, 40),
        _text(component.get("name"), 200),
        _text(component.get("version"), 80),
        _endpoint(finding, None),
        _normalize_path(primary.path) if primary is not None else "",
        _text(sink.get("path"), 500),
        _environment(finding, environment),
        *occurrence,
    )


def dedupe_key(finding: Finding, environment: str = "") -> str:
    """Deterministic exact-dedup key including the source and source rule id."""
    return stable_id(
        "finding",
        *_dedupe_parts(finding, environment),
        _text(finding.source, 80),
        _text(finding.external_id, 200),
    )


def correlation_key(finding: Finding, environment: str = "") -> str:
    """Deterministic cross-source key used to merge corroborating evidence."""
    return stable_id("finding-correlation", *_dedupe_parts(finding, environment))


def canonical_finding(
    finding: Finding, *, graph: Graph | None = None, environment: str = ""
) -> dict[str, Any]:
    """Normalize one finding into the canonical evidence schema."""
    env = _environment(finding, environment)
    primary = finding.evidence[0] if finding.evidence else None
    return {
        "model": CANONICAL_MODEL,
        "finding_id": finding.id,
        "dedupe_key": dedupe_key(finding, env),
        "correlation_key": correlation_key(finding, env),
        "type": finding_type(finding),
        "source": finding.source,
        "external_id": _text(finding.external_id, 200),
        "title": finding.title,
        "message": finding.message,
        "severity": finding.severity,
        "cwe": _text(finding.cwe, 40),
        "vulnerability_id": _vulnerability_id(finding),
        "component": _component(finding, graph),
        "endpoint": _endpoint(finding, graph) or None,
        "location": _loc_dict(primary) if primary is not None else None,
        "sink": _sink(finding),
        "environment": env,
        "evidence_state": _evidence_state(finding),
        "evidence": [_loc_dict(loc) for loc in finding.evidence],
        "trace": [_loc_dict(loc) for loc in finding.trace],
        "sources": [finding.source],
        "risk": _risk(finding),
        "remediation": dict(finding.remediation) if finding.remediation else {
            "summary": finding.recommendation,
            "actions": list(finding.required_actions),
            "commands": [],
        },
        "provenance": dict(finding.provenance) if finding.provenance else {},
        "metadata": _selected_metadata(finding),
    }


def _priority_rank(priority: str) -> int:
    return {"P0": 0, "P1": 1, "P2": 2, "P3": 3}.get(priority, 4)


def _merge_locations(findings: Sequence[Finding]) -> list[dict[str, Any]]:
    seen: set[tuple[str, int, int]] = set()
    merged: list[dict[str, Any]] = []
    for finding in findings:
        for loc in finding.evidence:
            item = _loc_dict(loc)
            key = (item["path"], item["line"], item["col"])
            if key in seen:
                continue
            seen.add(key)
            merged.append(item)
    return sorted(merged, key=lambda item: (item["path"], item["line"], item["col"]))[:200]


def _first_value(findings: Sequence[Finding], key: str) -> Any:
    for finding in findings:
        value = finding.metadata.get(key)
        if value not in (None, "", []):
            return value
    return None


def _override_for(
    findings: Sequence[Finding], correlation: str, environment: str, lifecycle: Mapping[str, Any] | None
) -> dict[str, Any]:
    if not lifecycle:
        return {}
    candidates = [correlation]
    for finding in findings:
        candidates.append(dedupe_key(finding, environment))
        candidates.append(finding.id)
        if finding.external_id:
            candidates.append(_text(finding.external_id, 200))
        vulnerability = _vulnerability_id(finding)
        if vulnerability:
            candidates.append(vulnerability)
    merged: dict[str, Any] = {}
    for candidate in candidates:
        value = lifecycle.get(candidate)
        if isinstance(value, Mapping):
            for key, item in value.items():
                merged.setdefault(str(key), item)
    return merged


def _normalize_ticket(value: Any) -> dict[str, str] | None:
    if isinstance(value, Mapping):
        identifier = _text(value.get("id") or value.get("key") or value.get("number"), 120)
        url = _text(value.get("url"), 500)
        provider = _text(value.get("provider"), 40)
        if not (identifier or url):
            return None
        ticket = {"id": identifier, "url": url}
        if provider:
            ticket["provider"] = provider
        return ticket
    text = _text(value, 500)
    if not text:
        return None
    return {"id": text, "url": ""}


def _iso_date(value: Any) -> str:
    text = _text(value, 40)
    if not text:
        return ""
    try:
        return date.fromisoformat(text).isoformat()
    except ValueError:
        return ""


def _evidence_links(
    evidence: Sequence[Mapping[str, Any]],
    reports: Mapping[str, str],
    runtime_url: str,
    link_base: str | None,
) -> list[str]:
    links: set[str] = set()
    base = (link_base or "").rstrip("/")
    for loc in evidence:
        path = _text(loc.get("path"), 500)
        line = int(loc.get("line") or 0)
        if not path:
            continue
        if base:
            links.add(f"{base}/{path}#L{line}" if line else f"{base}/{path}")
        else:
            links.add(f"{path}:{line}" if line else path)
    for source, filename in sorted(reports.items()):
        if filename:
            links.add(f"report:{source}:{filename}")
    if runtime_url:
        links.add(runtime_url)
    return sorted(links)


def _lifecycle(
    state: str,
    risk: Mapping[str, Any],
    finding_ids: Sequence[str],
    sources: Sequence[str],
    owner: str,
    ticket: Mapping[str, str] | None,
    fix: Mapping[str, str] | None,
    verification: Mapping[str, str] | None,
    override: Mapping[str, Any],
) -> dict[str, Any]:
    achieved: set[str] = {"discovered"}
    if len(finding_ids) > 1 or len(sources) > 1:
        achieved.add("correlated")
    if state in _VERIFIED_STATES:
        achieved.add("verified")
    if risk.get("priority"):
        achieved.add("risk_ranked")
    if (owner and owner != "unassigned") or ticket:
        achieved.add("assigned")
    if state in {"fixed", "retest_required"} or fix:
        achieved.add("remediated")
    result = _text((verification or {}).get("result"), 40).lower()
    retested_at = _text((verification or {}).get("retested_at"), 40)
    if result or retested_at:
        achieved.add("retested")
    close_reason = ""
    if state == "accepted":
        achieved.add("closed")
        close_reason = "accepted_risk"
    if result in _CLOSED_RESULTS:
        achieved.add("closed")
        close_reason = "verification_passed"
    explicit = _text(override.get("status"), 40).lower()
    if explicit in LIFECYCLE_STAGES:
        achieved.update(LIFECYCLE_STAGES[: LIFECYCLE_STAGES.index(explicit) + 1])
        if explicit == "closed":
            close_reason = close_reason or "closed"
    current = max(achieved, key=LIFECYCLE_STAGES.index)
    return {
        "model": LIFECYCLE_MODEL,
        "current": current,
        "stages": {stage: stage in achieved for stage in LIFECYCLE_STAGES},
        "close_reason": close_reason,
        "verification_result": result,
        "retested_at": retested_at,
    }


def _merge_group(
    correlation: str,
    findings: Sequence[Finding],
    graph: Graph,
    *,
    environment: str,
    lifecycle: Mapping[str, Any] | None,
    owner: str,
    as_of: date | None,
    link_base: str | None,
    reproduce: str | None,
) -> dict[str, Any]:
    records = [canonical_finding(finding, graph=graph, environment=environment) for finding in findings]
    representative = max(
        records,
        key=lambda item: (
            SEVERITY_RANK.get(str(item["severity"]), 0),
            float((item["risk"] or {}).get("score", 0.0)),
            str(item["source"]),
            str(item["finding_id"]),
        ),
    )
    strongest = max(records, key=lambda item: _EVIDENCE_RANK.get(str(item["evidence_state"]), 0))
    best_risk = max(
        records,
        key=lambda item: (
            float((item["risk"] or {}).get("score", 0.0)),
            SEVERITY_RANK.get(str(item["severity"]), 0),
            str(item["source"]),
        ),
    )
    state = str(strongest["evidence_state"])
    sources = sorted({str(item["source"]) for item in records})
    finding_ids = sorted({str(item["finding_id"]) for item in records})
    dedupe_keys = sorted({str(item["dedupe_key"]) for item in records})
    override = _override_for(findings, correlation, environment, lifecycle)
    env = _text(representative["environment"]) or _text(environment, 80)
    resolved_owner = _text(override.get("owner"), 120) or _text(
        _first_value(findings, "owner"), 120
    ) or owner
    ticket = _normalize_ticket(override.get("ticket") or _first_value(findings, "ticket"))
    fix_commit = _text(
        override.get("fix_commit") or _first_value(findings, "fix_commit"), 120
    )
    fix_reference = _text(
        override.get("fix_reference") or _first_value(findings, "fix_reference"), 300
    )
    verification_command = _text(
        override.get("verification_command")
        or _first_value(findings, "verification_command")
        or reproduce,
        1000,
    )
    verification_result = _text(
        override.get("verification_result") or _first_value(findings, "verification_result"), 40
    )
    retested_at = _iso_date(
        override.get("retested_at") or _first_value(findings, "retested_at")
    )
    due_date = _iso_date(override.get("due_date"))
    if not due_date and as_of is not None:
        days = {"P0": 3, "P1": 7, "P2": 30, "P3": 90}.get(str(best_risk["risk"]["priority"]), 90)
        due_date = (as_of + timedelta(days=days)).isoformat()
    acceptance_reason = _text(
        override.get("acceptance_reason") or _first_value(findings, "acceptance_reason"), 500
    )
    acceptance_expires = _iso_date(
        override.get("acceptance_expires") or _first_value(findings, "acceptance_expires")
    )
    if state == "accepted" and not acceptance_reason:
        acceptance_reason = next(
            (_text(finding.policy_reason, 500) for finding in findings if finding.policy_reason),
            "",
        )
        acceptance_reason = acceptance_reason or "Accepted in the security baseline."
    fix = {"commit": fix_commit, "reference": fix_reference} if (fix_commit or fix_reference) else None
    verification = {
        "command": verification_command,
        "result": verification_result,
        "retested_at": retested_at,
    } if (verification_command or verification_result or retested_at) else None
    acceptance = {
        "reason": acceptance_reason,
        "expires_at": acceptance_expires,
    } if (acceptance_reason or acceptance_expires) else None
    reports: dict[str, str] = {}
    for finding in findings:
        source = finding.source
        filename = _text(finding.metadata.get("report"), 300)
        if source and filename and source not in reports:
            reports[source] = filename
    evidence = _merge_locations(findings)
    runtime_url = next(
        (_text(_runtime(finding).get("url"), 500) for finding in findings if _runtime(finding).get("url")),
        "",
    )
    item = {
        "model": CANONICAL_MODEL,
        "id": correlation,
        "title": representative["title"],
        "message": representative["message"],
        "type": representative["type"],
        "severity": max(
            (str(record["severity"]) for record in records),
            key=lambda severity: SEVERITY_RANK.get(severity, 0),
        ),
        "evidence_state": state,
        "vulnerability": {
            "id": next((str(r["vulnerability_id"]) for r in records if r["vulnerability_id"]), ""),
            "cwe": next((str(r["cwe"]) for r in records if r["cwe"]), ""),
        },
        "component": next((r["component"] for r in records if r["component"]), None),
        "location": next((r["location"] for r in records if r["location"]), None),
        "endpoint": next((r["endpoint"] for r in records if r["endpoint"]), None),
        "sink": next((r["sink"] for r in records if r["sink"]), None),
        "environment": env,
        "sources": sources,
        "finding_ids": finding_ids,
        "dedupe_keys": dedupe_keys,
        "evidence": evidence,
        "trace": representative["trace"],
        "evidence_links": _evidence_links(evidence, reports, runtime_url, link_base),
        "risk": best_risk["risk"],
        "owner": resolved_owner,
        "due_date": due_date,
        "ticket": ticket,
        "fix": fix,
        "verification": verification,
        "acceptance": acceptance,
        "remediation": representative["remediation"],
        "provenance": representative["provenance"],
        "metadata": representative["metadata"],
    }
    item["lifecycle"] = _lifecycle(
        state, item["risk"], finding_ids, sources, resolved_owner, ticket, fix, verification, override
    )
    return item


def group_findings(
    graph: Graph,
    *,
    environment: str = "",
    lifecycle: Mapping[str, Any] | None = None,
    owner: str = "unassigned",
    as_of: date | None = None,
    link_base: str | None = None,
    reproduce: str | None = None,
) -> list[dict[str, Any]]:
    """Return canonical, correlated evidence records sorted by risk priority."""
    groups: dict[str, list[Finding]] = {}
    for finding in graph.findings:
        key = correlation_key(finding, environment)
        groups.setdefault(key, []).append(finding)
    records: list[dict[str, Any]] = []
    for correlation in sorted(groups):
        unique = {finding.id: finding for finding in groups[correlation]}
        findings = [unique[finding_id] for finding_id in sorted(unique)]
        records.append(
            _merge_group(
                correlation,
                findings,
                graph,
                environment=environment,
                lifecycle=lifecycle,
                owner=owner,
                as_of=as_of,
                link_base=link_base,
                reproduce=reproduce,
            )
        )
    return sorted(
        records,
        key=lambda item: (
            _priority_rank(str((item["risk"] or {}).get("priority") or "P3")),
            -float((item["risk"] or {}).get("score", 0.0)),
            str(item.get("due_date") or ""),
            str(item["title"]),
            str(item["id"]),
        ),
    )


def load_lifecycle(path: str | Path) -> dict[str, dict[str, Any]]:
    """Load a lifecycle override file keyed by finding id, dedupe key, or CVE."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidenceSnapshotError(f"could not read lifecycle file {path}: {exc}") from exc
    if not isinstance(data, Mapping):
        raise EvidenceSnapshotError("lifecycle file must contain a JSON object")
    entries = data.get("findings", data)
    if not isinstance(entries, Mapping):
        raise EvidenceSnapshotError("lifecycle findings must be a JSON object")
    result: dict[str, dict[str, Any]] = {}
    for key, value in entries.items():
        if isinstance(value, Mapping):
            result[str(key)] = {str(item_key): item for item_key, item in value.items()}
    return result


def _sha256_json(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _report_descriptors(
    report_files: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    if not report_files:
        return []
    descriptors: list[dict[str, Any]] = []
    for source in sorted(report_files):
        value = report_files[source]
        entries = value if isinstance(value, (list, tuple)) else [value]
        for entry in entries:
            if isinstance(entry, Mapping) and entry.get("sha256"):
                descriptors.append(
                    {
                        "source": _text(source, 80),
                        "file": _text(entry.get("file"), 300),
                        "sha256": _text(entry.get("sha256"), 64),
                        "bytes": int(entry.get("bytes") or 0),
                    }
                )
                continue
            path = Path(entry)
            try:
                content = path.read_bytes()
            except OSError:
                continue
            descriptors.append(
                {
                    "source": _text(source, 80),
                    "file": path.name,
                    "sha256": hashlib.sha256(content).hexdigest(),
                    "bytes": len(content),
                }
            )
    return sorted(
        descriptors, key=lambda item: (item["source"], item["file"], item["sha256"])
    )


def build_evidence_snapshot(
    graph: Graph,
    *,
    report_files: Mapping[str, Any] | None = None,
    environment: str = "",
    lifecycle: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a deterministic, content-addressed evidence snapshot."""
    records = group_findings(graph, environment=environment, lifecycle=lifecycle)
    reports = _report_descriptors(report_files)
    canonical_sha = _sha256_json(records)
    meta = graph.meta
    snapshot = {
        "kind": "secdiagram-evidence-snapshot",
        "schema_version": SCHEMA_VERSION,
        "model": SNAPSHOT_MODEL,
        "repository": {
            "name": _text(meta.get("name"), 200),
            "commit": _text(meta.get("commit"), 80),
            "branch": _text(meta.get("branch"), 120),
            "dirty": bool(meta.get("dirty")),
            "config_hash": _text(meta.get("config_hash"), 80),
        },
        "environment": _text(environment, 80),
        "reports": reports,
        "canonical_sha256": canonical_sha,
        "finding_count": len(records),
        "findings": records,
        "meta": {
            "tool": "secdiagram",
            "tool_version": __version__,
            "schema_features": ["evidence.snapshot/v2", "finding.lifecycle/v1"],
        },
    }
    snapshot["snapshot_id"] = _snapshot_id(snapshot)
    return snapshot


def _snapshot_id(snapshot: Mapping[str, Any]) -> str:
    payload = {key: value for key, value in snapshot.items() if key != "snapshot_id"}
    return stable_id("evidence-snapshot/v2", _sha256_json(payload))


def render_evidence_snapshot(snapshot: Mapping[str, Any]) -> str:
    return json.dumps(snapshot, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def write_evidence_snapshot(snapshot: Mapping[str, Any], directory: str | Path) -> Path:
    """Write a snapshot once under its content-addressed name; never overwrite."""
    target_dir = Path(directory)
    snapshot_id = snapshot.get("snapshot_id")
    if not isinstance(snapshot_id, str) or not re.fullmatch(r"[0-9a-f]{12}", snapshot_id):
        raise EvidenceSnapshotError("invalid snapshot_id")
    errors = verify_evidence_snapshot(snapshot)
    if errors:
        raise EvidenceSnapshotError("; ".join(errors))
    text = render_evidence_snapshot(snapshot)
    target = target_dir / f"{snapshot_id}.json"
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        target = ensure_safe_output(target, target_dir)
        with tempfile.TemporaryDirectory(prefix=".snapshot-", dir=target_dir) as temporary:
            staged = Path(temporary) / target.name
            staged.write_bytes(text.encode("utf-8"))
            try:
                if os.name == "nt":
                    # Windows rename fails if the destination already exists.
                    staged.rename(target)
                else:
                    target.hardlink_to(staged)
            except FileExistsError:
                ensure_safe_output(target, target_dir)
                if target.read_bytes() != text.encode("utf-8"):
                    raise EvidenceSnapshotError(
                        f"refusing to overwrite immutable snapshot {target.name}"
                    ) from None
    except (OSError, UnsafePathError) as exc:
        raise EvidenceSnapshotError(f"could not write snapshot {target}: {exc}") from exc
    return target


def verify_evidence_snapshot(snapshot: Mapping[str, Any]) -> list[str]:
    """Return deterministic integrity errors (empty when the snapshot is valid)."""
    errors: list[str] = []
    if snapshot.get("kind") != "secdiagram-evidence-snapshot":
        errors.append("unexpected snapshot kind")
    if snapshot.get("schema_version") != SCHEMA_VERSION:
        errors.append("unsupported snapshot schema_version")
    findings = snapshot.get("findings")
    if not isinstance(findings, list):
        errors.append("snapshot findings must be a list")
        findings = []
    expected_sha = _sha256_json(findings)
    if snapshot.get("canonical_sha256") != expected_sha:
        errors.append("canonical_sha256 does not match the snapshot findings")
    model = snapshot.get("model")
    if model == SNAPSHOT_MODEL:
        if snapshot.get("snapshot_id") != _snapshot_id(snapshot):
            errors.append("snapshot_id does not match the canonical snapshot content")
        return sorted(errors)
    if model != _LEGACY_SNAPSHOT_MODEL:
        errors.append("unsupported snapshot model")
        return sorted(errors)
    repository = snapshot.get("repository")
    repository = repository if isinstance(repository, Mapping) else {}
    reports = snapshot.get("reports")
    reports = reports if isinstance(reports, list) else []
    expected_id = stable_id(
        "evidence-snapshot",
        _text(repository.get("name"), 200),
        _text(repository.get("commit"), 80),
        _text(repository.get("config_hash"), 80),
        _text(snapshot.get("environment"), 80),
        expected_sha,
        *(
            f"{_text(item.get('source'), 80)}:{_text(item.get('file'), 300)}:{_text(item.get('sha256'), 64)}"
            for item in reports
            if isinstance(item, Mapping)
        ),
    )
    if snapshot.get("snapshot_id") != expected_id:
        errors.append("snapshot_id does not match the canonical snapshot content")
    return sorted(errors)


def load_evidence_snapshot(path: str | Path) -> dict[str, Any]:
    """Load and verify a snapshot before reusing its evidence."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidenceSnapshotError(f"could not read snapshot {path}: {exc}") from exc
    if not isinstance(data, Mapping):
        raise EvidenceSnapshotError("snapshot must contain a JSON object")
    errors = verify_evidence_snapshot(data)
    if errors:
        raise EvidenceSnapshotError("; ".join(errors))
    return dict(data)


__all__ = [
    "CANONICAL_MODEL",
    "EVIDENCE_STATES",
    "FINDING_TYPES",
    "LIFECYCLE_MODEL",
    "LIFECYCLE_STAGES",
    "SNAPSHOT_MODEL",
    "EvidenceSnapshotError",
    "build_evidence_snapshot",
    "canonical_finding",
    "correlation_key",
    "dedupe_key",
    "finding_type",
    "group_findings",
    "load_evidence_snapshot",
    "load_lifecycle",
    "render_evidence_snapshot",
    "verify_evidence_snapshot",
    "write_evidence_snapshot",
]
