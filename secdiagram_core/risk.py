"""Risk-ranked findings: exposure x impact x evidence x exploit intelligence.

Severity alone answers "how bad is this class of bug"; it does not answer
"what should we fix first". Following risk-based prioritization practice
(CVSS environmental/threat metrics, SSVC "exposure" decisions, CISA KEV), every
finding gets a 0-10 score:

    score = impact x exposure x evidence x confidence x exploit_intel

* **impact** - what an attacker gains from this class of weakness (RCE >
  data breach > account takeover > misconfiguration), CVSS-style 0-10.
* **exposure** - the entry point the tainted data comes from: anonymous
  internet-facing endpoint (1.0), endpoint whose auth could not be determined
  (0.9, assume reachable), authenticated endpoint (0.65 - insiders and any
  signed-up user still reach it), local CLI / scheduled job (0.45), no entry
  point (0.4).
* **evidence** - a proven source-to-sink flow (1.0), a credential committed to
  source (0.95), an unsafe configuration (0.9, impact scaled by the rule's
  severity), a partial flow (0.7), a dynamically built query/command without
  proven input (0.5).
* **confidence** - the rule's own precision.
* **exploit_intel** - x1.2 when a matched advisory is in CISA KEV.

Scores map to priorities: **P0** >= 8.0 (fix now), **P1** >= 6.0, **P2** >= 4.0,
**P3** otherwise. Everything is deterministic and recorded in
``finding.metadata["risk"]`` with the factors that produced it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .application_context import annotate_application_context
from .assessment import canonical_exposure, canonical_reachability, is_public_client_identifier
from .credentials import credential_evidence
from .exploitability import assess_graph
from .model import Finding, Graph, Node
from .taint_flows import TaintFlow, build_taint_flows

IMPACT: dict[str, float] = {
    "command": 10.0,
    "code": 10.0,
    "deserialization": 9.5,
    "file-inclusion": 9.5,
    "sql": 9.0,
    "jwt": 8.5,
    "auth": 8.5,
    "ssrf": 8.0,
    "secret": 8.0,
    "nosql": 8.0,
    "path": 7.5,
    "xxe": 7.5,
    "prototype-pollution": 7.0,
    "cors": 6.5,
    "xss": 6.0,
    "tls": 6.0,
    "cloud": 6.0,
    "ci": 6.0,
    "supply-chain": 6.0,
    "supply_chain": 6.0,
    "dependency": 6.0,
    "csrf": 5.5,
    "randomness": 5.0,
    "container": 5.0,
    "redirect": 4.5,
    "crypto": 4.5,
    "cookie": 4.0,
    "misconfig": 4.0,
}
SEVERITY_IMPACT = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0, "info": 1.0}
EXPOSURE = {
    "public": 1.0,
    "privileged": 0.65,
    "sensitive_data": 0.9,
    "internal_high_impact": 0.5,
    "isolated": 0.4,
    "unknown": 0.9,
    # Legacy aliases retained for callers that still pass the older taxonomy.
    "authenticated": 0.65,
    "local": 0.45,
    "internal": 0.4,
}
CONFIG_CATEGORIES = frozenset(
    {"jwt", "cors", "csrf", "cookie", "xxe", "randomness", "misconfig", "tls", "crypto", "container", "cloud",
     "ci", "supply-chain", "supply_chain", "secret", "auth"}
)
INJECTION_CATEGORIES = frozenset({"sql", "nosql", "command", "code", "deserialization", "file-inclusion"})
PRIORITY_BANDS = ((8.0, "P0"), (6.0, "P1"), (4.0, "P2"))
# Configuration/pattern findings carry their rule's severity (e.g. JWT signature
# check off = high, lifetime check off = medium); scale impact accordingly.
SEVERITY_SCALE = {"critical": 1.0, "high": 1.0, "medium": 0.8, "low": 0.6, "info": 0.4}


@dataclass(frozen=True, slots=True)
class RiskScore:
    score: float
    priority: str
    impact: float
    exposure: str
    reachability: str
    evidence: str
    entry: str | None
    known_exploited: bool
    factors: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "priority": self.priority,
            "impact": self.impact,
            "exposure": self.exposure,
            "reachability": self.reachability,
            "evidence": self.evidence,
            "entry": self.entry,
            "known_exploited": self.known_exploited,
            "factors": self.factors,
        }


def endpoint_exposure(node: Node | None) -> str:
    """Exposure class of an entry node: public | authenticated | unknown | local | internal."""
    if node is None:
        return "internal"
    tags = {str(tag).lower() for tag in node.attrs.get("tags", [])}
    if node.kind in {"task", "cli"}:
        return "local"
    is_endpoint = node.kind == "endpoint" or "endpoint" in tags or "route" in tags
    if not is_endpoint:
        return "internal"
    auth = node.attrs.get("auth")
    if auth == "anonymous":
        return "public"
    if auth in (True, "required") or "auth" in tags or "auth_dependency" in tags:
        return "authenticated"
    return "unknown"


def _priority(score: float) -> str:
    for floor, label in PRIORITY_BANDS:
        if score >= floor:
            return label
    return "P3"


def _known_exploited(finding: Finding) -> bool:
    return bool((finding.metadata.get("validation") or {}).get("known_exploited"))


def score_finding(graph: Graph, finding: Finding, flow: TaintFlow | None) -> RiskScore:
    impact = IMPACT.get(finding.category, SEVERITY_IMPACT.get(finding.severity, 5.0))
    entry: str | None = None
    exposure = canonical_exposure(graph, finding, flow)
    reachability = canonical_reachability(graph, finding, flow)
    if finding.source in {"trivy", "cyclonedx"}:
        evidence, evidence_factor = {
            "reachable": ("package-call-path", 0.85),
            "potentially_reachable": ("package-import", 0.55),
        }.get(finding.reachability, ("inventory-only", 0.25))
        impact = SEVERITY_IMPACT.get(finding.severity, 5.0)
        if finding.metadata.get("fixed_in_inventory"):
            evidence, evidence_factor = "resolved-fix", 0.0
    elif flow is not None and flow.has_source_and_sink:
        entry = flow.hops[0].node_id
        evidence = "proven-flow"
        evidence_factor = 1.0
    elif is_public_client_identifier(finding):
        exposure = "unknown"
        evidence, evidence_factor = "public-client-identifier", 0.2
        impact *= SEVERITY_SCALE.get(finding.severity, 0.8)
    elif finding.metadata.get("runtime_confirmed") and exposure not in {"isolated", "unknown"}:
        # A DAST scanner reached this endpoint at runtime, so risk ranking
        # must not treat an unknown exposure as merely theoretical.
        evidence, evidence_factor = "runtime-observed", 1.0
    elif finding.category == "secret":
        evidence, evidence_factor = (
            ("credential-in-source", 0.95) if credential_evidence(finding)["tier"] == "fix_first"
            else ("credential-like-assignment", 0.40)
        )
        impact *= SEVERITY_SCALE.get(finding.severity, 0.8)
    elif finding.category in CONFIG_CATEGORIES:
        # Application-wide configuration: reachable wherever the app is.
        if exposure not in {"public", "privileged", "sensitive_data"}:
            exposure = "unknown"
        evidence, evidence_factor = "unsafe-configuration", 0.9
        impact *= SEVERITY_SCALE.get(finding.severity, 0.8)
    elif finding.metadata.get("tainted") or finding.trace or flow is not None:
        evidence, evidence_factor = "partial-flow", 0.7
    elif finding.category in INJECTION_CATEGORIES:
        evidence, evidence_factor = "dynamic-construction", 0.5
    else:
        evidence, evidence_factor = "pattern", 0.7
        impact *= SEVERITY_SCALE.get(finding.severity, 0.8)
    known_exploited = _known_exploited(finding)
    confidence = 0.7 + 0.3 * max(0.0, min(1.0, float(finding.confidence)))
    exposure_factor = EXPOSURE.get(exposure, 0.9)
    advisory_factor = 1.2 if known_exploited else 1.0
    floor = 8.0 if known_exploited and finding.source not in {"trivy", "cyclonedx"} else 0.0
    raw = impact * exposure_factor * evidence_factor * confidence * advisory_factor
    score = round(min(10.0, raw), 1)
    score = max(score, floor)
    return RiskScore(
        score=score,
        priority=_priority(score),
        impact=round(impact, 2),
        exposure=exposure,
        reachability=reachability,
        evidence=evidence,
        entry=entry,
        known_exploited=known_exploited,
        factors={
            "exposure": exposure_factor, "evidence": evidence_factor,
            "confidence": round(confidence, 4), "exploit_intel": advisory_factor, "floor": floor,
        },
    )


def score_findings(graph: Graph, flows: list[TaintFlow] | None = None) -> list[tuple[Finding, RiskScore]]:
    """Attach ``metadata["risk"]`` to every finding; return them ranked (highest first)."""
    flows = build_taint_flows(graph, deduplicate=False) if flows is None else flows
    annotate_application_context(graph, flows)
    flow_by_finding = {flow.finding.id: flow for flow in flows}
    ranked: list[tuple[Finding, RiskScore]] = []
    for finding in graph.sorted_findings():
        if credential := credential_evidence(finding):
            finding.metadata["credential_triage"] = credential
            if credential["tier"] == "needs_review" and finding.source == "secdiagram" and finding.severity == "high":
                finding.severity = "medium"
        risk = score_finding(graph, finding, flow_by_finding.get(finding.id))
        finding.metadata["risk"] = risk.to_dict()
        ranked.append((finding, risk))
    ranked.sort(key=lambda item: risk_sort_key(item[0]))
    active = [risk for finding, risk in ranked if not finding.baseline]
    graph.meta["risk"] = {
        "model": "impact x exposure x evidence x confidence x exploit_intel (0-10)",
        "by_priority": {label: sum(1 for r in active if r.priority == label) for label in ("P0", "P1", "P2", "P3")},
        "by_exposure": {
            label: sum(1 for r in active if r.exposure == label)
            for label in ("public", "privileged", "sensitive_data", "internal_high_impact", "isolated", "unknown")
        },
        "top": [finding.id for finding, _ in ranked if not finding.baseline][:10],
    }
    assess_graph(graph, flows)
    return ranked


def risk_sort_key(finding: Finding) -> tuple[Any, ...]:
    """Highest risk first; ties broken deterministically by location."""
    risk = finding.metadata.get("risk") or {}
    location = finding.evidence[0] if finding.evidence else None
    return (
        -float(risk.get("score", 0.0)),
        location.path if location else "",
        location.line if location else 0,
        finding.category,
        finding.id,
    )
