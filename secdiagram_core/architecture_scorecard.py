"""Architecture-level security scorecard.

The scorecard answers a different question from the finding list: is the
analysed architecture defensible as a whole, and how much confidence does the
evidence support? It keeps raw observations separate from interpreted
judgments and never treats a missing finding as proof that a control exists.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .assessment import is_public_client_identifier
from .model import Graph, Loc, Node, stable_id
from .risk import endpoint_exposure

VERDICT_LEVELS = ("pass", "conditional_pass", "fail", "insufficient_evidence")
COVERAGE_LEVELS = ("high", "moderate", "low", "insufficient")
CONTROL_STATUSES = ("evidenced_gap", "review_signal", "no_matching_finding", "not_assessed")
RISK_LEVELS = ("high", "moderate", "low")
PRIORITY_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}

_CONTROL_FAMILIES: tuple[tuple[str, str, frozenset[str]], ...] = (
    ("authentication", "Authentication", frozenset({"auth", "jwt", "cookie", "randomness"})),
    ("authorization", "Authorization", frozenset()),
    ("secrets", "Secrets management", frozenset({"secret"})),
    ("encryption", "Encryption and transport", frozenset({"tls", "crypto"})),
    (
        "input_validation",
        "Input validation",
        frozenset(
            {
                "sql",
                "nosql",
                "command",
                "code",
                "deserialization",
                "file-inclusion",
                "xss",
                "xxe",
                "path",
                "redirect",
                "template",
                "ldap",
                "xpath",
                "prototype-pollution",
            }
        ),
    ),
    ("logging", "Logging and monitoring", frozenset({"log"})),
    (
        "dependencies",
        "Dependency posture",
        frozenset({"dependency", "supply-chain", "supply_chain"}),
    ),
    ("iac", "IaC and runtime controls", frozenset({"container", "cloud", "ci", "iac"})),
)

_ATTACK_EVIDENCE = frozenset({"proven-flow", "runtime-observed"})
_PRIVILEGED_CONTAINER = "privileged container"
_INCOMPLETE_DISCOVERY = ("file limit", "file size limit", "input budget", "unreadable file", "unreadable directory")


@dataclass(slots=True)
class Fact:
    id: str
    metric: str
    statement: str
    source: str
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "metric": self.metric,
            "statement": self.statement,
            "source": self.source,
            "evidence": list(self.evidence),
        }


@dataclass(slots=True)
class Judgment:
    id: str
    kind: str
    statement: str
    confidence: str
    evidence: list[str] = field(default_factory=list)
    basis: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "statement": self.statement,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "basis": list(self.basis),
        }


@dataclass(slots=True)
class ControlPosture:
    id: str
    name: str
    status: str
    statement: str
    finding_count: int
    finding_ids: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "statement": self.statement,
            "finding_count": self.finding_count,
            "finding_ids": list(self.finding_ids),
            "evidence": list(self.evidence),
        }


@dataclass(slots=True)
class CriticalAttackPath:
    id: str
    finding_id: str
    title: str
    category: str
    priority: str
    score: float
    exposure: str
    evidence_quality: str
    entry: str | None
    sink: str | None
    evidence: list[str] = field(default_factory=list)
    statement: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "finding_id": self.finding_id,
            "title": self.title,
            "category": self.category,
            "priority": self.priority,
            "score": self.score,
            "exposure": self.exposure,
            "evidence_quality": self.evidence_quality,
            "entry": self.entry,
            "sink": self.sink,
            "evidence": list(self.evidence),
            "statement": self.statement,
        }


@dataclass(slots=True)
class DesignRisk:
    id: str
    title: str
    level: str
    statement: str
    recommendation: str
    confidence: str
    evidence: list[str] = field(default_factory=list)
    basis: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "level": self.level,
            "statement": self.statement,
            "recommendation": self.recommendation,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "basis": list(self.basis),
        }


@dataclass(slots=True)
class CoverageConfidence:
    level: str
    score: int
    statement: str
    gaps: list[str] = field(default_factory=list)
    unsupported_languages: list[str] = field(default_factory=list)
    skipped_files: int = 0
    parse_errors: list[str] = field(default_factory=list)
    unresolved_references: int = 0
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "score": self.score,
            "statement": self.statement,
            "gaps": list(self.gaps),
            "unsupported_languages": list(self.unsupported_languages),
            "skipped_files": self.skipped_files,
            "parse_errors": list(self.parse_errors),
            "unresolved_references": self.unresolved_references,
            "truncated": self.truncated,
        }


@dataclass(slots=True)
class ScorecardVerdict:
    level: str
    label: str
    statement: str
    rationale: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "label": self.label,
            "statement": self.statement,
            "rationale": list(self.rationale),
        }


@dataclass(slots=True)
class ArchitectureScorecard:
    verdict: ScorecardVerdict
    facts: list[Fact]
    judgments: list[Judgment]
    architecture_posture: dict[str, Any]
    control_posture: list[ControlPosture]
    critical_attack_paths: list[CriticalAttackPath]
    design_risks: list[DesignRisk]
    coverage: CoverageConfidence

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.to_dict(),
            "facts": [item.to_dict() for item in self.facts],
            "judgments": [item.to_dict() for item in self.judgments],
            "architecture_posture": self.architecture_posture,
            "control_posture": [item.to_dict() for item in self.control_posture],
            "critical_attack_paths": [item.to_dict() for item in self.critical_attack_paths],
            "design_risks": [item.to_dict() for item in self.design_risks],
            "coverage": self.coverage.to_dict(),
        }


def _ref(value: Loc | Node | str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, Loc):
        return value.ref
    return value.evidence.ref if value.evidence else None


def _unique_refs(values: Sequence[str | None], limit: int = 8) -> list[str]:
    seen: set[str] = set()
    refs: list[str] = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        refs.append(value)
        if len(refs) >= limit:
            break
    return refs


def _boundary_refs(boundaries: Sequence[Mapping[str, Any]]) -> list[str]:
    refs: list[str | None] = []
    for boundary in boundaries:
        evidence = boundary.get("evidence")
        if isinstance(evidence, list):
            for loc in evidence:
                if isinstance(loc, Mapping):
                    path = str(loc.get("path") or "")
                    line = loc.get("line")
                    refs.append(f"{path}:{line}" if path and line is not None else None)
                elif isinstance(loc, str):
                    refs.append(loc)
    return _unique_refs(refs)


def _meta_mapping(graph: Graph, key: str) -> Mapping[str, Any]:
    value = graph.meta.get(key)
    return value if isinstance(value, Mapping) else {}


def _meta_sequence(graph: Graph, key: str) -> list[Any]:
    value = graph.meta.get(key)
    return list(value) if isinstance(value, list) else []


def _active_findings(graph: Graph) -> list[Any]:
    return [
        finding
        for finding in graph.sorted_findings()
        if not finding.baseline and not is_public_client_identifier(finding)
    ]


def _coverage(mapping: Mapping[str, Any]) -> CoverageConfidence:
    enabled = bool(mapping.get("security_enabled", True))
    unsupported = sorted(str(item) for item in mapping.get("unsupported_security_languages") or [])
    parse_errors = sorted(str(item) for item in mapping.get("parse_errors") or [])
    skipped = int(mapping.get("files_skipped") or 0)
    unresolved = int(mapping.get("unresolved_count") or 0)
    truncated = bool(mapping.get("truncated"))
    dropped = int(mapping.get("dropped_nodes") or 0)
    language_files = (
        int(mapping.get("python_files") or 0)
        + int(mapping.get("java_files") or 0)
        + int(mapping.get("polyglot_files") or 0)
        + int(mapping.get("iac_files") or 0)
    )
    gaps: list[str] = []
    if not enabled:
        gaps.append("Security analysis was disabled for this run.")
        return CoverageConfidence(
            level="insufficient",
            score=0,
            statement="No architecture security verdict can be made when security analysis is disabled.",
            gaps=gaps,
            unsupported_languages=unsupported,
            skipped_files=skipped,
            parse_errors=parse_errors,
            unresolved_references=unresolved,
            truncated=truncated,
        )
    if language_files == 0:
        gaps.append("No supported source, configuration, or infrastructure files were analysed.")
        return CoverageConfidence(
            level="insufficient",
            score=0,
            statement="The analysed scope contains no supported artefacts, so missing findings cannot support a security verdict.",
            gaps=gaps,
            unsupported_languages=unsupported,
            skipped_files=skipped,
            parse_errors=parse_errors,
            unresolved_references=unresolved,
            truncated=truncated,
        )
    score = 100
    if parse_errors:
        gaps.append(f"{len(parse_errors)} source file(s) could not be parsed.")
        score -= min(45, 12 * len(parse_errors))
    if unsupported:
        gaps.append("Security rules do not cover: " + ", ".join(unsupported) + ".")
        score -= min(24, 12 * len(unsupported))
    if truncated:
        gaps.append(f"The graph was capped and {dropped} node(s) were dropped.")
        score -= 30
    tier = mapping.get("analysis_tier", "deep")
    if tier != "deep":
        gaps.append(f"The {tier} tier runs a limited set of security checks.")
    skip_reason_counts = mapping.get("skip_reason_counts")
    if isinstance(skip_reason_counts, Mapping):
        limited_discovery = any(skip_reason_counts.get(reason, 0) for reason in _INCOMPLETE_DISCOVERY)
    else:
        # Older graphs already carry full diagnostics for unexpected skips.
        skipped_paths = [
            item.get("path") for item in mapping.get("diagnostics") or []
            if isinstance(item, Mapping) and item.get("code") == "skipped_path"
        ]
        skipped_paths.extend(mapping.get("skipped_samples") or [])
        limited_discovery = any(str(path).partition(":")[0] in _INCOMPLETE_DISCOVERY for path in skipped_paths)
    if limited_discovery:
        gaps.append("Discovery limits or read errors prevented analysis of selected sources.")
    if mapping.get("plugin_errors"):
        gaps.append("One or more analysis plugins failed.")
    if unresolved:
        gaps.append(f"{unresolved} reference(s) could not be resolved statically.")
        score -= min(20, unresolved)
    if skipped:
        gaps.append(f"{skipped} file(s) were skipped by discovery or exclusion rules.")
        score -= min(12, skipped)
    score = max(0, min(100, score))
    if (parse_errors or truncated or unsupported or tier != "deep"
            or limited_discovery or mapping.get("plugin_errors")):
        level = "insufficient"
        statement = "Some source or security checks were outside the assessed scope."
    elif score >= 80:
        level = "high"
        statement = "Coverage is strong for the supported languages, but static analysis still cannot prove deployed configuration or runtime behaviour."
    elif score >= 60:
        level = "moderate"
        statement = "Coverage is usable with caveats; some source, references, or languages were not fully assessed."
    elif score >= 35:
        level = "low"
        statement = "Coverage is partial. Missing findings cannot be treated as evidence of missing vulnerabilities."
    else:
        level = "insufficient"
        statement = "Coverage is too incomplete to support a confident architecture security verdict."
    return CoverageConfidence(
        level=level,
        score=score,
        statement=statement,
        gaps=gaps,
        unsupported_languages=unsupported,
        skipped_files=skipped,
        parse_errors=parse_errors,
        unresolved_references=unresolved,
        truncated=truncated,
    )


def _endpoint_facts(graph: Graph) -> tuple[int, int, int, int]:
    endpoints = [node for node in graph.sorted_nodes() if node.kind == "endpoint"]
    exposures = [endpoint_exposure(node) for node in endpoints]
    authenticated = sum(1 for value in exposures if value == "authenticated")
    unauthenticated = sum(1 for value in exposures if value in {"public", "unknown"})
    return len(endpoints), authenticated, unauthenticated, len(exposures) - authenticated - unauthenticated


def _risky_infrastructure(graph: Graph) -> list[tuple[Node, list[str]]]:
    risky: list[tuple[Node, list[str]]] = []
    for node in graph.sorted_nodes():
        if node.kind not in {"infra", "workflow", "service"}:
            continue
        attrs = node.attrs
        reasons: list[str] = []
        if attrs.get("privileged") in (True, "true"):
            reasons.append(_PRIVILEGED_CONTAINER)
        if attrs.get("docker_socket"):
            reasons.append("docker socket")
        if attrs.get("host_network") or attrs.get("network_mode") == "host":
            reasons.append("host network")
        if attrs.get("dangerous_capability"):
            reasons.append("dangerous capability")
        if attrs.get("unconfined_profile"):
            reasons.append("unconfined security profile")
        if str(attrs.get("user") or "").lower() == "root":
            reasons.append("root user")
        if reasons:
            risky.append((node, reasons))
    return risky


def _architecture_posture(
    graph: Graph,
    endpoints: int,
    authenticated: int,
    unauthenticated: int,
    unknown_exposure: int,
    coverage: CoverageConfidence,
) -> dict[str, Any]:
    application = _meta_mapping(graph, "application")
    boundaries = [item for item in application.get("trust_boundaries") or [] if isinstance(item, dict)]
    boundary_counts = Counter(str(item.get("kind") or "unknown") for item in boundaries)
    assets = [item for item in application.get("assets") or [] if isinstance(item, dict)]
    asset_counts = Counter(str(item.get("kind") or "unknown") for item in assets)
    flows = _meta_mapping(graph, "taint_flows")
    analysis = _meta_mapping(graph, "analysis")
    return {
        "components": {"nodes": len(graph.nodes), "edges": len(graph.edges)},
        "findings": {
            "active": len(_active_findings(graph)),
            "baselined": sum(1 for finding in graph.findings if finding.baseline),
        },
        "entry_points": {
            "endpoints": endpoints,
            "authenticated": authenticated,
            "unauthenticated": unauthenticated,
            "other": unknown_exposure,
        },
        "trust_boundaries": {
            "total": len(boundaries),
            "by_kind": {key: boundary_counts[key] for key in sorted(boundary_counts)},
        },
        "assets": {
            "total": len(assets),
            "by_kind": {key: asset_counts[key] for key in sorted(asset_counts)},
        },
        "data_flow": {
            "proven_flows": int(flows.get("count") or 0),
            "interprocedural": int(flows.get("interprocedural") or 0),
            "entry_points": int(flows.get("entry_points") or 0),
        },
        "resolution": {
            "unresolved_references": coverage.unresolved_references,
            "parse_errors": len(coverage.parse_errors),
            "truncated": coverage.truncated,
            "dropped_nodes": int(analysis.get("dropped_nodes") or 0),
        },
    }


def _control_posture(
    graph: Graph,
    active: list[Any],
    unauthenticated_endpoints: list[Node],
    risky: list[tuple[Node, list[str]]],
    enabled: bool,
    assessed_controls: set[str],
) -> list[ControlPosture]:
    controls: list[ControlPosture] = []
    for family_id, name, categories in _CONTROL_FAMILIES:
        matched = sorted(
            (finding for finding in active if categories and finding.category in categories),
            key=lambda finding: (
                -float((finding.metadata.get("risk") or {}).get("score", 0.0)),
                finding.id,
            ),
        )
        evidence = _unique_refs(
            [finding.evidence[0].ref if finding.evidence else None for finding in matched]
        )
        if not enabled:
            status = "not_assessed"
            statement = "Security analysis was disabled, so this control was not assessed."
        elif matched:
            status = "evidenced_gap"
            statement = (
                f"{len(matched)} active finding(s) provide evidence of weakness in this control family; "
                "this is not proof of exploitability."
            )
        elif family_id == "authentication" and unauthenticated_endpoints:
            status = "review_signal"
            statement = (
                f"{len(unauthenticated_endpoints)} endpoint(s) have no detected authentication marker. "
                "Confirm global authentication and intentional public routes."
            )
            evidence = _unique_refs([_ref(node) for node in unauthenticated_endpoints])
        elif family_id == "iac" and risky:
            status = "review_signal"
            statement = (
                f"{len(risky)} infrastructure artefact(s) show elevated runtime privileges. "
                "Confirm whether each exception is required and isolated."
            )
            evidence = _unique_refs([_ref(node) for node, _reasons in risky])
        elif family_id in assessed_controls:
            status = "no_matching_finding"
            statement = (
                "Relevant static rules ran and matched no active finding. "
                "This does not prove the control is implemented."
            )
        else:
            status = "not_assessed"
            statement = (
                "This control family was not assessed by the applicable checks in this run."
            )
        controls.append(
            ControlPosture(
                id=stable_id("scorecard-control", family_id),
                name=name,
                status=status,
                statement=statement,
                finding_count=len(matched),
                finding_ids=[finding.id for finding in matched[:20]],
                evidence=evidence,
            )
        )
    return controls


def _attack_paths(graph: Graph, active: list[Any]) -> list[CriticalAttackPath]:
    paths: list[CriticalAttackPath] = []
    for finding in active:
        risk = finding.metadata.get("risk") or {}
        priority = str(risk.get("priority") or "P3")
        score = float(risk.get("score") or 0.0)
        evidence_quality = str(risk.get("evidence") or "pattern")
        exposure = str(risk.get("exposure") or "unknown")
        if priority not in {"P0", "P1"}:
            continue
        if evidence_quality not in _ATTACK_EVIDENCE:
            continue
        if exposure == "isolated":
            continue
        entry: str | None = None
        flow = finding.metadata.get("flow") or []
        if isinstance(flow, list) and flow and isinstance(flow[0], dict):
            entry = str(flow[0].get("loc") or "") or None
        if entry is None:
            entry_node = str(risk.get("entry") or "")
            entry = _ref(graph.nodes.get(entry_node)) if entry_node else None
        sink = finding.evidence[0].ref if finding.evidence else None
        if not entry or not sink:
            continue
        evidence = _unique_refs(
            [
                entry,
                sink,
                *[loc.ref for loc in finding.trace],
                *[str(hop.get("loc") or "") for hop in flow if isinstance(hop, dict)],
            ]
        )
        statement = (
            f"{priority} {finding.category} path ({evidence_quality}, exposure {exposure}); "
            "the source-to-sink evidence is static and does not prove a live exploit."
        )
        paths.append(
            CriticalAttackPath(
                id=stable_id("scorecard-path", finding.id),
                finding_id=finding.id,
                title=finding.title,
                category=finding.category,
                priority=priority,
                score=score,
                exposure=exposure,
                evidence_quality=evidence_quality,
                entry=entry,
                sink=sink,
                evidence=evidence,
                statement=statement,
            )
        )
    paths.sort(
        key=lambda path: (
            PRIORITY_RANK.get(path.priority, 9),
            -path.score,
            path.sink or "",
            path.finding_id,
        )
    )
    return paths


def _design_risks(
    graph: Graph,
    active: list[Any],
    unauthenticated_endpoints: list[Node],
    risky: list[tuple[Node, list[str]]],
    paths: list[CriticalAttackPath],
) -> list[DesignRisk]:
    risks: list[DesignRisk] = []
    if unauthenticated_endpoints:
        level = "high" if len(unauthenticated_endpoints) >= 3 or paths else "moderate"
        risks.append(
            DesignRisk(
                id=stable_id("scorecard-risk", "broad-exposure"),
                title="Broad unauthenticated ingress",
                level=level,
                statement=(
                    f"{len(unauthenticated_endpoints)} endpoint(s) have no detected authentication marker. "
                    "This is an architectural trust signal, not proof that the routes are publicly reachable."
                ),
                recommendation=(
                    "Require authentication by default and mark intentionally public routes explicitly at the edge and in code."
                ),
                confidence="low",
                evidence=_unique_refs([_ref(node) for node in unauthenticated_endpoints]),
                basis=["endpoint auth markers", "entry-point exposure classification"],
            )
        )
    if risky:
        severe = any(
            _PRIVILEGED_CONTAINER in reasons
            or "docker socket" in reasons
            or "host network" in reasons
            or "unconfined security profile" in reasons
            for _node, reasons in risky
        )
        risks.append(
            DesignRisk(
                id=stable_id("scorecard-risk", "runtime-privilege"),
                title="Elevated runtime privilege",
                level="high" if severe else "moderate",
                statement=(
                    f"{len(risky)} infrastructure artefact(s) grant elevated privileges. "
                    "The graph observes configuration, not whether the workload is deployed."
                ),
                recommendation=(
                    "Drop capabilities, avoid host namespaces and docker sockets, run as non-root, and scope cloud/IAM roles."
                ),
                confidence="moderate",
                evidence=_unique_refs([_ref(node) for node, _reasons in risky]),
                basis=["container and workflow attributes"],
            )
        )
    application = _meta_mapping(graph, "application")
    boundaries = [item for item in application.get("trust_boundaries") or [] if isinstance(item, dict)]
    external_calls = [item for item in boundaries if item.get("kind") == "external_call"]
    if external_calls:
        risks.append(
            DesignRisk(
                id=stable_id("scorecard-risk", "egress-boundary"),
                title="Unmanaged outbound calls",
                level="moderate",
                statement=(
                    f"{len(external_calls)} outbound call boundary(ies) were observed. "
                    "The graph cannot prove an egress allowlist, timeout, or peer-verification policy."
                ),
                recommendation=(
                    "Define an egress allowlist, enforce TLS verification, and apply timeouts and response-size limits to external calls."
                ),
                confidence="low",
                evidence=_boundary_refs(external_calls),
                basis=["application trust boundaries"],
            )
        )
    orphaned = [
        finding
        for finding in active
        if finding.severity in {"critical", "high"}
        and (finding.metadata.get("application_context") or {}).get("owner_id") is None
    ]
    if orphaned:
        risks.append(
            DesignRisk(
                id=stable_id("scorecard-risk", "ownership"),
                title="Unclear security ownership",
                level="moderate",
                statement=(
                    f"{len(orphaned)} high-impact finding(s) could not be tied to an owning component. "
                    "Ownership is a process signal inferred from the graph, not a code defect."
                ),
                recommendation=(
                    "Map every entry point and high-impact finding to a named service owner and remediation channel."
                ),
                confidence="low",
                evidence=_unique_refs(
                    [finding.evidence[0].ref if finding.evidence else None for finding in orphaned]
                ),
                basis=["application context owner correlation"],
            )
        )
    risks.sort(key=lambda risk: (RISK_LEVELS.index(risk.level), risk.title))
    return risks


def _facts(
    graph: Graph,
    active: list[Any],
    endpoints: int,
    authenticated: int,
    unauthenticated: int,
    other_exposure: int,
    controls: list[ControlPosture],
    coverage: CoverageConfidence,
) -> list[Fact]:
    application = _meta_mapping(graph, "application")
    assets = [item for item in application.get("assets") or [] if isinstance(item, dict)]
    flows = _meta_mapping(graph, "taint_flows")
    severity_counts = Counter(finding.severity for finding in active)
    runtime = _meta_mapping(graph, "runtime_analysis")
    items = [
        Fact(
            id=stable_id("scorecard-fact", "components"),
            metric="components",
            statement=f"Observed {len(graph.nodes)} component(s) and {len(graph.edges)} relationship(s).",
            source="graph",
        ),
        Fact(
            id=stable_id("scorecard-fact", "entry-points"),
            metric="entry_points",
            statement=(
                f"Observed {endpoints} endpoint(s): {authenticated} with an authentication marker, "
                f"{unauthenticated} without a detected authentication marker, and {other_exposure} with no exposure classification."
            ),
            source="graph",
            evidence=_unique_refs(
                [
                    _ref(node)
                    for node in graph.sorted_nodes()
                    if node.kind == "endpoint" and _ref(node)
                ]
            ),
        ),
        Fact(
            id=stable_id("scorecard-fact", "findings"),
            metric="findings",
            statement=(
                f"Observed {len(active)} active finding(s): "
                + ", ".join(
                    f"{severity_counts.get(severity, 0)} {severity}"
                    for severity in ("critical", "high", "medium", "low", "info")
                )
                + "."
            ),
            source="findings",
            evidence=_unique_refs(
                [finding.evidence[0].ref if finding.evidence else None for finding in active]
            ),
        ),
        Fact(
            id=stable_id("scorecard-fact", "trust-boundaries"),
            metric="trust_boundaries",
            statement=(
                f"Observed {len(application.get('trust_boundaries') or [])} trust boundary crossing(s) "
                f"across {len(assets)} asset record(s)."
            ),
            source="application",
        ),
        Fact(
            id=stable_id("scorecard-fact", "data-flow"),
            metric="data_flow",
            statement=(
                f"Recorded {int(flows.get('count') or 0)} proven taint flow(s), "
                f"{int(flows.get('interprocedural') or 0)} involving interprocedural hops."
            ),
            source="taint_flows",
        ),
        Fact(
            id=stable_id("scorecard-fact", "controls"),
            metric="controls",
            statement=(
                "Control families with evidenced gaps: "
                + (
                    ", ".join(control.name for control in controls if control.status == "evidenced_gap")
                    or "none"
                )
                + "."
            ),
            source="control_posture",
        ),
        Fact(
            id=stable_id("scorecard-fact", "coverage"),
            metric="coverage",
            statement=f"Coverage confidence is {coverage.level} ({coverage.score}/100).",
            source="coverage",
            evidence=coverage.parse_errors[:5],
        ),
    ]
    if runtime:
        items.append(
            Fact(
                id=stable_id("scorecard-fact", "runtime"),
                metric="runtime",
                statement=(
                    f"Runtime evidence recorded {int(runtime.get('requests') or 0)} request(s) "
                    f"and {int(runtime.get('confirmed_findings') or 0)} confirmed finding(s)."
                ),
                source="runtime_analysis",
            )
        )
    return items


def _judgments(
    paths: list[CriticalAttackPath],
    risks: list[DesignRisk],
    coverage: CoverageConfidence,
    controls: list[ControlPosture],
) -> list[Judgment]:
    items: list[Judgment] = []
    for risk in risks:
        items.append(
            Judgment(
                id=stable_id("scorecard-judgment", risk.id),
                kind="design_risk",
                statement=risk.statement,
                confidence=risk.confidence,
                evidence=risk.evidence,
                basis=risk.basis,
            )
        )
    for control in controls:
        if control.status == "not_assessed":
            items.append(
                Judgment(
                    id=stable_id("scorecard-judgment", control.id),
                    kind="control_not_assessed",
                    statement=control.statement,
                    confidence="insufficient",
                    evidence=control.evidence,
                    basis=[control.name],
                )
            )
    if coverage.level in {"low", "insufficient"}:
        items.append(
            Judgment(
                id=stable_id("scorecard-judgment", "coverage"),
                kind="coverage_limitation",
                statement=coverage.statement,
                confidence="low" if coverage.level == "low" else "insufficient",
                evidence=coverage.parse_errors[:5],
                basis=coverage.gaps,
            )
        )
    if not paths and controls:
        items.append(
            Judgment(
                id=stable_id("scorecard-judgment", "absence"),
                kind="absence_of_evidence",
                statement=(
                    "No high-impact proven path was selected. This means the available rules and indexes found no such path; "
                    "it is not a guarantee that one does not exist."
                ),
                confidence="moderate" if coverage.level in {"high", "moderate"} else "low",
                basis=["risk model", "taint-flow evidence"],
            )
        )
    return items


def _verdict(
    enabled: bool,
    coverage: CoverageConfidence,
    paths: list[CriticalAttackPath],
    risks: list[DesignRisk],
    controls: list[ControlPosture],
    high_priority: list[Any],
    gate_verdict: str | None,
    gate_reason: str | None,
) -> ScorecardVerdict:
    if not enabled:
        return ScorecardVerdict(
            level="insufficient_evidence",
            label="Not assessed",
            statement="Security analysis was disabled; no architecture security verdict can be made.",
            rationale=["security_enabled=false"],
        )
    if coverage.level in {"low", "insufficient"}:
        return ScorecardVerdict(
            level="insufficient_evidence",
            label="Insufficient evidence",
            statement=(
                "Coverage is too incomplete to support a pass or fail verdict. "
                "This is not evidence that the architecture is secure."
            ),
            rationale=coverage.gaps[:5] or [f"coverage confidence is {coverage.level}"],
        )
    p0_paths = [
        path
        for path in paths
        if path.priority == "P0" and path.exposure in {"public", "privileged", "sensitive_data"}
    ]
    rationale: list[str] = []
    if gate_verdict == "FAIL":
        rationale.append(gate_reason or "the configured CI policy gate failed")
    if p0_paths:
        rationale.append(f"{len(p0_paths)} P0 evidence-backed attack path(s) reach an exposed entry point")
    if rationale:
        return ScorecardVerdict(
            level="fail",
            label="Fail",
            statement=(
                "Blocking evidence exists in the analysed architecture. "
                "Fix the cited paths or gate conditions before treating this system as release-ready."
            ),
            rationale=rationale,
        )
    high_risks = [risk for risk in risks if risk.level == "high"]
    control_gaps = [control for control in controls if control.status == "evidenced_gap"]
    if paths or high_risks or high_priority or control_gaps:
        rationale.extend(
            [
                f"{len(paths)} evidence-backed high-impact attack path(s)" if paths else "",
                f"{len(high_priority)} high-priority finding(s) without a proven path" if high_priority else "",
                f"{len(high_risks)} high-level design risk(s)" if high_risks else "",
                f"{len(control_gaps)} control gap(s)" if control_gaps else "",
            ]
        )
        rationales = [item for item in rationale if item]
        return ScorecardVerdict(
            level="conditional_pass",
            label="Conditional pass",
            statement=(
                "No blocking P0 path was proven, but the cited attack paths, design risks, or coverage gaps "
                "must be resolved or explicitly accepted before internet exposure."
            ),
            rationale=rationales,
        )
    return ScorecardVerdict(
        level="pass",
        label="Pass",
        statement=(
            "No blocking architecture-level evidence was found in the analysed scope. "
            "This is bounded assurance, not proof that the system is secure or free of vulnerabilities."
        ),
        rationale=[
            "no evidence-backed high-impact path was selected",
            f"coverage confidence is {coverage.level}",
            "static analysis does not execute or deploy the application",
        ],
    )


def build_architecture_scorecard(
    graph: Graph,
    *,
    coverage: Mapping[str, Any] | None = None,
    gate_verdict: str | None = None,
    gate_reason: str | None = None,
) -> ArchitectureScorecard:
    """Build a deterministic architecture security scorecard from graph evidence."""
    coverage_mapping = dict(graph.meta)
    coverage_mapping.update(coverage or {})
    enabled = bool(coverage_mapping.get("security_enabled", True))
    coverage_confidence = _coverage(coverage_mapping)
    active = _active_findings(graph)
    endpoints, authenticated, unauthenticated, other_exposure = _endpoint_facts(graph)
    unauthenticated_nodes = [
        node
        for node in graph.sorted_nodes()
        if node.kind == "endpoint" and endpoint_exposure(node) in {"public", "unknown"}
    ]
    risky = _risky_infrastructure(graph)
    posture = _architecture_posture(
        graph,
        endpoints,
        authenticated,
        unauthenticated,
        other_exposure,
        coverage_confidence,
    )
    assessed_controls = set(coverage_mapping.get("assessed_controls", []))
    if coverage_mapping.get("iac_files"):
        assessed_controls.add("iac")
    if coverage_mapping.get("python_files") and coverage_confidence.level in {"high", "moderate"}:
        assessed_controls.update(("authentication", "encryption", "input_validation", "secrets"))
    controls = _control_posture(graph, active, unauthenticated_nodes, risky, enabled, assessed_controls)
    paths = _attack_paths(graph, active)
    high_priority = [
        finding
        for finding in active
        if str((finding.metadata.get("risk") or {}).get("priority") or "P3") in {"P0", "P1"}
    ]
    risks = _design_risks(graph, active, unauthenticated_nodes, risky, paths)
    facts = _facts(
        graph,
        active,
        endpoints,
        authenticated,
        unauthenticated,
        other_exposure,
        controls,
        coverage_confidence,
    )
    judgments = _judgments(paths, risks, coverage_confidence, controls)
    verdict = _verdict(
        enabled,
        coverage_confidence,
        paths,
        risks,
        controls,
        high_priority,
        gate_verdict,
        gate_reason,
    )
    return ArchitectureScorecard(
        verdict=verdict,
        facts=facts,
        judgments=judgments,
        architecture_posture=posture,
        control_posture=controls,
        critical_attack_paths=paths,
        design_risks=risks,
        coverage=coverage_confidence,
    )
