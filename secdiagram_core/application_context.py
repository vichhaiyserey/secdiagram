"""Evidence-backed API inventory and finding-to-application correlation."""

from __future__ import annotations

from collections import defaultdict
from itertools import pairwise
from typing import Any

from .model import Graph, Node, stable_id
from .taint_flows import TaintFlow

_ASSET_KINDS = {
    "database": "data", "table": "data", "queue": "messaging",
    "service": "service", "dependency": "dependency", "infra": "infrastructure",
    "workflow": "delivery", "external": "external_reference",
}
_BOUNDARY_EDGES = {
    "reads": "data", "writes": "data", "uses": "data",
    "publishes": "messaging", "consumes": "messaging",
}
_SERVICE_ASSETS = {
    "postgres": "data", "mysql": "data", "mariadb": "data", "mongodb": "data",
    "mongo": "data", "redis": "data", "rabbitmq": "messaging", "kafka": "messaging",
}


def _asset_kind(node: Node) -> str:
    if node.attrs.get("type") == "compose_service":
        image = str(node.attrs.get("image") or "").rsplit("/", 1)[-1]
        image_name = image.split("@", 1)[0].split(":", 1)[0].lower()
        return _SERVICE_ASSETS.get(image_name, "service")
    return _ASSET_KINDS[node.kind]


def _location(node: Node) -> dict[str, Any] | None:
    return node.evidence.to_dict() if node.evidence else None


def _authentication(node: Node) -> str:
    marker = node.attrs.get("auth")
    tags = {str(tag).lower() for tag in node.attrs.get("tags", [])}
    if marker == "anonymous":
        return "anonymous"
    if marker is True or marker == "required" or tags & {"auth", "auth_dependency"}:
        return "required"
    return "unknown"


def api_inventory(graph: Graph) -> list[dict[str, Any]]:
    """Create one record per declared method, route, and owning handler."""
    routes: dict[str, dict[str, Any]] = {}
    for node in graph.sorted_nodes():
        declarations = node.attrs.get("routes")
        if not isinstance(declarations, list):
            continue
        for route in declarations:
            if not isinstance(route, dict) or not isinstance(route.get("path"), str):
                continue
            path = route["path"].strip()
            if not path:
                continue
            method = str(route.get("method") or "").strip().upper() or "ANY"
            route_id = stable_id("api", node.id, method, path)
            observed = node.attrs.get("runtime_observed") or {}
            routes[route_id] = {
                "id": route_id, "method": method, "path": path, "handler_id": node.id,
                "handler": node.qualname, "framework": node.attrs.get("framework"),
                "feature": node.feature, "authentication": _authentication(node),
                "evidence": _location(node),
                "runtime_observed": f"{method} {path}" in (observed.get("matched_routes") or []),
            }
    return sorted(routes.values(), key=lambda row: (row["path"], row["method"], row["handler_id"]))


def annotate_application_context(graph: Graph, flows: list[TaintFlow]) -> None:
    """Correlate recorded hops and directly evidenced graph relationships."""
    apis = api_inventory(graph)
    routes_by_handler: dict[str, list[str]] = defaultdict(list)
    boundaries: dict[str, dict[str, Any]] = {}
    for route in apis:
        handler = route["handler_id"]
        routes_by_handler[handler].append(route["id"])
        boundary_id = stable_id("boundary", "ingress", route["id"])
        boundaries[boundary_id] = {
            "id": boundary_id, "kind": "ingress", "route_id": route["id"],
            "source_id": None, "target_id": handler,
            "evidence": [route["evidence"]] if route["evidence"] else [],
        }
    assets = {
        node.id: {
            "id": node.id, "kind": "data" if node.attrs.get("stereotype") in {"swiftdata_model", "coredata_model"}
            else _asset_kind(node),
            "name": node.qualname,
            "feature": node.feature, "evidence": _location(node),
        }
        for node in graph.sorted_nodes()
        if node.kind in _ASSET_KINDS or node.attrs.get("stereotype") in {"swiftdata_model", "coredata_model"}
    }
    asset_links: dict[str, set[str]] = defaultdict(set)
    boundary_links: dict[str, set[str]] = defaultdict(set)
    services_by_file: dict[str, list[Node]] = defaultdict(list)
    for node in graph.sorted_nodes():
        if node.path and node.line and node.attrs.get("type") == "compose_service":
            services_by_file[node.path].append(node)
    for row in boundaries.values():
        boundary_links[row["target_id"]].add(row["id"])
    call_evidence: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for edge in graph.sorted_edges():
        if not edge.evidence:
            continue
        if edge.kind == "calls":
            call_evidence[edge.src, edge.dst].extend(loc.to_dict() for loc in edge.evidence)
        asset = assets.get(edge.dst)
        if asset is None or edge.kind in {"contains", "inherits"}:
            continue
        asset_links[edge.src].add(edge.dst)
        kind = _BOUNDARY_EDGES.get(edge.kind)
        if edge.kind == "calls" and asset["kind"] == "external_reference":
            kind = "external_call"
        if (
            edge.kind == "depends_on" and asset["kind"] in {"data", "messaging"}
            and edge.src in assets
        ):
            kind = "deployment_dependency"
        if kind and (kind == asset["kind"] or kind in {"external_call", "deployment_dependency"}):
            boundary_id = stable_id("boundary", kind, edge.kind, edge.src, edge.dst)
            boundary_links[edge.src].add(boundary_id)
            boundaries[boundary_id] = {
                "id": boundary_id, "kind": kind, "source_id": edge.src, "target_id": edge.dst,
                "relationship": edge.kind, "evidence": [loc.to_dict() for loc in edge.evidence],
            }

    by_finding = {flow.finding.id: flow for flow in flows}
    for finding in graph.findings:
        flow = by_finding.get(finding.id)
        path = [node_id for node_id in flow.node_path if node_id in graph.nodes] if flow else []
        owner = graph.nodes.get(finding.node_id or "")
        if owner is None and finding.evidence:
            loc = finding.evidence[0]
            matching = [
                node for node in services_by_file.get(loc.path, ())
                if node.line is not None and node.line <= loc.line < node.line + node.attrs.get("body_lines", 1)
            ]
            if len(matching) == 1:
                owner = matching[0]
        component_ids = set(path)
        if owner:
            component_ids.add(owner.id)
        entry_ids = (
            [path[0]] if path and flow and flow.hops[0].role == "source" and flow.hops[0].node_id == path[0]
            else [owner.id] if not flow and owner else []
        )
        asset_ids = (component_ids & assets.keys()) | {
            asset_id for node_id in component_ids for asset_id in asset_links.get(node_id, ())
        }
        finding.metadata["application_context"] = {
            "owner_id": owner.id if owner else None,
            "component_ids": sorted(component_ids),
            "api_ids": sorted(api for node_id in entry_ids for api in routes_by_handler.get(node_id, ())),
            "asset_ids": sorted(asset_ids),
            "evidence_files": sorted({loc.path for loc in finding.evidence}),
            "boundary_ids": sorted({
                boundary_id for node_id in component_ids for boundary_id in boundary_links.get(node_id, ())
                if boundaries[boundary_id]["kind"] != "ingress" or node_id in entry_ids
            }),
            "data_flow": (
                {
                    "kind": "static_trace" if flow.has_source_and_sink else "partial_trace",
                    "hops": [
                        {"location": hop.loc.to_dict(), "node_id": hop.node_id if hop.node_id in graph.nodes else None,
                         "role": hop.role}
                        for hop in flow.hops
                    ],
                    "correlated_calls": [
                        {"source_id": source, "target_id": target, "evidence": call_evidence[source, target]}
                        for source, target in pairwise(flow.node_path)
                        if (source, target) in call_evidence
                    ],
                }
                if flow else None
            ),
        }
    graph.meta["application"] = {
        "apis": apis, "assets": [assets[key] for key in sorted(assets)],
        "trust_boundaries": [boundaries[key] for key in sorted(boundaries)],
    }
