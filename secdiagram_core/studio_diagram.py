"""Bounded, deterministic architecture projection for the Studio."""

from __future__ import annotations

from collections import defaultdict
from html import escape
from itertools import combinations, pairwise
from typing import Any

from .model import Finding, Graph, Node
from .redaction import redact_secrets

LANES = ("Entry points", "Application", "Data & messaging", "External & platform")
NODE_WIDTH = 176
NODE_HEIGHT = 48
LANE_WIDTH = 248
MAX_PER_LANE = 7
MAX_EDGES = 30
Point = tuple[int, int]


def component_ids(finding: Finding) -> set[str]:
    context = finding.metadata.get("application_context") or {}
    return {item for item in (
        finding.node_id, context.get("owner_id"), *context.get("component_ids", ()),
        *context.get("asset_ids", ()),
    ) if isinstance(item, str)}


def _lane(node: Node, asset_kind: str) -> int:
    if node.kind in {"endpoint", "task", "cli"} or node.attrs.get("routes") or node.attrs.get("role") == "mobile_entrypoint":
        return 0
    if asset_kind in {"data", "messaging"} or node.kind in {"database", "table", "queue"}:
        return 2
    if node.kind in {"external", "dependency", "infra", "workflow"}:
        return 3
    return 1


def _crosses(a: Point, b: Point, c: Point, d: Point) -> bool:
    if a[0] == b[0] and c[1] == d[1]:
        return min(c[0], d[0]) < a[0] < max(c[0], d[0]) and min(a[1], b[1]) < c[1] < max(a[1], b[1])
    if a[1] == b[1] and c[0] == d[0]:
        return _crosses(c, d, a, b)
    return False


def render_studio_svg(graph: Graph, finding: Finding | None = None, focus: str = "") -> str:
    """Render stable lane layout, bounded edge routing and visible layout diagnostics."""
    assets = {asset["id"]: asset["kind"] for asset in graph.meta.get("application", {}).get("assets", [])}
    highlighted = component_ids(finding) if finding else set()
    if focus in graph.nodes:
        highlighted.add(focus)
    related = highlighted | {
        edge.dst if edge.src in highlighted else edge.src
        for edge in graph.edges
        if edge.kind != "contains" and (edge.src in highlighted or edge.dst in highlighted)
    }
    lanes: dict[int, list[Node]] = defaultdict(list)
    for node in graph.sorted_nodes():
        if highlighted and node.id not in related:
            continue
        lanes[_lane(node, assets.get(node.id, ""))].append(node)
    visible: dict[str, tuple[int, int, Node]] = {}
    omitted = 0
    for lane, nodes in sorted(lanes.items()):
        nodes.sort(key=lambda node: (node.id not in highlighted, node.kind == "module", node.qualname, node.id))
        omitted += max(0, len(nodes) - MAX_PER_LANE)
        for row, node in enumerate(nodes[:MAX_PER_LANE]):
            visible[node.id] = (lane, row, node)

    edges: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for edge in graph.edges:
        if edge.src in visible and edge.dst in visible and edge.src != edge.dst and edge.kind != "contains":
            edges[edge.src, edge.dst, edge.kind].update(loc.ref for loc in edge.evidence)
    if finding:
        flow = (finding.metadata.get("application_context") or {}).get("data_flow") or {}
        for source, target in pairwise(flow.get("hops", [])):
            src, dst = source.get("node_id"), target.get("node_id")
            if src in visible and dst in visible and src != dst:
                edges[src, dst, "trace"].update(
                    f"{hop['location']['path']}:{hop['location']['line']}" for hop in (source, target)
                )
    keys = sorted(edges, key=lambda key: (key[2] != "trace", key))[:MAX_EDGES]
    top = 86 + 6 * len(keys)
    width = 4 * LANE_WIDTH
    height = top + max((row for _, row, _ in visible.values()), default=0) * 72 + 112

    def text(raw: Any) -> str:
        clean = "".join(char for char in " ".join(str(raw).split()) if char.isprintable())
        return escape(redact_secrets(clean), quote=True)

    def position(lane: int, row: int) -> Point:
        return lane * LANE_WIDTH + 34, top + row * 72

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="group" '
        'aria-label="Application architecture" font-family="ui-monospace,monospace">',
        '<title>Application architecture</title>',
        '<defs><marker id="studio-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto">'
        '<path d="M0 0 L6 3 L0 6" fill="none" stroke="#94a3b8"/></marker></defs>',
        f'<rect width="{width}" height="{height}" fill="#0b1526" rx="14"/>',
    ]
    for lane, label in enumerate(LANES):
        x = lane * LANE_WIDTH + 10
        lines.extend([
            f'<rect x="{x}" y="16" width="228" height="{height - 62}" rx="12" fill="#111f34" stroke="#293951"/>',
            f'<text x="{x + 18}" y="43" fill="#b9d1ea" font-size="13" font-weight="bold">{text(label)}</text>',
        ])
    segments: list[list[tuple[Point, Point]]] = []
    for index, (src, dst, kind) in enumerate(keys):
        left_lane, left_row, _ = visible[src]
        right_lane, right_row, _ = visible[dst]
        sx, sy = position(left_lane, left_row)
        tx, ty = position(right_lane, right_row)
        start, end = (sx + NODE_WIDTH, sy + 24), (tx - 4, ty + 24)
        gutter_a, gutter_b, channel = start[0] + 9, end[0] - 9, 62 + index * 6
        points = [start, (gutter_a, start[1]), (gutter_a, channel), (gutter_b, channel),
                  (gutter_b, end[1]), end]
        segments.append(list(pairwise(points)))
        color = "#5eead4" if kind == "trace" else "#8299b8"
        dash = ' stroke-dasharray="5 4"' if kind in {"imports", "depends_on"} else ""
        coords = " ".join(f"{x},{y}" for x, y in points)
        refs = ", ".join(sorted(edges[src, dst, kind]))
        lines.append(
            f'<polyline points="{coords}" fill="none" stroke="{color}" '
            f'stroke-width="{3 if kind == "trace" else 1.4}"{dash} marker-end="url(#studio-arrow)">'
            f'<title>{text(kind)} {text(refs)}</title></polyline>'
        )
    clipped = 0
    for key, (lane, row, node) in visible.items():
        x, y = position(lane, row)
        label = " ".join(node.name.split())
        clipped += len(label) > 21
        short = f"{label[:20]}…" if len(label) > 21 else label
        evidence = node.evidence.ref if node.evidence else ""
        color = "#5eead4" if key in highlighted else "#496687"
        lines.extend([
            f'<g data-component="{text(key)}" role="button" tabindex="0" aria-label="{text(node.qualname)}" '
            f'aria-pressed="{str(key == focus).lower()}">',
            f'<title>{text(node.qualname)} {text(evidence)}</title>',
            f'<rect x="{x}" y="{y}" width="{NODE_WIDTH}" height="{NODE_HEIGHT}" rx="9" fill="#172941" stroke="{color}"/>',
            f'<text x="{x + 10}" y="{y + 19}" fill="#eef5ff" font-size="11">{text(short)}</text>',
            f'<text x="{x + 10}" y="{y + 36}" fill="#aac1dc" font-size="10">{text(node.kind[:24])}</text>',
            '</g>',
        ])
    crossings = sum(
        any(_crosses(a, b, c, d) for a, b in first for c, d in second)
        for first, second in combinations(segments, 2)
    )
    summary = (
        f"{len(visible)} components · {len(keys)} relationships · {omitted} components hidden · "
        f"{len(edges) - len(keys)} extra relationships hidden · {clipped} shortened labels · {crossings} crossing edge pairs"
    )
    lines.append(f'<text x="24" y="{height - 22}" fill="#b9d1ea" font-size="11">{text(summary)}</text>')
    return "\n".join([*lines, "</svg>", ""])
