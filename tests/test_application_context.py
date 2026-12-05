"""Verify that reports correlate findings with evidenced application context."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from secdiagram_core import Finding, Graph, Loc, Node, analyze
from secdiagram_core.render_sarif import render_sarif
from secdiagram_core.risk import score_findings
from secdiagram_core.threat_model import build_threat_model
from secdiagram_core.threat_review import build_threat_snapshot


class ApplicationContextTests(unittest.TestCase):
    def test_trace_links_route_sink_and_direct_asset(self) -> None:
        graph = Graph()
        graph.add_node(Node(
            "api", "endpoint", "lookup", "app.lookup", "app.py", 1,
            attrs={
                "auth": "required",
                "routes": [{"method": "GET", "path": "/lookup"}, {"method": "PUT", "path": "/lookup"}],
                "runtime_observed": {"matched_routes": ["GET /lookup"]},
            },
        ))
        graph.add_node(Node("sink", "function", "query", "data.query", "data.py", 5))
        graph.add_node(Node("store", "database", "customers", "db.customers", "db.sql", 1))
        graph.add_node(Node("other", "database", "billing", "db.billing", "db.sql", 2))
        graph.add_edge("api", "sink", "calls", evidence=[Loc("app.py", 3)])
        graph.add_edge("sink", "store", "reads", evidence=[Loc("data.py", 7)])
        finding = Finding(
            "finding", "sql", "high", "Query construction", "Review query parameters",
            node_id="sink", evidence=[Loc("data.py", 7)],
            trace=[Loc("app.py", 1), Loc("data.py", 7)],
        )
        graph.findings.append(finding)
        score_findings(graph)
        inventory = graph.meta["application"]
        self.assertEqual([row["runtime_observed"] for row in inventory["apis"]], [True, False])
        self.assertEqual({row["authentication"] for row in inventory["apis"]}, {"required"})
        context = finding.metadata["application_context"]
        self.assertEqual(context["asset_ids"], ["store"])
        self.assertEqual(context["owner_id"], "sink")
        self.assertEqual(len(context["api_ids"]), 2)
        self.assertEqual(len(context["boundary_ids"]), 3)
        self.assertEqual(context["data_flow"]["correlated_calls"], [{
            "source_id": "api", "target_id": "sink", "evidence": [Loc("app.py", 3).to_dict()],
        }])
        self.assertEqual(finding.metadata["risk"]["factors"]["evidence"], 1.0)
        snapshot = build_threat_snapshot(graph, build_threat_model(graph))
        self.assertEqual(snapshot["application"], inventory)
        sarif = json.loads(render_sarif(graph))
        self.assertEqual(sarif["runs"][0]["results"][0]["properties"]["applicationContext"], context)

    def test_partial_metadata_is_discounted_but_same_line_flow_is_retained(self) -> None:
        graph = Graph()
        graph.add_node(Node("entry", "function", "lookup", "lookup", "app.py", 1))
        for label, evidence_line in (("partial", 3), ("same_line", 2)):
            graph.findings.append(Finding(
                label, "sql", "high", "Query construction", "Review query parameters",
                node_id="entry", evidence=[Loc("app.py", evidence_line)],
                metadata={"tainted": True, "flow": [{"loc": "app.py:2", "role": "source", "node": "entry"}]},
            ))
        score_findings(graph)
        partial, complete = graph.findings
        self.assertEqual(partial.metadata["risk"]["evidence"], "partial-flow")
        self.assertEqual(partial.metadata["application_context"]["data_flow"]["kind"], "partial_trace")
        self.assertEqual(complete.metadata["risk"]["evidence"], "proven-flow")
        self.assertGreater(complete.metadata["risk"]["score"], partial.metadata["risk"]["score"])

    def test_compose_asset_and_declared_dependency_from_cli_analysis(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "compose.yaml").write_text(
                "services:\n"
                "  app:\n"
                "    image: app:1\n"
                "    user: root\n"
                "    depends_on:\n"
                "      store:\n"
                "        condition: service_started\n"
                "  store:\n"
                "    image: postgres:16\n",
                encoding="utf-8",
            )
            graph = analyze(root).graph
        inventory = graph.meta["application"]
        store = next(row for row in inventory["assets"] if row["name"].endswith("#store"))
        self.assertEqual(store["kind"], "data")
        boundary = next(row for row in inventory["trust_boundaries"] if row["kind"] == "deployment_dependency")
        self.assertEqual(boundary["evidence"], [Loc("compose.yaml", 6).to_dict()])
        finding = next(item for item in graph.findings if "runs as root" in item.title)
        context = finding.metadata["application_context"]
        self.assertEqual(context["owner_id"], boundary["source_id"])
        self.assertIn(store["id"], context["asset_ids"])
