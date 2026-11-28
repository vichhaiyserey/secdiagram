from __future__ import annotations

import unittest
from pathlib import Path
from xml.etree import ElementTree

from secdiagram_core import Graph, Node, analyze
from secdiagram_core.studio_diagram import MAX_PER_LANE, component_ids, render_studio_svg

FIXTURES = Path(__file__).parent / "fixtures"
SVG = {"svg": "http://www.w3.org/2000/svg"}


class StudioDiagramTests(unittest.TestCase):
    def test_fixture_projection_is_deterministic_and_bounded(self) -> None:
        for fixture in ("sample_app", "polyglot"):
            with self.subTest(fixture=fixture):
                graph = analyze(FIXTURES / fixture).graph
                result = render_studio_svg(graph)
                self.assertEqual(result, render_studio_svg(graph))
                root = ElementTree.fromstring(result)
                self.assertLessEqual(len(root.findall("svg:g", SVG)), 4 * MAX_PER_LANE)
                self.assertIn("crossing edge pairs", result)

    def test_finding_projects_evidenced_components_and_trace(self) -> None:
        graph = analyze(FIXTURES / "sample_app").graph
        finding = next(item for item in graph.findings if item.category == "command" and item.trace)
        result = render_studio_svg(graph, finding)
        root = ElementTree.fromstring(result)
        self.assertTrue(component_ids(finding) <= {
            node.attrib["data-component"] for node in root.findall("svg:g", SVG)
        })
        self.assertIn("app/service.py:16", result)
        self.assertIn("trace", result)

    def test_untrusted_labels_are_svg_text(self) -> None:
        graph = Graph()
        graph.add_node(Node("node", "function", "<script>test</script>", "demo.<script>"))
        result = render_studio_svg(graph)
        self.assertNotIn("<script>", result)
        self.assertIn("&lt;script&gt;", result)
        ElementTree.fromstring(result)
