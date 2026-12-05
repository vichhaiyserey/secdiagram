from __future__ import annotations

import json
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock
from urllib.parse import quote

from secdiagram_core.config import SecdiagramConfig
from secdiagram_core.render_image import ImageRenderError
from secdiagram_core.server import create_server

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "sample_app"


class _StudioServer:
    def __init__(self, source: Path, *, read_only: bool = False) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "repo"
        shutil.copytree(source, self.root)
        config = SecdiagramConfig()
        config.server.host = "127.0.0.1"
        config.server.port = 0
        config.server.insecure_no_auth = True
        config.server.read_only = read_only
        self.server = create_server(self.root, config)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.temp.cleanup()

    def get(self, path: str) -> tuple[int, str]:
        with urllib.request.urlopen(self.base_url + path, timeout=60) as response:
            return response.status, response.read().decode("utf-8")

    def post(
        self,
        path: str,
        payload: dict[str, object] | None = None,
        *,
        origin: str | None = None,
    ) -> tuple[int, str]:
        body = json.dumps(payload or {}).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if origin is not None:
            headers["Origin"] = origin
        request = urllib.request.Request(
            self.base_url + path,
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.status, response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, exc.read().decode("utf-8")
            finally:
                exc.close()


class StudioServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.studio = _StudioServer(FIXTURE)

    def tearDown(self) -> None:
        self.studio.close()

    def test_investigation_lifecycle_evidence_and_handoff(self) -> None:
        path = "/api/v1/studio/investigations"
        _, queue = self.studio.get(path)
        finding = json.loads(queue)["items"][0]
        _, payload = self.studio.get(f"{path}?id={quote(finding['id'])}")
        view = json.loads(payload)
        self.assertEqual(view["status"], "open")
        refs = view["current"]["evidence"]
        self.assertTrue(refs)
        decision = {
            "id": view["id"], "revision": view["revision"], "fingerprint": view["current"]["fingerprint"],
            "status": "investigating", "note": "Review the fixture evidence.", "evidence": refs[:1],
        }
        self.assertEqual(self.studio.post(path, decision, origin="https://example.invalid")[0], 403)
        self.assertEqual(self.studio.post(path, {**decision, "evidence": ["made_up.py:1"]})[0], 400)
        self.assertEqual(self.studio.post(path, decision)[0], 200)
        self.assertEqual(self.studio.post(path, decision)[0], 409)
        self.assertEqual(self.studio.post(path, {
            **decision, "revision": 1, "status": "confirmed", "evidence": [],
        })[0], 400)
        self.assertEqual(self.studio.post(path, {
            **decision, "revision": 1, "status": "confirmed", "note": "Confirmed in fixture review.",
        })[0], 200)
        graph = self.studio.server.platform_state.get_analysis().graph
        graph.findings = [item for item in graph.findings if item.id != view["id"]]
        _, historical = self.studio.get(f"{path}?id={quote(view['id'])}")
        historical_case = json.loads(historical)
        self.assertTrue(historical_case["stale"])
        self.assertIsNone(historical_case["current"])
        self.assertEqual(self.studio.post(path, {
            **decision, "revision": 2, "status": "resolved", "note": "Verified the remediation.",
        })[0], 200)
        _, report = self.studio.get(f"{path}?report=json")
        case = json.loads(report)["cases"][0]
        self.assertEqual(case["status"], "resolved")
        self.assertTrue(case["stale"])
        self.assertEqual([event["to"] for event in case["history"]], ["investigating", "confirmed", "resolved"])
        _, markdown = self.studio.get(f"{path}?report=md")
        self.assertIn("Security assessment handoff", markdown)
        self.assertIn("Verified the remediation.", markdown)

    def test_investigation_ai_draft_requires_snapshot_citations(self) -> None:
        path = "/api/v1/studio/investigations"
        _, queue = self.studio.get(path)
        finding = json.loads(queue)["items"][0]
        _, detail = self.studio.get(f"{path}?id={quote(finding['id'])}")
        basis = json.loads(detail)["current"]
        ref = basis["evidence"][0]
        request = {"id": finding["id"], "fingerprint": basis["fingerprint"]}
        with mock.patch("secdiagram_core.server.generate_narrative", return_value=f"Review [[{ref}]].") as model:
            status, payload = self.studio.post(f"{path}/draft", request)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(payload)["citations"], [ref])
            graph = model.call_args.args[0]
            self.assertEqual(len(graph.findings), 1)
            self.assertFalse(graph.nodes)
            self.assertEqual(model.call_args.kwargs["base_url"], "http://127.0.0.1:11434")
            model.return_value = "Unsupported claim [[made_up.py:1]]."
            self.assertEqual(self.studio.post(f"{path}/draft", request)[0], 502)
        _, report = self.studio.get(f"{path}?report=json")
        self.assertEqual(json.loads(report)["cases"], [])

    def test_false_positive_can_be_recorded_from_open_and_reopened(self) -> None:
        path = "/api/v1/studio/investigations"
        _, queue = self.studio.get(path)
        finding = json.loads(queue)["items"][0]
        _, detail = self.studio.get(f"{path}?id={quote(finding['id'])}")
        view = json.loads(detail)
        basis = view["current"]
        decision = {
            "id": finding["id"], "revision": 0, "fingerprint": basis["fingerprint"],
            "status": "false_positive", "note": "Reviewed this synthetic case.", "evidence": basis["evidence"][:1],
        }
        self.assertEqual(self.studio.post(path, decision)[0], 200)
        _, active = self.studio.get(path)
        self.assertNotIn(finding["id"], {row["id"] for row in json.loads(active)["items"]})
        _, dismissed = self.studio.get(f"{path}?scope=dismissed")
        self.assertIn(finding["id"], {row["id"] for row in json.loads(dismissed)["items"]})
        graph = self.studio.server.platform_state.get_analysis().graph
        current = next(item for item in graph.findings if item.id == finding["id"])
        original_title = current.title
        current.title = "Changed finding evidence"
        _, active = self.studio.get(path)
        self.assertIn(finding["id"], {row["id"] for row in json.loads(active)["items"]})
        self.assertEqual(self.studio.post(path, {**decision, "revision": 1, "status": "investigating"})[0], 409)
        current.title = original_title
        self.assertEqual(self.studio.post(path, {**decision, "revision": 1, "status": "investigating"})[0], 200)
        _, active = self.studio.get(path)
        self.assertIn(finding["id"], {row["id"] for row in json.loads(active)["items"]})

    def test_studio_assets_and_status(self) -> None:
        status, html = self.studio.get("/studio")
        self.assertEqual(status, 200)
        self.assertIn("secdiagram Studio", html)
        self.assertIn("app.js", html)
        self.assertIn('class="skip-link"', html)
        self.assertIn('role="tablist"', html)

        asset_dir = Path(__file__).resolve().parent.parent / "secdiagram_core" / "studio_ui"
        for name in ("app.css", "app.js"):
            with self.subTest(asset=name):
                status, content = self.studio.get(f"/studio/{name}")
                self.assertEqual(status, 200)
                self.assertEqual(content, (asset_dir / name).read_text(encoding="utf-8"))
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.studio.get("/studio/../server.py")
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.studio.get("/studio/missing.js")
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()

        status, body = self.studio.get("/api/v1/studio/status")
        data = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(data["studio_dir"], ".secdiagram/studio")
        self.assertTrue(data["capabilities"]["offline_first"])
        self.assertTrue(data["capabilities"]["static_analysis_only"])
        self.assertEqual(data["capabilities"]["llm_providers"], ["ollama", "openai"])
        self.assertIn("sdlc", data)
        self.assertIn("overrides", data)
        self.assertIn("installer", data)

        status, body = self.studio.get("/api/v1/studio/sdlc")
        sdlc = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(len(sdlc["phases"]), 5)
        self.assertEqual(sdlc["progress"], {"done": 0, "total": 5})

        status, body = self.studio.get("/api/v1/studio/nodes")
        nodes = json.loads(body)
        self.assertEqual(status, 200)
        self.assertGreater(nodes["total"], 0)

    def test_studio_csp_allows_blob_preview(self) -> None:
        with urllib.request.urlopen(self.studio.base_url + "/studio", timeout=60) as response:
            csp = response.headers.get("Content-Security-Policy", "")
        self.assertIn("img-src 'self' data: blob:", csp)
        self.assertIn("script-src 'self';", csp)
        self.assertNotIn("cdn.jsdelivr.net", csp)

        with urllib.request.urlopen(self.studio.base_url + "/studio/app.js", timeout=60) as response:
            asset_csp = response.headers.get("Content-Security-Policy", "")
        self.assertEqual(asset_csp, csp)

    def test_nodes_are_bounded_and_filterable(self) -> None:
        _, body = self.studio.get("/api/v1/studio/nodes?limit=1000")
        all_nodes = json.loads(body)
        self.assertGreater(all_nodes["total"], 2)
        target = all_nodes["nodes"][0]["id"]

        status, body = self.studio.get("/api/v1/studio/nodes?limit=2&offset=1")
        page = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(page["limit"], 2)
        self.assertEqual(page["offset"], 1)
        self.assertEqual(page["total"], all_nodes["total"])
        self.assertEqual(page["returned"], min(2, page["total"] - 1))
        self.assertEqual(len(page["nodes"]), page["returned"])

        status, body = self.studio.get(
            f"/api/v1/studio/nodes?q={quote(target)}&limit=1"
        )
        filtered = json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(filtered["returned"], 1)
        self.assertEqual(filtered["nodes"][0]["id"], target)

    def test_sdlc_phase_flow_and_gate(self) -> None:
        status, body = self.studio.post(
            "/api/v1/studio/sdlc", {"action": "start", "phase": "discover"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["state"]["progress"], {"done": 0, "total": 5})

        status, _ = self.studio.post(
            "/api/v1/studio/sdlc", {"action": "start", "phase": "review"}
        )
        self.assertEqual(status, 400)

        status, _ = self.studio.post(
            "/api/v1/studio/sdlc",
            {"action": "complete", "phase": "discover", "evidence": "graph.json"},
        )
        self.assertEqual(status, 200)
        state_path = self.studio.root / ".secdiagram" / "studio" / "sdlc.json"
        self.assertTrue(state_path.is_file())
        persisted = json.loads(state_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted["phases"]["discover"]["status"], "done")

        status, _ = self.studio.post(
            "/api/v1/studio/sdlc", {"action": "start", "phase": "model"}
        )
        self.assertEqual(status, 200)

        status, _ = self.studio.post(
            "/api/v1/studio/sdlc", {"action": "start", "phase": "not-a-phase"}
        )
        self.assertEqual(status, 400)

    def test_overrides_round_trip(self) -> None:
        _, body = self.studio.get("/api/v1/studio/nodes")
        nodes = json.loads(body)["nodes"]
        first = nodes[0]["id"]
        second = nodes[1]["id"]

        status, body = self.studio.post(
            "/api/v1/studio/overrides",
            {
                "renames": {first: "Renamed Service"},
                "hidden": [second],
                "direction": "TB",
                "theme": "classic",
            },
        )
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["overrides"]["renames"], {first: "Renamed Service"})
        self.assertEqual(payload["summary"]["renames"], 1)

        status, body = self.studio.get("/api/v1/studio/overrides")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["overrides"]["direction"], "TB")

        status, diagram = self.studio.get("/api/v1/studio/diagram?direction=TB&theme=classic")
        self.assertEqual(status, 200)
        self.assertIn("flowchart", diagram)
        self.assertIn("TB", diagram)

        status, body = self.studio.post("/api/v1/studio/overrides", {"action": "reset"})
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["summary"]["has_changes"])

    def test_hidden_nodes_remain_editable(self) -> None:
        _, body = self.studio.get("/api/v1/studio/nodes")
        before = json.loads(body)
        hidden_id = before["nodes"][0]["id"]

        status, _ = self.studio.post(
            "/api/v1/studio/overrides",
            {"renames": {}, "hidden": [hidden_id]},
        )
        self.assertEqual(status, 200)

        _, body = self.studio.get("/api/v1/studio/nodes")
        after = json.loads(body)
        self.assertEqual(after["total"], before["total"])
        self.assertIn(hidden_id, {node["id"] for node in after["nodes"]})

        status, _ = self.studio.post(
            "/api/v1/studio/overrides",
            {"renames": {}, "hidden": []},
        )
        self.assertEqual(status, 200)

    def test_post_guards(self) -> None:
        status, body = self.studio.post("/api/v1/studio/installer", {})
        self.assertEqual(status, 403)
        self.assertIn("studio install", json.loads(body)["message"])

        status, body = self.studio.post(
            "/api/v1/studio/generate",
            {"provider": "openai", "base_url": "http://169.254.169.254"},
        )
        self.assertEqual(status, 400)
        self.assertIn("base_url", json.loads(body)["message"])

        status, _ = self.studio.post(
            "/api/v1/studio/generate", {"provider": "bogus"}
        )
        self.assertEqual(status, 400)
        status, _ = self.studio.post(
            "/api/v1/studio/generate", {"provider": "ollama", "template": "bogus"}
        )
        self.assertEqual(status, 400)

        status, body = self.studio.post(
            "/api/v1/studio/sdlc",
            {"action": "start", "phase": "discover"},
            origin="http://evil.example",
        )
        self.assertEqual(status, 403)
        self.assertIn("Cross-origin", json.loads(body)["message"])

        status, _ = self.studio.post(
            "/api/v1/studio/sdlc",
            {"action": "start", "phase": "discover"},
            origin=self.studio.base_url,
        )
        self.assertEqual(status, 200)

    def test_handoff_preview_and_blocked_write(self) -> None:
        status, markdown = self.studio.get("/api/v1/studio/handoff")
        self.assertEqual(status, 200)
        self.assertIn("Handoff complete: **no**", markdown)

        status, body = self.studio.post("/api/v1/studio/handoff", {"write": True})
        self.assertEqual(status, 409)
        self.assertIn("HandoffBlocked", json.loads(body)["error"])

        for phase in ("discover", "model", "secure", "review", "handoff"):
            status, _ = self.studio.post(
                "/api/v1/studio/sdlc", {"action": "start", "phase": phase}
            )
            self.assertEqual(status, 200, phase)
            status, _ = self.studio.post(
                "/api/v1/studio/sdlc",
                {"action": "complete", "phase": phase, "evidence": f"{phase}.json"},
            )
            self.assertEqual(status, 200, phase)

        status, body = self.studio.post("/api/v1/studio/handoff", {"write": True})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")
        studio_dir = self.studio.root / ".secdiagram" / "studio"
        self.assertTrue((studio_dir / "HANDOFF.md").is_file())
        self.assertTrue((studio_dir / "handoff.json").is_file())

    def test_render_success_and_unavailability_follow_renderer_outcome(self) -> None:
        for image_format, payload, content_type in (
            ("svg", b'<svg xmlns="http://www.w3.org/2000/svg"><text>mock diagram</text></svg>', "image/svg+xml"),
            ("png", b"\x89PNG\r\n\x1a\nmock_image_data", "image/png"),
        ):
            with self.subTest(format=image_format):
                def render(source, output, payload=payload, **kwargs):
                    output.write_bytes(payload)

                with mock.patch("secdiagram_core.server.render_image", side_effect=render) as renderer:
                    with urllib.request.urlopen(self.studio.base_url + f"/api/v1/studio/render?format={image_format}&detail=high-level", timeout=60) as response:
                        self.assertEqual(response.status, 200)
                        self.assertEqual(response.headers["Content-Type"], content_type)
                        self.assertEqual(response.read(), payload)
                renderer.assert_called_once()
                self.assertIn("flowchart", renderer.call_args.args[0])
                self.assertEqual(renderer.call_args.kwargs, {"image_format": image_format, "provider": "local", "timeout": 30.0, "offline": True})

        with mock.patch("secdiagram_core.server.render_image", side_effect=ImageRenderError("mock renderer unavailable")) as renderer:
            with self.assertRaises(urllib.error.HTTPError) as caught:
                self.studio.get("/api/v1/studio/render?format=svg&detail=high-level")
            try:
                self.assertEqual(caught.exception.code, 503)
                error = json.loads(caught.exception.read())
                self.assertEqual(error, {"error": "RenderUnavailable", "message": "mock renderer unavailable"})
            finally:
                caught.exception.close()
        renderer.assert_called_once()


class StudioReadOnlyTests(unittest.TestCase):
    def test_read_only_blocks_state_changes(self) -> None:
        studio = _StudioServer(FIXTURE, read_only=True)
        try:
            status, body = studio.post(
                "/api/v1/studio/sdlc", {"action": "start", "phase": "discover"}
            )
            self.assertEqual(status, 403)
            self.assertIn("read-only", json.loads(body)["message"])

            status, _ = studio.post(
                "/api/v1/studio/overrides", {"renames": {}, "hidden": []}
            )
            self.assertEqual(status, 403)

            status, _ = studio.post("/api/v1/studio/handoff", {"write": True})
            self.assertEqual(status, 403)
            status, _ = studio.post("/api/v1/studio/investigations")
            self.assertEqual(status, 403)
            self.assertEqual(studio.get("/api/v1/studio/investigations?report=json")[0], 200)

            self.assertFalse((studio.root / ".secdiagram" / "studio" / "sdlc.json").exists())
        finally:
            studio.close()


if __name__ == "__main__":
    unittest.main()
