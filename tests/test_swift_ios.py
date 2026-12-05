"""Swift scanner, export, and Studio integration using a synthetic iOS pilot."""

from __future__ import annotations

import json
import plistlib
import tempfile
import unittest
from pathlib import Path

from secdiagram_core import analyze
from secdiagram_core.cli import main
from secdiagram_core.high_level import build_high_level_architecture
from secdiagram_core.polyglot_index import parse_polyglot_file
from tests.test_studio_server import _StudioServer

SOURCES = {
    "Demo.xcodeproj/project.pbxproj": (
        "/* Begin PBXNativeTarget section */\n name = Demo;\n/* End PBXNativeTarget section */\n"
        "IPHONEOS_DEPLOYMENT_TARGET = 17.0;\nPRODUCT_BUNDLE_IDENTIFIER = com.example.demo;\n"
    ),
    "Demo/App.swift": """
import SwiftUI
@main
struct DemoApp: App {
    var body: some Scene { WindowGroup { LedgerView() } }
}
""",
    "Demo/Views/LedgerView.swift": """
import SwiftUI
import SwiftData
struct LedgerView: View {
    @Query private var entries: [LedgerEntry]
    let model: LedgerViewModel
    var body: some View { Text("Ledger") }
}
""",
    "Demo/ViewModels/LedgerViewModel.swift": """
import Combine
@MainActor
final class LedgerViewModel: BaseViewModel {
    let service: DataService
    func reload() { service.load() }
}
class BaseViewModel: ObservableObject {}
""",
    "Demo/Services/DataService.swift": """
import SwiftData
import Vision
import LocalAuthentication
import CoreLocation
import CoreText
import UserNotifications
protocol DataService { func load() }
final class SwiftDataService: DataService {
    var entry: LedgerEntry
    func load() {}
}
""",
    "Demo/Models/LedgerEntry.swift": """
import SwiftData
import Foundation
@Model
final class LedgerEntry { var amount: Decimal }
""",
    "Demo/Resources/en.lproj/Localizable.strings": '"ledger" = "Ledger";',
    "Demo/Resources/km.lproj/Localizable.strings": '"ledger" = "បញ្ជី";',
    "Packages/Tools/Package.swift": """
import PackageDescription
let package = Package(name: "Tools", dependencies: [
    .package(url: "https://example.invalid/support.git", from: "1.0.0"),
], targets: [.target(name: "Tools")])
""",
    "Demo.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved": json.dumps({
        "version": 3, "pins": [{"identity": "support", "state": {"version": "1.2.3"}}],
    }),
    "Podfile": "platform :ios, '17.0'\ntarget 'Demo' do\n  pod 'ExampleKit'\nend\n",
    "Podfile.lock": "PODS:\n  - ExampleKit (2.0.0)\n\nDEPENDENCIES:\n  - ExampleKit\n",
    ".build/ignored.swift": "struct ShouldNotAppear {}",
    "Pods/ignored.swift": "struct ShouldNotAppear {}",
}


class SwiftTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.workspace = Path(folder.name)
        self.root = self.workspace / "demo"
        for path, content in SOURCES.items():
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        (self.root / "Demo/Info.plist").write_bytes(plistlib.dumps({
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoadsInWebContent": True},
        }))
        (self.root / "Demo/PrivacyInfo.xcprivacy").write_bytes(plistlib.dumps({
            "NSPrivacyTracking": False, "NSPrivacyAccessedAPITypes": [
                {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults"},
            ],
        }))

    def test_pipeline_and_graph_evidence(self) -> None:
        result = analyze(self.root)
        graph = result.graph
        self.assertEqual(graph.validation_errors(), [])
        meta = graph.meta["swift"]
        self.assertEqual(meta["localizations"], ["en", "km"])
        self.assertEqual(meta["xcode_projects"][0]["targets"], ["Demo"])
        self.assertEqual(meta["xcode_projects"][0]["settings"]["IPHONEOS_DEPLOYMENT_TARGET"], ["17.0"])
        self.assertEqual(meta["packages"][0]["targets"], ["Tools"])
        self.assertIn("LocalAuthentication", meta["frameworks"])
        self.assertIn("Vision", meta["frameworks"])
        self.assertIn(("swiftpm", "support", "1.2.3"), {
            (row["ecosystem"], row["package"], row["version"]) for row in meta["dependencies"]
        })
        self.assertIn(("cocoapods", "ExampleKit", "2.0.0"), {
            (row["ecosystem"], row["package"], row["version"]) for row in meta["dependencies"]
        })
        nodes = {node.qualname: node for node in graph.nodes.values()}
        self.assertNotIn("ShouldNotAppear", nodes)
        self.assertEqual(nodes["DemoApp"].attrs["role"], "mobile_entrypoint")
        self.assertIn("MainActor", nodes["LedgerViewModel"].attrs["annotations"])
        edges = {(graph.nodes[e.src].qualname, graph.nodes[e.dst].qualname, e.kind) for e in graph.edges}
        self.assertIn(("LedgerView", "LedgerEntry", "uses"), edges)
        self.assertIn(("LedgerViewModel.reload", "DataService.load", "calls"), edges)
        self.assertIn(("DemoApp.body", "LedgerView", "instantiates"), edges)
        architecture = build_high_level_architecture(self.root, graph)
        self.assertIn("SwiftData models", {s.name for s in architecture.subsystems})
        self.assertEqual(architecture.languages, {"Swift"})
        self.assertTrue(any(f.metadata.get("rule_id") == "IOS-ATS" for f in graph.findings))
        self.assertFalse(analyze(self.root, security=False).graph.findings)

    def test_offline_cli_outputs(self) -> None:
        out = self.workspace / "out"
        args = ["--dir", str(self.root), "--out", str(out), "--offline", "--format", "json,md,mermaid,sarif"]
        self.assertEqual(main(args), 0)
        output = json.loads((out / "graph.json").read_text(encoding="utf-8"))
        self.assertIn("swift", output["meta"]["analysis"]["coverage"]["by_language"])
        self.assertIn("SwiftUI", (out / "diagram-highlevel.mmd").read_text(encoding="utf-8"))
        sarif = json.loads((out / "security.sarif").read_text(encoding="utf-8"))
        self.assertTrue(any(row["ruleId"] == "IOS-ATS" for row in sarif["runs"][0]["results"]))

    def test_native_xcode_app_without_package_managers(self) -> None:
        for path in SOURCES:
            if Path(path).name in {"Package.swift", "Package.resolved", "Podfile", "Podfile.lock"}:
                (self.root / path).unlink()
        graph = analyze(self.root).graph
        self.assertEqual(graph.meta["swift"]["dependencies"], [])
        self.assertEqual(graph.meta["swift"]["packages"], [])
        self.assertTrue(any(node.attrs.get("role") == "mobile_entrypoint" for node in graph.nodes.values()))

    def test_studio_sees_swift_metadata_and_finding(self) -> None:
        server = _StudioServer(self.root)
        self.addCleanup(server.close)
        _, response = server.get("/api/v1/summary")
        self.assertEqual(json.loads(response)["swift"]["localizations"], ["en", "km"])
        _, response = server.get("/api/v1/studio/investigations")
        self.assertTrue(any("Transport Security" in item["title"] for item in json.loads(response)["items"]))
        _, svg = server.get("/api/v1/studio/architecture.svg")
        self.assertIn("DemoApp", svg)

    def test_nested_comments_and_swift_strings_are_masked(self) -> None:
        parsed = parse_polyglot_file("Input.swift", '''/* outer /* inner */ class Fake {} */
let text = #"""
struct FakeRaw { }
"""#
struct Actual {}
''')
        self.assertIsNotNone(parsed)
        self.assertEqual([symbol.name for symbol in parsed.symbols], ["Actual"])
