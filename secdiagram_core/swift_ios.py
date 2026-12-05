"""Static native Apple project inventory and defensive iOS checks."""

from __future__ import annotations

import json
import plistlib
import re
from bisect import bisect_right
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from xml.parsers.expat import ExpatError

from .model import Finding, Graph, Loc, Node, stable_id
from .polyglot_index import PolyglotIndex

_MAX_MANIFEST = 2 * 1024 * 1024
_APPLE_MODULES = frozenset({
    "SwiftUI", "UIKit", "SwiftData", "CoreData", "Foundation", "Combine", "Vision", "VisionKit",
    "CoreLocation", "CoreText", "UserNotifications", "LocalAuthentication", "Security", "StoreKit",
    "CloudKit", "WidgetKit", "BackgroundTasks", "WebKit", "AVFoundation", "PhotosUI", "AuthenticationServices",
})
_PACKAGE_URL = re.compile(
    r'(?:\.package\s*\(\s*(?:name\s*:\s*"[^"\r\n]+"\s*,\s*)?(?:url|path)\s*:|repositoryURL\s*=)\s*"([^"\r\n]+)"'
)
_POD = re.compile(r"(?m)^\s*pod\s+['\"]([A-Za-z0-9_.+/-]+)['\"](?:\s*,\s*['\"]([^'\"]+)['\"])?")
_POD_LOCK = re.compile(r"(?m)^  - ([\w.+/-]+) \(([^)\r\n]+)\):?\s*$")
_XCODE_SETTING = re.compile(r"(?m)^\s*(IPHONEOS_DEPLOYMENT_TARGET|PRODUCT_BUNDLE_IDENTIFIER|INFOPLIST_FILE)\s*=\s*([^;\r\n]{1,160});")


def _read(root: Path, relative: str) -> bytes | None:
    try:
        path = (root / relative).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file():
            return None
        with path.open("rb") as handle:
            raw = handle.read(_MAX_MANIFEST + 1)
    except (OSError, ValueError):
        return None
    return raw if len(raw) <= _MAX_MANIFEST else None


def _package_name(value: str) -> str:
    try:
        path = urlsplit(value).path.rsplit("/", 1)[-1]
    except ValueError:
        return ""
    name = path.removesuffix(".git")
    return name if re.fullmatch(r"[A-Za-z0-9_.+-]{1,120}", name) else ""


def _finding(path: str, line: int, rule: str, title: str, message: str, category: str, cwe: str) -> Finding:
    return Finding(
        stable_id("swift-finding", path, str(line), rule, message), category, "medium", title, message,
        cwe=cwe, confidence=0.85, evidence=[Loc(path, line)], metadata={"rule_id": rule},
        recommendation="Review the effective release configuration and use the most restrictive setting that meets the app's requirements.",
    )


def _plist_findings(path: str, text: str, data: dict[str, Any]) -> list[Finding]:
    findings = []
    positions = [match.start() for match in re.finditer("\n", text)]
    lines: dict[str, int] = {}
    for match in re.finditer(r"<key>\s*([^<]+?)\s*</key>", text):
        lines.setdefault(match[1], bisect_right(positions, match.start()) + 1)
    ats = data.get("NSAppTransportSecurity")
    if isinstance(ats, dict):
        for key in ("NSAllowsArbitraryLoads", "NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia"):
            if ats.get(key) is True:
                findings.append(_finding(
                    path, lines.get(key, 1), "IOS-ATS", "App Transport Security exception",
                    f"{key} is enabled. Review its effective scope on the deployment target.", "tls", "CWE-319",
                ))
        domains = ats.get("NSExceptionDomains")
        if isinstance(domains, dict):
            for domain, options in sorted(domains.items()):
                if isinstance(options, dict) and options.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                    findings.append(_finding(
                        path, lines.get(domain, 1), "IOS-ATS-DOMAIN", "Domain permits insecure HTTP",
                        f"The ATS exception for {domain} permits cleartext HTTP.", "tls", "CWE-319",
                    ))
    if path.endswith(".entitlements") and data.get("get-task-allow") is True:
        findings.append(_finding(
            path, lines.get("get-task-allow", 1), "IOS-DEBUG-ENTITLEMENT", "Debug entitlement enabled",
            "Verify that get-task-allow is restricted to development signing profiles.", "misconfig", "CWE-489",
        ))
    return findings


def _dependency_rows(name: str, text: str) -> list[tuple[str, str, str, int]]:
    rows: list[tuple[str, str, str, int]] = []
    positions = [match.start() for match in re.finditer("\n", text)]
    if name in {"Package.swift", "project.pbxproj"}:
        for match in _PACKAGE_URL.finditer(text):
            if package := _package_name(match[1]):
                rows.append(("swiftpm", package, "", bisect_right(positions, match.start()) + 1))
    elif name == "Package.resolved":
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return rows
        if not isinstance(data, dict):
            return rows
        legacy = data.get("object")
        pins = legacy.get("pins", []) if isinstance(legacy, dict) else data.get("pins", [])
        if isinstance(pins, list):
            for pin in pins:
                if not isinstance(pin, dict) or not isinstance(pin.get("state"), dict):
                    continue
                location = str(pin.get("location") or pin.get("repositoryURL") or "")
                package = _package_name(str(pin.get("identity") or pin.get("package") or location))
                version = str(pin["state"].get("version") or pin["state"].get("revision") or "")
                if package:
                    rows.append(("swiftpm", package, version, 1))
    elif name == "Podfile":
        rows.extend(("cocoapods", match[1], "", bisect_right(positions, match.start()) + 1) for match in _POD.finditer(text))
    elif name == "Podfile.lock":
        start = re.search(r"(?m)^PODS:\s*$", text)
        if start:
            rest = text[start.end():]
            boundary = re.search(r"(?m)^\S", rest)
            section = rest[:boundary.start()] if boundary else rest
            rows.extend(("cocoapods", match[1], match[2], bisect_right(positions, start.end() + match.start()) + 1)
                        for match in _POD_LOCK.finditer(section))
    return rows


def index_ios(root: Path, files: list[str], index: PolyglotIndex, graph: Graph, *, security: bool) -> list[Finding]:
    swift = [pf for pf in index.files.values() if pf.language == "swift"]
    manifests = [
        path for path in sorted(files)
        if path.rsplit("/", 1)[-1] in {"Package.swift", "Package.resolved", "Podfile", "Podfile.lock", "project.pbxproj"}
        or path.endswith((".plist", ".entitlements", ".xcprivacy", ".xcstrings"))
    ]
    if not swift and not any(path.endswith(("project.pbxproj", "Package.resolved", "Podfile", "Podfile.lock"))
                             for path in manifests):
        return []
    frameworks = sorted({name for pf in swift for name, _ in pf.imports if name in _APPLE_MODULES})
    localizations = {part[:-6] for path in files for part in path.split("/")[:-1] if part.endswith(".lproj")}
    projects: list[dict[str, Any]] = []
    packages: list[dict[str, Any]] = []
    inventory: list[dict[str, Any]] = []
    resources: list[dict[str, Any]] = []
    findings: list[Finding] = []
    for path in manifests:
        raw = _read(root, path)
        if raw is None:
            continue
        text = raw.decode("utf-8", errors="replace")
        basename = path.rsplit("/", 1)[-1]
        if basename == "project.pbxproj":
            settings: dict[str, set[str]] = {}
            for match in _XCODE_SETTING.finditer(text):
                settings.setdefault(match[1], set()).add(match[2].strip().strip('"'))
            target_section = text.partition("/* Begin PBXNativeTarget section */")[2].partition(
                "/* End PBXNativeTarget section */",
            )[0]
            targets = [
                name.strip().strip('"') for name in re.findall(r"(?m)^\s*name\s*=\s*([^;\r\n]{1,120});", target_section)
            ]
            projects.append({"path": path, "targets": sorted(set(targets)),
                             "settings": {key: sorted(values) for key, values in sorted(settings.items())}})
            graph.add_node(Node(
                stable_id("swift-xcode-project", path), "infra", Path(path).parent.name,
                path, path, 1, attrs={"language": "swift", "kind": "xcode_project"},
            ))
        elif basename == "Package.swift":
            package_source = index.files[path].code if path in index.files else text
            package_name = re.search(r'\bPackage\s*\(\s*name\s*:\s*"([^"\r\n]{1,120})"', package_source)
            packages.append({
                "path": path, "name": package_name[1] if package_name else None,
                "targets": sorted(set(re.findall(
                    r'\.(?:target|testTarget|executableTarget|binaryTarget|systemLibrary)\s*\(\s*name\s*:\s*"([^"\r\n]{1,120})"',
                    package_source,
                ))),
            })
        if path.endswith(".xcstrings"):
            try:
                catalog = json.loads(text)
            except (ValueError, RecursionError):
                continue
            if isinstance(catalog, dict):
                language = catalog.get("sourceLanguage")
                if isinstance(language, str):
                    localizations.add(language)
                entries = catalog.get("strings")
                if isinstance(entries, dict):
                    for entry in entries.values():
                        if isinstance(entry, dict) and isinstance(entry.get("localizations"), dict):
                            localizations.update(entry["localizations"])
        if path.endswith((".plist", ".entitlements", ".xcprivacy")):
            try:
                plist = plistlib.loads(raw)
            except (OSError, ValueError, OverflowError, RecursionError, ExpatError):
                continue
            if isinstance(plist, dict):
                resource: dict[str, Any] = {"path": path, "kind": Path(path).suffix.lstrip("."), "keys": sorted(plist)}
                if path.endswith(".xcprivacy"):
                    resource["tracking_declared"] = plist.get("NSPrivacyTracking") is True
                    privacy_apis = plist.get("NSPrivacyAccessedAPITypes")
                    resource["required_reason_apis"] = sorted({
                        item["NSPrivacyAccessedAPIType"]
                        for item in privacy_apis
                        if isinstance(item, dict) and isinstance(item.get("NSPrivacyAccessedAPIType"), str)
                    }) if isinstance(privacy_apis, list) else []
                resources.append(resource)
                if security:
                    file_findings = _plist_findings(path, text, plist)
                    if file_findings:
                        owner = graph.add_node(Node(stable_id("ios-resource", path), "infra", basename, path, path, 1,
                                                    attrs={"language": "swift", "kind": resource["kind"]}))
                        for finding in file_findings:
                            finding.node_id = owner.id
                        findings.extend(file_findings)
        manifest_code = index.files[path].code if basename == "Package.swift" and path in index.files else text
        dependencies = _dependency_rows(basename, manifest_code)
        if dependencies:
            manifest = graph.add_node(Node(
                stable_id("swift-manifest", path), "module", basename, path, path, 1,
                attrs={"language": "swift", "kind": "dependency_manifest"},
            ))
            for manager, package, version, line in sorted(set(dependencies)):
                row = {"ecosystem": manager, "package": package, "version": version or None, "path": path, "line": line}
                inventory.append(row)
                node = graph.add_node(Node(
                    stable_id("swift-dependency", manager, package.lower(), version), "dependency", package,
                    f"{manager}:{package}" + (f"@{version}" if version else ""), path, line,
                    attrs={**row, "language": "swift"},
                ))
                graph.add_edge(manifest.id, node.id, "depends_on", evidence=[Loc(path, line)])
    for pf in swift:
        if not security or "Security" not in {name for name, _ in pf.imports}:
            continue
        for match in re.finditer(r"\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b", pf.masked):
            findings.append(_finding(
                pf.path, pf.line_of(match.start()), "IOS-KEYCHAIN-ACCESSIBILITY", "Deprecated Keychain accessibility",
                "The accessibility constant permits access regardless of device lock state.", "misconfig", "CWE-922",
            ))
    graph.meta["swift"] = {
        "frameworks": frameworks, "localizations": sorted(localizations - {"Base"}),
        "xcode_projects": projects, "packages": packages, "dependencies": inventory, "resources": resources,
        "xcode_workspaces": sorted(path for path in files if path.endswith(".xcworkspace/contents.xcworkspacedata")),
        "security_checks": ["app_transport_security", "debug_entitlements", "keychain_accessibility"] if security else [],
    }
    return findings
