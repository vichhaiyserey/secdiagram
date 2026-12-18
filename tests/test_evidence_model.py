from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from secdiagram_core.evidence_model import (
    EvidenceSnapshotError,
    build_evidence_snapshot,
    canonical_finding,
    correlation_key,
    dedupe_key,
    finding_type,
    group_findings,
    load_evidence_snapshot,
    load_lifecycle,
    verify_evidence_snapshot,
    write_evidence_snapshot,
)
from secdiagram_core.model import Finding, Graph, Loc


def _graph(*findings: Finding) -> Graph:
    graph = Graph()
    graph.meta.update(
        {
            "name": "demo",
            "commit": "a" * 40,
            "branch": "main",
            "dirty": False,
            "config_hash": "config-1",
        }
    )
    graph.findings = list(findings)
    return graph


def _finding(**overrides: object) -> Finding:
    values = {
        "id": "finding-1",
        "category": "sql",
        "severity": "high",
        "title": "SQL injection",
        "message": "Request input reaches a SQL sink.",
        "cwe": "CWE-89",
        "evidence": [Loc("app.py", 10)],
        "source": "secdiagram",
    }
    values.update(overrides)
    return Finding(**values)  # type: ignore[arg-type]


class CanonicalFindingTests(unittest.TestCase):
    def test_finding_type_covers_every_evidence_family(self) -> None:
        cases = {
            "sast": _finding(),
            "sca": _finding(source="trivy", category="dependency", external_id="CVE-2026-0001"),
            "dast": _finding(source="zap", category="xss"),
            "iac": _finding(category="container"),
            "secret": _finding(category="secret"),
            "runtime": _finding(category="runtime"),
        }
        for expected, finding in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(finding_type(finding), expected)

    def test_dedupe_key_is_stable_and_source_specific(self) -> None:
        first = _finding(source="secdiagram")
        second = _finding(source="sonarqube", external_id="rule-1")
        equivalent = _finding(source="secdiagram")
        self.assertEqual(dedupe_key(first, "prod"), dedupe_key(equivalent, "prod"))
        self.assertEqual(correlation_key(first, "prod"), correlation_key(second, "prod"))
        self.assertNotEqual(dedupe_key(first, "prod"), dedupe_key(second, "prod"))
        self.assertNotEqual(dedupe_key(first, "prod"), dedupe_key(first, "staging"))

    def test_canonical_record_exposes_required_fields(self) -> None:
        record = canonical_finding(
            _finding(
                trace=[Loc("app.py", 4), Loc("app.py", 10)],
                assessment={"priority": "P0", "score": 9.4, "recommended_action": "fix"},
                remediation={"summary": "Parameterize", "actions": ["bind parameters"], "commands": []},
            ),
            environment="prod",
        )
        self.assertEqual(record["model"], "canonical-finding/v1")
        self.assertEqual(record["type"], "sast")
        self.assertEqual(record["evidence_state"], "static_corroborated")
        self.assertEqual(record["environment"], "prod")
        self.assertEqual(record["finding_id"], "finding-1")
        self.assertEqual(record["cwe"], "CWE-89")
        self.assertEqual(record["sink"], {"path": "app.py", "line": 10, "col": 0})
        self.assertEqual(record["risk"]["priority"], "P0")
        self.assertEqual(record["remediation"]["summary"], "Parameterize")

    def test_evidence_states_are_explicit(self) -> None:
        cases = {
            "unverified": _finding(),
            "static_corroborated": _finding(trace=[Loc("app.py", 4), Loc("app.py", 10)]),
            "runtime_observed": _finding(source="nuclei", category="sql"),
            "advisory_corroborated": _finding(
                source="trivy",
                category="dependency",
                external_id="CVE-2026-0001",
                metadata={"validation": {"sources": ["kev"], "known_exploited": True}},
            ),
            "accepted": _finding(baseline=True),
            "fixed": _finding(metadata={"fixed_in_inventory": True}),
            "retest_required": _finding(metadata={"fix_commit": "abc123"}),
        }
        for expected, finding in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(canonical_finding(finding)["evidence_state"], expected)

    def test_group_findings_correlates_sources_without_losing_dedupe_keys(self) -> None:
        sast = _finding(source="secdiagram", trace=[Loc("app.py", 4), Loc("app.py", 10)])
        sonar = _finding(id="finding-2", source="sonarqube", external_id="rule-1")
        records = group_findings(_graph(sast, sonar))
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["sources"], ["secdiagram", "sonarqube"])
        self.assertEqual(record["finding_ids"], ["finding-1", "finding-2"])
        self.assertEqual(len(record["dedupe_keys"]), 2)
        self.assertTrue(record["lifecycle"]["stages"]["correlated"])
        self.assertTrue(record["lifecycle"]["stages"]["verified"])


class EvidenceSnapshotTests(unittest.TestCase):
    def test_snapshot_identity_covers_repository_and_tool_metadata(self) -> None:
        graph = _graph(_finding())
        first = build_evidence_snapshot(graph)
        graph.meta["branch"] = "different"
        second = build_evidence_snapshot(graph)
        self.assertNotEqual(first["snapshot_id"], second["snapshot_id"])
        second["meta"]["tool_version"] = "tampered"
        self.assertTrue(verify_evidence_snapshot(second))

    def test_snapshot_writer_rejects_invalid_destination_name(self) -> None:
        snapshot = build_evidence_snapshot(_graph(_finding()))
        snapshot["snapshot_id"] = "../outside"
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(EvidenceSnapshotError):
            write_evidence_snapshot(snapshot, Path(tmp) / "snapshots")

    def test_group_findings_preserves_different_occurrences(self) -> None:
        first = _finding(evidence=[Loc("app.py", 10)])
        second = _finding(id="finding-2", evidence=[Loc("app.py", 20)])
        self.assertEqual(len(group_findings(_graph(first, second))), 2)

    def test_group_findings_preserves_distinct_columns_on_same_line(self) -> None:
        first = _finding(evidence=[Loc("app.py", 10, 4)])
        second = _finding(id="finding-2", evidence=[Loc("app.py", 10, 22)])
        self.assertEqual(len(group_findings(_graph(first, second))), 2)

    def test_snapshot_hashes_reports_and_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "trivy.json"
            report.write_text('{"Results": []}', encoding="utf-8")
            snapshot = build_evidence_snapshot(
                _graph(_finding()),
                report_files={"trivy": report},
            )
            self.assertEqual(snapshot["kind"], "secdiagram-evidence-snapshot")
            self.assertEqual(snapshot["finding_count"], 1)
            self.assertEqual(
                snapshot["reports"][0]["sha256"],
                hashlib.sha256(report.read_bytes()).hexdigest(),
            )
            self.assertEqual(verify_evidence_snapshot(snapshot), [])

    def test_snapshot_is_content_addressed_and_immutable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snapshot = build_evidence_snapshot(_graph(_finding()))
            path = write_evidence_snapshot(snapshot, Path(tmp) / "snapshots")
            self.assertEqual(path.name, f"{snapshot['snapshot_id']}.json")
            self.assertEqual(write_evidence_snapshot(snapshot, Path(tmp) / "snapshots"), path)
            tampered = json.loads(path.read_text(encoding="utf-8"))
            tampered["findings"][0]["title"] = "changed"
            with self.assertRaises(EvidenceSnapshotError):
                write_evidence_snapshot(tampered, Path(tmp) / "snapshots")
            self.assertEqual(load_evidence_snapshot(path), snapshot)

    def test_verification_detects_tampering(self) -> None:
        snapshot = build_evidence_snapshot(_graph(_finding()))
        snapshot["canonical_sha256"] = "0" * 64
        self.assertIn(
            "canonical_sha256 does not match the snapshot findings",
            verify_evidence_snapshot(snapshot),
        )
        snapshot["findings"][0]["title"] = "changed"
        errors = verify_evidence_snapshot(snapshot)
        self.assertIn("canonical_sha256 does not match the snapshot findings", errors)
        self.assertIn("snapshot_id does not match the canonical snapshot content", errors)

    def test_load_lifecycle_accepts_wrapped_and_flat_documents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lifecycle.json"
            path.write_text(
                json.dumps({"version": 1, "findings": {"finding-1": {"owner": "alice"}}}),
                encoding="utf-8",
            )
            self.assertEqual(load_lifecycle(path), {"finding-1": {"owner": "alice"}})
            path.write_text(json.dumps({"finding-1": {"owner": "bob"}}), encoding="utf-8")
            self.assertEqual(load_lifecycle(path), {"finding-1": {"owner": "bob"}})


if __name__ == "__main__":
    unittest.main()
