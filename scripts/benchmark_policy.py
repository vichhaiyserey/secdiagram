"""Measure scan-level CI decisions using the offline shadow-policy CLI."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from secdiagram_core import __version__  # noqa: E402
from secdiagram_core.cli import main as scan  # noqa: E402
from secdiagram_core.policy import POLICY_VERSION  # noqa: E402

DEFAULT_MANIFEST = ROOT / "tests" / "fixtures" / "shadow_policy.json"
REPORT_FLAGS = {"zap_report": "--zap-report", "nuclei_report": "--nuclei-report"}


@dataclass(frozen=True)
class Case:
    id: str
    root: Path
    expected_block: bool
    reason: str
    reports: tuple[tuple[str, Path], ...]


def _local_path(base: Path, value: object, *, directory: bool) -> Path:
    if not isinstance(value, str) or not value.strip() or Path(value).is_absolute():
        raise ValueError("case paths must be relative to the manifest")
    path = (base / value).resolve()
    if not path.is_relative_to(base):
        raise ValueError(f"case path leaves the manifest directory: {value}")
    if not (path.is_dir() if directory else path.is_file()):
        raise ValueError(f"case path has the wrong type or is missing: {value}")
    return path


def load_cases(manifest: Path) -> list[Case]:
    manifest = manifest.resolve()
    allowed_roots = (ROOT.resolve(), Path.cwd().resolve())
    if not any(manifest.is_relative_to(root) for root in allowed_roots):
        raise ValueError("manifest must be inside the repository or current directory")
    if not manifest.is_file():
        raise ValueError("manifest is missing or not a file")
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list) or not data["cases"]:
        raise ValueError("manifest must contain a nonempty cases array")
    base = manifest.parent
    result: dict[str, Case] = {}
    for row in data["cases"]:
        if not isinstance(row, dict) or set(row) - {"id", "root", "expected_block", "reason", *REPORT_FLAGS}:
            raise ValueError("invalid case fields")
        case_id, expected, reason = row.get("id"), row.get("expected_block"), row.get("reason")
        if not isinstance(case_id, str) or not case_id.strip() or case_id in result:
            raise ValueError("each case needs a unique nonempty id")
        if not isinstance(expected, bool) or not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"{case_id} needs a Boolean expected_block and a reason")
        result[case_id] = Case(
            case_id,
            _local_path(base, row.get("root"), directory=True),
            expected,
            reason,
            tuple((flag, _local_path(base, row[key], directory=False))
                  for key, flag in REPORT_FLAGS.items() if key in row),
        )
    return [result[case_id] for case_id in sorted(result)]


def _run_case(case: Case, out: Path) -> dict[str, Any]:
    args = [
        "--dir", str(case.root), "--out", str(out), "--format", "json",
        "--policy", "shadow", "--offline", "--no-cache", "--quiet", "--jobs", "1",
    ]
    for flag, path in case.reports:
        args.extend((flag, str(path)))
    diagnostics = io.StringIO()
    with contextlib.redirect_stdout(diagnostics), contextlib.redirect_stderr(diagnostics):
        status = scan(args)
    if status:
        raise ValueError(f"{case.id} shadow scan exited with {status}\n{diagnostics.getvalue().strip()}")
    graph = json.loads((out / "graph.json").read_text(encoding="utf-8"))
    metadata = graph["meta"]
    health = metadata.get("health", {})
    language_coverage = health.get("coverage", {}).get("by_language", {})
    if (
        health.get("complete") is not True
        or not health.get("files_discovered")
        or metadata.get("unsupported_security_languages")
        or any(language.get("unindexed") for language in language_coverage.values())
    ):
        raise ValueError(f"{case.id} scan coverage is incomplete or empty")
    policy = metadata.get("policy", {})
    if policy.get("mode") != "shadow":
        raise ValueError(f"{case.id} scan did not produce a shadow policy decision")
    blocks = sorted(
        item["id"] for item in graph["findings"]
        if item.get("enforcement") == "block" and not item.get("baseline")
    )
    return {
        "id": case.id,
        "expected_block": case.expected_block,
        "reason": case.reason,
        "would_block": bool(blocks),
        "block_ids": blocks,
        "review_findings": policy["decisions"].get("review", 0),
        "shadow_exit_code": status,
    }


def _per_100(count: int, total: int) -> float | None:
    return round(100 * count / total, 2) if total else None


def benchmark(manifest: Path) -> dict[str, Any]:
    cases = load_cases(manifest)
    with tempfile.TemporaryDirectory(prefix="secdiagram-shadow-policy-") as directory:
        rows = [_run_case(case, Path(directory) / str(index)) for index, case in enumerate(cases)]
    pass_scans = sum(not row["expected_block"] for row in rows)
    block_scans = len(rows) - pass_scans
    false_blocks = [row["id"] for row in rows if row["would_block"] and not row["expected_block"]]
    missed_blocks = [row["id"] for row in rows if not row["would_block"] and row["expected_block"]]
    return {
        "schema": "secdiagram-shadow-policy-benchmark/v1",
        "tool_version": __version__,
        "policy_version": POLICY_VERSION,
        "scans": len(rows),
        "expected_pass_scans": pass_scans,
        "expected_block_scans": block_scans,
        "false_block_scans": len(false_blocks),
        "missed_block_scans": len(missed_blocks),
        "false_blocks_per_100_pass_scans": _per_100(len(false_blocks), pass_scans),
        "missed_blocks_per_100_block_scans": _per_100(len(missed_blocks), block_scans),
        "false_blocks": false_blocks,
        "missed_blocks": missed_blocks,
        "cases": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--check", action="store_true", help="exit 1 if a predicted decision differs from its label")
    args = parser.parse_args(argv)
    try:
        result = benchmark(args.manifest)
    except (OSError, ValueError) as exc:
        print(f"policy benchmark: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(args.check and bool(result["false_blocks"] or result["missed_blocks"]))


if __name__ == "__main__":
    raise SystemExit(main())
