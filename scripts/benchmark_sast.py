"""Score a secdiagram SARIF report against a SAST benchmark answer key.

The harness is standard-library only, offline, deterministic, and never
executes or imports the code under analysis. It consumes a SARIF 2.1.0 report
(as written by ``secdiagram --format sarif``) plus an expected-results CSV in
the OWASP Benchmark layout and computes the confusion matrix and detection
metrics overall and per vulnerability category.

Matching follows the OWASP Benchmark convention:

* a test case is identified by its file stem, and
* it counts as detected when at least one finding on that file carries the
  expected CWE.

Findings whose CWE does not match a test case's expected category, or that fall
outside the answer key, are reported separately and are never scored. That
mirrors the reference scorers, which ignore mismatched alerts rather than
inflating the true-positive count.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:  # pragma: no cover - version detection is best-effort only
    from secdiagram_core import __version__ as TOOL_VERSION
except Exception:  # pragma: no cover
    TOOL_VERSION = "unknown"

SCHEMA = "secdiagram.sast-benchmark.v1"
_CWE_RE = re.compile(r"(\d{1,5})")
_KNOWN_SUFFIXES = {
    ".py", ".java", ".cs", ".js", ".ts", ".jsx", ".tsx", ".php",
    ".go", ".rs", ".swift", ".dart", ".kt", ".rb",
}
_VULNERABLE_TRUE = {"true", "1", "yes", "y", "vulnerable"}
_VULNERABLE_FALSE = {"false", "0", "no", "n", "safe", "not vulnerable"}

_NAME_KEYS = {"test name", "testcase", "test case", "name", "file", "filename"}
_CATEGORY_KEYS = {"category", "test category"}
_VULNERABLE_KEYS = {"real vulnerability", "real_vulnerability", "vulnerable", "is vulnerable"}
_CWE_KEYS = {"cwe", "cwe number", "cwe_number", "cwe id", "cwe_id"}


@dataclass(frozen=True)
class ExpectedCase:
    """One answer-key row."""

    name: str
    category: str
    cwe: int
    vulnerable: bool
    severity: str = ""


@dataclass(frozen=True)
class ReportedFinding:
    """One SARIF result reduced to what scoring needs."""

    file_stem: str
    cwe: int | None
    rule_id: str
    severity: str = ""


@dataclass
class Counts:
    """Confusion-matrix counts for one scope."""

    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0

    @property
    def total(self) -> int:
        return self.tp + self.fn + self.fp + self.tn

    def tpr(self) -> float:
        denom = self.tp + self.fn
        return round(self.tp / denom, 4) if denom else 0.0

    def fpr(self) -> float:
        denom = self.fp + self.tn
        return round(self.fp / denom, 4) if denom else 0.0

    def precision(self) -> float:
        denom = self.tp + self.fp
        return round(self.tp / denom, 4) if denom else 0.0

    def recall(self) -> float:
        return self.tpr()

    def f1(self) -> float:
        precision = self.precision()
        recall = self.recall()
        denom = precision + recall
        return round(2 * precision * recall / denom, 4) if denom else 0.0

    def youden(self) -> float:
        return round(self.tpr() - self.fpr(), 4)

    def as_dict(self) -> dict[str, Any]:
        return {
            "tp": self.tp,
            "fn": self.fn,
            "fp": self.fp,
            "tn": self.tn,
            "total": self.total,
            "tpr": self.tpr(),
            "fpr": self.fpr(),
            "precision": self.precision(),
            "recall": self.recall(),
            "f1": self.f1(),
            "youden": self.youden(),
        }


def _normalize_header(value: str) -> str:
    return value.strip().lstrip("#").strip().lower()


def _normalize_name(value: str) -> str:
    name = value.strip().replace("\\", "/").rsplit("/", 1)[-1]
    for suffix in _KNOWN_SUFFIXES:
        if name.lower().endswith(suffix):
            return name[: -len(suffix)]
    return os.path.splitext(name)[0]


def _parse_cwe(value: str) -> int:
    match = _CWE_RE.search(value or "")
    if not match:
        raise ValueError(f"cannot parse CWE from {value!r}")
    return int(match.group(1))


def _parse_bool(value: str) -> bool:
    token = value.strip().lower()
    if token in _VULNERABLE_TRUE:
        return True
    if token in _VULNERABLE_FALSE:
        return False
    raise ValueError(f"cannot parse vulnerable flag from {value!r}")


def _column_index(header: list[str], keys: set[str], label: str) -> int:
    normalized = [_normalize_header(cell) for cell in header]
    for index, cell in enumerate(normalized):
        if cell in keys:
            return index
    for index, cell in enumerate(normalized):
        if any(key in cell for key in keys):
            return index
    raise ValueError(f"expected-results CSV is missing the {label!r} column; header={header!r}")


def load_expected(path: Path) -> dict[str, ExpectedCase]:
    """Load an OWASP-style expected-results CSV keyed by normalized test name."""
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.reader(handle))
    header_index = -1
    for position, row in enumerate(rows):
        if not row:
            continue
        first = _normalize_header(row[0])
        if first in _NAME_KEYS or any(key in first for key in _NAME_KEYS):
            header_index = position
            break
    if header_index < 0:
        raise ValueError(f"{path.name}: could not find an expected-results header row")

    header = rows[header_index]
    name_col = _column_index(header, _NAME_KEYS, "test name")
    category_col = _column_index(header, _CATEGORY_KEYS, "category")
    vulnerable_col = _column_index(header, _VULNERABLE_KEYS, "real vulnerability")
    cwe_col = _column_index(header, _CWE_KEYS, "cwe")
    severity_col = next((index for index, cell in enumerate(header)
                         if _normalize_header(cell) == "severity"), None)

    cases: dict[str, ExpectedCase] = {}
    for row in rows[header_index + 1 :]:
        if not row or all(not cell.strip() for cell in row):
            continue
        if len(row) <= max(name_col, category_col, vulnerable_col, cwe_col):
            raise ValueError(f"{path.name}: malformed expected-results row {row!r}")
        name = _normalize_name(row[name_col])
        if not name:
            continue
        if name in cases:
            raise ValueError(f"{path.name}: duplicate test case {name!r}")
        cases[name] = ExpectedCase(
            name=name,
            category=row[category_col].strip(),
            cwe=_parse_cwe(row[cwe_col]),
            vulnerable=_parse_bool(row[vulnerable_col]),
            severity=row[severity_col].strip().lower() if severity_col is not None and severity_col < len(row) else "",
        )
    if not cases:
        raise ValueError(f"{path.name}: no expected test cases found")
    return cases


def _cwe_from_rule(rule: dict[str, Any]) -> int | None:
    properties = rule.get("properties") or {}
    raw = properties.get("cwe")
    if raw:
        match = _CWE_RE.search(str(raw))
        if match:
            return int(match.group(1))
    for tag in properties.get("tags") or []:
        match = re.search(r"cwe[-_]?(\d{1,5})", str(tag), flags=re.IGNORECASE)
        if match:
            return int(match.group(1))
    for key in ("id", "name", "helpUri"):  # last resort: id like python:sql:CWE-89
        match = re.search(r"cwe[-_]?(\d{1,5})", str(rule.get(key) or ""), flags=re.IGNORECASE)
        if match:
            return int(match.group(1))
    return None


def _cwe_from_result(result: dict[str, Any], rule: dict[str, Any] | None) -> int | None:
    if rule is not None:
        cwe = _cwe_from_rule(rule)
        if cwe is not None:
            return cwe
    properties = result.get("properties") or {}
    raw = properties.get("cwe")
    if raw:
        match = _CWE_RE.search(str(raw))
        if match:
            return int(match.group(1))
    nested = properties.get("rule")
    if isinstance(nested, dict) and nested.get("cwe"):
        match = _CWE_RE.search(str(nested["cwe"]))
        if match:
            return int(match.group(1))
    match = re.search(
        r"cwe[-_]?(\d{1,5})", str(result.get("ruleId") or ""), flags=re.IGNORECASE
    )
    return int(match.group(1)) if match else None


def _location_stems(result: dict[str, Any]) -> list[str]:
    stems: list[str] = []
    for location in result.get("locations") or []:
        physical = location.get("physicalLocation") or {}
        artifact = physical.get("artifactLocation") or {}
        uri = str(artifact.get("uri") or "").strip()
        if uri:
            stems.append(_normalize_name(uri))
    return stems


def load_sarif(path: Path) -> list[ReportedFinding]:
    """Reduce a SARIF 2.1.0 report to (file stem, CWE, rule id) records."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    findings: list[ReportedFinding] = []
    for run in payload.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        rules = driver.get("rules") or []
        by_id = {str(rule.get("id")): rule for rule in rules if rule.get("id")}
        for result in run.get("results") or []:
            rule: dict[str, Any] | None = None
            rule_index = result.get("ruleIndex")
            if isinstance(rule_index, int) and 0 <= rule_index < len(rules):
                rule = rules[rule_index]
            elif result.get("ruleId") in by_id:
                rule = by_id[str(result.get("ruleId"))]
            cwe = _cwe_from_result(result, rule)
            rule_id = str(result.get("ruleId") or (rule or {}).get("id") or "")
            severity = str((result.get("properties") or {}).get("severity") or "").lower()
            for stem in _location_stems(result):
                if stem:
                    findings.append(ReportedFinding(stem, cwe, rule_id, severity))
    findings.sort(key=lambda item: (item.file_stem, item.cwe if item.cwe is not None else -1, item.rule_id))
    return findings


def score(
    expected: dict[str, ExpectedCase], findings: list[ReportedFinding]
) -> tuple[Counts, dict[tuple[str, int], Counts], dict[str, Any]]:
    """Compute overall counts, per-category counts, and unmapped-finding stats."""
    reported: dict[str, set[int | None]] = {}
    for finding in findings:
        reported.setdefault(finding.file_stem, set()).add(finding.cwe)

    overall = Counts()
    by_category: dict[tuple[str, int], Counts] = {}
    mismatched = 0
    missing_cwe = 0
    outside = 0
    unmapped_rules: set[str] = set()

    for name in sorted(expected):
        case = expected[name]
        cwes = reported.get(name, set())
        hit = case.cwe in cwes
        bucket = by_category.setdefault((case.category, case.cwe), Counts())
        if case.vulnerable:
            if hit:
                overall.tp += 1
                bucket.tp += 1
            else:
                overall.fn += 1
                bucket.fn += 1
        else:
            if hit:
                overall.fp += 1
                bucket.fp += 1
            else:
                overall.tn += 1
                bucket.tn += 1

    for finding in findings:
        expected_case = expected.get(finding.file_stem)
        if expected_case is None:
            outside += 1
            if finding.rule_id:
                unmapped_rules.add(finding.rule_id)
        elif finding.cwe is None:
            missing_cwe += 1
            if finding.rule_id:
                unmapped_rules.add(finding.rule_id)
        elif finding.cwe != expected_case.cwe:
            mismatched += 1
            if finding.rule_id:
                unmapped_rules.add(finding.rule_id)

    unmapped = {
        "mismatchedCwe": mismatched,
        "missingCwe": missing_cwe,
        "outsideExpected": outside,
        "total": mismatched + missing_cwe + outside,
        "ruleIds": sorted(unmapped_rules),
    }
    return overall, by_category, unmapped


def build_scorecard(
    *,
    expected_path: Path,
    sarif_path: Path,
    benchmark_name: str,
    benchmark_version: str,
    language: str,
    tool_version: str,
) -> dict[str, Any]:
    """Assemble a deterministic, JSON-serializable scorecard."""
    expected = load_expected(expected_path)
    findings = load_sarif(sarif_path)
    overall, by_category, unmapped = score(expected, findings)
    critical_predictions = {(item.file_stem, item.cwe) for item in findings if item.severity == "critical"}
    vulnerable_cases = {(case.name, case.cwe) for case in expected.values() if case.vulnerable}
    critical_cases = {(case.name, case.cwe) for case in expected.values()
                      if case.vulnerable and case.severity == "critical"}
    scored_critical = {pair for pair in critical_predictions if pair[0] in expected}
    triage = {
        "reportedFindings": len(findings),
        "casesWithAlerts": len({item.file_stem for item in findings if item.file_stem in expected}),
        "expectedCases": len(expected),
        "criticalPredictions": len(critical_predictions),
        "criticalPrecision": round(len(scored_critical & vulnerable_cases) / len(scored_critical), 4)
        if scored_critical else None,
        "labeledCriticalCases": len(critical_cases),
        "criticalRecall": round(len(critical_cases & critical_predictions) / len(critical_cases), 4)
        if critical_cases else None,
    }

    categories = [
        {
            "category": category,
            "cwe": cwe,
            **counts.as_dict(),
        }
        for (category, cwe), counts in sorted(by_category.items(), key=lambda item: (item[0][1], item[0][0]))
    ]

    return {
        "schema": SCHEMA,
        "tool": {"name": "secdiagram", "version": tool_version},
        "benchmark": {
            "name": benchmark_name,
            "version": benchmark_version,
            "language": language,
            "expectedResults": expected_path.name,
            "sarif": sarif_path.name,
            "testCases": len(expected),
        },
        "methodology": {
            "matching": "file stem + matching CWE",
            "score": "Youden J = TPR - FPR",
            "scoredCases": len(expected),
            "unmappedFindings": "reported separately and excluded from TP/FP",
        },
        "summary": overall.as_dict(),
        "categories": categories,
        "unmapped": unmapped,
        "triage": triage,
    }


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def render_markdown(scorecard: dict[str, Any]) -> str:
    """Render a human-readable, publishable scorecard."""
    benchmark = scorecard["benchmark"]
    summary = scorecard["summary"]
    lines: list[str] = []
    title = benchmark["name"] or "SAST Benchmark"
    version = f" {benchmark['version']}" if benchmark["version"] else ""
    lines.append(f"# SAST Accuracy Scorecard - secdiagram on {title}{version}")
    lines.append("")
    lines.append(f"- **Tool:** `{scorecard['tool']['name']}` {scorecard['tool']['version']}")
    lines.append(f"- **Benchmark:** {title}{version}")
    if benchmark["language"]:
        lines.append(f"- **Language:** {benchmark['language']}")
    lines.append(f"- **Answer key:** `{benchmark['expectedResults']}`")
    lines.append(f"- **SARIF input:** `{benchmark['sarif']}`")
    lines.append(f"- **Test cases scored:** {benchmark['testCases']}")
    lines.append("")
    lines.append("## Overall")
    lines.append("")
    lines.append("| TP | FN | FP | TN | TPR | FPR | Precision | Recall | F1 | Youden J |")
    lines.append("|----|----|----|----|-----|-----|-----------|--------|----|----------|")
    lines.append(
        "| {tp} | {fn} | {fp} | {tn} | {tpr} | {fpr} | {precision} | {recall} | {f1} | **{youden}** |".format(
            tp=summary["tp"],
            fn=summary["fn"],
            fp=summary["fp"],
            tn=summary["tn"],
            tpr=_pct(summary["tpr"]),
            fpr=_pct(summary["fpr"]),
            precision=_pct(summary["precision"]),
            recall=_pct(summary["recall"]),
            f1=_pct(summary["f1"]),
            youden=_pct(summary["youden"]),
        )
    )
    lines.append("")
    triage = scorecard["triage"]
    lines.append("## Triage and critical coverage")
    lines.append("")
    lines.append(
        f"- {triage['reportedFindings']} reported finding records across "
        f"{triage['casesWithAlerts']} of {triage['expectedCases']} scored cases."
    )
    for label, key in (("Critical precision", "criticalPrecision"), ("Critical recall", "criticalRecall")):
        rate = triage[key]
        lines.append(f"- {label}: {_pct(rate) if rate is not None else 'unavailable'}")
    lines.append("")
    lines.append("## By vulnerability category")
    lines.append("")
    lines.append("| CWE | Category | TP | FN | FP | TN | TPR | FPR | Youden J |")
    lines.append("|-----|----------|----|----|----|----|-----|-----|----------|")
    for row in scorecard["categories"]:
        lines.append(
            "| {cwe} | {category} | {tp} | {fn} | {fp} | {tn} | {tpr} | {fpr} | {youden} |".format(
                cwe=row["cwe"],
                category=row["category"],
                tp=row["tp"],
                fn=row["fn"],
                fp=row["fp"],
                tn=row["tn"],
                tpr=_pct(row["tpr"]),
                fpr=_pct(row["fpr"]),
                youden=_pct(row["youden"]),
            )
        )
    unmapped = scorecard["unmapped"]
    lines.append("")
    lines.append("## Unmapped findings (excluded from scoring)")
    lines.append("")
    lines.append(f"- Mismatched CWE: {unmapped['mismatchedCwe']}")
    lines.append(f"- Missing CWE metadata: {unmapped['missingCwe']}")
    lines.append(f"- Outside the answer key: {unmapped['outsideExpected']}")
    if unmapped["ruleIds"]:
        shown = ", ".join(f"`{rule}`" for rule in unmapped["ruleIds"][:20])
        lines.append(f"- Rules involved: {shown}")
    lines.append("")
    lines.append("## How to read this")
    lines.append("")
    lines.append(
        "TPR is recall on known-vulnerable cases; FPR is the false-alarm rate on deliberately "
        "safe cases. Youden J = TPR - FPR; a tool that flags everything or nothing scores 0. "
        "Quote per-category rows, not only the headline, and always report FPR alongside recall."
    )
    lines.append("")
    return "\n".join(lines) + "\n"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _tolerant_stream(stream: object) -> None:
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError):
            pass


def main(argv: list[str] | None = None) -> int:
    _tolerant_stream(sys.stdout)
    _tolerant_stream(sys.stderr)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sarif", required=True, type=Path, help="secdiagram SARIF 2.1.0 report")
    parser.add_argument("--expected", required=True, type=Path, help="OWASP-style expected-results CSV")
    parser.add_argument("--benchmark-name", default="OWASP-style benchmark")
    parser.add_argument("--benchmark-version", default="")
    parser.add_argument("--language", default="")
    parser.add_argument("--tool-version", default=TOOL_VERSION)
    parser.add_argument("--out-dir", type=Path, help="write scorecard.json and scorecard.md here")
    parser.add_argument("--json-out", type=Path, help="explicit path for the JSON scorecard")
    parser.add_argument("--markdown-out", type=Path, help="explicit path for the Markdown scorecard")
    parser.add_argument("--min-youden", type=float, default=None, help="exit 1 if Youden J is below this (0-1)")
    parser.add_argument("--quiet", action="store_true", help="do not print the Markdown scorecard")
    args = parser.parse_args(argv)

    try:
        scorecard = build_scorecard(
            expected_path=args.expected,
            sarif_path=args.sarif,
            benchmark_name=args.benchmark_name,
            benchmark_version=args.benchmark_version,
            language=args.language,
            tool_version=args.tool_version,
        )
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"benchmark: {error}", file=sys.stderr)
        return 2

    markdown = render_markdown(scorecard)
    json_text = json.dumps(scorecard, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    if args.out_dir:
        _write(args.out_dir / "scorecard.json", json_text)
        _write(args.out_dir / "scorecard.md", markdown)
    if args.json_out:
        _write(args.json_out, json_text)
    if args.markdown_out:
        _write(args.markdown_out, markdown)
    if not args.quiet:
        print(markdown, end="")

    if args.min_youden is not None and scorecard["summary"]["youden"] < args.min_youden:
        print(
            f"benchmark: Youden J {scorecard['summary']['youden']:.4f} "
            f"is below --min-youden {args.min_youden:.4f}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
