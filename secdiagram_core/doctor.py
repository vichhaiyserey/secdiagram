"""Environment and configuration diagnostics for ``secdiagram doctor``.

Every check is offline and side-effect free except for a short-lived write probe
in the requested output directory. Results are deterministic so the command is
safe to run from a VS Code extension and cache.
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__

MIN_PYTHON = (3, 10)
PASS = "pass"
WARN = "warn"
FAIL = "fail"
_STATUS_RANK = {PASS: 0, WARN: 1, FAIL: 2}


@dataclass(slots=True)
class Check:
    name: str
    status: str
    detail: str
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "status": self.status, "detail": self.detail}
        if self.remediation:
            out["remediation"] = self.remediation
        return out


@dataclass(slots=True)
class DoctorReport:
    checks: list[Check] = field(default_factory=list)

    def add(self, check: Check) -> None:
        self.checks.append(check)

    @property
    def ok(self) -> bool:
        return not any(check.status == FAIL for check in self.checks)

    def to_dict(self) -> dict[str, Any]:
        ordered = sorted(self.checks, key=lambda check: check.name)
        return {
            "schema_version": 1,
            "tool": {"name": "secdiagram", "version": __version__},
            "ok": self.ok,
            "summary": {
                status: sum(1 for check in ordered if check.status == status)
                for status in (PASS, WARN, FAIL)
            },
            "checks": [check.to_dict() for check in ordered],
        }


def _check_python() -> Check:
    current = sys.version_info[:2]
    detail = f"Python {sys.version.split()[0]} ({platform.system()} {platform.machine()})"
    if current < MIN_PYTHON:
        return Check(
            "python",
            FAIL,
            detail,
            f"install Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ and point the extension at it",
        )
    if current >= (3, 15):
        return Check("python", WARN, detail, "this Python release is newer than the tested matrix")
    return Check("python", PASS, detail)


def _check_tool(name: str, *, required: bool, remediation: str) -> Check:
    path = shutil.which(name)
    if path:
        return Check(f"tool:{name}", PASS, path)
    return Check(f"tool:{name}", FAIL if required else WARN, "not found on PATH", remediation)


def _check_root(root: Path) -> Check:
    if not root.exists():
        return Check("workspace", FAIL, f"does not exist: {root}", "choose an existing workspace folder")
    if not root.is_dir():
        return Check("workspace", FAIL, f"not a directory: {root}", "choose a directory")
    if not os.access(root, os.R_OK):
        return Check("workspace", FAIL, f"not readable: {root}", "grant read permission on the workspace")
    return Check("workspace", PASS, f"readable: {root}")


def _check_output_dir(out: Path) -> Check:
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return Check(
            "output",
            FAIL,
            f"cannot create {out}: {exc}",
            "choose a writable --out directory",
        )
    try:
        handle = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=out, prefix=".secdiagram-doctor-", suffix=".tmp", delete=False
        )
        probe = Path(handle.name)
        try:
            handle.write("ok\n")
        finally:
            handle.close()
        probe.unlink(missing_ok=True)
    except OSError as exc:
        return Check(
            "output",
            FAIL,
            f"cannot write in {out}: {exc}",
            "grant write permission or choose a different --out directory",
        )
    return Check("output", PASS, f"writable: {out}")


def _check_policy(root: Path, policy_path: Path | None) -> Check:
    from .threat_model import DEFAULT_POLICY_YAML, load_policy, parse_policy

    if policy_path is None:
        candidate = root / "policy.yaml"
        policy_path = candidate if candidate.is_file() else None
    if policy_path is None:
        try:
            parse_policy(DEFAULT_POLICY_YAML)
        except (ValueError, OSError) as exc:  # pragma: no cover - defensive
            return Check("policy", FAIL, f"built-in policy invalid: {exc}")
        return Check("policy", PASS, "built-in defaults (no policy.yaml found)")
    try:
        policy = load_policy(policy_path)
    except (OSError, ValueError) as exc:
        return Check(
            "policy",
            FAIL,
            f"invalid policy {policy_path}: {exc}",
            "fix the policy.yaml syntax or remove it to use built-in defaults",
        )
    return Check("policy", PASS, f"valid: {policy_path} ({len(policy.techniques) or 'all'} techniques)")


def _check_renderer() -> Check:
    if shutil.which("mmdc"):
        return Check("renderer", PASS, "local mmdc found (PNG/SVG/PDF available)")
    return Check(
        "renderer",
        WARN,
        "mmdc not found; image rendering requires a local renderer or an opt-in HTTP fallback",
        "install @mermaid-js/mermaid-cli or keep --format mermaid/json",
    )


def _check_dast() -> Check:
    """DAST ingestion is gated off until its security review is complete."""
    enabled = os.environ.get("SECDIAGRAM_ENABLE_DAST", "").strip().lower() in {"1", "true", "yes"}
    if enabled:
        return Check(
            "dast",
            WARN,
            "DAST ingestion enabled by SECDIAGRAM_ENABLE_DAST",
            "use only with trusted local scanner reports; packaged builds keep it disabled",
        )
    return Check("dast", PASS, "DAST ingestion disabled by default (packaging-safe)")


def run_doctor(
    root: Path,
    out: Path | None = None,
    *,
    policy_path: Path | None = None,
    extra_checks: Callable[[], list[Check]] | None = None,
) -> DoctorReport:
    root = root.expanduser()
    out = (out or (root / ".secdiagram")).expanduser()
    report = DoctorReport()
    report.add(_check_python())
    report.add(_check_root(root))
    report.add(_check_output_dir(out))
    report.add(_check_policy(root, policy_path))
    report.add(_check_tool("git", required=False, remediation="install git for repository metadata (optional)"))
    report.add(_check_renderer())
    report.add(_check_dast())
    if extra_checks is not None:
        for check in extra_checks():
            report.add(check)
    return report


def render_doctor_text(report: DoctorReport) -> str:
    lines = [f"secdiagram doctor {__version__}"]
    symbols = {PASS: "ok  ", WARN: "warn", FAIL: "FAIL"}
    for check in sorted(report.checks, key=lambda item: item.name):
        lines.append(f"  [{symbols[check.status]}] {check.name}: {check.detail}")
        if check.remediation:
            lines.append(f"         fix: {check.remediation}")
    counts = report.to_dict()["summary"]
    lines.append(
        f"summary: {counts[PASS]} passed, {counts[WARN]} warning(s), {counts[FAIL]} failure(s)"
    )
    return "\n".join(lines) + "\n"
