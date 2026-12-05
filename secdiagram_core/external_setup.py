"""Opt-in external scanner setup and execution (Trivy + CISA KEV).

Core ``secdiagram`` analysis is 100% offline-first and zero-dependency. This
module is only invoked when the user explicitly runs ``secdiagram setup-scanners``
or passes ``--run-trivy`` / ``--fetch-kev``. Every network or subprocess action
requires explicit consent (interactive ``[y/N]`` or ``--yes``) and respects
``--offline``.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO
from urllib.parse import urlsplit

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_TRIVY_VERSION = "0.58.2"
MAX_KEV_BYTES = 16 * 1024 * 1024
MAX_TRIVY_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_CHECKSUM_BYTES = 512 * 1024


class ExternalSetupError(RuntimeError):
    """Raised when external scanner setup, download, or execution fails."""


@dataclass(frozen=True, slots=True)
class SetupResult:
    trivy_path: str | None
    trivy_installed: bool
    kev_path: str | None
    kev_entries: int

    def to_dict(self) -> dict[str, object]:
        return {
            "kev_entries": self.kev_entries,
            "kev_path": self.kev_path,
            "trivy_installed": self.trivy_installed,
            "trivy_path": self.trivy_path,
        }


def default_tools_dir() -> Path:
    return Path.home() / ".secdiagram" / "tools"


def _trivy_binary_name() -> str:
    return "trivy.exe" if sys.platform == "win32" else "trivy"


def find_trivy(tools_dir: Path | None = None) -> Path | None:
    """Return the path to ``trivy`` on PATH or in the managed tools directory."""
    on_path = shutil.which("trivy")
    if on_path:
        return Path(on_path)
    base = tools_dir or default_tools_dir()
    candidate = base / "bin" / _trivy_binary_name()
    if candidate.is_file():
        return candidate
    return None


def confirm_action(
    caution_lines: list[str],
    *,
    yes: bool,
    stdin: TextIO | None = None,
    stderr: TextIO | None = None,
) -> bool:
    """Display a caution notice and require explicit user confirmation."""
    err = stderr or sys.stderr
    inp = stdin or sys.stdin
    print("secdiagram: CAUTION — opt-in external action requested:", file=err)
    for line in caution_lines:
        print(f"  - {line}", file=err)
    if yes:
        return True
    try:
        is_tty = bool(inp.isatty())
    except Exception:
        is_tty = False
    if not is_tty:
        print(
            "secdiagram: aborted (non-interactive shell; pass --yes to confirm).",
            file=err,
        )
        return False
    print("Proceed? [y/N]: ", end="", file=err, flush=True)
    try:
        answer = inp.readline().strip().lower()
    except OSError:
        return False
    return answer in {"y", "yes"}


def _validate_https_url(url: str) -> None:
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ExternalSetupError(f"refusing non-HTTPS URL: {url}")


def _download_bytes(url: str, *, max_bytes: int, timeout: float = 60.0) -> bytes:
    _validate_https_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": "secdiagram-setup/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - scheme validated above
            data = resp.read(max_bytes + 1)
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ExternalSetupError(f"download failed for {url}: {exc}") from exc
    if len(data) > max_bytes:
        raise ExternalSetupError(f"download exceeded {max_bytes} byte safety limit: {url}")
    return data


def fetch_kev(dest: Path, *, url: str = KEV_URL, timeout: float = 60.0) -> int:
    """Download and validate the CISA KEV JSON catalog; return entry count."""
    raw = _download_bytes(url, max_bytes=MAX_KEV_BYTES, timeout=timeout)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExternalSetupError(f"invalid CISA KEV JSON: {exc}") from exc
    vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(vulns, list):
        raise ExternalSetupError("CISA KEV payload missing 'vulnerabilities' list")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw)
    return len(vulns)


def _trivy_platform_asset(version: str) -> tuple[str, str]:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    if sys_name == "windows":
        os_tag, ext = "Windows", "zip"
    elif sys_name == "darwin":
        os_tag, ext = "macOS", "tar.gz"
    elif sys_name == "linux":
        os_tag, ext = "Linux", "tar.gz"
    else:
        raise ExternalSetupError(f"unsupported OS for automatic Trivy install: {platform.system()}")

    if machine in {"x86_64", "amd64"}:
        arch_tag = "64bit"
    elif machine in {"arm64", "aarch64"}:
        arch_tag = "ARM64"
    else:
        raise ExternalSetupError(f"unsupported architecture for automatic Trivy install: {platform.machine()}")
    return f"trivy_{version}_{os_tag}-{arch_tag}.{ext}", ext


def _parse_checksum(checksums_text: str, asset_name: str) -> str:
    for line in checksums_text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1].lstrip("*") == asset_name:
            digest = parts[0].lower()
            if len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest):
                return digest
    raise ExternalSetupError(f"SHA-256 checksum not found for {asset_name}")


def _extract_trivy_binary(archive_path: Path, ext: str, target_bin: Path) -> None:
    binary_name = _trivy_binary_name()
    target_bin.parent.mkdir(parents=True, exist_ok=True)
    if ext == "zip":
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if Path(info.filename).name == binary_name and ".." not in Path(info.filename).parts:
                    with zf.open(info, "r") as src:
                        target_bin.write_bytes(src.read())
                    return
    else:
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                if Path(member.name).name == binary_name and ".." not in Path(member.name).parts:
                    extracted = tf.extractfile(member)
                    if extracted is not None:
                        target_bin.write_bytes(extracted.read())
                        if os.name != "nt":
                            target_bin.chmod(0o755)
                        return
    raise ExternalSetupError(f"could not locate {binary_name} inside Trivy archive")


def install_trivy(
    tools_dir: Path | None = None,
    *,
    version: str = DEFAULT_TRIVY_VERSION,
    timeout: float = 120.0,
) -> Path:
    """Download, SHA-256 verify, and install Trivy into ``tools_dir/bin``."""
    base = tools_dir or default_tools_dir()
    target_bin = base / "bin" / _trivy_binary_name()
    asset_name, ext = _trivy_platform_asset(version)
    release_base = f"https://github.com/aquasecurity/trivy/releases/download/v{version}"
    checksums_raw = _download_bytes(
        f"{release_base}/trivy_{version}_checksums.txt",
        max_bytes=MAX_CHECKSUM_BYTES,
        timeout=timeout,
    )
    expected_sha256 = _parse_checksum(checksums_raw.decode("utf-8", errors="replace"), asset_name)
    archive_raw = _download_bytes(
        f"{release_base}/{asset_name}",
        max_bytes=MAX_TRIVY_ARCHIVE_BYTES,
        timeout=timeout,
    )
    actual_sha256 = hashlib.sha256(archive_raw).hexdigest().lower()
    if actual_sha256 != expected_sha256:
        raise ExternalSetupError(
            f"SHA-256 verification failed for {asset_name}: expected {expected_sha256}, got {actual_sha256}"
        )
    target_bin.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target_bin.parent) as tmp:
        staging = Path(tmp)
        archive_path = staging / "download.archive"
        archive_path.write_bytes(archive_raw)
        staged_binary = staging / _trivy_binary_name()
        _extract_trivy_binary(archive_path, ext, staged_binary)
        os.replace(staged_binary, target_bin)
    return target_bin


def run_trivy_fs(
    root: Path,
    scans_dir: Path,
    *,
    offline: bool = False,
    trivy_bin: Path | None = None,
    timeout: float = 300.0,
) -> tuple[Path, Path]:
    """Run ``trivy fs --scanners vuln`` for JSON and CycloneDX outputs."""
    binary = trivy_bin or find_trivy()
    if binary is None:
        raise ExternalSetupError(
            "trivy binary not found on PATH or in ~/.secdiagram/tools/bin; "
            "run 'secdiagram setup-scanners' or install Trivy first"
        )
    scans_dir.mkdir(parents=True, exist_ok=True)
    trivy_json = scans_dir / "trivy.json"
    sbom_json = scans_dir / "sbom.cdx.json"
    offline_flags = ["--skip-db-update", "--offline-scan"] if offline else []

    for fmt, out_file in (("json", trivy_json), ("cyclonedx", sbom_json)):
        cmd = [
            str(binary),
            "fs",
            "--scanners",
            "vuln",
            *offline_flags,
            "--format",
            fmt,
            "--output",
            str(out_file),
            str(root),
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ExternalSetupError(f"trivy execution failed ({fmt}): {exc}") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:] or ["unknown error"]
            raise ExternalSetupError(f"trivy exited {proc.returncode} ({fmt}): {detail[0]}")
    return trivy_json, sbom_json
