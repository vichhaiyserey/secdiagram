"""Tests for opt-in external scanner setup and CLI runner (Trivy + CISA KEV)."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from secdiagram_core.cli import main
from secdiagram_core.external_setup import (
    ExternalSetupError,
    confirm_action,
    fetch_kev,
    install_trivy,
)

FIXTURE = Path(__file__).parent / "fixtures" / "sample_app"


def _run(*args: str) -> tuple[int, str, str]:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(list(args))
    return code, stdout.getvalue(), stderr.getvalue()


class ExternalSetupTests(unittest.TestCase):
    def test_confirm_action_requires_yes_in_non_tty(self) -> None:
        err = io.StringIO()
        fake_stdin = io.StringIO("y\n")
        self.assertFalse(confirm_action(["download foo"], yes=False, stdin=fake_stdin, stderr=err))
        self.assertIn("CAUTION", err.getvalue())
        self.assertTrue(confirm_action(["download foo"], yes=True, stdin=fake_stdin, stderr=err))

    def test_setup_scanners_offline_exits_2(self) -> None:
        code, _, stderr = _run("setup-scanners", "--offline")
        self.assertEqual(code, 2)
        self.assertIn("--offline", stderr)

    def test_setup_scanners_aborts_without_yes_in_non_tty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run("setup-scanners", "--tools-dir", tmp)
            self.assertEqual(code, 1)
            self.assertIn("CAUTION", stderr)

    def test_setup_scanners_yes_json_with_mocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "bin" / "trivy"
            with (
                mock.patch("secdiagram_core.cli_setup.find_trivy", return_value=None),
                mock.patch("secdiagram_core.cli_setup.install_trivy", return_value=fake_bin) as inst,
                mock.patch("secdiagram_core.cli_setup.fetch_kev", return_value=123) as kev,
            ):
                code, stdout, stderr = _run("setup-scanners", "--tools-dir", tmp, "--yes", "--json")
            self.assertEqual(code, 0, stderr)
            inst.assert_called_once()
            kev.assert_called_once()
            payload = json.loads(stdout)
            self.assertTrue(payload["trivy_installed"])
            self.assertEqual(payload["kev_entries"], 123)

    def test_fetch_kev_rejects_non_https_and_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "kev.json"
            with self.assertRaises(ExternalSetupError):
                fetch_kev(dest, url="http://example.com/kev.json")
            with mock.patch("secdiagram_core.external_setup._download_bytes", return_value=b"{bad"):
                with self.assertRaises(ExternalSetupError):
                    fetch_kev(dest)

    def test_install_trivy_verifies_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zip_buf = io.BytesIO()
            with zipfile.ZipFile(zip_buf, "w") as zf:
                zf.writestr("trivy.exe", b"dummy")
            archive_bytes = zip_buf.getvalue()
            good_hash = hashlib.sha256(archive_bytes).hexdigest()
            asset = "trivy_0.58.2_Windows-64bit.zip"
            checksums = f"{'0' * 64}  {asset}\n".encode()
            with (
                mock.patch("secdiagram_core.external_setup._trivy_platform_asset", return_value=(asset, "zip")),
                mock.patch("secdiagram_core.external_setup._download_bytes", side_effect=[checksums, archive_bytes]),
            ):
                with self.assertRaises(ExternalSetupError):
                    install_trivy(Path(tmp))

            good_checksums = f"{good_hash}  {asset}\n".encode()
            with (
                mock.patch("secdiagram_core.external_setup._trivy_platform_asset", return_value=(asset, "zip")),
                mock.patch("secdiagram_core.external_setup._download_bytes", side_effect=[good_checksums, archive_bytes]),
            ):
                # Ensure _trivy_binary_name matches archive entry on all OSes
                with mock.patch("secdiagram_core.external_setup._trivy_binary_name", return_value="trivy.exe"):
                    installed = install_trivy(Path(tmp))
                self.assertTrue(installed.is_file())

    def test_cli_fetch_kev_offline_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, _, stderr = _run("--dir", str(FIXTURE), "--out", tmp, "--offline", "--fetch-kev")
            self.assertEqual(code, 2)
            self.assertIn("--offline", stderr)

    def test_cli_run_trivy_and_fetch_kev_with_yes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            scans = out_dir / "scans"
            scans.mkdir(parents=True)
            trivy_json = scans / "trivy.json"
            sbom_json = scans / "sbom.cdx.json"
            trivy_json.write_text('{"Results": []}', encoding="utf-8")
            sbom_json.write_text('{"bomFormat": "CycloneDX", "components": []}', encoding="utf-8")

            def fake_kev(dest: Path, **_kwargs: object) -> int:
                dest.write_text('{"vulnerabilities": []}', encoding="utf-8")
                return 0

            with (
                mock.patch("secdiagram_core.external_setup.find_trivy", return_value=Path("trivy")),
                mock.patch("secdiagram_core.external_setup.run_trivy_fs", return_value=(trivy_json, sbom_json)) as run_t,
                mock.patch("secdiagram_core.external_setup.fetch_kev", side_effect=fake_kev) as run_k,
            ):
                code, _, stderr = _run(
                    "--dir",
                    str(FIXTURE),
                    "--out",
                    str(out_dir),
                    "--format",
                    "json",
                    "--run-trivy",
                    "--fetch-kev",
                    "--yes",
                    "--quiet",
                )
            self.assertEqual(code, 0, stderr)
            run_t.assert_called_once()
            run_k.assert_called_once()


if __name__ == "__main__":
    unittest.main()
