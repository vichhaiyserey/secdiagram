"""``secdiagram setup-scanners``: opt-in installation of Trivy and CISA KEV."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .external_setup import (
    DEFAULT_TRIVY_VERSION,
    KEV_URL,
    ExternalSetupError,
    SetupResult,
    confirm_action,
    default_tools_dir,
    fetch_kev,
    find_trivy,
    install_trivy,
)


def setup_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secdiagram setup-scanners",
        description=(
            "Opt-in setup for external enrichment tools (Trivy binary + CISA KEV JSON). "
            "Requires network access and explicit user confirmation."
        ),
    )
    parser.add_argument(
        "--tools-dir",
        default=None,
        metavar="DIR",
        help="directory for managed scanner binaries and feeds (default: ~/.secdiagram/tools)",
    )
    parser.add_argument(
        "--trivy-version",
        default=DEFAULT_TRIVY_VERSION,
        help=f"Trivy release version to install if missing (default: {DEFAULT_TRIVY_VERSION})",
    )
    parser.add_argument("--skip-trivy", action="store_true", help="skip Trivy installation check")
    parser.add_argument("--skip-kev", action="store_true", help="skip CISA KEV download")
    parser.add_argument("--offline", action="store_true", help="forbid network downloads (exits 2)")
    parser.add_argument("-y", "--yes", action="store_true", help="confirm external downloads non-interactively")
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON result")
    args = parser.parse_args(argv)

    if args.offline:
        print(
            "secdiagram setup-scanners: cannot download external tools or feeds with --offline",
            file=sys.stderr,
        )
        return 2

    tools_dir = Path(args.tools_dir).expanduser() if args.tools_dir else default_tools_dir()
    existing_trivy = None if args.skip_trivy else find_trivy(tools_dir)
    need_trivy_install = not args.skip_trivy and existing_trivy is None
    need_kev = not args.skip_kev

    caution: list[str] = []
    if need_trivy_install:
        caution.append(
            f"Download Trivy v{args.trivy_version} from https://github.com/aquasecurity/trivy/releases "
            f"(SHA-256 verified) into {(tools_dir / 'bin').as_posix()}"
        )
    if need_kev:
        caution.append(f"Download CISA KEV JSON from {KEV_URL} into {(tools_dir / 'kev.json').as_posix()}")

    if caution and not confirm_action(caution, yes=args.yes):
        return 1

    trivy_path = existing_trivy
    trivy_installed = False
    kev_path: Path | None = None
    kev_entries = 0

    try:
        if need_trivy_install:
            trivy_path = install_trivy(tools_dir, version=args.trivy_version)
            trivy_installed = True
        if need_kev:
            kev_path = tools_dir / "kev.json"
            kev_entries = fetch_kev(kev_path)
    except ExternalSetupError as exc:
        print(f"secdiagram setup-scanners: {exc}", file=sys.stderr)
        return 1

    result = SetupResult(
        trivy_path=trivy_path.as_posix() if trivy_path else None,
        trivy_installed=trivy_installed,
        kev_path=kev_path.as_posix() if kev_path else None,
        kev_entries=kev_entries,
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        if trivy_path:
            status = "installed" if trivy_installed else "found"
            print(f"trivy ({status}): {trivy_path.as_posix()}")
        if kev_path:
            print(f"kev.json ({kev_entries} entries): {kev_path.as_posix()}")
    return 0
