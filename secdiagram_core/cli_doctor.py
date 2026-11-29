"""``secdiagram doctor`` command entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .doctor import render_doctor_text, run_doctor


def doctor_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secdiagram doctor",
        description="Validate the Python version, tools, permissions, policy syntax, and output-directory access.",
    )
    parser.add_argument("dir", nargs="?", default=".", help="workspace to validate (default: .)")
    parser.add_argument("--out", default=None, metavar="DIR", help="output directory to probe (default: <dir>/.secdiagram)")
    parser.add_argument("--policy", default=None, metavar="FILE", help="policy file to validate")
    parser.add_argument("--json", action="store_true", help="print a machine-readable report")
    parser.add_argument("--quiet", action="store_true", help="suppress human-readable output")
    args = parser.parse_args(argv)

    root = Path(args.dir).expanduser()
    out = Path(args.out).expanduser() if args.out else None
    policy = Path(args.policy).expanduser() if args.policy else None
    report = run_doctor(root, out, policy_path=policy)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    elif not args.quiet:
        print(render_doctor_text(report), end="")
    if not report.ok:
        print("secdiagram doctor: blocking issue(s) found", file=sys.stderr)
        return 1
    return 0
