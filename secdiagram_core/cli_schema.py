"""``secdiagram schema``: publish the machine-readable output contracts."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .schemas import SCHEMA_NAMES, build_schema, render_schema, schema_filename


def schema_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secdiagram schema",
        description="List or export the JSON Schemas for every machine-readable secdiagram output.",
    )
    parser.add_argument(
        "name",
        nargs="?",
        help=f"schema to print; one of: {', '.join(SCHEMA_NAMES)}",
    )
    parser.add_argument("--list", action="store_true", help="list available schema names")
    parser.add_argument(
        "--out",
        metavar="DIR",
        help="write every schema file into DIR (creates it when missing)",
    )
    parser.add_argument("--json", action="store_true", help="print a machine-readable JSON envelope")
    args = parser.parse_args(argv)

    if args.list or (args.name is None and not args.out):
        if args.json:
            print(json.dumps({"schemas": list(SCHEMA_NAMES), "schema_version": 1}, sort_keys=True))
        else:
            for name in SCHEMA_NAMES:
                print(name)
        return 0

    if args.name is not None:
        if args.name not in SCHEMA_NAMES:
            print(
                f"secdiagram schema: unknown schema '{args.name}'; choose from: {', '.join(SCHEMA_NAMES)}",
                file=sys.stderr,
            )
            return 2
        print(render_schema(args.name), end="")
        return 0

    assert args.out is not None
    target = Path(args.out).expanduser()
    try:
        target.mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        for name in SCHEMA_NAMES:
            path = target / schema_filename(name)
            path.write_text(render_schema(name), encoding="utf-8", newline="\n")
            written.append(path.as_posix())
    except OSError as exc:
        print(f"secdiagram schema: could not write schemas: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"schema_version": 1, "written": sorted(written)}, sort_keys=True))
    else:
        for written_path in sorted(written):
            print(f"wrote {written_path}")
    return 0


def schema_documents() -> dict[str, dict[str, object]]:
    """Return every schema document keyed by name (for embedding/tests)."""
    return {name: build_schema(name) for name in SCHEMA_NAMES}
