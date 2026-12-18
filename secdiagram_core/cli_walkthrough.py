"""Guide users through an offline scan using the normal CLI."""

from __future__ import annotations

import argparse
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

_SAMPLE = """from flask import Flask

app = Flask(__name__)

@app.get("/books")
def list_books():
    return {"books": ["The Secret Garden"]}
"""


def _choose(question: str, options: tuple[str, ...]) -> int:
    print(question)
    for number, option in enumerate(options, 1):
        print(f"  {number}. {option}")
    choices = {str(number): number for number in range(1, len(options) + 1)}
    while True:
        choice = input("Select a number: ").strip()
        if choice in choices:
            return choices[choice]
        print(f"Choose a number from 1 to {len(options)}.")


def _directory(prompt: str, *, existing: bool) -> Path:
    while True:
        answer = input(prompt).strip()
        if answer:
            path = Path(answer).expanduser().absolute()
            if existing and path.is_dir():
                return path
            if not existing and not path.exists() and not path.is_symlink():
                return path
        print("Enter an existing directory." if existing else "Enter a new output directory.")


def _preview(report: Path) -> None:
    text = report.read_text(encoding="utf-8")
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, errors="backslashreplace").decode(encoding))


def walkthrough_main(argv: list[str], scan: Callable[[list[str]], int]) -> int:
    parser = argparse.ArgumentParser(
        prog="secdiagram walkthrough",
        description="Choose an app, an analysis goal, and an output for a guided offline scan.",
    )
    parser.parse_args(argv)

    try:
        sample = _choose("1. Choose an app", ("Try the example app", "Analyze my app")) == 1
        source = None if sample else _directory("App directory: ", existing=True)
        goal = _choose(
            "2. Choose your goal",
            ("Understand the architecture", "Review security evidence", "Do both"),
        )
        save = _choose(
            "3. Choose your output", ("Preview in the terminal", "Save reports to a new folder")
        ) == 2
        destination = _directory("New output directory: ", existing=False) if save else None
        action = _choose("4. Run the offline scan?", ("Run scan", "Cancel"))
        if action == 2:
            print("Walkthrough canceled.")
            return 0

        with tempfile.TemporaryDirectory(prefix="secdiagram-walkthrough-") as directory:
            temporary = Path(directory)
            if source is None:
                source = temporary / "sample"
                source.mkdir()
                (source / "app.py").write_text(_SAMPLE, encoding="utf-8")
            output = destination or temporary / "output"
            if destination is not None:
                destination.mkdir(parents=True, exist_ok=False)
                if sample:
                    (destination / "EXAMPLE_APP.py").write_text(_SAMPLE, encoding="utf-8")
            formats = "md,mermaid" if goal == 1 else "sarif" if goal == 2 else "md,mermaid,sarif"
            args = ["--dir", str(source), "--offline", "--out", str(output), "--format", formats]
            args += (
                ["--analysis-tier", "instant"] if goal == 1
                else ["--analysis-tier", "deep", "--security-report", "md"]
            )
            status = scan(args)
            if status:
                print(f"Walkthrough scan exited with status {status}. Review the diagnostics above.")
                return status

            report = "ARCHITECTURE.md" if goal == 1 else "SECURITY_REVIEW.md"
            if destination is None:
                _preview(output / report)
                if goal == 3:
                    _preview(output / "ARCHITECTURE.md")
            else:
                print(f"Reports saved in {destination}. Start with {report}.")
                if goal == 3:
                    print("Open ARCHITECTURE.md for the architecture report.")
                if sample:
                    print("Use EXAMPLE_APP.py to verify citations to the example app's app.py.")
            print("Check the cited source and review scan coverage before acting on the results.")
            return 0
    except (EOFError, KeyboardInterrupt):
        print("\nWalkthrough canceled.", file=sys.stderr)
        return 130
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Walkthrough failed: {exc}", file=sys.stderr)
        return 1
