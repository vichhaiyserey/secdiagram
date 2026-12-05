"""Path-containment and safe-output helpers.

These helpers are deliberately small and dependency-free. They are used by the
CLI to refuse writes that could escape the configured output directory, follow
an attacker-controlled symlink, or overwrite an analyzed source file.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

_UNSAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


class UnsafePathError(ValueError):
    """Raised when a requested output path is unsafe to write."""


def is_within(path: Path, root: Path) -> bool:
    """Return True when *path* resolves inside *root*."""
    try:
        return path.expanduser().resolve().is_relative_to(root.expanduser().resolve())
    except (OSError, ValueError):
        return False


def safe_filename(name: str, fallback: str = "report") -> str:
    """Return a single, separator-free filename derived from untrusted input.

    Path components are stripped, traversal sequences are removed, and any
    remaining unsafe characters are replaced. The result is never empty.
    """
    base = Path(str(name).replace("\\", "/")).name
    base = base.replace("..", "").strip().strip(".")
    base = _UNSAFE_NAME_RE.sub("_", base)
    return base or fallback


def ensure_safe_output(target: Path, out_dir: Path) -> Path:
    """Validate that *target* is a plain filename directly under *out_dir*."""
    resolved_out = out_dir.expanduser().resolve()
    candidate = target.expanduser()
    if candidate.is_symlink():
        raise UnsafePathError(f"refusing to write through a symlink: {target.name}")
    resolved_parent = candidate.parent.expanduser().resolve()
    if resolved_parent != resolved_out:
        raise UnsafePathError(f"output escapes the output directory: {target.name}")
    if candidate.name != Path(candidate.name).name or "/" in candidate.name or "\\" in candidate.name:
        raise UnsafePathError(f"unsafe output filename: {target.name!r}")
    return candidate


def assert_not_source_overwrite(target: Path, root: Path, rel_files: Iterable[str]) -> None:
    """Refuse to overwrite a file that was part of the analyzed input set."""
    try:
        rel = target.expanduser().resolve().relative_to(root.expanduser().resolve()).as_posix()
    except (OSError, ValueError):
        return
    if rel in set(rel_files):
        raise UnsafePathError(
            f"refusing to overwrite analyzed source file: {rel}; choose a different --out directory"
        )


__all__ = [
    "UnsafePathError",
    "assert_not_source_overwrite",
    "ensure_safe_output",
    "is_within",
    "safe_filename",
]
