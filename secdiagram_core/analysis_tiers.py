"""Tiered analysis helpers: validation, focus discovery, and related paths."""

from __future__ import annotations

import fnmatch
import re
import subprocess
from pathlib import Path

from .model import Graph

ANALYSIS_TIERS = ("instant", "focused", "deep")
DEFAULT_ANALYSIS_TIER = "deep"
_REVISION_PATTERN = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9._/@{}~^:-]*\Z")


def validate_tier(tier: str) -> str:
    """Return *tier* unchanged or raise a clear value error."""
    if tier not in ANALYSIS_TIERS:
        allowed = ", ".join(ANALYSIS_TIERS)
        raise ValueError(f"unknown analysis tier {tier!r}; choose one of: {allowed}")
    return tier


def _normalize(path: str) -> str:
    normalized = path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def _valid_revision(revision: str) -> str:
    if not _REVISION_PATTERN.fullmatch(revision):
        raise ValueError("--changed-since expects a Git revision")
    return revision


def _git(root: Path, mode: str, revision: str = "HEAD") -> list[str]:
    resolved_root = root.resolve()
    if mode == "diff":
        command = [
            "git", "-C", str(resolved_root), "diff",
            "--name-only", "-z", "--relative",
            "--end-of-options", _valid_revision(revision), "--",
        ]
    elif mode == "untracked":
        command = [
            "git", "-C", str(resolved_root), "ls-files",
            "-z", "--others", "--exclude-standard",
        ]
    else:
        raise ValueError(f"unknown git query: {mode}")
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"could not run git to resolve changed files: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(detail or f"git exited with status {proc.returncode}")
    return [path for path in proc.stdout.decode("utf-8", errors="surrogateescape").split("\0") if path]


def git_changed_files(root: Path, since: str | None = None) -> list[str]:
    """Return working-tree changes, or changes since *since*, as repo-relative paths."""
    changed = _git(root, "diff", "HEAD" if since is None else since)
    untracked = _git(root, "untracked")
    return sorted({_normalize(path) for path in [*changed, *untracked] if path.strip()})


def _matches(path: str, patterns: list[str]) -> bool:
    return any(
        fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(path.rsplit("/", 1)[-1], pattern)
        for pattern in patterns
    )


def resolve_focus_files(
    root: Path,
    rel_files: list[str],
    *,
    changed_files: list[str] | None = None,
    changed_since: str | None = None,
    include: list[str] | None = None,
) -> list[str]:
    """Resolve the seed paths for a focused pass.

    Explicit changed files win. Otherwise changes are read from git (working
    tree when *changed_since* is omitted). If no changes exist, ``--include``
    patterns are used as the intended focus. A focused pass with no scope raises
    instead of silently degrading into a full-repository audit.
    """
    known = set(rel_files)
    seeds = {_normalize(path) for path in (changed_files or []) if path.strip()}
    if changed_files is None:
        try:
            seeds = set(git_changed_files(root, changed_since))
        except ValueError:
            if changed_since is not None or not include:
                raise
    seeds &= known
    if not seeds and include:
        seeds = {path for path in rel_files if _matches(path, include)}
    if not seeds:
        hint = "uncommitted changes" if changed_since is None else f"changes since {changed_since}"
        raise ValueError(
            f"focused analysis found no {hint}; pass --changed-since REV, "
            "use --include to choose a scope, or use --analysis-tier deep"
        )
    return sorted(seeds)


def expand_focus_files(graph: Graph, seeds: list[str]) -> list[str]:
    """Return *seeds* plus files connected by a direct dependency edge."""
    selected = set(seeds)
    seed_set = set(seeds)
    for edge in graph.edges:
        src = graph.nodes.get(edge.src)
        dst = graph.nodes.get(edge.dst)
        src_path = src.path if src is not None else None
        dst_path = dst.path if dst is not None else None
        if src_path not in seed_set and dst_path not in seed_set:
            continue
        if src_path:
            selected.add(src_path)
        if dst_path:
            selected.add(dst_path)
    return sorted(selected)
