"""Repository discovery that respects git's ignored-file rules when possible."""

from __future__ import annotations

import fnmatch
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".secdiagram",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "site-packages",
    "dist",
    "build",
    ".eggs",
    ".idea",
    ".vscode",
    ".next",
    ".cache",
    "target",
    "vendor",
    "vendors",
    "third_party",
    "third-party",
    "thirdparty",
    "bower_components",
    "generated",
    "generated-sources",
    "generated_code",
    "__generated__",
    "coverage",
    "htmlcov",
    ".gradle",
    ".mvn",
    ".dart_tool",
    ".fvm",
    ".pub-cache",
    "obj",
    "Pods",
    ".build",
    "DerivedData",
    "xcuserdata",
}
SKIP_DIRS_LOWER = frozenset(name.lower() for name in SKIP_DIRS)

SKIP_FILE_SUFFIXES = (
    ".pyc",
    ".pyo",
    ".so",
    ".dll",
    ".dylib",
    ".exe",
    ".bin",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".whl",
    ".lock",
    ".min.js",
)

GENERATED_FILE_PATTERNS = (
    "*_pb2.py",
    "*_pb2_grpc.py",
    "*_generated.py",
    "*_generated.go",
    "*.generated.*",
    "*.g.dart",
    "*.freezed.dart",
    "*.designer.cs",
    "*.bundle.js",
    "*.chunk.js",
    "*.min.js",
)


def _skipped_dir(name: str) -> bool:
    return name.lower() in SKIP_DIRS_LOWER


def _skipped_file(name: str) -> bool:
    lower = name.lower()
    if lower == "podfile.lock":
        return False
    if lower.endswith(SKIP_FILE_SUFFIXES):
        return True
    return any(fnmatch.fnmatch(lower, pattern) for pattern in GENERATED_FILE_PATTERNS)


IAC_NAMES = {
    "dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    "jenkinsfile",
    ".gitlab-ci.yml",
}
IAC_PREFIXES = ("dockerfile", "jenkinsfile")
IAC_SUFFIXES = (".tf", ".tfvars", ".yaml", ".yml")


@dataclass(slots=True)
class RepoInfo:
    root: Path
    name: str
    rel_files: list[str] = field(default_factory=list)
    is_git: bool = False
    commit: str | None = None
    branch: str | None = None
    dirty: bool = False
    skipped: list[str] = field(default_factory=list)

    @property
    def python_files(self) -> list[str]:
        return [path for path in self.rel_files if path.endswith(".py")]

    @property
    def iac_files(self) -> list[str]:
        out = []
        for path in self.rel_files:
            lower = path.lower()
            name = lower.rsplit("/", 1)[-1]
            if name.startswith(IAC_PREFIXES) or name in IAC_NAMES:
                out.append(path)
            elif lower.endswith(IAC_SUFFIXES) and (
                "/.github/workflows/" in f"/{lower}"
                or "/k8s/" in f"/{lower}"
                or "/kubernetes/" in f"/{lower}"
                or "/manifests/" in f"/{lower}"
                or "/deploy/" in f"/{lower}"
                or lower.endswith((".tf", ".tfvars"))
            ):
                out.append(path)
        return out


def _git(root: Path, *args: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def _is_git_root(root: Path) -> bool:
    return (root / ".git").exists()


def _matches(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(rel.rsplit("/", 1)[-1], pattern) for pattern in patterns)


def _keep(rel: str, include: list[str], exclude: list[str]) -> bool:
    if include and not _matches(rel, include):
        return False
    if exclude and _matches(rel, exclude):
        return False
    return True


def _git_files(root: Path) -> tuple[list[str], list[str]] | None:
    raw = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if raw is None:
        return None
    raw_files = [item.replace("\\", "/") for item in raw.split("\0") if item]
    files: list[str] = []
    skipped: list[str] = []
    root_resolved = root.resolve()
    for rel in raw_files:
        absolute = root / rel
        if absolute.is_symlink():
            try:
                resolved = absolute.resolve()
                if not resolved.is_relative_to(root_resolved):
                    name = rel.rsplit("/", 1)[-1]
                    skipped.append(f"symlink outside root: {name}")
                    continue
            except (ValueError, OSError):
                name = rel.rsplit("/", 1)[-1]
                skipped.append(f"unresolvable symlink: {name}")
                continue
        files.append(rel)
    return sorted(set(files)), skipped


def _walk_files(root: Path, exclude: list[str] | None = None) -> tuple[list[str], list[str]]:
    files: list[str] = []
    skipped: list[str] = []
    def walk_error(error: OSError) -> None:
        try:
            path = Path(error.filename or root).relative_to(root).as_posix()
        except ValueError:
            path = "."
        skipped.append(f"unreadable directory: {path}; check read/search permissions")

    for dirpath, dirnames, filenames in os.walk(root, onerror=walk_error):
        excluded_dirs = {
            name for name in dirnames
            if _matches((Path(dirpath) / name).relative_to(root).as_posix() + "/", exclude or [])
        }
        for name in sorted(dirnames):
            if _skipped_dir(name) or name in excluded_dirs:
                skipped.append(f"ignored directory: {(Path(dirpath) / name).relative_to(root).as_posix()}/")
        dirnames[:] = sorted(
            name for name in dirnames if not _skipped_dir(name) and name != ".git" and name not in excluded_dirs
        )
        for name in sorted(filenames):
            if _skipped_file(name):
                continue
            absolute = Path(dirpath) / name
            if absolute.is_symlink():
                try:
                    resolved = absolute.resolve()
                    if not resolved.is_relative_to(root.resolve()):
                        skipped.append(f"symlink outside root: {name}")
                        continue
                except (ValueError, OSError):
                    skipped.append(f"unresolvable symlink: {name}")
                    continue
            try:
                rel = absolute.relative_to(root).as_posix()
            except ValueError:
                continue
            files.append(rel)
    return sorted(set(files)), skipped


def discover(
    root: str | Path,
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    skip_paths: list[Path] | None = None,
    *,
    max_files: int = 10000,
    max_file_bytes: int = 2 * 1024 * 1024,
    max_total_bytes: int = 64 * 1024 * 1024,
) -> RepoInfo:
    if min(max_files, max_file_bytes, max_total_bytes) < 0:
        raise ValueError("discovery limits must be zero or positive")
    root_path = Path(root).expanduser().resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"directory does not exist: {root_path}")
    if not root_path.is_dir():
        raise NotADirectoryError(f"not a directory: {root_path}")

    include = [item.replace("\\", "/") for item in (include or [])]
    exclude = [item.replace("\\", "/") for item in (exclude or [])]
    skip_prefixes: set[str] = set()
    for path in skip_paths or []:
        try:
            rel = path.expanduser().resolve().relative_to(root_path).as_posix()
        except (ValueError, OSError):
            continue
        if rel and rel != ".":
            skip_prefixes.add(rel.rstrip("/") + "/")
    is_git = _is_git_root(root_path)
    skipped: list[str] = []

    if is_git:
        git_res = _git_files(root_path)
        if git_res is None:
            found, skipped = _walk_files(root_path, exclude)
            is_git = False
        else:
            found, skipped = git_res
    else:
        found, skipped = _walk_files(root_path, exclude)

    rel_files: list[str] = []
    total_bytes = 0
    for rel in found:
        if _skipped_file(rel.rsplit("/", 1)[-1]):
            continue
        if any(_skipped_dir(part) for part in rel.split("/")[:-1]):
            continue
        if any(rel.startswith(prefix) for prefix in skip_prefixes):
            continue
        if _keep(rel, include, exclude):
            if max_files and len(rel_files) >= max_files:
                skipped.append(f"file limit: {rel}; narrow --include/--exclude or raise --max-files")
                continue
            try:
                size = (root_path / rel).stat().st_size
                if not (root_path / rel).is_file():
                    continue
                if max_file_bytes and size > max_file_bytes:
                    skipped.append(f"file size limit: {rel}; raise --max-file-bytes or exclude this path")
                    continue
                if max_total_bytes and total_bytes + size > max_total_bytes:
                    skipped.append(f"input budget: {rel}; narrow --include/--exclude or raise --max-total-bytes")
                    continue
                with (root_path / rel).open("rb") as source:
                    source.read(1)
            except OSError:
                skipped.append(f"unreadable file: {rel}; check permissions and file availability")
                continue
            rel_files.append(rel)
            total_bytes += size
        else:
            skipped.append(f"path filter: {rel}")

    commit = branch = None
    dirty = False
    if is_git:
        commit = (_git(root_path, "rev-parse", "--short=12", "HEAD") or "").strip() or None
        branch = (_git(root_path, "rev-parse", "--abbrev-ref", "HEAD") or "").strip() or None
        dirty = bool((_git(root_path, "status", "--porcelain") or "").strip())

    return RepoInfo(
        root=root_path,
        name=root_path.name,
        rel_files=sorted(set(rel_files)),
        is_git=is_git,
        commit=commit,
        branch=branch,
        dirty=dirty,
        skipped=skipped,
    )
