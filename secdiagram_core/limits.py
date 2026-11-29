"""Deterministic resource-limit guards used by the CLI and analyzer.

The guards are intentionally cooperative: they are checked between files and
analysis stages rather than interrupting a single long parse. This keeps output
deterministic and avoids threads/processes while still bounding the work a
packaged editor session can trigger.
"""

from __future__ import annotations

import sys
import time
from dataclasses import dataclass
from pathlib import Path


class ResourceLimitError(OSError):
    """Raised when a configured file, time, memory, or output limit is exceeded."""


@dataclass(slots=True)
class Deadline:
    """A monotonic wall-clock deadline; ``seconds <= 0`` disables it."""

    seconds: float
    _started: float = 0.0
    _started_set: bool = False

    def start(self) -> None:
        self._started = time.monotonic()
        self._started_set = True

    @property
    def elapsed(self) -> float:
        if not self._started_set:
            return 0.0
        return time.monotonic() - self._started

    @property
    def remaining(self) -> float:
        if self.seconds <= 0:
            return float("inf")
        return max(0.0, self.seconds - self.elapsed)

    def check(self) -> None:
        if self.seconds <= 0 or not self._started_set:
            return
        if self.elapsed > self.seconds:
            raise ResourceLimitError(
                f"scan timeout exceeded ({self.seconds:g}s); raise --scan-timeout or narrow the workspace"
            )


def process_rss_bytes() -> int | None:
    """Best-effort resident set size, or ``None`` when unavailable."""
    try:
        if sys.platform == "win32":  # pragma: no cover - exercised on Windows CI
            return _windows_rss_bytes()
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # Linux reports KiB, macOS reports bytes.
        return int(usage) * (1 if sys.platform == "darwin" else 1024)
    except Exception:  # pragma: no cover - platform dependent
        return None


def _windows_rss_bytes() -> int:  # pragma: no cover - exercised on Windows CI
    if sys.platform != "win32":
        raise OSError("Windows-only RSS query")
    import ctypes
    import ctypes.wintypes as wintypes

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    counters = PROCESS_MEMORY_COUNTERS()
    counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
    kernel32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    handle = kernel32.GetCurrentProcess()
    if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
        raise OSError("GetProcessMemoryInfo failed")
    return int(counters.WorkingSetSize)


@dataclass(slots=True)
class MemoryCeiling:
    """A soft process-RSS ceiling; ``megabytes <= 0`` disables it."""

    megabytes: int

    def check(self) -> None:
        if self.megabytes <= 0:
            return
        rss = process_rss_bytes()
        if rss is None:
            return
        ceiling = self.megabytes * 1024 * 1024
        if rss > ceiling:
            raise ResourceLimitError(
                f"memory ceiling exceeded ({rss // (1024 * 1024)} MiB > {self.megabytes} MiB); "
                "raise --max-memory-mb, exclude large paths, or use --jobs 1"
            )


def check_output_size(path: Path, limit: int) -> None:
    """Raise when *path* is larger than *limit* bytes (``0`` disables)."""
    if limit <= 0:
        return
    try:
        size = path.stat().st_size
    except OSError:
        return
    if size > limit:
        raise ResourceLimitError(
            f"output size limit exceeded ({size} > {limit} bytes): {path.name}; "
            "raise --max-output-bytes or reduce the analyzed scope"
        )


@dataclass(slots=True)
class ResourceGuard:
    """Bundle of the scan-time limits checked by the analyzer."""

    deadline: Deadline
    memory: MemoryCeiling

    def check(self) -> None:
        self.deadline.check()
        self.memory.check()

    @classmethod
    def from_values(cls, scan_timeout: float = 0, max_memory_mb: int = 0) -> ResourceGuard:
        deadline = Deadline(float(scan_timeout))
        deadline.start()
        return cls(deadline=deadline, memory=MemoryCeiling(int(max_memory_mb)))


__all__ = [
    "Deadline",
    "MemoryCeiling",
    "ResourceGuard",
    "ResourceLimitError",
    "check_output_size",
    "process_rss_bytes",
]
