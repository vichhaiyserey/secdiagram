"""Deterministic, secure, stdlib-only platform HTTP server and REST API for secdiagram."""

from __future__ import annotations

import abc
import base64
import ipaddress
import json
import secrets
import sys
import threading
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import agentic
from . import studio as studio_install
from .analyzer import AnalysisConfig, AnalysisResult, run_analysis
from .config import SecdiagramConfig
from .diagram_edit import (
    DiagramOverrideError,
    DiagramOverrides,
    apply_overrides,
)
from .diagram_edit import (
    load_overrides as load_diagram_overrides,
)
from .high_level import build_high_level_architecture, render_mermaid_highlevel
from .model import Graph
from .redaction import redact_secrets, sanitize_path_text, sanitize_url_path
from .render_html import render_html
from .render_mermaid import render_mermaid
from .taint_flows import render_taint_mermaid


def _sev_counts(graph: Graph) -> dict[str, int]:
    counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    for finding in graph.findings:
        severity = finding.severity.lower()
        if severity not in counts:
            counts[severity] = 0
        counts[severity] += 1
    return counts


_PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}


def _assessment_counts(graph: Graph) -> dict[str, Any]:
    priorities = {label: 0 for label in ("P0", "P1", "P2", "P3")}
    levels = {label: 0 for label in ("likely", "plausible", "unlikely", "informational")}
    reachability = {label: 0 for label in (
        "externally_reachable", "authenticated_reachable", "local_reachable",
        "internal_reachable", "unreachable", "unknown",
    )}
    exposure = {label: 0 for label in (
        "public", "privileged", "sensitive_data", "internal_high_impact",
        "isolated", "unknown",
    )}
    blocking = 0
    suppressed = 0
    for finding in graph.findings:
        assessment = finding.assessment or {}
        risk = finding.metadata.get("risk") or {}
        exploit = finding.metadata.get("exploitability") or {}
        priority = str(assessment.get("priority") or risk.get("priority") or "P3")
        level = str(assessment.get("level") or exploit.get("level") or "informational")
        reach = str(assessment.get("reachability") or risk.get("reachability") or "unknown")
        exp = str(assessment.get("exposure") or risk.get("exposure") or "unknown")
        priorities[priority] = priorities.get(priority, 0) + 1
        levels[level] = levels.get(level, 0) + 1
        reachability[reach] = reachability.get(reach, 0) + 1
        exposure[exp] = exposure.get(exp, 0) + 1
        if assessment.get("blocking") or finding.enforcement == "block":
            blocking += 1
        if assessment.get("suppressed") or finding.baseline or finding.enforcement == "suppressed":
            suppressed += 1
    return {
        "by_priority": priorities,
        "by_level": levels,
        "by_reachability": reachability,
        "by_exposure": exposure,
        "blocking": blocking,
        "suppressed": suppressed,
    }


def _is_loopback_host(host: str) -> bool:
    """Return True only for literal loopback bind addresses or ``localhost``."""
    value = (host or "").strip().strip("[]").lower()
    if value == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _is_within(path: Path, parent: Path) -> bool:
    """Return True when *path* is *parent* or lives underneath it."""
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


# Standard security headers applied to all HTTP responses.  The inline script
# and Mermaid CDN allowances are required by the classic standalone HTML report.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self';"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cache-Control": "no-store, no-cache, must-revalidate",
}

# The Studio has no inline scripts or CDN assets.  Its SVG preview uses a
# same-origin blob URL, which must be explicitly allowed by CSP.
STUDIO_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "base-uri 'none'; "
        "object-src 'none'; "
        "frame-ancestors 'none';"
    ),
}


STUDIO_DIR_REL = Path(".secdiagram") / "studio"
_ALLOWED_DIRECTIONS = frozenset({"LR", "RL", "TB", "TD", "BT"})
_ALLOWED_THEMES = frozenset({"modern", "classic"})
_ALLOWED_LLM_TEMPLATES = frozenset(
    {"comprehensive", "threat-model", "remediation", "compliance"}
)
_ALLOWED_LLM_PROVIDERS = frozenset({"ollama", "openai"})


def _sdlc_payload(state: agentic.SdlcState) -> dict[str, Any]:
    """Return the UI/API projection of SDLC state."""
    return {
        "state": state.to_dict(),
        "progress": state.progress,
        "blockers": agentic.blockers(state),
        "can_handoff": not agentic.blockers(state),
        "phases": [
            {
                "phase": phase,
                "title": agentic.PHASE_TITLES[phase],
                "description": agentic.PHASE_DESCRIPTIONS[phase],
                "status": state.phases[phase].status,
                "evidence": list(state.phases[phase].evidence),
                "note": state.phases[phase].note,
                "expected_artifacts": list(agentic.PHASE_ARTIFACTS[phase]),
                "can_start": agentic.can_start(state, phase),
            }
            for phase in agentic.PHASES
        ],
    }


def _llm_base_url_allowed(url: str) -> bool:
    """Restrict Studio LLM calls to loopback, private, or OpenAI hosts.

    This prevents the authenticated UI from being used as an SSRF pivot into
    arbitrary internet or metadata endpoints.
    """
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host == "api.openai.com" or host.endswith(".openai.com"):
        return True
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    # Link-local addresses (including cloud metadata endpoints such as
    # 169.254.169.254) are deliberately rejected, even though some Python
    # releases also classify them as private.
    if address.is_link_local:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None and mapped.is_link_local:
        return False
    return address.is_loopback or address.is_private


def _query_choice(query: dict[str, list[str]], key: str, allowed: frozenset[str]) -> str | None:
    values = query.get(key)
    if not values:
        return None
    value = values[0].strip()
    if value.upper() in allowed:
        return value.upper()
    if value.lower() in allowed:
        return value.lower()
    return None


def _read_text_bounded(path: Path, limit: int = 512 * 1024) -> str | None:
    try:
        if not path.is_file() or path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def _studio_skill_payload() -> dict[str, Any]:
    """Read the installed skill, or render the canonical preview."""
    home = studio_install.default_home()
    status = studio_install.status(home)
    skill_dir = home / studio_install.SKILL_DIRNAME
    manifest_path = skill_dir / "skill.json"
    markdown_path = skill_dir / "SKILL.md"
    installed_manifest = _read_text_bounded(manifest_path)
    installed_markdown = _read_text_bounded(markdown_path)
    manifest_data: Any = None
    if installed_manifest:
        try:
            manifest_data = json.loads(installed_manifest)
        except json.JSONDecodeError:
            manifest_data = None
    if manifest_data is None:
        manifest_data = studio_install.skill_manifest()
    markdown = installed_markdown or studio_install.render_skill_markdown()
    return {
        "installed": status.get("installed", False),
        "manifest": manifest_data,
        "markdown": markdown,
    }


# ------------------------------------------------------------------- Authentication
class Authenticator(abc.ABC):
    """Abstract authentication backend interface.

    Allows adding future authentication methods (Bearer token, OAuth2, API key)
    without modifying core server request dispatching.
    """

    @abc.abstractmethod
    def authenticate(self, headers: Mapping[str, str]) -> tuple[bool, str | None]:
        """Verify request headers; return (is_authenticated, identity_identifier)."""

    @abc.abstractmethod
    def challenge_header(self) -> str | None:
        """Return WWW-Authenticate header challenge string, if applicable."""


class NoOpAuthenticator(Authenticator):
    """Permissive authenticator for explicit, loopback-only development mode."""

    def authenticate(self, headers: Mapping[str, str]) -> tuple[bool, str | None]:
        return True, "anonymous"

    def challenge_header(self) -> str | None:
        return None


class BasicAuthenticator(Authenticator):
    """Timing-attack-safe HTTP Basic Authenticator using secrets.compare_digest."""

    def __init__(self, username: str, password: str, realm: str = "secdiagram") -> None:
        self.username = username
        self.password = password
        self.realm = realm

    def authenticate(self, headers: Mapping[str, str]) -> tuple[bool, str | None]:
        auth_header = headers.get("authorization") or headers.get("Authorization") or ""
        if not auth_header.startswith("Basic "):
            return False, None
        try:
            raw_b64 = auth_header[6:].strip()
            decoded = base64.b64decode(raw_b64).decode("utf-8")
            if ":" not in decoded:
                return False, None
            user, pwd = decoded.split(":", 1)
            user_ok = secrets.compare_digest(user, self.username)
            pwd_ok = secrets.compare_digest(pwd, self.password)
            if user_ok and pwd_ok:
                return True, user
            return False, None
        except Exception:
            return False, None

    def challenge_header(self) -> str | None:
        return f'Basic realm="{self.realm}", charset="UTF-8"'


# ------------------------------------------------------------------- Audit Logging
class AuditLogger:
    """Append-only structured audit log for security-relevant events.

    Secrets are redacted and repository paths are normalised before writing.
    Logging failures are swallowed so auditing can never take down the server.
    """

    # Fields holding HTTP request paths (URL routes, not filesystem paths).
    URL_PATH_FIELDS = frozenset({"path"})
    MAX_FIELD_LEN = 512

    def __init__(self, destination: str | None, root: Path) -> None:
        self.root = root.resolve()
        self._lock = threading.Lock()
        self._path: Path | None = None
        self._stderr = destination is None or destination == "-"
        if destination and destination != "-":
            candidate = Path(destination).expanduser()
            if not candidate.is_absolute():
                candidate = self.root / candidate
            self._path = candidate
            try:
                self._path.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                self._path = None

    def log(self, event: str, **fields: Any) -> None:
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": event,
        }
        for key, value in fields.items():
            raw = str(value)
            if key in self.URL_PATH_FIELDS:
                record[key] = sanitize_url_path(raw, self.MAX_FIELD_LEN)
                continue
            text = sanitize_path_text(redact_secrets(raw[: self.MAX_FIELD_LEN * 8]), self.root)
            record[key] = text[: self.MAX_FIELD_LEN]
        line = json.dumps(record, sort_keys=True, ensure_ascii=True)
        with self._lock:
            try:
                if self._path is not None:
                    with self._path.open("a", encoding="utf-8") as handle:
                        handle.write(line + "\n")
                elif self._stderr:
                    print(line, file=sys.stderr, flush=True)
            except OSError:
                pass


# ------------------------------------------------------------------- Rate Limiting
class RateLimiter:
    """Thread-safe sliding-window request rate limiter keyed by client identity."""

    def __init__(self, limit_per_minute: int, window_seconds: float = 60.0) -> None:
        self.limit = max(0, int(limit_per_minute))
        self.window = max(1.0, float(window_seconds))
        self._events: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self._last_prune = time.monotonic()

    def check(self, key: str) -> tuple[bool, float]:
        """Return (allowed, retry_after_seconds). A non-positive limit disables limiting."""
        if self.limit <= 0:
            return True, 0.0
        now = time.monotonic()
        cutoff = now - self.window
        with self._lock:
            events = [stamp for stamp in self._events.get(key, ()) if stamp > cutoff]
            if len(events) >= self.limit:
                retry_after = max(0.0, self.window - (now - events[0]))
                self._events[key] = events
                return False, retry_after
            events.append(now)
            self._events[key] = events
            if now - self._last_prune > self.window:
                for stale_key in list(self._events):
                    kept = [stamp for stamp in self._events[stale_key] if stamp > cutoff]
                    if kept:
                        self._events[stale_key] = kept
                    else:
                        del self._events[stale_key]
                self._last_prune = now
            return True, 0.0


class ScanManager:
    """Bounded concurrent-scan gate for API-triggered rescans."""

    def __init__(self, max_concurrent: int) -> None:
        self.max_concurrent = max(1, int(max_concurrent))
        self._semaphore = threading.BoundedSemaphore(self.max_concurrent)

    def try_acquire(self) -> bool:
        return self._semaphore.acquire(blocking=False)

    def release(self) -> None:
        try:
            self._semaphore.release()
        except ValueError:
            pass


# ------------------------------------------------------------------- Platform State
class PlatformState:
    """Thread-safe state holding the latest analysis result, cache, and settings."""

    def __init__(self, root: Path, config: SecdiagramConfig, allowed_scan_roots: list[Path]) -> None:
        self.root = root.resolve()
        self.config = config
        self.allowed_scan_roots = allowed_scan_roots
        self.lock = threading.Lock()
        self.investigation_lock = threading.Lock()
        self.last_analysis: AnalysisResult | None = None
        self.last_scan_timestamp: float = 0.0
        self.html_cache: str | None = None

    @property
    def studio_dir(self) -> Path:
        return self.root / STUDIO_DIR_REL

    def get_sdlc(self) -> agentic.SdlcState:
        try:
            return agentic.load_state(self.root)
        except agentic.SdlcError:
            return agentic.default_state()

    def get_overrides(self) -> DiagramOverrides:
        try:
            return load_diagram_overrides(self.root)
        except DiagramOverrideError:
            return DiagramOverrides()

    def get_edited_graph(self) -> Graph:
        return apply_overrides(self.get_analysis().graph, self.get_overrides())

    def render_studio_diagram(
        self,
        detail: str = "architecture",
        direction: str | None = None,
        theme: str | None = None,
    ) -> str:
        overrides = self.get_overrides()
        chosen_direction = direction or overrides.direction or self.config.analysis.diagram_direction
        chosen_theme = theme or overrides.theme or self.config.analysis.diagram_theme
        graph = apply_overrides(self.get_analysis().graph, overrides)
        if detail == "taint":
            return render_taint_mermaid(graph)
        if detail in {"high-level", "overview"}:
            hla = build_high_level_architecture(self.root, graph)
            return render_mermaid_highlevel(hla, direction=chosen_direction, theme=chosen_theme)
        return render_mermaid(
            graph,
            detail=detail,
            direction=chosen_direction,
            theme=chosen_theme,
        )

    def rescan(self, *, force: bool = True) -> AnalysisResult:
        with self.lock:
            if not force and self.last_analysis is not None:
                return self.last_analysis
            ana_cfg = self.config.analysis
            srv_mod = sys.modules.get("secdiagram_core.server")
            runner = getattr(srv_mod, "run_analysis", run_analysis) if srv_mod else run_analysis
            result = runner(
                AnalysisConfig(
                    root=self.root,
                    include=ana_cfg.include,
                    exclude=ana_cfg.exclude,
                    min_confidence=ana_cfg.min_confidence,
                    max_nodes=ana_cfg.max_nodes,
                    security=ana_cfg.security,
                )
            )
            if ana_cfg.min_finding_confidence > 0:
                result.graph.findings = [
                    f for f in result.graph.findings
                    if f.confidence >= ana_cfg.min_finding_confidence
                ]
            self.last_analysis = result
            self.last_scan_timestamp = time.time()
            self.html_cache = None  # invalidate cache
            return result

    def get_analysis(self) -> AnalysisResult:
        with self.lock:
            if self.last_analysis is not None:
                return self.last_analysis
        # Re-check under the lock inside rescan so concurrent first requests run
        # the analysis exactly once.
        return self.rescan(force=False)

    def get_html_report(self) -> str:
        with self.lock:
            if self.html_cache is not None:
                return self.html_cache
        result = self.get_analysis()
        with self.lock:
            hla = build_high_level_architecture(self.root, result.graph)
            highlevel_mermaid = render_mermaid_highlevel(
                hla,
                direction=self.config.analysis.diagram_direction,
                theme=self.config.analysis.diagram_theme,
            )
            detail_mermaid = render_mermaid(
                result.graph,
                detail=self.config.analysis.diagram_detail,
                direction=self.config.analysis.diagram_direction,
                theme=self.config.analysis.diagram_theme,
            )
            html = render_html(
                result.graph,
                meta=dict(result.graph.meta),
                hla=hla,
                highlevel_mermaid=highlevel_mermaid,
                detail_mermaid=detail_mermaid,
                root=self.root,
                offline=False,
            )
            self.html_cache = html
            return html


# ------------------------------------------------------------------- Request Handler
class PlatformHTTPServer(ThreadingHTTPServer):
    """Threading HTTPServer with strongly typed platform state and authenticator."""

    platform_state: PlatformState
    authenticator: Authenticator
    audit: AuditLogger
    rate_limiter: RateLimiter
    scan_manager: ScanManager


