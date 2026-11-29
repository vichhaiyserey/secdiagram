"""Deterministic, secure, stdlib-only platform HTTP server and REST API for secdiagram."""

from __future__ import annotations

import base64
import errno
import json
import sys
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

from . import __version__
from .analyzer import run_analysis as run_analysis
from .config import SecdiagramConfig, load_config
from .llm import generate_narrative as generate_narrative
from .render_image import render_image as render_image
from .server_routes import handle_get, handle_post
from .server_state import (
    SECURITY_HEADERS,
    AuditLogger,
    Authenticator,
    BasicAuthenticator,
    NoOpAuthenticator,
    PlatformHTTPServer,
    PlatformState,
    RateLimiter,
    ScanManager,
    _is_loopback_host,
    _is_within,
)


class SecdiagramRequestHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler implementing REST API endpoints and modular UI hosting."""

    server_version = f"secdiagram-platform/{__version__}"

    def do_GET(self) -> None:
        handle_get(self)

    def do_POST(self) -> None:
        handle_post(self)

    @property
    def platform_server(self) -> PlatformHTTPServer:
        return cast(PlatformHTTPServer, self.server)

    def send_security_headers(self, overrides: Mapping[str, str] | None = None) -> None:
        headers = SECURITY_HEADERS if overrides is None else {**SECURITY_HEADERS, **overrides}
        for header, value in headers.items():
            self.send_header(header, value)

    def _send_json(
        self,
        status_code: int,
        data: Any,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        raw_json = (
            json.dumps(data, indent=2, sort_keys=True)
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
        )
        payload = raw_json.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        if extra_headers:
            for header, value in extra_headers.items():
                self.send_header(header, value)
        self.send_security_headers()
        self.end_headers()
        self.wfile.write(payload)

    def _send_text(
        self,
        status_code: int,
        content: str,
        content_type: str = "text/plain; charset=utf-8",
        *,
        security_headers: Mapping[str, str] | None = None,
    ) -> None:
        payload = content.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_security_headers(security_headers)
        self.end_headers()
        self.wfile.write(payload)

    def _send_bytes(self, status_code: int, payload: bytes, content_type: str) -> None:
        overrides = (
            {"Content-Security-Policy": (
                "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox"
            )}
            if content_type == "image/svg+xml"
            else None
        )
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_security_headers(overrides)
        self.end_headers()
        self.wfile.write(payload)

    def _check_origin(self) -> bool:
        """Reject cross-origin state-changing requests (defence in depth)."""
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = self.headers.get("Host") or ""
        try:
            parsed = urlsplit(origin)
        except ValueError:
            parsed = None
        if parsed is None or parsed.netloc.lower() != host.lower():
            self.platform_server.audit.log(
                "request_rejected",
                remote=self._client_key(),
                path=self._request_path(),
                reason="cross_origin",
            )
            self._send_json(403, {"error": "Forbidden", "message": "Cross-origin request rejected."})
            return False
        return True

    def _client_key(self) -> str:
        address = self.client_address
        if isinstance(address, tuple) and address:
            return str(address[0])
        return "unknown"

    def _request_path(self) -> str:
        return urlsplit(self.path).path or "/"

    def _check_rate_limit(self) -> bool:
        allowed, retry_after = self.platform_server.rate_limiter.check(self._client_key())
        if allowed:
            return True
        self.platform_server.audit.log(
            "rate_limited",
            remote=self._client_key(),
            path=self._request_path(),
        )
        self._send_json(
            429,
            {"error": "TooManyRequests", "message": "Rate limit exceeded. Retry later."},
            extra_headers={"Retry-After": str(max(1, int(retry_after + 0.5)))},
        )
        return False

    def _auth_username(self) -> str:
        raw = self.headers.get("authorization") or self.headers.get("Authorization") or ""
        if not raw.startswith("Basic "):
            return ""
        try:
            decoded = base64.b64decode(raw[6:].strip()).decode("utf-8")
            return decoded.split(":", 1)[0] if ":" in decoded else ""
        except Exception:
            return ""

    def _check_auth(self) -> bool:
        authenticator: Authenticator = self.platform_server.authenticator
        ok, identity = authenticator.authenticate(dict(self.headers))
        if ok:
            return True
        self.platform_server.audit.log(
            "auth_failure",
            remote=self._client_key(),
            path=self._request_path(),
            user=self._auth_username(),
            credential_present=bool(self.headers.get("Authorization") or self.headers.get("authorization")),
        )
        challenge = authenticator.challenge_header()
        body = json.dumps({"error": "Unauthorized", "message": "Authentication required."})
        err_body = body.encode("utf-8")
        self.send_response(401)
        if challenge:
            self.send_header("WWW-Authenticate", challenge)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(err_body)))
        self.send_security_headers()
        self.end_headers()
        self.wfile.write(err_body)
        return False

    def _read_json_body(self) -> tuple[bool, dict[str, Any]]:
        """Read a bounded JSON object request body.

        Returns ``(ok, payload)``; on failure a response has already been sent.
        """
        max_bytes = self.platform_server.platform_state.config.server.max_request_bytes
        if self.headers.get("Transfer-Encoding"):
            self.platform_server.audit.log(
                "request_rejected", remote=self._client_key(), path=self._request_path(), reason="chunked_body"
            )
            self._send_json(411, {"error": "LengthRequired", "message": "Chunked request bodies are not supported."})
            return False, {}
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return True, {}
        try:
            length = int(raw_length)
        except ValueError:
            self._send_json(400, {"error": "BadRequest", "message": "Invalid Content-Length header."})
            return False, {}
        if length < 0 or length > max_bytes:
            self.platform_server.audit.log(
                "request_rejected", remote=self._client_key(), path=self._request_path(), reason="body_too_large"
            )
            self._send_json(
                413,
                {"error": "PayloadTooLarge", "message": "Request body exceeds the configured limit."},
            )
            return False, {}
        if length == 0:
            return True, {}
        raw = self.rfile.read(length)
        if not raw.strip():
            return True, {}
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {"error": "BadRequest", "message": "Request body must be valid JSON."})
            return False, {}
        if not isinstance(data, dict):
            self._send_json(400, {"error": "BadRequest", "message": "Request body must be a JSON object."})
            return False, {}
        return True, data

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy standard HTTP access logs to keep CLI/daemon stdout clean
        pass


# ------------------------------------------------------------------- Server Construction
def _resolve_scan_roots(root: Path, configured: list[str]) -> list[Path]:
    """Resolve the configured scan allowlist and require the served root to be inside it."""
    entries = configured or [str(root)]
    resolved: list[Path] = []
    for entry in entries:
        candidate = Path(entry).expanduser()
        if not candidate.is_absolute():
            candidate = root / candidate
        try:
            resolved.append(candidate.resolve())
        except OSError:
            continue
    if not resolved:
        resolved = [root.resolve()]
    if not any(_is_within(root.resolve(), allowed) for allowed in resolved):
        raise ValueError("Served repository is not inside the configured scan allowlist.")
    return resolved


def _is_port_in_use_error(exc: OSError) -> bool:
    addr_in_use_errnos = {
        errno.EADDRINUSE,
        getattr(errno, "WSAEADDRINUSE", 10048),
    }
    winerror = getattr(exc, "winerror", None)
    return exc.errno in addr_in_use_errnos or winerror in {10048, 10013}


def _bind_server(
    host: str,
    port: int,
    strict_port: bool = False,
    max_port_attempts: int = 100,
) -> tuple[PlatformHTTPServer, int]:
    """Bind PlatformHTTPServer, automatically trying subsequent ports if port is in use."""
    if port == 0 or strict_port:
        server = PlatformHTTPServer((host, port), SecdiagramRequestHandler)
        bound_port = int(server.server_address[1])
        return server, bound_port

    last_error: OSError | None = None
    for offset in range(max_port_attempts):
        candidate_port = port + offset
        if candidate_port > 65535:
            break
        try:
            server = PlatformHTTPServer((host, candidate_port), SecdiagramRequestHandler)
            bound_port = int(server.server_address[1])
            if offset > 0:
                print(
                    f"Port {port} is in use; starting platform on port {bound_port}.",
                    file=sys.stderr,
                )
            return server, bound_port
        except OSError as exc:
            if _is_port_in_use_error(exc):
                last_error = exc
                continue
            raise

    if last_error is not None:
        raise last_error
    raise OSError(f"Could not bind to any port in range {port}..{min(65535, port + max_port_attempts - 1)}")


def create_server(
    root: Path,
    config: SecdiagramConfig | None = None,
    strict_port: bool | None = None,
) -> PlatformHTTPServer:
    """Create and configure a PlatformHTTPServer instance."""
    resolved_root = root.resolve()
    cfg = config or load_config(resolved_root)
    if strict_port is not None:
        cfg.server.strict_port = strict_port

    if not cfg.server.is_auth_enabled():
        if not cfg.server.insecure_no_auth:
            raise ValueError(
                "Authentication is required. Configure HTTP Basic Auth credentials "
                "(--server-user/--server-pass or SECDIAGRAM_AUTH_USER/SECDIAGRAM_AUTH_PASS), "
                "or pass --insecure-no-auth for loopback-only development."
            )
        if not _is_loopback_host(cfg.server.host):
            raise ValueError(
                "Refusing to bind a non-loopback host without authentication. "
                "Configure credentials or bind to 127.0.0.1."
            )

    allowed_scan_roots = _resolve_scan_roots(resolved_root, cfg.server.scan_roots)
    server, bound_port = _bind_server(
        cfg.server.host,
        cfg.server.port,
        strict_port=cfg.server.strict_port,
    )
    cfg.server.port = bound_port

    state = PlatformState(resolved_root, cfg, allowed_scan_roots)
    audit = AuditLogger(cfg.server.audit_log, resolved_root)

    # Initialize authenticator
    if cfg.server.is_auth_enabled():
        assert cfg.server.auth_username is not None
        assert cfg.server.auth_password is not None
        authenticator: Authenticator = BasicAuthenticator(
            username=cfg.server.auth_username,
            password=cfg.server.auth_password,
        )
    else:
        authenticator = NoOpAuthenticator()

    server.platform_state = state
    server.authenticator = authenticator
    server.audit = audit
    server.rate_limiter = RateLimiter(cfg.server.rate_limit_per_minute)
    server.scan_manager = ScanManager(cfg.server.max_concurrent_scans)
    return server


def serve(
    root: Path,
    host: str | None = None,
    port: int | None = None,
    auth_username: str | None = None,
    auth_password: str | None = None,
    read_only: bool = False,
    config_path: Path | None = None,
    insecure_no_auth: bool = False,
    max_request_bytes: int | None = None,
    rate_limit_per_minute: int | None = None,
    max_concurrent_scans: int | None = None,
    scan_roots: list[str] | None = None,
    audit_log: str | None = None,
    strict_port: bool = False,
) -> int:
    """Run the platform server daemon."""
    cfg = load_config(root, config_path)
    if host:
        cfg.server.host = host
    if port:
        cfg.server.port = port
    if strict_port:
        cfg.server.strict_port = True
    if auth_username:
        cfg.server.auth_username = auth_username
    if auth_password:
        cfg.server.auth_password = auth_password
    if read_only:
        cfg.server.read_only = True
    if insecure_no_auth:
        cfg.server.insecure_no_auth = True
    if max_request_bytes is not None:
        cfg.server.max_request_bytes = max_request_bytes
    if rate_limit_per_minute is not None:
        cfg.server.rate_limit_per_minute = rate_limit_per_minute
    if max_concurrent_scans is not None:
        cfg.server.max_concurrent_scans = max_concurrent_scans
    if scan_roots is not None:
        cfg.server.scan_roots = list(scan_roots)
    if audit_log is not None:
        cfg.server.audit_log = audit_log

    if cfg.server.auth_username and cfg.server.auth_password:
        cfg.server.auth_mode = "basic"

    server = create_server(root, cfg)
    addr = server.server_address
    bind_host = addr[0].decode("ascii") if isinstance(addr[0], bytes) else str(addr[0])
    bind_port = int(addr[1])
    auth_status = "Basic Auth (active)" if cfg.server.is_auth_enabled() else "None (insecure loopback development mode)"

    server.audit.log(
        "server_started",
        host=bind_host,
        port=bind_port,
        auth_mode=cfg.server.auth_mode,
        read_only=cfg.server.read_only,
        root=str(root.resolve()),
    )
    if not _is_loopback_host(bind_host):
        print(
            "WARNING: secdiagram platform is bound to a non-loopback interface; "
            "ensure a trusted reverse proxy, TLS, and authentication are in place.",
            file=sys.stderr,
        )

    print(f"secdiagram platform listening on http://{bind_host}:{bind_port}", file=sys.stderr)
    print(f"  Repository: {root.name}", file=sys.stderr)
    print(f"  Authentication: {auth_status}", file=sys.stderr)
    print(f"  REST API: http://{bind_host}:{bind_port}/api/v1/health", file=sys.stderr)
    print(f"  Web UI: http://{bind_host}:{bind_port}/", file=sys.stderr)
    print("Press Ctrl+C to terminate.", file=sys.stderr)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down secdiagram platform...", file=sys.stderr)
    finally:
        server.audit.log("server_stopped", host=bind_host, port=bind_port)
        server.server_close()
    return 0
