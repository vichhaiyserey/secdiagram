"""Lexical parsers for Rust, Dart/Flutter, Swift, and route authentication detection."""

from __future__ import annotations

import re

from . import dart_declarations as dart_decl
from .polyglot_lexer import (
    JS_LANGS,
    PgFile,
    PgSymbol,
    _add_symbol,
    _body_after,
    _brace_pairs,
    _build_brace_tree,
    _container_for,
    _decorators_before,
    _enclosing_brace,
    _line_scopes,
    _match_paren,
    _simple,
    _split_params,
)
from .polyglot_parsers_web import _parse_csharp, _parse_go, _parse_js, _parse_php

# ----------------------------------------------------------------------- Rust

RUST_USE_RE = re.compile(r"^\s*use\s+([^;]+);")
RUST_MOD_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_]\w*)\s*;")
RUST_TYPE_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(struct|enum|trait|union)\s+([A-Za-z_]\w*)(?:<[^>{;(]*>)?"
)
RUST_IMPL_RE = re.compile(
    r"^\s*impl(?:<[^>]*>)?\s+(?:([\w:]+)(?:<[^>]*>)?\s+for\s+)?([\w:]+)(?:<[^>{]*>)?\s*\{"
)
RUST_FN_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern(?:\s+\"[^\"]*\")?\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^(){};]*>)?\s*\("
)
RUST_ACTIX_ROUTE_RE = re.compile(r"^\s*#\[(?:actix_web::)?(get|post|put|delete|patch|head|options)\s*\(\s*\"([^\"]+)\"")
RUST_AXUM_ROUTE_RE = re.compile(r'\.route\s*\(')
RUST_AXUM_METHOD_RE = re.compile(r"\b(get|post|put|delete|patch|head|options|any)\s*\(\s*([A-Za-z_][\w:]*)")


def _rust_stereotype(name: str) -> str:
    lower = name.lower()
    for suffix, stereotype in (
        ("handler", "controller"),
        ("controller", "controller"),
        ("repository", "repository"),
        ("repo", "repository"),
        ("store", "repository"),
        ("service", "service"),
    ):
        if lower.endswith(suffix):
            return stereotype
    return ""


def _rust_tainted_params(params: list[str]) -> list[str]:
    tainted: list[str] = []
    for p in params:
        p = p.strip()
        if p in ("self", "&self", "&mut self", "mut self"):
            continue
        ext_match = re.match(r"^(\w+)\s*\(\s*(?:mut\s+)?(\w+)\s*\)", p)
        if ext_match:
            wrapper = ext_match.group(1)
            if wrapper in ("Query", "Json", "Path", "Form", "HeaderMap"):
                tainted.append(ext_match.group(2))
                continue
        name, _, typ = p.partition(":")
        name = re.sub(r"^(?:mut|ref)\s+", "", name).strip()
        typ = typ.strip()
        if re.match(r"(?:[A-Za-z_]\w*::)*(?:State|Extension|Data)\s*<", typ):
            continue  # application state is not request-controlled input
        if re.search(r"\b(?:Query|Json|Path|Form|HeaderMap|Bytes|String|HttpRequest)\b", typ):
            tainted.append(name)
    return tainted


def _parse_rust(pf: PgFile) -> None:
    masked_lines = pf.masked.split("\n")
    code_lines = pf.code.split("\n")
    pairs = _brace_pairs(pf.masked)
    scopes = _line_scopes(pf.masked, pf._line_starts)

    # 1. Imports / Modules
    for idx, line in enumerate(code_lines):
        use_match = RUST_USE_RE.match(line) if RUST_USE_RE.match(masked_lines[idx]) else None
        if use_match:
            pf.imports.append((use_match.group(1).strip(), idx + 1))
        mod_match = RUST_MOD_RE.match(masked_lines[idx])
        if mod_match:
            pf.imports.append((mod_match.group(1).strip(), idx + 1))

    # 2. Structs, Enums, Traits, Unions
    for idx, line in enumerate(masked_lines):
        match = RUST_TYPE_RE.match(line)
        if not match:
            continue
        name = match.group(2)
        decl_kind = match.group(1)
        pos = pf.line_start(idx + 1) + match.end()
        body = _body_after(pf.masked, pairs, pos)
        decos = _decorators_before(code_lines, idx, "#[")
        sym = PgSymbol(
            kind="class",
            name=name,
            qualname=f"{pf.path}:{name}",
            line=idx + 1,
            end_line=pf.line_of(body[1]) if body[1] >= 0 else idx + 1,
            body_start=body[0],
            body_end=body[1],
            decl_kind=decl_kind,
            decorators=decos,
            stereotype=_rust_stereotype(name),
        )
        _add_symbol(pf, sym)

    # 3. Impl blocks to link methods to structs and record trait bases
    types_by_name = {s.name: s for s in pf.symbols if s.kind == "class"}
    impl_by_brace: dict[int, str] = {}
    for idx, line in enumerate(masked_lines):
        impl_match = RUST_IMPL_RE.match(line)
        if not impl_match:
            continue
        trait_name = impl_match.group(1)
        struct_name = impl_match.group(2).rsplit("::", 1)[-1]
        brace = pf.line_start(idx + 1) + impl_match.end() - 1
        impl_by_brace[brace] = struct_name
        if trait_name and struct_name in types_by_name:
            types_by_name[struct_name].bases.append(trait_name.rsplit("::", 1)[-1])

    # 4. Functions & Methods
    for idx, line in enumerate(masked_lines):
        match = RUST_FN_RE.match(line)
        if not match:
            continue
        open_pos = pf.line_start(idx + 1) + match.end() - 1
        close = _match_paren(pf, open_pos)
        if close == -1:
            continue
        body = _body_after(pf.masked, pairs, close + 1)
        name = match.group(1)
        decos = _decorators_before(code_lines, idx, "#[")
        raw_params = _split_params(pf.code[open_pos + 1 : close])
        is_method = False
        owner_name = ""
        current_scope = scopes[idx] if idx < len(scopes) else -1
        if current_scope in impl_by_brace:
            owner_name = impl_by_brace[current_scope]
            is_method = True
        elif raw_params and any(p.strip().startswith(("self", "&self", "&mut self", "mut self")) for p in raw_params[:1]):
            is_method = True

        owner_qual = f"{pf.path}:{owner_name}" if owner_name else ""
        sym = PgSymbol(
            kind="method" if is_method else "function",
            name=name,
            qualname=f"{owner_qual}.{name}" if owner_qual else f"{pf.path}:{name}",
            line=idx + 1,
            end_line=pf.line_of(body[1]) if body[1] >= 0 else idx + 1,
            body_start=body[0],
            body_end=body[1],
            container=owner_qual,
            decl_kind="method" if is_method else "function",
            params=raw_params,
            decorators=decos,
        )

        # Check for Actix-web / Rocket attribute routing: #[get("/path")]
        for deco in decos:
            actix_match = RUST_ACTIX_ROUTE_RE.match(deco)
            if actix_match:
                verb = actix_match.group(1).upper()
                route_path = actix_match.group(2)
                sym.kind = "endpoint"
                sym.framework = "actix-web"
                sym.routes.append({"method": verb, "path": route_path})
                sym.tainted_params = _rust_tainted_params(sym.params)

        _add_symbol(pf, sym)

    # 5. Axum Router declarations: Router::new().route("/path", get(handler).post(handler))
    for route_match in RUST_AXUM_ROUTE_RE.finditer(pf.masked):
        open_pos = route_match.end() - 1
        close = _match_paren(pf, open_pos)
        if close == -1:
            continue
        path_match = re.match(r'\s*"([^"\\]*)"\s*,', pf.code[open_pos + 1 : close])
        if path_match is None:
            continue
        route_path = path_match.group(1)
        handlers_start = open_pos + 1 + path_match.end()
        for m_match in RUST_AXUM_METHOD_RE.finditer(pf.masked, handlers_start, close):
            verb = m_match.group(1).upper()
            handler_ref = m_match.group(2)
            call_line = pf.line_of(route_match.start())
            route_sym = PgSymbol(
                kind="endpoint",
                name=f"{verb} {route_path}",
                qualname=f"{pf.path}:{call_line}:{verb} {route_path}",
                line=call_line,
                end_line=pf.line_of(close),
                routes=[{"method": verb, "path": route_path}],
                framework="axum",
                handler_ref=handler_ref,
                decl_kind="route",
            )
            _add_symbol(pf, route_sym)

    for cls in pf.symbols:
        if cls.kind == "class":
            cls.bases = sorted(set(cls.bases))


# ------------------------------------------------------------------ Dart / Flutter

DART_IMPORT_RE = re.compile(r"^\s*(?:import|export|part)\s+['\"]([^'\"]+)['\"]")
DART_BASES_RE = re.compile(r"\b(?:extends|with|implements|on)\s+([^{]+)")
_DART_NONSPACE = re.compile(r"\S")
_DART_ROUTE_FIELD = re.compile(r"[()[\]{}]|\bpath\s*:\s*['\"]")
_DART_PATH_LITERAL = re.compile(r"path\s*:\s*['\"]([^'\"]+)['\"]")
DART_GOROUTE_RE = re.compile(r"\bGoRoute\s*\(")
DART_SHELF_ROUTE_RE = re.compile(
    r"\b(?:router|app)\s*\.\s*(get|post|put|delete|patch|all)\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*([A-Za-z_]\w*)"
)
DART_INGRESS_TYPES = (
    "GoRouterState", "RouteSettings", "MethodCall", "JavaScriptMessage",
    "RequestContext", "Request", "Uri",
)


def _dart_stereotype(name: str, bases: list[str]) -> str:
    lower = name.lower()
    base_lower = " ".join(b.lower() for b in bases)
    if any(w in base_lower for w in ("statelesswidget", "statefulwidget", "state<", "consumerwidget", "hookwidget")):
        return "view"
    for suffix, stereotype in (
        ("controller", "controller"),
        ("bloc", "controller"),
        ("cubit", "controller"),
        ("notifier", "controller"),
        ("repository", "repository"),
        ("repo", "repository"),
        ("datasource", "repository"),
        ("dao", "repository"),
        ("service", "service"),
        ("client", "service"),
        ("api", "service"),
    ):
        if lower.endswith(suffix):
            return stereotype
    return ""


def _dart_tainted_params(params: list[str]) -> list[str]:
    tainted: list[str] = []
    for raw in params:
        text = re.sub(r"^(?:required|covariant|final)\s+", "", raw.strip()).strip("{}[] ")
        if not text:
            continue
        # Remove default value
        text = text.split("=", 1)[0].strip()
        parts = text.rsplit(None, 1)
        if len(parts) == 2:
            typ, name = parts[0].strip(), parts[1].strip()
            if any(t in typ for t in DART_INGRESS_TYPES):
                tainted.append(name)
        elif len(parts) == 1 and re.match(r"^[A-Za-z_]\w*$", parts[0]):
            if parts[0] in ("request", "context", "call", "message", "state", "settings", "uri", "args"):
                tainted.append(parts[0])
    return tainted


def _parse_dart(pf: PgFile) -> None:
    masked_lines = pf.masked.split("\n")
    code_lines = pf.code.split("\n")
    pairs = _brace_pairs(pf.masked)

    for idx, line in enumerate(code_lines):
        imp = DART_IMPORT_RE.match(line) if DART_IMPORT_RE.match(masked_lines[idx]) else None
        if imp:
            pf.imports.append((imp.group(1).strip(), idx + 1))

    # Advance once through declaration boundaries. Bodies are skipped wholesale:
    # calls, closures and deeply nested widget trees are not declarations.
    cursor = 0
    owners: list[PgSymbol] = []
    decorator_cache: dict[int, list[str]] = {}
    while cursor < len(pf.masked):
        found = _DART_NONSPACE.search(pf.masked, cursor)
        if found is None:
            break
        start = found.start()
        while owners and start >= owners[-1].body_end:
            owners.pop()
        if pf.masked[start] == "}":
            cursor = start + 1
            continue
        header = dart_decl.strip_annotations(dart_decl.scan_header(pf.masked, start))
        cursor = max(start + 1, header.end)
        if header.limited:
            pf.diagnostics.append(f"Dart declaration scan limit at line {pf.line_of(start)}")
            newline = pf.masked.find("\n", cursor)
            cursor = len(pf.masked) if newline < 0 else newline + 1
            continue
        if header.terminator is None:
            continue
        body = _body_after(pf.masked, pairs, header.terminator.start)
        type_decl = dart_decl.type_declaration(header)
        if type_decl is not None:
            _add_dart_type(pf, header, type_decl, body, code_lines, owners, decorator_cache)
            if body[0] >= 0:
                cursor = body[0] + 1
            continue
        owner = owners[-1] if owners else None
        declaration = dart_decl.function_declaration(header, owner.name if owner else "")
        if header.limited:
            pf.diagnostics.append(f"Dart declaration type-depth limit at line {pf.line_of(start)}")
        if declaration is not None:
            _add_dart_function(pf, header, declaration, body, code_lines, owner, decorator_cache)
        # Unknown field/map initializers also get skipped, never entered as a
        # class scope. A malformed header cannot borrow a later function's body.
        if body[0] >= 0:
            cursor = body[1] + 1

    _dart_routes(pf)


def _dart_decorators(code_lines: list[str], line: int, cache: dict[int, list[str]]) -> list[str]:
    # Same-line declarations share a preceding gap. Scan that gap only once,
    # otherwise hostile blank lines followed by many members cost O(n squared).
    if line not in cache:
        cache[line] = _decorators_before(code_lines, line - 1, "@")
    return list(cache[line])


def _add_dart_type(
    pf: PgFile, header: dart_decl.Header, declaration: dart_decl.Declaration,
    body: tuple[int, int], code_lines: list[str], owners: list[PgSymbol],
    decorator_cache: dict[int, list[str]],
) -> None:
    if not header.tokens:
        return
    line = pf.line_of(header.tokens[0].start)
    name = declaration.name or f"extension@{line}"
    header_text = pf.code[header.tokens[0].start : header.terminator.start] if header.terminator else ""
    bases: list[str] = []
    bases_m = DART_BASES_RE.search(header_text)
    if bases_m:
        raw_bases = re.split(r"\b(?:extends|with|implements|on)\b", bases_m.group(1))
        for chunk in raw_bases:
            bases.extend(b.strip() for b in _split_params(chunk) if b.strip())
    sym = PgSymbol(
        kind="class", name=name, qualname=f"{pf.path}:{name}", line=line,
        end_line=pf.line_of(body[1]) if body[1] >= 0 else line,
        body_start=body[0], body_end=body[1], decl_kind=declaration.kind,
        bases=sorted(set(bases)), decorators=_dart_decorators(code_lines, line, decorator_cache),
        stereotype=_dart_stereotype(name, bases),
    )
    _add_symbol(pf, sym)
    if sym.has_body:
        owners.append(sym)


def _add_dart_function(
    pf: PgFile, header: dart_decl.Header, declaration: dart_decl.Declaration,
    body: tuple[int, int], code_lines: list[str], owner: PgSymbol | None,
    decorator_cache: dict[int, list[str]],
) -> None:
    line = pf.line_of(header.tokens[0].start)
    raw_params: list[str] = []
    if declaration.params_start >= 0:
        for part in _split_params(pf.code[declaration.params_start : declaration.params_end]):
            if part.startswith(("{", "[")):
                raw_params.extend(_split_params(part[1:-1]))
            else:
                raw_params.append(part)
    owner_qual = owner.qualname if owner is not None else ""
    tainted_params = _dart_tainted_params(raw_params)
    ingress = bool(tainted_params) and declaration.kind != "constructor"
    identity = declaration.name
    if declaration.kind in ("getter", "setter"):
        identity = ("get " if declaration.kind == "getter" else "set ") + identity
    sym = PgSymbol(
        kind="endpoint" if ingress else ("method" if owner else "function"),
        name=declaration.name,
        qualname=f"{owner_qual}.{identity}" if owner_qual else f"{pf.path}:{identity}",
        line=line, end_line=pf.line_of(body[1]) if body[1] >= 0 else line,
        body_start=body[0], body_end=body[1], container=owner_qual,
        decl_kind=declaration.kind if declaration.kind != "function" else ("method" if owner else "function"),
        params=raw_params, decorators=_dart_decorators(code_lines, line, decorator_cache),
        tainted_params=tainted_params,
        routes=[{"method": "INGRESS", "path": f"/{declaration.name}"}] if ingress else [],
        auth="anonymous" if ingress else "", framework="flutter" if ingress else "",
    )
    _add_symbol(pf, sym)


def _dart_route_path(pf: PgFile, start: int, end: int) -> str | None:
    depth = 0
    for match in _DART_ROUTE_FIELD.finditer(pf.masked, start, end):
        value = match.group()
        if value in ("(", "[", "{"):
            depth += 1
        elif value in (")", "]", "}"):
            depth = max(0, depth - 1)
        elif depth == 0:
            literal = _DART_PATH_LITERAL.match(pf.code, match.start(), end)
            if literal:
                return literal.group(1)
    return None


def _dart_routes(pf: PgFile) -> None:
    # GoRouter routes: GoRoute(path: '/...', ...)
    remaining = 4 * len(pf.masked) + dart_decl.MAX_HEADER_CHARS
    for route_match in DART_GOROUTE_RE.finditer(pf.masked):
        open_pos = route_match.end() - 1
        close = _match_paren(pf, open_pos)
        if close == -1:
            continue
        window = min(close - open_pos - 1, dart_decl.MAX_HEADER_CHARS)
        if window > remaining:
            pf.diagnostics.append("Dart route scan work limit")
            break
        remaining -= window
        route_path = _dart_route_path(pf, open_pos + 1, open_pos + 1 + window)
        if route_path is None:
            if close - open_pos - 1 > window:
                pf.diagnostics.append(f"Dart route scan limit at line {pf.line_of(route_match.start())}")
            continue
        call_line = pf.line_of(route_match.start())
        route_sym = PgSymbol(
            kind="endpoint",
            name=f"ROUTE {route_path}",
            qualname=f"{pf.path}:{call_line}:ROUTE {route_path}",
            line=call_line,
            end_line=pf.line_of(close),
            routes=[{"method": "NAV", "path": route_path}],
            framework="go_router",
            decl_kind="route",
        )
        _add_symbol(pf, route_sym)

    # Shelf / Dart backend routes: router.get('/path', handler)
    for structural in DART_SHELF_ROUTE_RE.finditer(pf.masked):
        shelf_m = DART_SHELF_ROUTE_RE.match(pf.code, structural.start())
        if shelf_m is None:
            continue
        verb, route_path, handler_ref = shelf_m.group(1).upper(), shelf_m.group(2), shelf_m.group(3)
        call_line = pf.line_of(shelf_m.start())
        _add_symbol(
            pf,
            PgSymbol(
                kind="endpoint",
                name=f"{verb} {route_path}",
                qualname=f"{pf.path}:{call_line}:{verb} {route_path}",
                line=call_line,
                end_line=call_line,
                routes=[{"method": verb, "path": route_path}],
                framework="shelf",
                handler_ref=handler_ref,
                decl_kind="route",
            ),
        )


# ------------------------------------------------------------- auth markers

AUTH_MW_RE = re.compile(
    r"(?i)(?<!\w)(?:auth|authn|authz|authenticated?|authorized?|requireAuth\w*|isAuthenticated|ensureAuthenticated|"
    r"ensureLoggedIn|isLoggedIn|loginRequired|login_required|requiresAuth|withAuth|verifyToken|verifyJwt|checkJwt|"
    r"jwtAuth|jwtMiddleware|authMiddleware|authGuard|requireUser|requireLogin|protect|basicAuth|JWTAuth|"
    r"passport\.authenticate|auth:sanctum|auth:api|sanctum|RequireAuthorization)(?:\b|\()"
)
ANON_DECORATOR_RE = re.compile(r"(?i)^(?:AllowAnonymous|Public|SkipAuth|PermitAll)(?=\s*(?:\(|\]|$))")
SYMFONY_ANON_RE = re.compile(
    r"""^IsGranted\s*\(\s*(?:attribute\s*:\s*)?(?P<quote>["'])(?:PUBLIC_ACCESS|IS_AUTHENTICATED_ANONYMOUSLY)(?P=quote)\s*(?=[,)])"""
)
AUTH_DECORATOR_RE = re.compile(
    r"(?i)^(?:Authorize|@?UseGuards|#\[IsGranted|IsGranted|@?Roles|PreAuthorize|Secured|RolesAllowed)\b"
)
NEXT_AUTH_CALL_RE = re.compile(r"\b(?:getServerSession|auth|currentUser|getToken|requireAuth|getAuth|clerkClient)\s*\(")


def _decorator_auth(decorators: list[str]) -> str:
    names = [re.sub(r"^\s*(?:#\[)?@?", "", d) for d in decorators]
    if any(ANON_DECORATOR_RE.match(name) or SYMFONY_ANON_RE.match(name) for name in names):
        return "anonymous"
    if any(AUTH_DECORATOR_RE.search(n) or AUTH_DECORATOR_RE.search(d) for d, n in zip(decorators, names, strict=False)):
        return "required"
    return ""


def _statement_after(pf: PgFile, pos: int, limit: int = 400) -> str:
    end = pf.masked.find(";", pos, pos + limit)
    return pf.code[pos : end if end != -1 else min(len(pf.code), pos + limit)]


def _detect_auth(pf: PgFile) -> None:
    """Record ``required`` / ``anonymous`` auth markers on endpoints and methods.

    Most specific wins: method-level anonymous > method-level required >
    class-level > route-group / file-level middleware. Empty means no marker was
    found (unknown exposure), never "safe".
    """
    classes = {s.qualname: s for s in pf.symbols if s.kind == "class"}
    class_auth: dict[str, str] = {}
    for cls in classes.values():
        marker = _decorator_auth(cls.decorators)
        if not marker and pf.language == "php" and cls.has_body:
            body = pf.code[cls.body_start : cls.body_end]
            if re.search(r"\$this->middleware\(\s*\[?\s*['\"]auth", body):
                marker = "required"
        if marker:
            class_auth[cls.qualname] = marker
    # Route groups / middleware applied to a router variable or a closure.
    guarded_vars: set[str] = set()
    for match in re.finditer(r"\b(\w+)\s*:?=\s*\w+\s*\.\s*(?:Group|MapGroup|group)\s*\(([^;]*)", pf.code):
        if AUTH_MW_RE.search(match.group(2)):
            guarded_vars.add(match.group(1))
    for match in re.finditer(r"\b(\w+)\s*\.\s*(?:Use|use)\s*\(([^;]*)", pf.code):
        if AUTH_MW_RE.search(match.group(2)):
            guarded_vars.add(match.group(1))
    js_auth_uses: list[int] = []
    if pf.language in JS_LANGS:
        js_auth_uses = [
            m.start() for m in re.finditer(r"\.\s*use\s*\(([^;]*)", pf.code) if AUTH_MW_RE.search(m.group(1))
        ]
    first_js_auth_use = min(js_auth_uses) if js_auth_uses else -1
    pairs: dict[int, int] | None = None
    guarded_spans: list[tuple[int, int]] = []
    for match in re.finditer(
        r"Route::(?:middleware\s*\(([^)]*)\)|group\s*\(\s*\[([^\]]*)\])[^;{]*?function\s*\([^)]*\)\s*(?:use\s*\([^)]*\)\s*)?\{",
        pf.code,
    ):
        args = (match.group(1) or "") + (match.group(2) or "")
        if AUTH_MW_RE.search(args):
            open_pos = match.end() - 1
            if pairs is None:
                pairs = _brace_pairs(pf.masked)
            close = pairs.get(open_pos, -1)
            if close != -1:
                guarded_spans.append((open_pos, close))
    for sym in pf.symbols:
        if sym.kind == "class":
            continue
        marker = _decorator_auth(sym.decorators)
        if not marker and sym.decl_kind == "route":
            line_start = pf.line_start(sym.line)
            # Middleware arguments sit just before the handler; bound the window
            # so minified / single-line sources stay linear.
            window_start = max(line_start, sym.body_start - 400) if sym.body_start > line_start else line_start
            before = pf.code[window_start : sym.body_start if sym.body_start > line_start else line_start + 300]
            after = _statement_after(pf, max(sym.body_end, line_start))
            if re.search(r"\.AllowAnonymous\s*\(|withoutMiddleware\s*\([^)]*auth", before + after):
                marker = "anonymous"
            elif AUTH_MW_RE.search(before.split(",", 1)[-1]) or re.search(
                r"\.RequireAuthorization\s*\(|->\s*middleware\s*\([^)]*auth", after + before
            ):
                marker = "required"
            else:
                receiver = re.match(r"\s*\$?(\w+)\s*(?:\.|->)", pf.code[window_start : window_start + 200])
                if receiver and receiver.group(1) in guarded_vars:
                    marker = "required"
                elif any(a < sym.body_start < b or a < line_start < b for a, b in guarded_spans):
                    marker = "required"
        if not marker and sym.container in class_auth:
            marker = class_auth[sym.container]
        if not marker and sym.framework == "nextjs" and sym.has_body:
            if NEXT_AUTH_CALL_RE.search(pf.code[sym.body_start : sym.body_end]):
                marker = "required"
        if not marker and pf.language in JS_LANGS and sym.kind == "endpoint" and sym.decl_kind == "route":
            # app.use(authMiddleware) earlier in the file guards later routes.
            if first_js_auth_use != -1 and first_js_auth_use < pf.line_start(sym.line):
                marker = "required"
        sym.auth = marker


_SWIFT_IMPORT = re.compile(r"(?m)^\s*(?:@\w+\s+)*import\s+(?:(?:class|struct|enum|protocol|func|var|let|typealias)\s+)?(\w+)")
_SWIFT_TYPE = re.compile(r"\b(class|struct|enum|protocol|actor|extension)\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)")
_SWIFT_CALLABLE = re.compile(r"\b(?:func\s+([A-Za-z_]\w*)\s*(?:<[^\n{}]{1,256}>)?|(?<!\.)init[?!]?)\s*\(")
_SWIFT_BODY = re.compile(r"\bvar\s+body\s*:\s*(?:some\s+)?(?:SwiftUI\.)?(?:View|Scene)\s*\{")
_SWIFT_MEMBER = re.compile(
    r"\b(?:let|var)\s+(\w+)\s*:\s*(?:(?:any|some)\s+)?(?:\[)?([A-Z][\w.]*)"
)
_SWIFT_CALL = re.compile(r"\b(?:(\w+)\s*\??\.\s*)?([A-Za-z_]\w*)\s*\(")


def _swift_annotations(pf: PgFile, pos: int) -> list[str]:
    line = pf.line_of(pos)
    start = pf.line_start(max(1, line - 4))
    prefix = pf.masked[max(start, pos - 512):pos]
    tail = re.split(r"[{};]", prefix)[-1]
    return re.findall(r"@(\w+)", tail)


def _parse_swift(pf: PgFile) -> None:
    """Index bounded Swift declarations without invoking the compiler."""
    pf.imports = [(match[1], pf.line_of(match.start(1))) for match in _SWIFT_IMPORT.finditer(pf.masked)]
    _build_brace_tree(pf)
    for match in _SWIFT_TYPE.finditer(pf.masked):
        kind, name = match.groups()
        if name == "func":
            continue
        header = pf.masked[match.end():match.end() + 1024]
        offset = header.find("{")
        if offset < 0 or re.search(r"[;}=]|\b(?:func|struct|class|let|var)\b", header[:offset]):
            continue
        opening = match.end() + offset
        end = pf._brace_close.get(opening)
        if end is None:
            continue
        owner = _container_for(pf, match.start())
        bases = re.findall(r"(?:^|,)\s*([A-Za-z_][\w.]*)", header[:offset].split(":", 1)[-1]) if ":" in header[:offset] else []
        base_names = {_simple(base) for base in bases}
        annotations = _swift_annotations(pf, match.start())
        stereotype, framework = "", ""
        if "Model" in annotations:
            stereotype, framework = "swiftdata_model", "SwiftData"
        elif "App" in base_names and "main" in annotations:
            stereotype, framework = "ios_entrypoint", "SwiftUI"
        elif "UIApplicationDelegate" in base_names and "main" in annotations:
            stereotype, framework = "ios_entrypoint", "UIKit"
        elif base_names & {"UIViewController", "UITableViewController", "UICollectionViewController"}:
            stereotype, framework = "view_controller", "UIKit"
        elif "NSManagedObject" in base_names:
            stereotype, framework = "coredata_model", "CoreData"
        elif "View" in base_names:
            stereotype, framework = "view", "SwiftUI"
        elif name.endswith("ViewModel") or base_names & {"ObservableObject"} or "Observable" in annotations:
            stereotype = "view_model"
        elif name.endswith(("Service", "Repository")):
            stereotype = "service"
        qualified = f"{owner.qualname}.{name}" if owner else name
        _add_symbol(pf, PgSymbol(
            "class", name.rsplit(".", 1)[-1], qualified, pf.line_of(match.start()), pf.line_of(end),
            opening, end, owner.qualname if owner else "", kind, bases=bases,
            decorators=annotations, stereotype=stereotype, framework=framework,
        ))
    for match in _SWIFT_MEMBER.finditer(pf.masked):
        owner = pf._class_by_brace.get(_enclosing_brace(pf, match.start()))
        if owner and match[2] != owner.name:
            owner.entities.append(f"{match[1]}:{match[2]}:{pf.line_of(match.start())}")
    for match in _SWIFT_CALLABLE.finditer(pf.masked):
        close = _match_paren(pf, match.end() - 1)
        if close < 0:
            continue
        header = pf.masked[close + 1:close + 513]
        body = re.match(r"\s*(?:(?:async|rethrows|throws)\s*)*(?:->\s*[^{};=\n]+)?\s*\{", header)
        opening = close + body.end() if body else -1
        end = pf._brace_close.get(opening, -1)
        owner = _container_for(pf, match.start())
        name = match[1] or "init"
        params = pf.masked[match.end():close].split(",") if close - match.end() < 2048 else []
        _add_symbol(pf, PgSymbol(
            "method" if owner else "function", name, f"{owner.qualname}.{name}" if owner else name,
            pf.line_of(match.start()), pf.line_of(end if end >= 0 else close),
            opening, end, owner.qualname if owner else "", "func", params=params,
            decorators=_swift_annotations(pf, match.start()),
        ))
    for match in _SWIFT_BODY.finditer(pf.masked):
        owner = _container_for(pf, match.start())
        opening = match.end() - 1
        end = pf._brace_close.get(opening)
        if owner and end is not None:
            _add_symbol(pf, PgSymbol(
                "method", "body", f"{owner.qualname}.body", pf.line_of(match.start()), pf.line_of(end),
                opening, end, owner.qualname, "property", framework="SwiftUI",
            ))
    if len(pf._brace_close) != len(pf._brace_parent):
        pf.diagnostics.append("Unclosed Swift scope; affected declarations may be missing.")


# -------------------------------------------------------------------- indexing

PARSERS = {
    "csharp": _parse_csharp,
    "javascript": _parse_js,
    "typescript": _parse_js,
    "php": _parse_php,
    "go": _parse_go,
    "rust": _parse_rust,
    "dart": _parse_dart,
    "swift": _parse_swift,
}


