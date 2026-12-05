"""Lexical parsers for C#/.NET, JavaScript/TypeScript, PHP, and Go."""

from __future__ import annotations

import re

from .polyglot_lexer import (
    CALL_STOPLIST,
    HTTP_METHODS,
    PgFile,
    PgSymbol,
    _add_symbol,
    _body_after,
    _brace_pairs,
    _container_for,
    _decorators_before,
    _join_route,
    _line_scopes,
    _match_paren,
    _simple,
    _split_params,
)

# ------------------------------------------------------------------------- C#

CS_NAMESPACE_RE = re.compile(r"^\s*namespace\s+([A-Za-z_][\w.]*)")
CS_USING_RE = re.compile(r"^\s*(?:global\s+)?using\s+(?:static\s+)?([A-Za-z_][\w.]*)\s*;")
CS_TYPE_RE = re.compile(
    r"^\s*(?:\[[^\]]*\]\s*)*(?:(?:public|private|protected|internal|static|sealed|abstract|partial|readonly|"
    r"unsafe|file|new|ref)\s+)*(class|interface|struct|enum|record(?:\s+(?:class|struct))?)\s+([A-Za-z_]\w*)"
)
CS_METHOD_RE = re.compile(
    r"^\s*(?:\[[^\]]*\]\s*)*((?:(?:public|private|protected|internal|static|async|virtual|override|sealed|"
    r"abstract|partial|extern|new|unsafe|readonly)\s+)+)(?:([\w.]+(?:<[^()]*?>)?(?:\[\])*\??)\s+)?"
    r"([A-Za-z_]\w*)\s*(?:<[\w\s,]*>)?\s*\("
)
CS_ATTR_RE = re.compile(r"(\w+?)(?:Attribute)?\s*(?:\(((?:[^()]|\([^()]*\))*)\))?\s*(?:,|\]|$)")
CS_STRING_RE = re.compile(r'@?"((?:[^"\\]|\\.)*)"')
CS_MAP_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*Map(Get|Post|Put|Delete|Patch|Methods)?\s*\(\s*@?\"([^\"]*)\"")
CS_MAPGROUP_RE = re.compile(r"\b(?:var\s+)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\.\s*MapGroup\s*\(\s*@?\"([^\"]*)\"")
CS_HTTP_ATTRS = {f"Http{m.capitalize()}": m for m in HTTP_METHODS}
CS_INPUT_TYPES = frozenset({"IFormFile", "IFormFileCollection", "IFormCollection"})
CS_SERVICE_TYPE_RE = re.compile(
    r"^(?:I[A-Z]\w*|\w*(?:Context|Service|Repository|Logger|Options|Mediator|Sender|Factory|Provider|Client)"
    r"(?:<.*>)?|CancellationToken|HttpContext|HttpRequest|ClaimsPrincipal|ILogger<.*>)$"
)


def _cs_is_service(ptype: str, pattrs: list[str]) -> bool:
    """True for injected services/infrastructure parameters (not user input)."""
    if not ptype or "FromBody" in pattrs or ptype.rstrip("?") in CS_INPUT_TYPES:
        return False
    return bool(CS_SERVICE_TYPE_RE.match(ptype))


def _cs_attributes(lines: list[str]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in lines:
        for block in re.findall(r"\[([^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*)\]", line):
            for match in CS_ATTR_RE.finditer(block.strip() + "]"):
                if match.group(1):
                    out.append((match.group(1), match.group(2) or ""))
    return out


def _first_string(args: str) -> str | None:
    match = CS_STRING_RE.search(args) or re.search(r"'([^']*)'", args) or re.search(r"`([^`]*)`", args)
    return match.group(1) if match else None


def _cs_param_name(param: str) -> tuple[str, str, list[str]]:
    attrs = re.findall(r"\[(\w+)", param)
    cleaned = re.sub(r"\[[^\]]*\]", "", param)
    cleaned = cleaned.split("=")[0].strip()
    cleaned = re.sub(r"^(?:this|params|ref|out|in|scoped)\s+", "", cleaned)
    parts = cleaned.rsplit(None, 1)
    if len(parts) == 2:
        return parts[1], parts[0].strip(), attrs
    return cleaned, "", attrs


def _parse_csharp(pf: PgFile) -> None:
    masked_lines = pf.masked.split("\n")
    code_lines = pf.code.split("\n")
    pairs = _brace_pairs(pf.masked)
    namespaces: list[tuple[int, int, str]] = []
    for idx, line in enumerate(masked_lines):
        using = CS_USING_RE.match(line)
        if using:
            pf.imports.append((using.group(1), idx + 1))
        ns = CS_NAMESPACE_RE.match(line)
        if ns:
            start = pf.line_start(idx + 1) + ns.end()
            body = _body_after(pf.masked, pairs, start)
            end = body[1] if body[0] >= 0 and pf.masked[body[0]] == "{" else len(pf.masked)
            namespaces.append((start, end, ns.group(1)))
    pf.namespace = namespaces[0][2] if namespaces else ""

    def namespace_at(pos: int) -> str:
        best = ""
        for start, end, name in namespaces:
            if start <= pos <= end:
                best = name
        return best

    # Types first so methods can find their containers.
    for idx, line in enumerate(masked_lines):
        match = CS_TYPE_RE.match(line)
        if not match:
            continue
        pos = pf.line_start(idx + 1) + match.end()
        decl_kind = match.group(1).split()[0]
        name = match.group(2)
        after = pf.masked[pos : pos + 4000]
        params: list[str] = []
        primary = re.match(r"\s*(?:<[^>{;]*>)?\s*\(", after)
        if primary:
            open_pos = pos + primary.end() - 1
            close = _match_paren(pf, open_pos)
            if close != -1:
                params = _split_params(pf.code[open_pos + 1 : close])
                pos = close + 1
                after = pf.masked[pos : pos + 4000]
        bases: list[str] = []
        base_match = re.match(r"\s*(?:<[^>{;]*>)?\s*:\s*([^{;]*?)(?:\bwhere\b|\{|;|$)", after, re.S)
        if base_match:
            raw = pf.code[pos + base_match.start(1) : pos + base_match.end(1)]
            bases = [re.sub(r"\s*\(.*$", "", b, flags=re.S).strip() for b in _split_params(raw)]
        body = _body_after(pf.masked, pairs, pos)
        container = _container_for(pf, pf.line_start(idx + 1))
        namespace = namespace_at(pf.line_start(idx + 1))
        qual_prefix = container.qualname if container else namespace
        attrs = _cs_attributes(_decorators_before(code_lines, idx, "[") + [code_lines[idx]])
        sym = PgSymbol(
            kind="class",
            name=name,
            qualname=f"{qual_prefix}.{name}" if qual_prefix else name,
            line=idx + 1,
            end_line=pf.line_of(body[1]) if body[1] >= 0 else idx + 1,
            body_start=body[0],
            body_end=body[1],
            container=container.qualname if container else "",
            decl_kind=decl_kind,
            params=params,
            bases=bases,
            decorators=[f"{a}({v})" if v else a for a, v in attrs],
        )
        _cs_classify_type(sym, attrs)
        if params and decl_kind != "record":
            # C# 12 primary constructors on classes inject services; record
            # primary constructors declare data, not dependencies.
            sym.injected = [
                ptype for _, ptype, _ in (_cs_param_name(p) for p in params) if ptype and ptype[:1].isupper()
            ]
        _add_symbol(pf, sym)

    classes = [s for s in pf.symbols if s.kind == "class"]
    for idx, line in enumerate(masked_lines):
        match = CS_METHOD_RE.match(line)
        if not match:
            continue
        name = match.group(3)
        if name in CALL_STOPLIST and name not in {"Add", "Remove", "Count"}:
            continue
        open_pos = pf.line_start(idx + 1) + match.end() - 1
        close = _match_paren(pf, open_pos)
        if close == -1:
            continue
        container = _container_for(pf, open_pos)
        if container is None:
            continue
        params = _split_params(pf.code[open_pos + 1 : close])
        body = _body_after(pf.masked, pairs, close + 1)
        modifiers = match.group(1).split()
        attrs = _cs_attributes(_decorators_before(code_lines, idx, "[") + [code_lines[idx][: match.end()]])
        is_ctor = name == container.name and not match.group(2)
        sym = PgSymbol(
            kind="method",
            name=name,
            qualname=f"{container.qualname}.{name}",
            line=idx + 1,
            end_line=pf.line_of(body[1]) if body[1] >= 0 else idx + 1,
            body_start=body[0],
            body_end=body[1],
            container=container.qualname,
            decl_kind="constructor" if is_ctor else "method",
            params=params,
            decorators=[f"{a}({v})" if v else a for a, v in attrs],
        )
        if is_ctor:
            container.injected.extend(t for _, t, _ in (_cs_param_name(p) for p in params) if t)
        elif container.stereotype == "controller" and "public" in modifiers and "static" not in modifiers:
            if not any(a == "NonAction" for a, _ in attrs):
                _cs_controller_route(sym, container, attrs)
        else:
            _cs_attribute_route(sym, attrs)
        if sym.routes:
            sym.kind = "endpoint"
            sym.framework = "aspnetcore"
            for p in params:
                pname, ptype, pattrs = _cs_param_name(p)
                if "FromServices" in pattrs:
                    continue
                if _cs_is_service(ptype, pattrs):
                    continue
                sym.tainted_params.append(pname)
        _add_symbol(pf, sym)

    _cs_minimal_apis(pf, pairs, code_lines)
    for cls in classes:
        cls.injected = sorted(set(cls.injected))


def _cs_classify_type(sym: PgSymbol, attrs: list[tuple[str, str]]) -> None:
    simple_bases = [_simple(b) for b in sym.bases]
    names = {a for a, _ in attrs}
    if "ApiController" in names or sym.name.endswith("Controller") or {"Controller", "ControllerBase"} & set(simple_bases):
        sym.stereotype = "controller"
        sym.framework = "aspnetcore"
        for attr, args in attrs:
            if attr == "Route":
                template = _first_string(args)
                if template is not None:
                    sym.routes.append({"method": "ANY", "path": template})
    elif "DbContext" in simple_bases or sym.name.endswith("DbContext"):
        sym.stereotype = "repository"
    elif any(b.startswith(("IRequestHandler", "INotificationHandler")) for b in sym.bases):
        sym.stereotype = "handler"
        sym.framework = "mediatr"
    elif sym.name.endswith("Repository"):
        sym.stereotype = "repository"
    elif sym.name.endswith("Service"):
        sym.stereotype = "service"
    elif "Hub" in simple_bases:
        sym.stereotype = "controller"
        sym.framework = "signalr"


def _cs_route_tokens(path: str, controller: str, action: str) -> str:
    ctrl = controller[: -len("Controller")] if controller.endswith("Controller") else controller
    return path.replace("[controller]", ctrl).replace("[action]", action).replace("[area]", "")


def _cs_controller_route(sym: PgSymbol, container: PgSymbol, attrs: list[tuple[str, str]]) -> None:
    class_routes = [r["path"] for r in container.routes] or [""]
    verbs: list[tuple[str, str | None]] = []
    method_routes: list[str] = []
    for attr, args in attrs:
        if attr in CS_HTTP_ATTRS:
            verbs.append((CS_HTTP_ATTRS[attr], _first_string(args)))
        elif attr == "Route":
            template = _first_string(args)
            if template is not None:
                method_routes.append(template)
        elif attr == "AcceptVerbs":
            for verb in re.findall(r"\"(\w+)\"", args):
                verbs.append((verb.upper(), None))
    if not verbs:
        verbs = [("ANY", None)]
    templates: list[tuple[str, str]] = []
    for verb, template in verbs:
        for route in method_routes or [template or ""]:
            templates.append((verb, route if template is None else template))
    if not container.routes and not method_routes and all(t is None for _, t in verbs):
        templates = [(verb, "[controller]/[action]") for verb, _ in verbs]
    for verb, template in templates:
        for prefix in class_routes:
            if template.startswith(("/", "~/")):
                path = _join_route(template.lstrip("~"))
            else:
                path = _join_route(prefix, template)
            sym.routes.append({"method": verb, "path": _cs_route_tokens(path, container.name, sym.name)})
    sym.routes = _dedupe_routes(sym.routes)


def _cs_attribute_route(sym: PgSymbol, attrs: list[tuple[str, str]]) -> None:
    for attr, args in attrs:
        if attr in CS_HTTP_ATTRS:
            template = _first_string(args)
            if template is not None:
                sym.routes.append({"method": CS_HTTP_ATTRS[attr], "path": _join_route(template)})


def _cs_minimal_apis(pf: PgFile, pairs: dict[int, int], code_lines: list[str]) -> None:
    groups: dict[str, str] = {}
    for line in code_lines:
        for match in CS_MAPGROUP_RE.finditer(line):
            base = groups.get(match.group(2), "")
            groups[match.group(1)] = _join_route(base, match.group(3))
    for idx, line in enumerate(code_lines):
        for match in CS_MAP_RE.finditer(line):
            verb = (match.group(2) or "").upper()
            if verb in ("", "METHODS"):
                verb = "ANY"
            receiver = match.group(1)
            path = _join_route(groups.get(receiver, ""), match.group(3))
            call_open = pf.line_start(idx + 1) + line.index("(", match.start(2) if match.group(2) else match.start())
            _route_handler_symbol(pf, pairs, idx, call_open, verb, path, "aspnetcore-minimal", csharp=True)


def _dedupe_routes(routes: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for route in routes:
        key = (route["method"], route["path"])
        if key not in seen:
            seen.add(key)
            out.append(route)
    return sorted(out, key=lambda r: (r["path"], r["method"]))


def _route_handler_symbol(
    pf: PgFile,
    pairs: dict[int, int],
    idx: int,
    call_open: int,
    verb: str,
    path: str,
    framework: str,
    *,
    csharp: bool = False,
) -> PgSymbol:
    """Create an endpoint for a route registration call ``x.get('/p', handler)``."""
    close = _match_paren(pf, call_open)
    if close == -1:
        close = min(len(pf.masked), call_open + 200)
    args_masked = pf.masked[call_open + 1 : close]
    args_code = pf.code[call_open + 1 : close]
    body = (-1, -1)
    params: list[str] = []
    handler_ref = ""
    inline = re.search(r"=>|\bfunction\b|\bfunc\s*\(", args_masked)
    if inline:
        head = args_masked[: inline.start()]
        paren = head.rfind("(")
        if paren != -1:
            p_close = _match_paren(pf, call_open + 1 + paren)
            if p_close != -1 and p_close < call_open + 1 + inline.start() + 1:
                params = _split_params(pf.code[call_open + 2 + paren : p_close])
        if inline.group(0) == "=>":
            body = _body_after(pf.masked, pairs, call_open + 1 + inline.start())
        else:
            fn_paren = inline.end() - 1 if inline.group(0).endswith("(") else args_masked.find("(", inline.end())
            if fn_paren != -1:
                p_close = _match_paren(pf, call_open + 1 + fn_paren)
                if p_close != -1:
                    params = _split_params(pf.code[call_open + 2 + fn_paren : p_close])
                    body = _body_after(pf.masked, pairs, p_close + 1)
        if body[0] == -1:
            body = (call_open, close)
    else:
        idents = re.findall(
            r"([A-Za-z_$\\][\w$.\\]*)(?:::class\s*,\s*['\"](\w+)['\"])?", args_code.split(",", 1)[-1]
        )
        refs = [f"{a}::{b}" if b else a for a, b in idents if a and not a.startswith(("'", '"'))]
        string_ref = re.search(r"['\"]([\w\\]+)@(\w+)['\"]", args_code)
        if string_ref:
            handler_ref = f"{string_ref.group(1)}::{string_ref.group(2)}"
        elif refs:
            handler_ref = refs[-1]
        body = (call_open, close)
    tainted: list[str] = []
    if csharp:
        for p in params:
            pname, ptype, pattrs = _cs_param_name(p)
            if "FromServices" in pattrs or _cs_is_service(ptype, pattrs):
                continue
            tainted.append(pname)
    sym = PgSymbol(
        kind="endpoint",
        name=f"{verb} {path}",
        qualname=f"{pf.path}:{verb} {path}",
        line=idx + 1,
        end_line=pf.line_of(body[1]) if body[1] >= 0 else idx + 1,
        body_start=body[0],
        body_end=body[1],
        params=params,
        routes=[{"method": verb, "path": path}],
        framework=framework,
        handler_ref=handler_ref,
        tainted_params=tainted,
        decl_kind="route",
    )
    return _add_symbol(pf, sym)


# ------------------------------------------------------------------ JS / TS

JS_IMPORT_RES = (
    re.compile(r"^\s*(?:import|export)\s+(?:type\s+)?(?:[\w*{}\s,$]+?\s+from\s+)?['\"]([^'\"]+)['\"]"),
    re.compile(r"\brequire\s*\(\s*['\"]([^'\"]+)['\"]\s*\)"),
    re.compile(r"\bimport\s*\(\s*['\"]([^'\"]+)['\"]\s*\)"),
)
JS_CLASS_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)(?:\s*<[^>{]*>)?"
    r"(?:\s+extends\s+([\w$.]+)(?:<[^>{]*>)?)?(?:\s+implements\s+([\w$.,\s<>]+?))?\s*\{"
)
JS_FUNCTION_RE = re.compile(
    r"^\s*(export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>(]*>)?\s*\("
)
JS_ARROW_RE = re.compile(
    r"^\s*(export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?=\s*(?:async\s+)?"
    r"(?:function\b[^(]*\(|(\()|([A-Za-z_$][\w$]*)\s*=>)"
)
JS_METHOD_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:(?:public|private|protected|static|async|readonly|override|abstract|"
    r"get|set)\s+)*\*?([A-Za-z_$][\w$]*)\s*(?:<[^>(]*>)?\s*\("
)
JS_PROP_ARROW_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|readonly)\s+)*([A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?=\s*"
    r"(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?=>"
)
JS_ROUTE_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|delete|patch|options|head|all)\s*\(\s*(['\"`])(/[^'\"`]*)\3"
)
JS_ROUTE_CHAIN_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\.\s*route\s*\(\s*(['\"`])(/[^'\"`]*)\2\s*\)")
JS_ROUTER_RECEIVER_RE = re.compile(
    r"^(?:app|router|server|api|fastify|routes?|hono|koa|instance|\w*(?:Router|router|App|app|Routes|routes|"
    r"Server|server|Api|api))$"
)
JS_KEYWORDS = frozenset(
    {"if", "for", "while", "switch", "catch", "function", "return", "super", "with", "else", "do"}
)
NEST_ROUTE_DECOS = {m.capitalize(): m for m in HTTP_METHODS} | {"All": "ANY"}
NEXT_APP_ROUTE_RE = re.compile(r"(?:^|/)app/(?:(.*)/)?route\.(?:[mc]?[jt]sx?)$")
NEXT_PAGES_API_RE = re.compile(r"(?:^|/)pages/api/(.+)\.(?:[mc]?[jt]sx?)$")


def _next_path(segment: str) -> str:
    parts = []
    for part in segment.split("/"):
        if not part or (part.startswith("(") and part.endswith(")")) or part.startswith("@"):
            continue
        part = re.sub(r"^\[\[?\.\.\.(\w+)\]?\]$", r"{\1*}", part)
        part = re.sub(r"^\[(\w+)\]$", r"{\1}", part)
        parts.append(part)
    return "/" + "/".join(parts)


def _parse_js(pf: PgFile) -> None:
    masked_lines = pf.masked.split("\n")
    code_lines = pf.code.split("\n")
    pairs = _brace_pairs(pf.masked)
    scopes = _line_scopes(pf.masked, pf._line_starts)
    for idx, line in enumerate(code_lines):
        for regex in JS_IMPORT_RES:
            for imp in regex.finditer(line):
                pf.imports.append((imp.group(1), idx + 1))

    for idx, line in enumerate(masked_lines):
        match = JS_CLASS_RE.match(line)
        if not match:
            continue
        brace = pf.line_start(idx + 1) + match.end() - 1
        close = pairs.get(brace, -1)
        bases = [b for b in [match.group(2) or ""] + _split_params(match.group(3) or "") if b]
        decos = _decorators_before(code_lines, idx, "@")
        sym = PgSymbol(
            kind="class",
            name=match.group(1),
            qualname=f"{pf.path}:{match.group(1)}",
            line=idx + 1,
            end_line=pf.line_of(close) if close != -1 else idx + 1,
            body_start=brace,
            body_end=close,
            decl_kind="class",
            bases=bases,
            decorators=decos,
        )
        for deco in decos:
            ctrl = re.match(r"@Controller\s*\(\s*(?:['\"`]([^'\"`]*)['\"`])?", deco)
            if ctrl:
                sym.stereotype = "controller"
                sym.framework = "nestjs"
                sym.routes.append({"method": "ANY", "path": ctrl.group(1) or ""})
            elif re.match(r"@Injectable\b", deco):
                sym.stereotype = "service"
                sym.framework = "nestjs"
            elif re.match(r"@(?:Entity|Schema)\b", deco):
                sym.stereotype = "model"
        _add_symbol(pf, sym)

    classes_by_brace = {s.body_start: s for s in pf.symbols if s.kind == "class"}
    for idx, line in enumerate(masked_lines):
        line_pos = pf.line_start(idx + 1)
        exported = False
        name = ""
        open_pos = -1
        container: PgSymbol | None = None
        fn = JS_FUNCTION_RE.match(line)
        arrow = None if fn else JS_ARROW_RE.match(line)
        if fn:
            exported, name = bool(fn.group(1)), fn.group(2)
            open_pos = line_pos + fn.end() - 1
        elif arrow:
            exported, name = bool(arrow.group(1)), arrow.group(2)
            if arrow.group(3):
                open_pos = line_pos + arrow.start(3)
            elif arrow.group(4):
                open_pos = -2  # single identifier param arrow
            else:
                open_pos = line_pos + arrow.end() - 1
        else:
            owner = classes_by_brace.get(scopes[idx]) if idx < len(scopes) else None
            if owner is None:
                continue
            method: re.Match[str] | None = JS_METHOD_RE.match(line)
            prop = None if method else JS_PROP_ARROW_RE.match(line)
            if method and method.group(1) not in JS_KEYWORDS:
                name = method.group(1)
                open_pos = line_pos + method.end() - 1
            elif prop:
                name = prop.group(1)
                open_pos = -2
            else:
                continue
            container = owner
        params: list[str] = []
        if open_pos >= 0:
            close = _match_paren(pf, open_pos)
            if close == -1:
                continue
            if arrow and arrow.group(3):
                after = pf.masked[close + 1 : close + 200]
                if not re.match(r"\s*(?::[^=;{]+)?=>", after):
                    continue
            params = _split_params(pf.code[open_pos + 1 : close])
            body = _body_after(pf.masked, pairs, close + 1)
        else:
            body = _body_after(pf.masked, pairs, line_pos + len(line.split("=>", 1)[0]))
        if body[0] == -1:
            continue
        if container is None:
            container = _container_for(pf, line_pos)
        sym = PgSymbol(
            kind="method" if container else "function",
            name=name,
            qualname=f"{container.qualname}.{name}" if container else f"{pf.path}:{name}",
            line=idx + 1,
            end_line=pf.line_of(body[1]),
            body_start=body[0],
            body_end=body[1],
            container=container.qualname if container else "",
            decl_kind="constructor" if name == "constructor" else ("export" if exported else "function"),
            params=params,
            decorators=_decorators_before(code_lines, idx, "@") if container else [],
        )
        if container is not None and name == "constructor":
            for p in params:
                typed = re.search(r":\s*([A-Za-z_$][\w$.]*)", p)
                if typed:
                    container.injected.append(typed.group(1))
        if container is not None and container.framework == "nestjs":
            _nest_route(sym, container)
        _add_symbol(pf, sym)

    _next_routes(pf)
    # Variables created from a router/app factory are routers whatever their name.
    router_vars = {
        m.group(1)
        for m in re.finditer(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:new\s+)?"
            r"(?:express(?:\.Router)?|Router|Hono|Koa|KoaRouter|fastify|Fastify|polka|restify\.createServer)\s*\(",
            pf.code,
        )
    }
    for idx, line in enumerate(code_lines):
        for match in JS_ROUTE_RE.finditer(line):
            if not (JS_ROUTER_RECEIVER_RE.match(match.group(1)) or match.group(1) in router_vars):
                continue
            verb = match.group(2).upper()
            verb = "ANY" if verb == "ALL" else verb
            call_open = pf.line_start(idx + 1) + line.index("(", match.start(2))
            _route_handler_symbol(pf, pairs, idx, call_open, verb, match.group(4), "express")
        for match in JS_ROUTE_CHAIN_RE.finditer(line):
            statement_end = pf.masked.find(";", pf.line_start(idx + 1) + match.end())
            statement_end = len(pf.masked) if statement_end == -1 else statement_end
            stmt_start = pf.line_start(idx + 1) + match.end()
            for verb_match in re.finditer(r"\.\s*(get|post|put|delete|patch|all)\s*\(", pf.masked[stmt_start:statement_end]):
                verb = verb_match.group(1).upper()
                call_open = stmt_start + verb_match.end() - 1
                _route_handler_symbol(
                    pf, pairs, pf.line_of(call_open) - 1, call_open, "ANY" if verb == "ALL" else verb,
                    match.group(3), "express",
                )
    for cls in pf.symbols:
        if cls.kind == "class":
            cls.injected = sorted(set(cls.injected))


def _nest_route(sym: PgSymbol, container: PgSymbol) -> None:
    prefix = container.routes[0]["path"] if container.routes else ""
    for deco in sym.decorators:
        match = re.match(r"@(\w+)\s*\(\s*(?:['\"`]([^'\"`]*)['\"`])?", deco)
        if match and match.group(1) in NEST_ROUTE_DECOS:
            verb = NEST_ROUTE_DECOS[match.group(1)]
            sym.routes.append({"method": verb, "path": _join_route(prefix, match.group(2) or "")})
    if sym.routes:
        sym.kind = "endpoint"
        sym.framework = "nestjs"
        sym.routes = _dedupe_routes(sym.routes)
        for p in sym.params:
            param_deco = re.match(r"\s*@(Body|Query|Param|Headers|Req|Request)\b[^)]*\)\s*(\w+)", p)
            if param_deco:
                sym.tainted_params.append(param_deco.group(2))


def _next_routes(pf: PgFile) -> None:
    app_match = NEXT_APP_ROUTE_RE.search(pf.path)
    pages_match = NEXT_PAGES_API_RE.search(pf.path)
    if not app_match and not pages_match:
        return
    if app_match:
        path = _next_path(app_match.group(1) or "")
        for sym in pf.symbols:
            if sym.kind == "function" and sym.name in HTTP_METHODS and sym.container == "":
                sym.kind = "endpoint"
                sym.framework = "nextjs"
                sym.routes = [{"method": sym.name, "path": path}]
        return
    assert pages_match is not None
    segment = re.sub(r"/index$", "", pages_match.group(1))
    path = _next_path("api/" + segment)
    default = re.search(r"^\s*export\s+default\s+(?:async\s+)?function\s*([A-Za-z_$][\w$]*)?", pf.masked, re.M)
    target = None
    if default and default.group(1):
        target = next((s for s in pf.symbols if s.name == default.group(1)), None)
    if target is None:
        target = next((s for s in pf.symbols if s.kind == "function" and s.decl_kind == "export"), None)
    if target is not None:
        target.kind = "endpoint"
        target.framework = "nextjs"
        target.routes = [{"method": "ANY", "path": path}]


# ------------------------------------------------------------------------ PHP

PHP_NAMESPACE_RE = re.compile(r"^\s*namespace\s+([A-Za-z_][\w\\]*)")
PHP_USE_RE = re.compile(r"^\s*use\s+([A-Za-z_][\w\\]*)(?:\s+as\s+(\w+))?\s*;")
PHP_CLASS_RE = re.compile(
    r"^\s*(?:#\[[^\]]*\]\s*)*(?:(?:abstract|final|readonly)\s+)*(class|interface|trait|enum)\s+([A-Za-z_]\w*)"
    r"(?:\s+extends\s+([\w\\]+(?:\s*,\s*[\w\\]+)*))?(?:\s+implements\s+([\w\\,\s]+?))?\s*(?:\{|$)"
)
PHP_FUNCTION_RE = re.compile(
    r"^\s*(?:#\[[^\]]*\]\s*)*((?:(?:public|private|protected|static|final|abstract)\s+)*)function\s+&?([A-Za-z_]\w*)\s*\("
)
PHP_LARAVEL_ROUTE_RE = re.compile(
    r"\bRoute::(get|post|put|patch|delete|options|any|match|resource|apiResource)\s*\(\s*"
    r"(?:\[([^\]]*)\]\s*,\s*)?['\"]([^'\"]*)['\"]"
)
PHP_RECEIVER_ROUTE_RE = re.compile(
    r"\$(\w+)\s*->\s*(get|post|put|patch|delete|options|any|map)\s*\(\s*['\"](/[^'\"]*)['\"]"
)
PHP_SYMFONY_ROUTE_RE = re.compile(
    r"#\[Route\(\s*(?:path\s*:\s*)?['\"]([^'\"]*)['\"](?:[^\]]*?methods\s*:\s*\[([^\]]*)\])?"
)
PHP_SUPERGLOBAL_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b")
PHP_SCALAR_TYPES = frozenset({"", "int", "string", "float", "bool", "array", "mixed", "?int", "?string", "?float"})


def _parse_php(pf: PgFile) -> None:
    masked_lines = pf.masked.split("\n")
    code_lines = pf.code.split("\n")
    pairs = _brace_pairs(pf.masked)
    aliases: dict[str, str] = {}
    for idx, line in enumerate(masked_lines):
        ns = PHP_NAMESPACE_RE.match(line)
        if ns and not pf.namespace:
            pf.namespace = ns.group(1)
        use = PHP_USE_RE.match(line)
        if use:
            pf.imports.append((use.group(1), idx + 1))
            aliases[use.group(2) or use.group(1).rsplit("\\", 1)[-1]] = use.group(1)

    for idx, line in enumerate(masked_lines):
        match = PHP_CLASS_RE.match(line)
        if not match:
            continue
        pos = pf.line_start(idx + 1) + match.end(2)
        body = _body_after(pf.masked, pairs, pos)
        bases = _split_params(match.group(3) or "") + _split_params(match.group(4) or "")
        decos = _decorators_before(code_lines, idx, "#[")
        sym = PgSymbol(
            kind="class",
            name=match.group(2),
            qualname=f"{pf.namespace}\\{match.group(2)}" if pf.namespace else match.group(2),
            line=idx + 1,
            end_line=pf.line_of(body[1]) if body[1] >= 0 else idx + 1,
            body_start=body[0],
            body_end=body[1],
            decl_kind=match.group(1),
            bases=bases,
            decorators=decos,
        )
        simple_bases = {_simple(b) for b in bases}
        if sym.name.endswith("Controller") or {"Controller", "AbstractController", "BaseController"} & simple_bases:
            sym.stereotype = "controller"
        elif {"Model", "Authenticatable"} & simple_bases:
            sym.stereotype = "model"
            sym.framework = "laravel"
        elif sym.name.endswith("Repository"):
            sym.stereotype = "repository"
        elif sym.name.endswith("Service"):
            sym.stereotype = "service"
        for deco in decos:
            route = PHP_SYMFONY_ROUTE_RE.search(deco)
            if route:
                sym.routes.append({"method": "ANY", "path": route.group(1)})
                sym.framework = "symfony"
        _add_symbol(pf, sym)

    for idx, line in enumerate(masked_lines):
        match = PHP_FUNCTION_RE.match(line)
        if not match:
            continue
        name = match.group(2)
        open_pos = pf.line_start(idx + 1) + match.end() - 1
        close = _match_paren(pf, open_pos)
        if close == -1:
            continue
        params = _split_params(pf.code[open_pos + 1 : close])
        body = _body_after(pf.masked, pairs, close + 1)
        container = _container_for(pf, open_pos)
        decos = _decorators_before(code_lines, idx, "#[")
        sym = PgSymbol(
            kind="method" if container else "function",
            name=name,
            qualname=f"{container.qualname}::{name}" if container else (f"{pf.namespace}\\{name}" if pf.namespace else name),
            line=idx + 1,
            end_line=pf.line_of(body[1]) if body[1] >= 0 else idx + 1,
            body_start=body[0],
            body_end=body[1],
            container=container.qualname if container else "",
            decl_kind="constructor" if name == "__construct" else "method",
            params=params,
            decorators=decos,
        )
        if container is not None and name == "__construct":
            for p in params:
                typed = re.match(r"\s*(?:(?:public|private|protected|readonly)\s+)*\??([A-Za-z_\\][\w\\]*)\s+\$", p)
                if typed and typed.group(1).lower() not in PHP_SCALAR_TYPES:
                    container.injected.append(aliases.get(typed.group(1), typed.group(1)))
        prefix = container.routes[0]["path"] if container and container.routes else ""
        for deco in decos:
            route = PHP_SYMFONY_ROUTE_RE.search(deco)
            if route:
                methods = re.findall(r"['\"](\w+)['\"]", route.group(2) or "") or ["ANY"]
                for verb in methods:
                    sym.routes.append({"method": verb.upper(), "path": _join_route(prefix, route.group(1))})
        if sym.routes:
            sym.kind = "endpoint"
            sym.framework = "symfony"
            sym.routes = _dedupe_routes(sym.routes)
            sym.tainted_params = _php_tainted_params(params)
        _add_symbol(pf, sym)

    for idx, line in enumerate(code_lines):
        for match in PHP_LARAVEL_ROUTE_RE.finditer(line):
            verb = match.group(1).upper()
            if verb == "MATCH":
                verbs = [v.upper() for v in re.findall(r"['\"](\w+)['\"]", match.group(2) or "")] or ["ANY"]
                verb = ",".join(verbs)
            elif verb in ("RESOURCE", "APIRESOURCE"):
                verb = "RESOURCE"
            call_open = pf.line_start(idx + 1) + line.index("(", match.start(1))
            sym = _route_handler_symbol(pf, pairs, idx, call_open, verb, _join_route(match.group(3)), "laravel")
            sym.tainted_params = _php_tainted_params(sym.params)
        for match in PHP_RECEIVER_ROUTE_RE.finditer(line):
            verb = match.group(2).upper()
            call_open = pf.line_start(idx + 1) + line.index("(", match.start(2))
            sym = _route_handler_symbol(
                pf, pairs, idx, call_open, "ANY" if verb in ("ANY", "MAP") else verb, match.group(3), "slim"
            )
            sym.tainted_params = _php_tainted_params(sym.params)

    # Legacy page scripts: no classes, superglobals used outside functions.
    if not any(s.kind == "class" for s in pf.symbols) and not any(s.kind == "endpoint" for s in pf.symbols):
        function_spans = [(s.body_start, s.body_end) for s in pf.symbols if s.has_body]
        for match in PHP_SUPERGLOBAL_RE.finditer(pf.code):
            if not any(a <= match.start() <= b for a, b in function_spans):
                _add_symbol(
                    pf,
                    PgSymbol(
                        kind="endpoint",
                        name=f"ANY /{pf.path}",
                        qualname=f"{pf.path}:page",
                        line=1,
                        end_line=pf.line_of(len(pf.masked)),
                        body_start=0,
                        body_end=len(pf.masked),
                        routes=[{"method": "ANY", "path": "/" + pf.path}],
                        framework="php-page",
                        decl_kind="page",
                    ),
                )
                break
    for cls in pf.symbols:
        if cls.kind == "class":
            cls.injected = sorted(set(cls.injected))


def _php_tainted_params(params: list[str]) -> list[str]:
    tainted: list[str] = []
    for p in params:
        match = re.match(r"\s*(?:(?:public|private|protected|readonly)\s+)*(\??[\w\\]+\s+)?&?(?:\.\.\.)?(\$\w+)", p)
        if match and (match.group(1) or "").strip().lower() in PHP_SCALAR_TYPES:
            tainted.append(match.group(2))
    return tainted


# ------------------------------------------------------------------------- Go

GO_PACKAGE_RE = re.compile(r"^\s*package\s+(\w+)")
GO_IMPORT_SINGLE_RE = re.compile(r"^\s*import\s+(?:\w+\s+)?\"([^\"]+)\"")
GO_IMPORT_LINE_RE = re.compile(r"^\s*(?:[\w.]+\s+)?\"([^\"]+)\"\s*$")
GO_TYPE_RE = re.compile(r"^\s*type\s+([A-Za-z_]\w*)(?:\[[^\]]*\])?\s+(struct|interface)\b")
GO_FUNC_RE = re.compile(
    r"^func\s+(?:\(\s*(\w+\s+)?\*?\s*([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\("
)
GO_ROUTE_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\.\s*(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD|Any|Get|Post|Put|Delete|Patch|Options|Head|"
    r"Handle|HandleFunc|Method)\s*\(\s*(?:\"(\w+)\"\s*,\s*)?\"([^\"]*)\""
)


def _parse_go(pf: PgFile) -> None:
    masked_lines = pf.masked.split("\n")
    code_lines = pf.code.split("\n")
    pairs = _brace_pairs(pf.masked)
    in_import_block = False
    for idx, line in enumerate(code_lines):
        pkg = GO_PACKAGE_RE.match(masked_lines[idx])
        if pkg and not pf.namespace:
            pf.namespace = pkg.group(1)
        if re.match(r"^\s*import\s*\(", line):
            in_import_block = True
            continue
        if in_import_block:
            if line.strip().startswith(")"):
                in_import_block = False
                continue
            imp = GO_IMPORT_LINE_RE.match(line)
            if imp:
                pf.imports.append((imp.group(1), idx + 1))
            continue
        single = GO_IMPORT_SINGLE_RE.match(line)
        if single:
            pf.imports.append((single.group(1), idx + 1))

    package_dir = pf.path.rsplit("/", 1)[0] if "/" in pf.path else "."
    for idx, line in enumerate(masked_lines):
        match = GO_TYPE_RE.match(line)
        if not match:
            continue
        pos = pf.line_start(idx + 1) + match.end()
        body = _body_after(pf.masked, pairs, pos)
        _add_symbol(
            pf,
            PgSymbol(
                kind="class",
                name=match.group(1),
                qualname=f"{package_dir}.{match.group(1)}",
                line=idx + 1,
                end_line=pf.line_of(body[1]) if body[1] >= 0 else idx + 1,
                body_start=body[0],
                body_end=body[1],
                decl_kind=match.group(2),
                stereotype=_go_stereotype(match.group(1)),
            ),
        )
    types = {s.name: s for s in pf.symbols if s.kind == "class"}
    for idx, line in enumerate(masked_lines):
        match = GO_FUNC_RE.match(line)
        if not match:
            continue
        open_pos = pf.line_start(idx + 1) + match.end() - 1
        close = _match_paren(pf, open_pos)
        if close == -1:
            continue
        body = _body_after(pf.masked, pairs, close + 1)
        receiver = match.group(2) or ""
        name = match.group(3)
        owner = f"{package_dir}.{receiver}" if receiver else ""
        sym = PgSymbol(
            kind="method" if receiver else "function",
            name=name,
            qualname=f"{owner}.{name}" if receiver else f"{package_dir}.{name}",
            line=idx + 1,
            end_line=pf.line_of(body[1]) if body[1] >= 0 else idx + 1,
            body_start=body[0],
            body_end=body[1],
            container=owner if receiver and receiver in types else "",
            decl_kind="method" if receiver else "function",
            params=_split_params(pf.code[open_pos + 1 : close]),
        )
        if not receiver and name.startswith("New") and name[3:] in types:
            # Constructor function: its parameters are the injected dependencies.
            types[name[3:]].injected.extend(
                p.split()[-1].lstrip("*") for p in sym.params if len(p.split()) >= 2
            )
        _add_symbol(pf, sym)

    for idx, line in enumerate(code_lines):
        for match in GO_ROUTE_RE.finditer(line):
            path = match.group(4)
            verb = match.group(2).upper()
            if match.group(3):
                verb = match.group(3).upper()
            pattern = re.match(r"^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+(/\S*)$", path)
            if pattern:
                verb, path = pattern.group(1), pattern.group(2)
            if not path.startswith("/"):
                continue
            if verb in ("HANDLE", "HANDLEFUNC", "ANY", "METHOD"):
                methods = re.search(r"\.Methods\(\s*\"(\w+)\"", line)
                verb = methods.group(1).upper() if methods else "ANY"
            call_open = pf.line_start(idx + 1) + line.index("(", match.start(2))
            _route_handler_symbol(pf, pairs, idx, call_open, verb, path, "go-http")
    for cls in pf.symbols:
        if cls.kind == "class":
            cls.injected = sorted(set(cls.injected))


def _go_stereotype(name: str) -> str:
    lower = name.lower()
    for suffix, stereotype in (("handler", "controller"), ("controller", "controller"), ("repository", "repository"),
                               ("repo", "repository"), ("store", "repository"), ("service", "service")):
        if lower.endswith(suffix):
            return stereotype
    return ""


