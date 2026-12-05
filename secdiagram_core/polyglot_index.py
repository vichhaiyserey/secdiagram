"""Stdlib-only lexical analyzer and graph builder for polyglot repositories."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .model import Graph, Loc, Node, stable_id
from .polyglot_lexer import (
    CALL_STOPLIST,
    HTTP_METHODS,
    JS_LANGS,
    LANGUAGE_BY_SUFFIX,
    LANGUAGE_LABELS,
    MAX_SOURCE_BYTES,
    PgFile,
    PgSymbol,
    PolyglotIndex,
    _match_paren,
    _new_file,
    _simple,
    _views,
)
from .polyglot_parsers_native import (
    _SWIFT_CALL,
    PARSERS,
    _dart_tainted_params,
    _decorator_auth,
    _detect_auth,
    _rust_tainted_params,
)
from .polyglot_parsers_web import _dedupe_routes, _php_tainted_params

__all__ = [
    "CALL_STOPLIST",
    "HTTP_METHODS",
    "JS_LANGS",
    "LANGUAGE_BY_SUFFIX",
    "LANGUAGE_LABELS",
    "MAX_SOURCE_BYTES",
    "PARSERS",
    "PgFile",
    "PgSymbol",
    "PolyglotIndex",
    "_decorator_auth",
    "_match_paren",
    "_views",
    "build_polyglot_graph",
    "index_polyglot",
    "language_for",
    "parse_polyglot_file",
    "symbol_node_id",
]


def language_for(path: str) -> str | None:
    lower = path.lower()
    if lower.endswith((".d.ts", ".d.mts", ".d.cts")):
        return None
    suffix = "." + lower.rsplit(".", 1)[-1] if "." in lower.rsplit("/", 1)[-1] else ""
    return LANGUAGE_BY_SUFFIX.get(suffix)


def parse_polyglot_file(path: str, text: str) -> PgFile | None:
    language = language_for(path)
    if language is None:
        return None
    # Check before allocating the two lexer views, including direct callers.
    if len(text) > MAX_SOURCE_BYTES or len(text.encode("utf-8", errors="replace")) > MAX_SOURCE_BYTES:
        return None
    pf = _new_file(path, language, text)
    PARSERS[language](pf)
    _detect_auth(pf)
    pf.symbols.sort(key=lambda s: (s.line, s.kind, s.name))
    return pf


def index_polyglot(root: Path, rel_files: list[str]) -> PolyglotIndex:
    """Index every C#, JS/TS, PHP and Go source file under *root* (deterministic)."""
    index = PolyglotIndex()
    base = root.resolve()
    for rel_path in sorted(rel_files):
        if language_for(rel_path) is None:
            continue
        try:
            resolved = (root / rel_path).resolve()
            if not resolved.is_relative_to(base) or not resolved.is_file():
                continue
            if resolved.stat().st_size > MAX_SOURCE_BYTES:
                continue
            # Bound the actual read too: the file may grow after stat().
            with resolved.open("rb") as source:
                raw = source.read(MAX_SOURCE_BYTES + 1)
            if len(raw) > MAX_SOURCE_BYTES:
                continue
            text = raw.decode("utf-8", errors="replace")
        except (ValueError, OSError):
            continue
        pf = parse_polyglot_file(rel_path, text)
        if pf is not None:
            index.files[rel_path] = pf
    _link_route_handlers(index)
    return index


def _link_route_handlers(index: PolyglotIndex) -> None:
    """Move routes registered by name (``app.get('/x', listUsers)``) onto the handler."""
    by_lang_name: dict[tuple[str, str], list[tuple[PgFile, PgSymbol]]] = {}
    for path in sorted(index.files):
        pf = index.files[path]
        family = "js" if pf.language in JS_LANGS else pf.language
        for sym in pf.symbols:
            if sym.kind in ("function", "method", "endpoint") and sym.has_body and not sym.handler_ref:
                by_lang_name.setdefault((family, sym.name), []).append((pf, sym))
                if sym.container:
                    owner = sym.container.rsplit(":", 1)[-1] if family == "rust" else _simple(sym.container)
                    by_lang_name.setdefault((family, f"{owner}::{sym.name}"), []).append((pf, sym))
    for path in sorted(index.files):
        pf = index.files[path]
        family = "js" if pf.language in JS_LANGS else pf.language
        remaining: list[PgSymbol] = []
        for sym in pf.symbols:
            if sym.kind != "endpoint" or not sym.handler_ref:
                remaining.append(sym)
                continue
            ref = sym.handler_ref
            if family == "rust":
                key = ref.rsplit("::", 1)[-1]
            elif "::" in ref:
                cls, _, method = ref.rpartition("::")
                key = f"{_simple(cls)}::{method}"
            else:
                key = ref.rsplit(".", 1)[-1]
            candidates = by_lang_name.get((family, key), [])
            if family == "rust" and "::" in ref:
                modules = ref.split("::")[:-1]
                associated = by_lang_name.get((family, f"{modules[-1]}::{key}"), [])
                if associated:
                    candidates = associated
                    modules = modules[:-1]
                parent = pf.path.rsplit("/", 1)[0] if "/" in pf.path else ""
                if modules and modules[0] == "crate":
                    parent = pf.path.rsplit("/src/", 1)[0] + "/src" if "/src/" in pf.path else "src"
                    modules = modules[1:]
                elif modules and modules[0] == "self":
                    modules = modules[1:]
                while modules and modules[0] == "super":
                    parent = parent.rsplit("/", 1)[0] if "/" in parent else ""
                    modules = modules[1:]
                module_path = "/".join(p for p in [parent, *modules] if p)
                paths = {module_path + ".rs", module_path + "/mod.rs"} if modules else {pf.path}
                candidates = [c for c in candidates if c[0].path in paths]
            same_file = [c for c in candidates if c[0].path == pf.path]
            chosen = same_file if len(same_file) == 1 else (candidates if len(candidates) == 1 else [])
            if not chosen:
                remaining.append(sym)
                continue
            _, target = chosen[0]
            target.routes = _dedupe_routes(target.routes + sym.routes)
            if sym.auth and not target.auth:
                target.auth = sym.auth
            target.kind = "endpoint"
            target.framework = target.framework or sym.framework
            if not target.tainted_params:
                if pf.language == "php":
                    target.tainted_params = _php_tainted_params(target.params)
                elif pf.language == "rust":
                    target.tainted_params = _rust_tainted_params(target.params)
                elif pf.language == "dart":
                    target.tainted_params = _dart_tainted_params(target.params)
            target.decorators.append(f"route@{pf.path}:{sym.line}")
        pf.symbols = remaining


# ---------------------------------------------------------------------- graph


def _node_id(pf: PgFile, kind: str, qualname: str) -> str:
    return stable_id("pg", pf.language, kind, pf.path, qualname)


def symbol_node_id(pf: PgFile, sym: PgSymbol) -> str:
    """Graph node id for *sym* (shared by the graph builder and SAST)."""
    kind = "class" if sym.kind == "class" else ("fn" if sym.kind == "endpoint" else sym.kind)
    return _node_id(pf, kind, sym.qualname)


def _tags(node: Node, *tags: str) -> None:
    current = set(node.attrs.get("tags", []))
    current.update(t for t in tags if t)
    node.attrs["tags"] = sorted(current)


def _resolve_js_import(index: PolyglotIndex, from_path: str, spec: str) -> str | None:
    if not spec.startswith("."):
        return None
    base_dir = from_path.rsplit("/", 1)[0] if "/" in from_path else ""
    parts: list[str] = [p for p in base_dir.split("/") if p]
    for piece in spec.split("/"):
        if piece in ("", "."):
            continue
        if piece == "..":
            if parts:
                parts.pop()
            continue
        parts.append(piece)
    stem = "/".join(parts)
    stem_no_ext = re.sub(r"\.(?:[mc]?js|jsx)$", "", stem)
    candidates = [stem] + [
        f"{s}{ext}"
        for s in (stem_no_ext, stem_no_ext + "/index")
        for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
    ]
    for candidate in candidates:
        if candidate in index.files:
            return candidate
    return None


CALL_RE = re.compile(r"(?:(\$this|this|self|static|parent|base)\s*(?:->|\.|::)\s*)?\b([A-Za-z_$][\w$]*)\s*\(")
NEW_RE = re.compile(r"\bnew\s+([A-Za-z_\\][\w\\.]*)")
MEDIATR_RE = re.compile(r"\.\s*(?:Send|Publish)\s*\(\s*new\s+([A-Za-z_]\w*)")


def build_polyglot_graph(graph: Graph, index: PolyglotIndex) -> None:
    """Append polyglot nodes and edges to *graph* deterministically."""
    containers: dict[tuple[str, str], str] = {}
    class_nodes: dict[str, list[tuple[PgFile, PgSymbol, str]]] = {}
    fn_nodes: dict[str, list[tuple[PgFile, PgSymbol, str]]] = {}
    sym_node: dict[int, str] = {}
    module_nodes: dict[str, str] = {}

    def container_node(pf: PgFile) -> str:
        if pf.language in JS_LANGS or pf.language in {"dart", "swift"} or (pf.language == "php" and not pf.namespace):
            key = ("module", pf.path)
            if key not in containers:
                stem = re.sub(r"\.[^./]+$", "", pf.path)
                node = Node(
                    id=_node_id(pf, "module", pf.path),
                    kind="module",
                    name=stem.rsplit("/", 1)[-1],
                    qualname=stem.replace("/", "."),
                    path=pf.path,
                    line=1,
                    attrs={"language": pf.language},
                )
                graph.add_node(node)
                containers[key] = node.id
                module_nodes[pf.path] = node.id
            return containers[key]
        if pf.language == "go":
            name = (pf.path.rsplit("/", 1)[0] if "/" in pf.path else ".") + f" ({pf.namespace or 'main'})"
        else:
            name = pf.namespace or "(global)"
        key = (pf.language, name)
        if key not in containers:
            node = Node(
                id=stable_id("pg", pf.language, "package", name),
                kind="package",
                name=name,
                qualname=name,
                attrs={"language": pf.language},
            )
            graph.add_node(node)
            containers[key] = node.id
        return containers[key]

    # Pass 1: nodes and containment.
    for path in sorted(index.files):
        pf = index.files[path]
        family = "js" if pf.language in JS_LANGS else pf.language
        parent = container_node(pf)
        class_ids: dict[str, str] = {}
        for sym in pf.symbols:
            if sym.kind != "class":
                continue
            attrs: dict[str, Any] = {"language": pf.language, "decl": sym.decl_kind}
            if sym.stereotype:
                attrs["stereotype"] = sym.stereotype
            if sym.framework:
                attrs["framework"] = sym.framework
            if pf.language == "swift":
                attrs["annotations"] = sym.decorators
                if sym.stereotype == "ios_entrypoint":
                    attrs["role"] = "mobile_entrypoint"
            node = Node(
                id=symbol_node_id(pf, sym),
                kind="class",
                name=sym.name,
                qualname=sym.qualname,
                path=pf.path,
                line=sym.line,
                attrs=attrs,
            )
            graph.add_node(node)
            class_ids[sym.qualname] = node.id
            sym_node[id(sym)] = node.id
            class_nodes.setdefault(f"{family}:{sym.name}", []).append((pf, sym, node.id))
            owner = class_ids.get(sym.container) if sym.container else None
            graph.add_edge(owner or parent, node.id, "contains", evidence=[Loc(pf.path, sym.line)])
        for sym in pf.symbols:
            if sym.kind == "class":
                continue
            attrs = {"language": pf.language}
            if sym.params:
                attrs["args"] = [re.sub(r"\s+", " ", p)[:80] for p in sym.params[:12]]
            if sym.routes:
                attrs["routes"] = sym.routes
            if sym.framework:
                attrs["framework"] = sym.framework
            if sym.auth:
                attrs["auth"] = sym.auth
            if sym.has_body:
                attrs["body_lines"] = max(1, sym.end_line - sym.line + 1)
            if pf.language == "swift":
                attrs["annotations"] = sym.decorators
            node = Node(
                id=symbol_node_id(pf, sym),
                kind=sym.kind,
                name=sym.name,
                qualname=sym.qualname,
                path=pf.path,
                line=sym.line,
                attrs=attrs,
            )
            if sym.kind == "endpoint":
                _tags(node, "endpoint", "route")
                if pf.language == "dart" and sym.tainted_params:
                    node.attrs["trust_boundary"] = "ingress"
                    node.attrs["security"] = ["source"]
            graph.add_node(node)
            sym_node[id(sym)] = node.id
            fn_nodes.setdefault(f"{family}:{sym.name}", []).append((pf, sym, node.id))
            owner = class_ids.get(sym.container) if sym.container else None
            if owner is None and sym.container:
                owner = next(
                    (nid for f, s, nid in class_nodes.get(f"{family}:{_simple(sym.container)}", []) if s.qualname == sym.container),
                    None,
                )
            graph.add_edge(owner or parent, node.id, "contains", evidence=[Loc(pf.path, sym.line)])

    def resolve_class(family: str, name: str, pf: PgFile) -> tuple[PgFile, PgSymbol, str] | None:
        candidates = class_nodes.get(f"{family}:{_simple(name)}", [])
        if len(candidates) == 1:
            return candidates[0]
        same_file = [c for c in candidates if c[0].path == pf.path]
        if len(same_file) == 1:
            return same_file[0]
        same_ns = [c for c in candidates if c[0].namespace and c[0].namespace == pf.namespace]
        return same_ns[0] if len(same_ns) == 1 else None

    implementers: dict[str, list[str]] = {}
    swift_receivers: dict[tuple[str, str], dict[str, str]] = {}
    for key in sorted(class_nodes):
        family = key.split(":", 1)[0]
        for pf, sym, nid in class_nodes[key]:
            for base in sym.bases:
                target = resolve_class(family, base, pf)
                if target is None or target[2] == nid:
                    continue
                graph.add_edge(nid, target[2], "inherits", resolution="name", evidence=[Loc(pf.path, sym.line)])
                implementers.setdefault(target[2], []).append(nid)

    # Pass 2: dependency injection, instantiation, mediator dispatch, calls.
    for key in sorted(class_nodes):
        family = key.split(":", 1)[0]
        for pf, sym, nid in class_nodes[key]:
            if family == "swift":
                receivers = swift_receivers.setdefault((pf.path, sym.qualname), {})
                for binding in sym.entities:
                    name, type_name, line_text = binding.split(":")
                    receivers[name] = type_name
                    target = resolve_class(family, type_name, pf)
                    if target and target[2] != nid:
                        graph.add_edge(nid, target[2], "uses", confidence=0.9, resolution="type",
                                       evidence=[Loc(pf.path, int(line_text))])
            for dep in sym.injected:
                target = resolve_class(family, dep, pf)
                if target is None or target[2] == nid:
                    continue
                impls = sorted(set(implementers.get(target[2], [])))
                dst = impls[0] if len(impls) == 1 else target[2]
                graph.add_edge(
                    nid, dst, "calls", confidence=0.85, resolution="injected",
                    evidence=[Loc(pf.path, sym.line)], attrs={"injection": "constructor"},
                )
    handlers_for: dict[str, list[str]] = {}
    for key in sorted(class_nodes):
        for _pf, sym, nid in class_nodes[key]:
            for base in sym.bases:
                generic = re.match(r"I(?:Request|Notification)Handler\s*<\s*([A-Za-z_]\w*)", base.strip())
                if generic:
                    handlers_for.setdefault(generic.group(1), []).append(nid)

    for path in sorted(index.files):
        pf = index.files[path]
        family = "js" if pf.language in JS_LANGS else pf.language
        for sym in pf.symbols:
            src = sym_node.get(id(sym))
            if src is None or sym.kind == "class":
                continue
            if sym.handler_ref:
                # Unresolved by the route linker: link only an unambiguous target.
                handler_name = sym.handler_ref.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
                targets = fn_nodes.get(f"{family}:{handler_name}", [])
                if len(targets) == 1:
                    graph.add_edge(
                        src, targets[0][2], "calls", confidence=0.6, resolution="route", evidence=[Loc(pf.path, sym.line)]
                    )
            if not sym.has_body:
                continue
            body = pf.masked[sym.body_start : sym.body_end + 1]
            body_code = pf.code[sym.body_start : sym.body_end + 1]
            if family == "swift":
                receivers = swift_receivers.get((pf.path, sym.container), {})
                for match in re.finditer(r"\b([A-Z]\w*)\.self\b", body):
                    model = resolve_class(family, match[1], pf)
                    if model and model[1].stereotype in {"swiftdata_model", "coredata_model"}:
                        graph.add_edge(src, model[2], "uses", confidence=0.85, resolution="type",
                                       evidence=[Loc(pf.path, pf.line_of(sym.body_start + match.start()))])
                for match in _SWIFT_CALL.finditer(body):
                    receiver, name = match.groups()
                    line = pf.line_of(sym.body_start + match.start())
                    target = resolve_class(family, name, pf) if receiver is None and name[0].isupper() else None
                    if target and target[2] != src:
                        graph.add_edge(src, target[2], "instantiates", confidence=0.85, resolution="type",
                                       evidence=[Loc(pf.path, line)])
                    owner = _simple(receivers.get(receiver or "", receiver or "")) if receiver not in (None, "self") else sym.container
                    candidates = [
                        candidate for candidate in fn_nodes.get((f"{family}:{name}"), [])
                        if candidate[2] != src and (
                            bool(owner) and _simple(candidate[1].container) == _simple(owner)
                            or not owner and candidate[0].path == pf.path and not candidate[1].container
                        )
                    ]
                    if len(candidates) == 1:
                        graph.add_edge(src, candidates[0][2], "calls", confidence=0.85, resolution="type",
                                       evidence=[Loc(pf.path, line)])
                continue
            seen: set[str] = set()
            for match in NEW_RE.finditer(body):
                target = resolve_class(family, match.group(1), pf)
                if target is None or target[2] in seen:
                    continue
                seen.add(target[2])
                line = pf.line_of(sym.body_start + match.start())
                graph.add_edge(src, target[2], "instantiates", confidence=0.8, resolution="name", evidence=[Loc(pf.path, line)])
            for match in MEDIATR_RE.finditer(body_code):
                line = pf.line_of(sym.body_start + match.start())
                for handler in sorted(set(handlers_for.get(match.group(1), []))):
                    graph.add_edge(src, handler, "calls", confidence=0.9, resolution="mediator", evidence=[Loc(pf.path, line)])
            for match in CALL_RE.finditer(body):
                if body[max(0, match.start() - 4) : match.start()] == "new ":
                    continue
                name = match.group(2)
                if name in CALL_STOPLIST or name == sym.name and not match.group(1):
                    continue
                candidates = [c for c in fn_nodes.get(f"{family}:{name}", []) if c[2] != src]
                if not candidates:
                    continue
                if match.group(1):
                    chosen = [c for c in candidates if c[1].container and c[1].container == sym.container]
                    confidence = 0.9
                else:
                    chosen = [c for c in candidates if c[0].path == pf.path]
                    confidence = 0.8
                    if not chosen and len(candidates) == 1 and len(name) >= 4:
                        chosen, confidence = candidates, 0.5
                if len(chosen) != 1 or chosen[0][2] in seen:
                    continue
                seen.add(chosen[0][2])
                line = pf.line_of(sym.body_start + match.start())
                graph.add_edge(src, chosen[0][2], "calls", confidence=confidence, resolution="name", evidence=[Loc(pf.path, line)])

    for path in sorted(index.files):
        pf = index.files[path]
        if path not in module_nodes:
            continue
        if pf.language in JS_LANGS:
            for spec, line in sorted(set(pf.imports), key=lambda item: (item[1], item[0])):
                imported = _resolve_js_import(index, path, spec)
                if imported and imported in module_nodes and imported != path:
                    graph.add_edge(module_nodes[path], module_nodes[imported], "imports", evidence=[Loc(path, line)])
        elif pf.language == "swift":
            for name, line in sorted(set(pf.imports)):
                imported_module = graph.add_node(Node(
                    stable_id("swift-import", name), "external", name, name,
                    attrs={"language": "swift", "imported_module": True},
                ))
                graph.add_edge(module_nodes[path], imported_module.id, "imports", evidence=[Loc(path, line)])
        elif pf.language == "dart":
            base_dir = path.rsplit("/", 1)[0] if "/" in path else ""
            for spec, line in sorted(set(pf.imports), key=lambda item: (item[1], item[0])):
                if spec.startswith(("dart:", "package:flutter/")):
                    continue
                target_path: str | None = None
                if spec.startswith("package:"):
                    rel = spec.split("/", 1)[1] if "/" in spec else ""
                    if rel:
                        cand = f"lib/{rel}"
                        if cand in index.files:
                            target_path = cand
                        else:
                            for p in index.files:
                                if p.endswith("/" + cand):
                                    target_path = p
                                    break
                else:
                    parts = [p for p in base_dir.split("/") if p]
                    for piece in spec.split("/"):
                        if piece in ("", "."):
                            continue
                        if piece == "..":
                            if parts:
                                parts.pop()
                        else:
                            parts.append(piece)
                    cand = "/".join(parts)
                    if cand in index.files:
                        target_path = cand
                if target_path and target_path in module_nodes and target_path != path:
                    graph.add_edge(module_nodes[path], module_nodes[target_path], "imports", evidence=[Loc(path, line)])

    for path in sorted(index.files):
        pf = index.files[path]
        for sym in pf.symbols:
            if sym.stereotype == "repository" and pf.language == "csharp":
                entities = sorted(set(re.findall(r"\bDbSet\s*<\s*([A-Za-z_]\w*)\s*>", pf.code[sym.body_start : sym.body_end + 1])))
                context_node = graph.nodes.get(sym_node.get(id(sym), ""))
                if context_node is not None and entities:
                    context_node.attrs["entities"] = entities
                    for entity in entities:
                        entity_target = resolve_class("csharp", entity, pf)
                        if entity_target is not None:
                            graph.add_edge(
                                context_node.id, entity_target[2], "calls", confidence=0.9, resolution="dbset",
                                evidence=[Loc(pf.path, sym.line)],
                            )

    graph.meta["polyglot_files"] = index.language_counts()
    diagnostics = {path: list(pf.diagnostics) for path, pf in sorted(index.files.items()) if pf.diagnostics}
    if diagnostics:
        graph.meta["polyglot_diagnostics"] = diagnostics
