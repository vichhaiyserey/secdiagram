"""Bounded, flow-sensitive query analysis for SQLite in indexed Python source."""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass

from .ast_index import CallRec, FileIndex
from .model import Loc
from .resolver import Resolver

Key = tuple[str, int, int]


@dataclass(frozen=True)
class Value:
    kind: str
    trace: tuple[Loc, ...] = ()


UNKNOWN = Value("unknown")
CONSTANT = Value("constant")
SQLITE = Value("sqlite")
CONNECT = Value("connect")
CONNECTION = Value("connection")
CURSOR = Value("cursor")
_SINKS = {"execute", "executemany", "executescript"}
_Function = ast.FunctionDef | ast.AsyncFunctionDef


def _join(left: Value, right: Value) -> Value:
    if left.kind == right.kind or left.kind == "tainted":
        return left
    if right.kind == "tainted":
        return right
    return UNKNOWN


class _Flow:
    def __init__(
        self,
        indexes: dict[str, FileIndex],
        resolver: Resolver,
        is_source: Callable[[str], bool],
    ) -> None:
        self.resolver = resolver
        self.is_source = is_source
        self.modules: dict[str, tuple[FileIndex, ast.Module]] = {}
        self.functions: dict[str, tuple[FileIndex, _Function]] = {}
        self.globals: dict[str, dict[str, Value]] = {}
        self.calls: dict[Key, CallRec] = {}
        self.sinks: dict[Key, Value] = {}
        self.active: set[str] = set()
        self.remaining_calls = 0
        for path, index in sorted(indexes.items()):
            if index.error or ("execute" not in index.text and not index.defs):
                continue
            try:
                tree = ast.parse(index.text, filename=path)
            except (SyntaxError, ValueError, RecursionError):
                continue
            self.modules[path] = (index, tree)
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.functions[f"{index.module}.{stmt.name}"] = (index, stmt)
            for call in index.calls:
                self.calls[(path, call.line, call.col)] = call

    def run(self) -> dict[Key, Value]:
        for path, (index, tree) in self.modules.items():
            values: dict[str, Value] = {}
            self.globals[path] = values
            self._block(index, tree.body, values, None)
        for name, (index, node) in sorted(self.functions.items()):
            definition = next((item for item in index.defs if item.qualname == name), None)
            values = dict(self.globals[index.path])
            arguments = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
            entry = definition is not None and definition.kind in {"endpoint", "task", "cli"}
            for arg in arguments:
                values[arg.arg] = Value("tainted", (Loc(index.path, arg.lineno, arg.col_offset),)) if entry else UNKNOWN
            self.remaining_calls = 64
            self.active.add(name)
            self._block(index, node.body, values, None)
            self.active.remove(name)
        return self.sinks

    def _block(
        self,
        index: FileIndex,
        statements: list[ast.stmt],
        values: dict[str, Value],
        returns: list[Value] | None,
    ) -> bool:
        for position, stmt in enumerate(statements):
            if isinstance(stmt, ast.If):
                self._expr(index, stmt.test, values)
                if isinstance(stmt.test, ast.Constant):
                    chosen = stmt.body if stmt.test.value else stmt.orelse
                    omitted = stmt.orelse if stmt.test.value else stmt.body
                    self._record_unreached(index, omitted, values)
                    if not self._block(index, chosen, values, returns):
                        return False
                    continue
                left, right = dict(values), dict(values)
                left_live = self._block(index, stmt.body, left, returns)
                right_live = self._block(index, stmt.orelse, right, returns)
                if not left_live and not right_live:
                    return False
                values.update({
                    name: _join(left.get(name, UNKNOWN), right.get(name, UNKNOWN))
                    if left_live and right_live else (left if left_live else right).get(name, UNKNOWN)
                    for name in sorted(left.keys() | right.keys())
                })
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                value = self._expr(index, stmt.value, values)
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        values[target.id] = value
                    else:
                        for part in ast.walk(target):
                            if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Store):
                                values[part.id] = UNKNOWN
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                previous = values.get(stmt.target.id, UNKNOWN)
                operand = self._expr(index, stmt.value, values)
                values[stmt.target.id] = _join(previous, operand)
            elif isinstance(stmt, ast.With):
                for item in stmt.items:
                    context = self._expr(index, item.context_expr, values)
                    if isinstance(item.optional_vars, ast.Name):
                        values[item.optional_vars.id] = context if context == CONNECTION else UNKNOWN
                if not self._block(index, stmt.body, values, returns):
                    return False
            elif isinstance(stmt, ast.Return):
                result = self._expr(index, stmt.value, values)
                if returns is not None:
                    returns.append(result)
                self._record_unreached(index, statements[position + 1:], values)
                return False
            elif isinstance(stmt, ast.Raise):
                self._expr(index, stmt.exc, values)
                self._record_unreached(index, statements[position + 1:], values)
                return False
            elif isinstance(stmt, ast.Expr):
                self._expr(index, stmt.value, values)
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                for alias in stmt.names:
                    name = alias.asname or alias.name.split(".")[0]
                    if isinstance(stmt, ast.Import) and alias.name == "sqlite3":
                        values[name] = SQLITE
                    elif isinstance(stmt, ast.ImportFrom) and stmt.module == "sqlite3" and alias.name == "connect":
                        values[name] = CONNECT
                    else:
                        values[name] = UNKNOWN
            elif not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Pass)):
                # Unsupported transfers degrade certainty for values they can assign.
                opaque = list(ast.walk(stmt))
                for part in opaque:
                    if isinstance(part, ast.Name) and isinstance(part.ctx, (ast.Store, ast.Del)):
                        values[part.id] = UNKNOWN
                for part in opaque:
                    if isinstance(part, ast.Call) and self._is_sink(part, values):
                        self._record(index, part, UNKNOWN)
        return True

    def _is_sink(self, node: ast.Call, values: dict[str, Value]) -> bool:
        return (isinstance(node.func, ast.Attribute) and node.func.attr in _SINKS
                and isinstance(node.func.value, ast.Name)
                and values.get(node.func.value.id, UNKNOWN).kind in {"connection", "cursor"})

    def _record_unreached(
        self, index: FileIndex, statements: list[ast.stmt], values: dict[str, Value],
    ) -> None:
        pending: list[ast.AST] = list(reversed(statements))
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(node, ast.Call) and self._is_sink(node, values):
                self._record(index, node, CONSTANT)
            pending.extend(reversed(list(ast.iter_child_nodes(node))))

    def _record(self, index: FileIndex, node: ast.Call, value: Value) -> None:
        key = (index.path, node.lineno, node.col_offset)
        self.sinks[key] = _join(self.sinks[key], value) if key in self.sinks else value

    def _expr(self, index: FileIndex, node: ast.expr | None, values: dict[str, Value]) -> Value:
        if node is None or isinstance(node, ast.Constant):
            return CONSTANT
        if isinstance(node, ast.Name):
            return values.get(node.id, UNKNOWN)
        if isinstance(node, ast.Call):
            return self._call(index, node, values)
        if isinstance(node, (ast.Attribute, ast.Subscript)) and self.is_source(ast.unparse(node)):
            return Value("tainted", (Loc(index.path, node.lineno, node.col_offset),))
        if isinstance(node, (ast.BinOp, ast.JoinedStr, ast.FormattedValue, ast.List, ast.Tuple, ast.Subscript)):
            parts = [self._expr(index, child, values) for child in ast.iter_child_nodes(node)
                     if isinstance(child, ast.expr)]
            return next((part for part in parts if part.kind == "tainted"),
                        CONSTANT if all(part.kind == "constant" for part in parts) else UNKNOWN)
        return UNKNOWN

    def _call(self, index: FileIndex, node: ast.Call, values: dict[str, Value]) -> Value:
        receiver = self._expr(index, node.func.value, values) if isinstance(node.func, ast.Attribute) else UNKNOWN
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        args = [self._expr(index, arg, values) for arg in node.args]
        keywords = {kw.arg: self._expr(index, kw.value, values) for kw in node.keywords}
        if receiver.kind in {"connection", "cursor"} and method in _SINKS:
            self._record(index, node, args[0] if args else UNKNOWN)
            return CURSOR
        if ((receiver == SQLITE and method == "connect")
                or (isinstance(node.func, ast.Name) and values.get(node.func.id) == CONNECT)):
            return CONNECTION
        if receiver == CONNECTION and method == "cursor":
            return CURSOR
        call = self.calls.get((index.path, node.lineno, node.col_offset))
        if call is None:
            return UNKNOWN
        if self.is_source(call.callee) and (call.callee != "input" or "input" not in values):
            return Value("tainted", (Loc(index.path, node.lineno, node.col_offset),))
        if method == "format" and receiver.kind in {"constant", "tainted"}:
            parts = [receiver, *args, *keywords.values()]
            return next((part for part in parts if part.kind == "tainted"),
                        CONSTANT if all(part.kind == "constant" for part in parts) else UNKNOWN)
        if not self.remaining_calls or len(self.active) >= 6:
            return UNKNOWN
        if None in keywords or any(isinstance(arg, ast.Starred) for arg in node.args):
            return UNKNOWN
        targets = self.resolver.resolve_callee(index, call)
        if len(targets) != 1 or targets[0].confidence < 0.9:
            return UNKNOWN
        name = targets[0].target
        if name not in self.functions or name in self.active:
            return UNKNOWN
        target_index, target = self.functions[name]
        target_values = dict(self.globals.get(target_index.path, {}))
        params = [*target.args.posonlyargs, *target.args.args]
        for position, param in enumerate(params):
            target_values[param.arg] = args[position] if position < len(args) else keywords.get(param.arg, UNKNOWN)
        for param in target.args.kwonlyargs:
            target_values[param.arg] = keywords.get(param.arg, UNKNOWN)
        self.remaining_calls -= 1
        self.active.add(name)
        returns: list[Value] = []
        if self._block(target_index, target.body, target_values, returns):
            returns.append(CONSTANT)
        self.active.remove(name)
        if not returns:
            return UNKNOWN
        value = returns[0]
        for result in returns[1:]:
            value = _join(value, result)
        return value


def analyze_sqlite(
    indexes: dict[str, FileIndex], resolver: Resolver, is_source: Callable[[str], bool],
) -> dict[Key, Value]:
    """Classify query arguments of SQLite calls by their reaching values."""
    if not any("sqlite3" in index.text for index in indexes.values()):
        return {}
    return _Flow(indexes, resolver, is_source).run()
