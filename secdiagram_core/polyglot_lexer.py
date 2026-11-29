"""Stdlib-only lexical analyzer for C#/.NET, JS/TS, PHP, Go, Rust and Dart.

Analyzed code is untrusted data: it is read as text and never imported,
compiled or executed (AGENTS.md Rule 3). Each file is tokenized once into two
views of identical length:

* ``code``   - comments blanked, string literals intact (routes, SQL, sinks)
* ``masked`` - comments *and* string contents blanked (structure, braces)

Because both views keep every character offset and newline, a position found in
one view is valid in the other. Declarations use per-language lexical patterns
or bounded token grammars, bodies are delimited by bracket matching, and
framework conventions (ASP.NET Core, Express/NestJS/Next.js, Laravel/Symfony,
net/http/gin/echo/chi, Flutter/GoRouter/Shelf) identify routes and entrypoints.

Every output is deterministic: files, symbols and edges are emitted in sorted
order and identifiers come from :func:`secdiagram_core.model.stable_id`.
"""

from __future__ import annotations

import bisect
import re
import sys
from dataclasses import dataclass, field

MAX_SOURCE_BYTES = 2 * 1024 * 1024

LANGUAGE_BY_SUFFIX: dict[str, str] = {
    ".cs": "csharp",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".php": "php",
    ".go": "go",
    ".rs": "rust",
    ".dart": "dart",
    ".swift": "swift",
}
LANGUAGE_LABELS = {
    "csharp": "C# / .NET",
    "javascript": "JavaScript",
    "typescript": "TypeScript",
    "php": "PHP",
    "go": "Go",
    "rust": "Rust",
    "dart": "Dart / Flutter",
    "swift": "Swift",
}
JS_LANGS: frozenset[str] = frozenset({"javascript", "typescript"})
HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD")

# Call names that are too generic to resolve by name across files.
CALL_STOPLIST = frozenset(
    {
        "if", "for", "foreach", "while", "switch", "catch", "return", "function", "new", "typeof",
        "sizeof", "nameof", "using", "lock", "await", "async", "yield", "super", "this", "base",
        "get", "set", "then", "map", "filter", "reduce", "push", "pop", "log", "json", "send",
        "toString", "ToString", "Equals", "GetHashCode", "length", "Count", "Add", "Remove",
        "append", "len", "make", "panic", "print", "println", "printf", "echo", "isset", "empty",
        "array", "list", "count", "require", "import", "include", "Ok", "NotFound", "BadRequest",
    }
)


# --------------------------------------------------------------------------- data


@dataclass(slots=True)
class PgSymbol:
    """A declaration (namespace/class/function/method) or a route handler."""

    kind: str  # class | function | method | endpoint
    name: str
    qualname: str
    line: int
    end_line: int
    body_start: int = -1
    body_end: int = -1
    container: str = ""
    decl_kind: str = ""
    params: list[str] = field(default_factory=list)
    bases: list[str] = field(default_factory=list)
    routes: list[dict[str, str]] = field(default_factory=list)
    decorators: list[str] = field(default_factory=list)
    stereotype: str = ""
    framework: str = ""
    handler_ref: str = ""
    tainted_params: list[str] = field(default_factory=list)
    injected: list[str] = field(default_factory=list)
    auth: str = ""  # required | anonymous | "" (unknown)
    entities: list[str] = field(default_factory=list)

    @property
    def has_body(self) -> bool:
        return self.body_start >= 0 and self.body_end > self.body_start


@dataclass(slots=True)
class PgFile:
    path: str
    language: str
    text: str
    code: str
    masked: str
    namespace: str = ""
    imports: list[tuple[str, int]] = field(default_factory=list)
    symbols: list[PgSymbol] = field(default_factory=list)
    diagnostics: list[str] = field(default_factory=list)
    _line_starts: list[int] = field(default_factory=list)
    _brace_parent: dict[int, int] = field(default_factory=dict)
    _brace_close: dict[int, int] = field(default_factory=dict)
    _class_by_brace: dict[int, PgSymbol] = field(default_factory=dict)
    _sorted_opens: list[int] = field(default_factory=list)
    _tree_built: bool = False
    _paren_close: dict[int, int] = field(default_factory=dict)
    _parens_built: bool = False

    def line_of(self, pos: int) -> int:
        return bisect.bisect_right(self._line_starts, pos)

    def line_start(self, line: int) -> int:
        return self._line_starts[line - 1]

    @property
    def code_lines(self) -> list[str]:
        return self.code.split("\n")


@dataclass(slots=True)
class PolyglotIndex:
    files: dict[str, PgFile] = field(default_factory=dict)

    def language_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for pf in self.files.values():
            counts[pf.language] = counts.get(pf.language, 0) + 1
        return dict(sorted(counts.items()))


# --------------------------------------------------------------------- tokenizer

_STARTERS = {
    "csharp": re.compile(r'//|/\*|\$@"|@\$"|@"|\$+"|"|\''),
    "javascript": re.compile(r"//|/\*|\"|'|`"),
    "typescript": re.compile(r"//|/\*|\"|'|`"),
    "php": re.compile(r"//|/\*|#(?!\[)|\"|'|`|\?>"),
    "go": re.compile(r"//|/\*|\"|'|`"),
    # A lifetime/label (e.g. 'static or 'outer:) is not a character literal.
    "rust": re.compile(r"""//|/\*|b?r#*"|b?"|b?'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|[^\r\n])|[^\\'\r\n])'"""),
    "dart": re.compile(r'''//|/\*|r?"""|r?\'\'\'|r?"|r?\''''),
}
_RUST_COMMENT_DELIMITER = re.compile(r"/\*|\*/")
_STARTERS["swift"] = re.compile(r'//|/\*|#{0,16}(?:"""|")')
_PHP_OPEN_RE = re.compile(r"<\?(?:php|=)?")


def _blank(buf: list[str], start: int, end: int) -> None:
    for k in range(start, end):
        if buf[k] != "\n":
            buf[k] = " "


def _blank_php_open_tag(code: list[str], masked: list[str], tag: re.Match[str]) -> None:
    # ``<?php`` / ``<?`` are markup; ``<?=`` is an echo statement and stays visible.
    if tag.group(0) != "<?=":
        _blank(code, tag.start(), tag.end())
        _blank(masked, tag.start(), tag.end())


def _dart_string_end(text: str, pos: int, token: str) -> tuple[int, int]:
    """Find a Dart string's real end, including nested interpolation strings.

    Explicit frames avoid Python recursion on hostile `${...}` nesting. String
    expressions remain data; their contents never become structural tokens.
    """
    delim = token[-3:] if token.endswith(('"""', "'''")) else token[-1]
    # A nonempty delimiter is a string frame; an empty one is ${expression}.
    frames = [(delim, token.startswith("r"), 0)]
    n = len(text)
    while pos < n:
        quote, raw, depth = frames[-1]
        if quote:
            if not raw and text[pos] == "\\":
                pos += 2
                continue
            if text.startswith(quote, pos):
                end = pos + len(quote)
                frames.pop()
                if not frames:
                    return end, pos
                pos = end
                continue
            if not raw and text.startswith("${", pos):
                frames.append(("", False, 1))
                pos += 2
                continue
            if text[pos] == "\n" and len(quote) == 1:
                return pos, pos  # malformed single-line string; recover at newline
        elif text.startswith("//", pos):
            end = text.find("\n", pos + 2)
            pos = n if end < 0 else end
            continue
        elif text.startswith("/*", pos):
            comment_depth = 1
            pos += 2
            while pos < n and comment_depth:
                comment = _RUST_COMMENT_DELIMITER.search(text, pos)
                if comment is None:
                    pos = n
                    break
                comment_depth += 1 if comment.group() == "/*" else -1
                pos = comment.end()
            continue
        elif text[pos] in "\"'" or (text[pos] == "r" and pos + 1 < n and text[pos + 1] in "\"'"):
            raw_inner = text[pos] == "r"
            quote_pos = pos + int(raw_inner)
            quote = text[quote_pos]
            if text.startswith(quote * 3, quote_pos):
                quote *= 3
            frames.append((quote, raw_inner, 0))
            pos = quote_pos + len(quote)
            continue
        elif text[pos] == "{":
            frames[-1] = ("", False, depth + 1)
        elif text[pos] == "}":
            if depth == 1:
                frames.pop()
            else:
                frames[-1] = ("", False, depth - 1)
        pos += 1
    return n, n


def _views(text: str, language: str) -> tuple[str, str]:
    """Return ``(code, masked)`` views of *text* (same length, same newlines)."""
    code = list(text)
    masked = list(text)
    starter = _STARTERS[language]
    n = len(text)
    pos = 0
    if language == "php":
        first = _PHP_OPEN_RE.search(text)
        head_end = first.start() if first else n
        _blank(code, 0, head_end)
        _blank(masked, 0, head_end)
        if first is not None:
            _blank_php_open_tag(code, masked, first)
        pos = first.end() if first else n
    while pos < n:
        match = starter.search(text, pos)
        if match is None:
            break
        start = match.start()
        token = match.group(0)
        if token in ("//", "#"):
            end = text.find("\n", start)
            end = n if end == -1 else end
            if language == "php":
                close = text.find("?>", start, end)
                if close != -1:
                    end = close
            _blank(code, start, end)
            _blank(masked, start, end)
            pos = end
            continue
        if token == "/*":
            if language in ("rust", "dart", "swift"):
                depth = 1
                curr = start + 2
                while curr < n and depth > 0:
                    delimiter = _RUST_COMMENT_DELIMITER.search(text, curr)
                    if delimiter is None:
                        curr = n
                        break
                    if delimiter.group() == "/*":
                        depth += 1
                    else:
                        depth -= 1
                    curr = delimiter.end()
                end = curr
            else:
                end = text.find("*/", start + 2)
                end = n if end == -1 else end + 2
            _blank(code, start, end)
            _blank(masked, start, end)
            pos = end
            continue
        if token == "?>":
            reopen = _PHP_OPEN_RE.search(text, start + 2)
            end = reopen.start() if reopen else n
            _blank(code, start, end)
            _blank(masked, start, end)
            if reopen is not None:
                _blank_php_open_tag(code, masked, reopen)
            pos = reopen.end() if reopen else n
            continue
        if language == "rust" and "r" in token and '"' in token:
            hashes = token.count("#")
            closer = '"' + ("#" * hashes)
            end_idx = text.find(closer, match.end())
            end = n if end_idx == -1 else end_idx + len(closer)
            inner_end = end_idx if end_idx != -1 else n
            _blank(masked, match.end(), inner_end)
            pos = max(end, start + 1)
            continue
        if language == "rust" and token.endswith("'"):
            _blank(masked, start + (2 if token.startswith("b") else 1), match.end() - 1)
            pos = match.end()
            continue
        if language == "swift":
            hashes = len(token) - len(token.lstrip("#"))
            swift_delimiter = token[hashes:]
            closer = swift_delimiter + "#" * hashes
            cursor = match.end()
            while cursor < n and not text.startswith(closer, cursor):
                if text[cursor] == "\n" and swift_delimiter == '"':
                    break
                swift_escape = "\\" + "#" * hashes
                cursor += len(swift_escape) + 1 if text.startswith(swift_escape, cursor) else 1
            end = min(n, cursor + len(closer)) if text.startswith(closer, cursor) else min(n, cursor)
            _blank(masked, start, end)
            pos = max(end, match.end())
            continue
        if language == "dart":
            end, inner_end = _dart_string_end(text, match.end(), token)
            _blank(masked, match.end(), inner_end)
            pos = max(end, start + 1)
            continue
        quote = token[-1]
        verbatim = language == "csharp" and "@" in token
        raw = (language == "go" and quote == "`") or (language == "dart" and token.startswith("r"))
        multiline = quote == "`" or verbatim or language in ("php", "rust")
        escapes = not verbatim and not raw
        j = match.end()
        end = n
        while j < n:
            ch = text[j]
            if escapes and ch == "\\":
                j += 2
                continue
            if ch == quote:
                if verbatim and j + 1 < n and text[j + 1] == quote:
                    j += 2
                    continue
                end = j + 1
                break
            if ch == "\n" and not multiline:
                end = j
                break
            j += 1
        else:
            end = n
        inner_end = end - 1 if end <= n and end > match.end() and text[end - 1] == quote else end
        _blank(masked, match.end(), inner_end)
        pos = max(end, start + 1)
    return "".join(code), "".join(masked)


# ------------------------------------------------------------------ structure


def _brace_pairs(masked: str) -> dict[int, int]:
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for match in re.finditer(r"[{}]", masked):
        if match.group(0) == "{":
            stack.append(match.start())
        elif stack:
            pairs[stack.pop()] = match.start()
    return pairs


def _match_paren(pf: PgFile, open_pos: int) -> int:
    """Offset of the ``)`` matching the ``(`` at *open_pos* (``-1`` if unmatched).

    All pairs are computed once per file with a stack, so lookups are O(1)
    even for adversarial input full of unclosed calls.
    """
    if not pf._parens_built:
        stack: list[int] = []
        for match in re.finditer(r"[()]", pf.masked):
            if match.group(0) == "(":
                stack.append(match.start())
            elif stack:
                pf._paren_close[stack.pop()] = match.start()
        pf._parens_built = True
    return pf._paren_close.get(open_pos, -1)


_BODY_RE = re.compile(r"\{|;|=>")


def _body_after(masked: str, pairs: dict[int, int], pos: int) -> tuple[int, int]:
    """Return the ``(start, end)`` offsets of the body that follows *pos*."""
    match = _BODY_RE.search(masked, pos, min(len(masked), pos + 2000))
    if match is None:
        return -1, -1
    if match.group(0) == "{":
        close = pairs.get(match.start(), -1)
        return (match.start(), close) if close != -1 else (-1, -1)
    if match.group(0) == ";":
        return -1, -1
    # Expression-bodied member / arrow: block or expression up to ';' or ')'.
    k = match.end()
    while k < len(masked) and masked[k] in " \t\r\n":
        k += 1
    if k < len(masked) and masked[k] == "{":
        close = pairs.get(k, -1)
        return (k, close) if close != -1 else (-1, -1)
    end = k
    depth = 0
    limit = min(len(masked), k + 4000)
    while end < limit:
        ch = masked[end]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch in ";," and depth == 0:
            break
        end += 1
    return match.start(), end


def _split_params(text: str) -> list[str]:
    out: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in text:
        if ch in "<([{":
            depth += 1
        elif ch in ">)]}":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            out.append("".join(current).strip())
            current = []
            continue
        current.append(ch)
    tail = "".join(current).strip()
    if tail:
        out.append(tail)
    return [part for part in out if part]


def _simple(name: str) -> str:
    name = re.sub(r"<.*", "", name.strip())
    name = name.replace("\\", ".").replace("::", ".")
    return name.rsplit(".", 1)[-1].strip(" ?*&[]")


def _line_scopes(masked: str, line_starts: list[int]) -> list[int]:
    """For each line, the offset of the innermost open ``{`` at its start."""
    scopes: list[int] = []
    stack: list[int] = []
    brace_iter = re.finditer(r"[{}]", masked)
    pending = next(brace_iter, None)
    for start in line_starts:
        while pending is not None and pending.start() < start:
            if pending.group(0) == "{":
                stack.append(pending.start())
            elif stack:
                stack.pop()
            pending = next(brace_iter, None)
        scopes.append(stack[-1] if stack else -1)
    return scopes


def _decorators_before(code_lines: list[str], line_idx: int, prefix: str) -> list[str]:
    """Collect attribute/decorator-only lines directly above *line_idx*."""
    found: list[str] = []
    k = line_idx - 1
    while k >= 0:
        stripped = code_lines[k].strip()
        if not stripped:
            k -= 1
            continue
        if stripped.startswith(prefix):
            found.append(stripped)
            k -= 1
            continue
        if prefix == "@" and stripped.endswith(")") and found:
            # Multi-line decorator arguments: keep scanning upwards.
            found.append(stripped)
            k -= 1
            continue
        break
    found.reverse()
    return found


def _join_route(*parts: str) -> str:
    pieces = [p.strip().strip("/") for p in parts if p and p.strip().strip("/")]
    path = "/" + "/".join(pieces)
    return re.sub(r"/{2,}", "/", path)


def _new_file(path: str, language: str, text: str) -> PgFile:
    pg_mod = sys.modules.get("secdiagram_core.polyglot_index")
    views_fn = getattr(pg_mod, "_views", _views) if pg_mod else _views
    code, masked = views_fn(text, language)
    starts = [0]
    for match in re.finditer("\n", text):
        starts.append(match.end())
    return PgFile(path=path, language=language, text=text, code=code, masked=masked, _line_starts=starts)


def _add_symbol(pf: PgFile, sym: PgSymbol) -> PgSymbol:
    pf.symbols.append(sym)
    if sym.kind == "class" and sym.has_body and pf.masked[sym.body_start] == "{":
        pf._class_by_brace[sym.body_start] = sym
    return sym


def _build_brace_tree(pf: PgFile) -> None:
    stack: list[int] = []
    for match in re.finditer(r"[{}]", pf.masked):
        if match.group(0) == "{":
            pf._brace_parent[match.start()] = stack[-1] if stack else -1
            stack.append(match.start())
        elif stack:
            pf._brace_close[stack.pop()] = match.start()
    pf._sorted_opens = sorted(pf._brace_parent)
    pf._tree_built = True


def _enclosing_brace(pf: PgFile, pos: int) -> int:
    """Offset of the innermost ``{`` still open at *pos* (``-1`` if none).

    The last ``{`` before *pos* either encloses it or closed earlier; in the
    latter case only its ancestors can enclose *pos*, so walk up the tree.
    """
    if not pf._tree_built:
        _build_brace_tree(pf)
    idx = bisect.bisect_left(pf._sorted_opens, pos) - 1
    brace = pf._sorted_opens[idx] if idx >= 0 else -1
    end = len(pf.masked)
    while brace >= 0 and pf._brace_close.get(brace, end) < pos:
        brace = pf._brace_parent.get(brace, -1)
    return brace


def _container_for(pf: PgFile, pos: int) -> PgSymbol | None:
    """Innermost class whose body encloses *pos*."""
    brace = _enclosing_brace(pf, pos)
    while brace >= 0:
        sym = pf._class_by_brace.get(brace)
        if sym is not None:
            return sym
        brace = pf._brace_parent.get(brace, -1)
    return None


