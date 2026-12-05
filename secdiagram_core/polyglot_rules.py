"""Interprocedural taint SAST for C#/.NET, JavaScript/TypeScript, PHP and Go.

Works on the :mod:`secdiagram_core.polyglot_index` views of each file (source
text only; nothing is executed).

1. **Facts.** Every function (and each file's top level) gets its parameters,
   assignments, call sites, ``return`` expressions and sink hits.
2. **Calls.** Call sites are resolved to functions: same class / file, unique
   plain functions, ``this.x`` / ``$this->x`` / ``_x`` fields and typed
   parameters (through their declared type or its single implementer), static
   ``Class.method`` calls and Go receiver fields. Member calls on receivers
   whose type is unknown (``pool.query``) are deliberately left unresolved.
3. **Labels.** Values carry labels: ``src`` (request input) or ``p<i>``
   (flows from parameter *i*), each with the hop-by-hop trace that produced
   it. Numeric casts end a chain; sanitizers suppress the sink.
4. **Summaries.** Per function: which parameters reach which sinks and
   whether request input is returned. Summaries are composed along calls until
   a fixed point, so controller -> service -> repository chains are followed
   across files.
5. **Findings.** A sink is tainted when request input reaches it locally or
   through a call chain; the shortest flow is kept and recorded both as the
   SARIF trace and as ``metadata["flow"]`` (hop location, graph node, role)
   for the attack-path diagram.

``dynamic`` rules (SQL/command/code builders) also fire, at lower severity,
when the argument is assembled by concatenation, interpolation or formatting.
Severity and CWE choices mirror ``security.py``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .polyglot_index import JS_LANGS

ALL = frozenset({"csharp", "dart", "javascript", "typescript", "php", "go", "rust"})
CS = frozenset({"csharp"})
DART = frozenset({"dart"})
JS = JS_LANGS
PHP = frozenset({"php"})
GO = frozenset({"go"})
RS = frozenset({"rust"})

RECOMMEND = {
    "sql": "Use parameterized queries / bound parameters (SqlParameter, FromSqlInterpolated, prepared statements, "
    "query placeholders) instead of building SQL strings.",
    "command": "Avoid shells; pass a fixed executable with an argument list and allowlist/escape user input.",
    "code": "Never evaluate user-influenced code; use explicit dispatch or a safe parser.",
    "xss": "Encode output for its context (HTML-encode, templating auto-escaping) and avoid raw-HTML sinks.",
    "path": "Resolve the path against a fixed base directory, reject '..' and absolute paths, or use an allowlist.",
    "ssrf": "Validate outbound URLs against an allowlist of hosts/schemes and block internal address ranges.",
    "redirect": "Only redirect to relative paths or allowlisted hosts (e.g. Url.IsLocalUrl / LocalRedirect).",
    "deserialization": "Do not deserialize untrusted data with type-resolving serializers; use a data-only "
    "format (JSON without type names) and explicit DTOs.",
    "tls": "Keep TLS certificate verification enabled; trust a specific CA bundle instead of disabling checks.",
    "crypto": "Use modern primitives (SHA-256+, AES-GCM, bcrypt/Argon2 for passwords) instead of MD5/SHA-1/DES/RC4/ECB.",
    "nosql": "Cast filter values to expected primitive types and reject operator objects ($ne, $gt...) from input.",
    "file-inclusion": "Never include files based on user input; map identifiers to a fixed allowlist of files.",
    "prototype-pollution": "Do not deep-merge request objects; copy allowlisted keys, use Object.create(null) or "
    "Map, and reject __proto__/constructor/prototype keys.",
}


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    languages: frozenset[str]
    category: str
    cwe: str
    title: str
    sink: re.Pattern[str]
    mode: str  # taint | dynamic | always
    severity: str
    untainted: str | None = None
    requires: re.Pattern[str] | None = None
    sanitizer: re.Pattern[str] | None = None
    assignment: bool = False
    skip_first_arg: bool = False  # deep-merge: the target may be tainted; only sources matter


def _r(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


XSS_SANITIZER = _r(
    r"encodeURI(?:Component)?|escape(?:Html|HTML)?\s*\(|sanitize|DOMPurify|htmlspecialchars|htmlentities|"
    r"\be\s*\(|HtmlEncoder|HtmlEncode|HTMLEscapeString|html\.EscapeString|strip_tags"
)
PATH_SANITIZER = _r(r"\bbasename\s*\(|path\.basename|Path\.GetFileName\b|filepath\.Base\b")
REDIRECT_SANITIZER = _r(r"IsLocalUrl|isLocalUrl|isSafeRedirect|allowlist|whitelist")
COMMAND_SANITIZER = _r(r"escapeshellarg|escapeshellcmd|shell-?quote|shellescape")

RULES: tuple[Rule, ...] = (
    # ----------------------------------------------------------------- C#
    Rule("PG-CS-SQL", CS, "sql", "CWE-89", "SQL injection",
         _r(r"\bnew\s+(?:Sql|Npgsql|MySql|Sqlite|Oracle|OleDb|Odbc)Command\s*\(|"
            r"\.\s*(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?|SqlQueryRaw)\s*\(|"
            r"\.\s*(?:Query|QueryAsync|QueryFirst\w*|QuerySingle\w*|Execute|ExecuteAsync|ExecuteScalar\w*)"
            r"\s*(?:<[^>()]*>)?\s*\(|\.\s*CommandText\s*="),
         "dynamic", "critical", "medium"),
    Rule("PG-CS-CMD", CS, "command", "CWE-78", "Command injection",
         _r(r"\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\s*\(|\b(?:FileName|Arguments)\s*="),
         "taint", "critical", sanitizer=COMMAND_SANITIZER),
    Rule("PG-CS-CODE", CS, "code", "CWE-95", "Dynamic code evaluation",
         _r(r"\bCSharpScript\.(?:EvaluateAsync|RunAsync|Create)\s*\("), "dynamic", "critical", "high"),
    Rule("PG-CS-DESER", CS, "deserialization", "CWE-502", "Unsafe deserializer",
         _r(r"\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|SoapFormatter)\b|"
            r"TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)|new\s+JavaScriptSerializer\s*\(\s*new\s+SimpleTypeResolver"),
         "always", "high"),
    Rule("PG-CS-PATH", CS, "path", "CWE-22", "Path traversal",
         _r(r"\b(?:System\.IO\.)?(?:File\.(?:ReadAllText|ReadAllBytes|ReadAllLines|OpenRead|OpenWrite|Open|WriteAllText|"
            r"WriteAllBytes|AppendAllText|Delete|Copy|Move|Exists)|Directory\.(?:GetFiles|EnumerateFiles|Delete|"
            r"CreateDirectory)|PhysicalFile)\s*\(|\bnew\s+(?:FileStream|StreamReader|StreamWriter|FileInfo)\s*\("),
         "taint", "high", sanitizer=PATH_SANITIZER),
    Rule("PG-CS-SSRF", CS, "ssrf", "CWE-918", "Server-side request forgery",
         _r(r"\.\s*(?:GetAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|GetFromJsonAsync|PostAsync|PutAsync|"
            r"DeleteAsync|PostAsJsonAsync)\s*\(|\bWebRequest\.Create\s*\(|\.\s*DownloadString(?:Async)?\s*\("),
         "taint", "high"),
    Rule("PG-CS-XSS", CS, "xss", "CWE-79", "Cross-site scripting (raw HTML)",
         _r(r"\b(?:Html\.Raw|new\s+HtmlString|new\s+MarkupString|\(MarkupString\))\s*\(?"),
         "taint", "high", sanitizer=XSS_SANITIZER),
    Rule("PG-CS-REDIRECT", CS, "redirect", "CWE-601", "Open redirect",
         _r(r"\b(?:Redirect|RedirectPermanent)\s*\(|\bResponse\.Redirect\s*\("),
         "taint", "medium", sanitizer=REDIRECT_SANITIZER),
    Rule("PG-CS-TLS", CS, "tls", "CWE-295", "TLS certificate validation disabled",
         _r(r"(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback|"
            r"RemoteCertificateValidationCallback)\s*\+?=\s*(?:\([^)]*\)|\w+)\s*=>\s*true\b|"
            r"DangerousAcceptAnyServerCertificateValidator"),
         "always", "high"),
    Rule("PG-CS-CRYPTO", CS, "crypto", "CWE-327", "Weak cryptographic algorithm",
         _r(r"\b(?:MD5|SHA1|DES|TripleDES|RC2)\.Create\s*\(|\bnew\s+(?:MD5|SHA1|DES|TripleDES|RC2)CryptoServiceProvider\b|"
            r"\bCipherMode\.ECB\b|\bnew\s+SHA1Managed\b"),
         "always", "medium"),
    # ------------------------------------------------------------- JS / TS
    Rule("PG-JS-SQL", JS, "sql", "CWE-89", "SQL injection",
         _r(r"\.\s*(?:query|execute|raw|whereRaw|orderByRaw|\$queryRawUnsafe|\$executeRawUnsafe|unsafe)\s*\("),
         "dynamic", "critical", "medium"),
    Rule("PG-JS-NOSQL", JS, "nosql", "CWE-943", "NoSQL operator injection",
         _r(r"\.\s*(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments)\s*\(\s*"
            r"(?:req|request|ctx\.request)\.(?:body|query)\b"),
         "always", "high"),
    Rule("PG-JS-CMD", JS, "command", "CWE-78", "Command injection",
         _r(r"(?:(?<![\w$.])|\b(?:child_process|childProcess|cp)\.)(?:exec|execSync)\s*\("),
         "dynamic", "critical", "medium", requires=_r(r"child_process"), sanitizer=COMMAND_SANITIZER),
    Rule("PG-JS-SPAWN", JS, "command", "CWE-78", "Command injection",
         _r(r"(?:(?<![\w$.])|\b(?:child_process|childProcess|cp)\.)(?:spawn|spawnSync|execFile|execFileSync)\s*\("),
         "taint", "high", requires=_r(r"child_process"), sanitizer=COMMAND_SANITIZER),
    Rule("PG-JS-CODE", JS, "code", "CWE-95", "Dynamic code evaluation",
         _r(r"(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runInNewContext|runInThisContext|runInContext|"
            r"compileFunction)\s*\("),
         "dynamic", "critical", "high"),
    Rule("PG-JS-XSS", JS, "xss", "CWE-79", "Cross-site scripting",
         _r(r"\.(?:innerHTML|outerHTML)\s*=|\bdocument\.write(?:ln)?\s*\(|dangerouslySetInnerHTML|"
            r"\.insertAdjacentHTML\s*\(|\b(?:res|reply)\.(?:send|write|end)\s*\("),
         "taint", "high", sanitizer=XSS_SANITIZER),
    Rule("PG-JS-PATH", JS, "path", "CWE-22", "Path traversal",
         _r(r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|"
            r"unlink|unlinkSync|rm|rmSync|readdir|readdirSync|createWriteStream)\s*\(|\b(?:res|reply)\.(?:sendFile|download)\s*\("),
         "taint", "high", sanitizer=PATH_SANITIZER),
    Rule("PG-JS-SSRF", JS, "ssrf", "CWE-918", "Server-side request forgery",
         _r(r"(?<![\w$.])fetch\s*\(|\baxios(?:\.(?:get|post|put|delete|patch|request|head))?\s*\(|"
            r"\bgot(?:\.(?:get|post))?\s*\(|\bhttps?\.(?:get|request)\s*\(|\bneedle\s*\("),
         "taint", "high"),
    Rule("PG-JS-REDIRECT", JS, "redirect", "CWE-601", "Open redirect",
         _r(r"\b(?:res|reply|ctx|Response|NextResponse)\.redirect\s*\(|\b(?:window\.)?location(?:\.href)?\s*=(?!=)|\blocation\.(?:assign|replace)\s*\("),
         "taint", "medium", sanitizer=REDIRECT_SANITIZER),
    Rule("PG-JS-PROTO", JS, "prototype-pollution", "CWE-1321", "Prototype pollution",
         _r(r"\b(?:_|lodash)\.(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\s*\(|"
            r"\$\.extend\s*\(\s*true\s*,|\bjQuery\.extend\s*\(\s*true\s*,|\b(?:deepmerge|mergeDeep|deepMerge)\s*\("),
         "taint", "high", skip_first_arg=True),
    Rule("PG-JS-DESER", JS, "deserialization", "CWE-502", "Unsafe deserialization",
         _r(r"\b(?:serialize\.)?unserialize\s*\("), "always", "high", requires=_r(r"node-serialize|serialize-javascript")),
    Rule("PG-JS-TLS", JS, "tls", "CWE-295", "TLS certificate validation disabled",
         _r(r"\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*\]?\s*=\s*['\"]?0|\bstrictSSL\s*:\s*false\b"),
         "always", "high"),
    Rule("PG-JS-CRYPTO", JS, "crypto", "CWE-327", "Weak cryptographic algorithm",
         _r(r"\bcreateHash\s*\(\s*['\"](?:md5|sha1|md4)['\"]|\bcreateCipher(?:iv)?\s*\(\s*['\"](?:des|des-ede3?|rc4|bf|"
            r"aes-\d+-ecb)[\w-]*['\"]"),
         "always", "medium"),
    # ----------------------------------------------------------------- PHP
    Rule("PG-PHP-SQL", PHP, "sql", "CWE-89", "SQL injection",
         _r(r"\b(?:mysqli_query|mysql_query|mysqli_multi_query|pg_query|sqlsrv_query|sqlite_query)\s*\(|"
            r"->\s*(?:query|exec|prepare|multi_query|whereRaw|selectRaw|orderByRaw|havingRaw|statement|unprepared)\s*\(|"
            r"\bDB::(?:select|statement|unprepared|raw|insert|update|delete)\s*\("),
         "dynamic", "critical", "medium"),
    Rule("PG-PHP-CMD", PHP, "command", "CWE-78", "Command injection",
         _r(r"(?<![\w>:$])(?:exec|system|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|`[^`]*\$"),
         "dynamic", "critical", "medium", sanitizer=COMMAND_SANITIZER),
    Rule("PG-PHP-CODE", PHP, "code", "CWE-95", "Dynamic code evaluation",
         _r(r"(?<![\w>:$])(?:eval|assert|create_function)\s*\(|\bpreg_replace\s*\(\s*['\"][^'\"]*/[a-zA-Z]*e[a-zA-Z]*['\"]"),
         "dynamic", "critical", "high"),
    Rule("PG-PHP-INCLUDE", PHP, "file-inclusion", "CWE-98", "File inclusion",
         _r(r"\b(?:include|include_once|require|require_once)\b\s*\(?\s*(?=[^'\";\s])"), "taint", "critical"),
    Rule("PG-PHP-DESER", PHP, "deserialization", "CWE-502", "Unsafe deserialization",
         _r(r"(?<![\w>:$])unserialize\s*\("), "dynamic", "high", "medium"),
    Rule("PG-PHP-XSS", PHP, "xss", "CWE-79", "Cross-site scripting",
         _r(r"<\?=|(?<![\w>$])(?:echo|print)\b|(?<![\w>$])printf\s*\("), "taint", "high", sanitizer=XSS_SANITIZER),
    Rule("PG-PHP-PATH", PHP, "path", "CWE-22", "Path traversal",
         _r(r"(?<![\w>:$])(?:file_get_contents|fopen|readfile|file|unlink|file_put_contents|copy|rename|opendir|scandir|"
            r"move_uploaded_file)\s*\("),
         "taint", "high", sanitizer=PATH_SANITIZER),
    Rule("PG-PHP-SSRF", PHP, "ssrf", "CWE-918", "Server-side request forgery",
         _r(r"\bcurl_init\s*\(|CURLOPT_URL|\bHttp::(?:get|post|put|delete)\s*\(|->\s*request\s*\(\s*['\"]\w+['\"]\s*,"),
         "taint", "high"),
    Rule("PG-PHP-REDIRECT", PHP, "redirect", "CWE-601", "Open redirect",
         _r(r"\bheader\s*\(\s*['\"]Location:|\bredirect\s*\(|->\s*away\s*\("), "taint", "medium", sanitizer=REDIRECT_SANITIZER),
    Rule("PG-PHP-TLS", PHP, "tls", "CWE-295", "TLS certificate validation disabled",
         _r(r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b|CURLOPT_SSL_VERIFYHOST\s*,\s*(?:false|0)\b|['\"]verify['\"]\s*=>\s*false\b|"
            r"['\"]verify_peer['\"]\s*=>\s*false\b"),
         "always", "high"),
    Rule("PG-PHP-CRYPTO", PHP, "crypto", "CWE-328", "Weak password hashing",
         _r(r"\b(?:md5|sha1)\s*\(\s*\$\w*(?:pass|pwd|secret)\w*"), "always", "medium"),
    # ------------------------------------------------------------------ Go
    Rule("PG-GO-SQL", GO, "sql", "CWE-89", "SQL injection",
         _r(r"\.\s*(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Raw|Prepare|PrepareContext)\s*\("),
         "dynamic", "critical", "medium"),
    Rule("PG-GO-CMD", GO, "command", "CWE-78", "Command injection",
         _r(r"\bexec\.Command(?:Context)?\s*\("), "taint", "critical", sanitizer=COMMAND_SANITIZER),
    Rule("PG-GO-PATH", GO, "path", "CWE-22", "Path traversal",
         _r(r"\b(?:os\.(?:Open|OpenFile|ReadFile|Create|Remove|RemoveAll|WriteFile|ReadDir)|ioutil\.(?:ReadFile|WriteFile|"
            r"ReadDir)|http\.ServeFile|c\.(?:File|FileAttachment))\s*\("),
         "taint", "high", sanitizer=PATH_SANITIZER),
    Rule("PG-GO-SSRF", GO, "ssrf", "CWE-918", "Server-side request forgery",
         _r(r"\bhttp\.(?:Get|Post|Head|PostForm|NewRequest(?:WithContext)?)\s*\(|\bclient\.(?:Get|Post|Head)\s*\("),
         "taint", "high"),
    Rule("PG-GO-XSS", GO, "xss", "CWE-79", "Cross-site scripting",
         _r(r"\btemplate\.HTML\s*\(|\bfmt\.Fprint(?:f|ln)?\s*\(\s*w\s*,|\bw\.Write\s*\(|\bio\.WriteString\s*\(\s*w\s*,"),
         "taint", "high", sanitizer=XSS_SANITIZER),
    Rule("PG-GO-REDIRECT", GO, "redirect", "CWE-601", "Open redirect",
         _r(r"\bhttp\.Redirect\s*\(|\bc\.Redirect\s*\("), "taint", "medium", sanitizer=REDIRECT_SANITIZER),
    Rule("PG-GO-TLS", GO, "tls", "CWE-295", "TLS certificate validation disabled",
         _r(r"\bInsecureSkipVerify\s*:\s*true\b"), "always", "high"),
    Rule("PG-GO-CRYPTO", GO, "crypto", "CWE-327", "Weak cryptographic algorithm",
         _r(r"\b(?:md5|sha1)\.(?:New|Sum)\b|\b(?:des\.NewCipher|des\.NewTripleDESCipher|rc4\.NewCipher)\b"),
         "always", "medium"),
    # ------------------------------------------------------------------ Rust
    Rule("PG-RS-SQL", RS, "sql", "CWE-89", "SQL injection",
         _r(r"\b(?:sqlx::query(?:_as)?)\s*\("),
         "dynamic", "critical", "medium"),
    Rule("PG-RS-CMD", RS, "command", "CWE-78", "Command injection",
         _r(r"\bCommand::new\s*\(|\.(?:arg|args)\s*\("), "taint", "critical",
         requires=_r(r"\bCommand\b"), sanitizer=COMMAND_SANITIZER),
    Rule("PG-RS-PATH", RS, "path", "CWE-22", "Path traversal",
         _r(r"\b(?:fs::(?:read|read_to_string|write|remove_file|remove_dir|remove_dir_all)|File::(?:open|create))\s*\("),
         "taint", "high", sanitizer=PATH_SANITIZER),
    Rule("PG-RS-SSRF", RS, "ssrf", "CWE-918", "Server-side request forgery",
         _r(r"\b(?:reqwest::(?:get|Client::new|blocking::get)|client\.(?:get|post|put|delete))\s*\("),
         "taint", "high"),
    Rule("PG-RS-TLS", RS, "tls", "CWE-295", "TLS certificate validation disabled",
         _r(r"\bdanger_accept_invalid_certs\s*\(\s*true\s*\)|\bdanger_accept_invalid_hostnames\s*\(\s*true\s*\)"),
         "always", "high"),
    # ----------------------------------------------------------------- Dart / Flutter
    Rule("PG-DART-SQL", DART, "sql", "CWE-89", "SQLite injection (sqflite/drift)",
         _r(r"\.\s*(?:rawQuery|rawInsert|rawUpdate|rawDelete|execute|customSelect|customStatement)\s*\("),
         "dynamic", "critical", "medium"),
    Rule("PG-DART-CMD", DART, "command", "CWE-78", "Command injection",
         _r(r"\bProcess\.(?:run|runSync|start)\s*\("),
         "taint", "critical", sanitizer=COMMAND_SANITIZER),
    Rule("PG-DART-WEBVIEW-JS", DART, "code", "CWE-95", "WebView JavaScript injection",
         _r(r"\.\s*(?:runJavaScript|runJavaScriptReturningResult|evaluateJavascript)\s*\("),
         "dynamic", "critical", "high"),
    Rule("PG-DART-XSS", DART, "xss", "CWE-79", "Untrusted HTML loaded into WebView",
         _r(r"\.\s*loadHtmlString\s*\("),
         "taint", "high", sanitizer=XSS_SANITIZER),
    Rule("PG-DART-PATH", DART, "path", "CWE-22", "Path traversal",
         _r(r"\b(?:File|Directory|File\.fromUri)\s*\(|\.\s*extractFileToDisk\s*\("),
         "taint", "high", sanitizer=PATH_SANITIZER),
    Rule("PG-DART-SSRF", DART, "ssrf", "CWE-918", "Server-side / outbound request or URL launch with untrusted target",
         _r(r"\b(?:http\.(?:get|post|put|delete|patch|read)|dio\.(?:get|post|put|delete|download)|launchUrl)\s*\(|"
            r"\.\s*(?:getUrl|openUrl)\s*\("),
         "taint", "high"),
    Rule("PG-DART-TLS", DART, "tls", "CWE-295", "TLS certificate validation disabled (badCertificateCallback)",
         _r(r"\bbadCertificateCallback\s*=\s*\([^)]*\)\s*(?:=>\s*true|\{\s*return\s+true\s*;?\s*\})"),
         "always", "high"),
    Rule("PG-DART-CRYPTO", DART, "crypto", "CWE-327", "Weak cryptographic primitive",
         _r(r"\b(?:md5|sha1)\.convert\s*\(|\bAESMode\.ecb\b"),
         "always", "medium"),
    Rule("PG-DART-CODE", DART, "code", "CWE-95", "Dynamic isolate code loading from untrusted URI",
         _r(r"\bIsolate\.spawnUri\s*\("),
         "taint", "critical"),
)

SOURCES: dict[str, re.Pattern[str]] = {
    "csharp": _r(
        r"\b(?:Request|HttpContext\.Request|context\.Request|ctx\.Request)\.(?:Query|Form|Headers|Cookies|Body|"
        r"RouteValues|Path|QueryString)\b|\bConsole\.ReadLine\s*\(|\bEnvironment\.GetCommandLineArgs\b"
    ),
    "js": _r(
        r"\b(?:req|request|ctx\.request)\.(?:query|params|body|headers|cookies|url|originalUrl|path|files?|hostname)\b|"
        r"\bctx\.(?:query|params|querystring)\b|\bevent\.(?:body|queryStringParameters|pathParameters|headers)\b|"
        r"\bsearchParams\.get\s*\(|\b(?:request|req)\.(?:json|text|formData)\s*\(|\bprocess\.argv\b|"
        r"\b(?:window\.)?location\.(?:search|hash|href)\b|\bdocument\.(?:URL|referrer|cookie)\b|"
        r"\bc\.req\.(?:query|param|json|header|parseBody)\s*\("
    ),
    "php": _r(
        r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|\$request\s*->\s*(?:input|get|query|post|all|route|header|"
        r"cookie|file|json)\s*\(|\$request\s*->\s*(?:query|request|attributes|cookies|headers|files)\s*->\s*get\s*\(|"
        r"\bRequest::(?:input|get|query|all)\s*\(|\brequest\s*\(\s*(?:\)|['\"])|php://input"
    ),
    "go": _r(
        r"\.URL\.Query\s*\(\s*\)|\.URL\.(?:Path|RawQuery)\b|\.(?:FormValue|PostFormValue|FormFile)\s*\(|\bmux\.Vars\s*\(|"
        r"\bchi\.URLParam\s*\(|\bc\.(?:Query|DefaultQuery|Param|PostForm|DefaultPostForm|GetHeader|QueryParam|"
        r"FormValue|Cookie|QueryArray|GetQuery|Params\.ByName)\s*\(|\br\.(?:Body|Header)\b|\bos\.Args\b"
    ),
    "rust": _r(
        r"\bstd::env::args\s*\(|\bstd::io::stdin\s*\("
    ),
    "dart": _r(
        r"\bUri\.base\b|\bstate\.(?:uri|pathParameters|queryParameters)\b|\bsettings\.arguments\b|"
        r"\bcall\.arguments\b|\bmessage\.message\b|\b(?:request|req)\.(?:url|headers|requestedUri)\b|"
        r"\bcontext\.request\b|\bstdin\.readLineSync\s*\("
    ),
}
NUMERIC_CAST_RE = _r(
    r"^\s*(?:\(\s*int\s*\)|parseInt\s*\(|parseFloat\s*\(|Number\s*\(|Math\.\w+\s*\(|int\.Parse\s*\(|int\.TryParse|"
    r"long\.Parse\s*\(|Guid\.Parse\s*\(|Convert\.ToInt\d*\s*\(|intval\s*\(|floatval\s*\(|(?:\(int\)|\(float\))|"
    r"strconv\.(?:Atoi|ParseInt|ParseFloat|ParseBool)\s*\(|uuid\.Parse\s*\(|filter_var\s*\([^,]+,\s*FILTER_VALIDATE_INT|"
    r"(?:int|double|num)\.(?:parse|tryParse)\s*\()"
)
ASSIGN_RES: dict[str, re.Pattern[str]] = {
    "csharp": _r(r"(?:\b(?:var|[\w<>\[\],.?]+)\s+)?\b([A-Za-z_]\w*)\s*(?:\+=|=)(?![=>])\s*(.+)"),
    "dart": _r(r"(?:\b(?:var|final|const|late|[\w<>?]+)\s+)?\b([A-Za-z_]\w*)\s*(?:\+=|\?\?=|=)(?![=>])\s*(.+)"),
    "js": _r(r"(?:\b(?:const|let|var)\s+)?(\{[^}]*\}|\[[^\]]*\]|[A-Za-z_$][\w$]*)\s*(?::\s*[\w<>\[\]|. ]+)?\s*(?:\+=|=)(?![=>])\s*(.+)"),
    "php": _r(r"(\$\w+)\s*(?:\.=|=)(?![=>])\s*(.+)"),
    "go": _r(r"^\s*(?:var\s+)?([\w\s,]+?)\s*(?::=|=)(?!=)\s*(.+)"),
    "rust": _r(r"^\s*(?:let\s+(?:mut\s+)?)?([A-Za-z_]\w*)\s*(?::\s*[^=]+)?\s*=\s*(.+)"),
}
GO_BIND_RE = _r(r"\.(?:ShouldBind\w*|Bind\w*|Decode|Unmarshal)\s*\((?:[^,()]*,\s*)?&(\w+)")
DYNAMIC_RES: dict[str, re.Pattern[str]] = {
    "csharp": _r(r"\$@?\"[^\"]*\{|@\$\"[^\"]*\{|\"\s*\+|\+\s*\"|\b(?:string|String)\.(?:Format|Concat)\s*\("),
    "dart": _r(r"['\"][^'\"]*\$(?:[A-Za-z_]\w*|\{[^}]+\})|['\"]\s*\+|\+\s*['\"]"),
    "js": _r(r"`[^`]*\$\{|['\"`]\s*\+|\+\s*['\"`]|\.concat\s*\(|\butil\.format\s*\("),
    "php": _r(r"\"[^\"]*\$\w|\"[^\"]*\{\$|['\"]\s*\.\s*\$|\$\w+(?:\[[^\]]*\])?\s*\.\s*['\"]|\bsprintf\s*\(|\bimplode\s*\("),
    "go": _r(r"\bfmt\.Sprintf\s*\(|\"\s*\+|\+\s*\"|\bstrings\.Join\s*\("),
    "rust": _r(r"\bformat!\s*\(|\"\s*\+|\+\s*\""),
}


def _family(language: str) -> str:
    return "js" if language in JS_LANGS else language


