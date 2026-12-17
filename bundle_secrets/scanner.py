"""Core scanner: fetch a page, discover JS bundles, extract secrets,
and verify which ones the app's own code actually uses.

Only unauthenticated public content is fetched. A found secret is
never used to make an authenticated call — verification is purely
static analysis of the same bundle (is the value passed to an SDK
call, a signing function, or an Authorization-header construction?).
"""

from __future__ import annotations

import base64
import html.parser
import json
import math
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field

from .patterns import KNOWN_FORMAT_TYPES, PATTERNS, SECRET_NAME_RE, SINK_RE

USER_AGENT = "bundle-secrets/0.1.0 (+https://github.com/MrVempiree/bundle-secrets)"

# Assignment shapes: const NAME = "value" / NAME: "value" / NAME = 'value'
ASSIGNMENT_RE = re.compile(
    r"""(?i)(?:const|let|var)?\s*['"]?([A-Za-z_$][A-Za-z0-9_$]*)['"]?\s*[:=]\s*['"]([^'"]{8,})['"]"""
)


class ScanError(Exception):
    """Raised when the target cannot be fetched or scanned (exit code 2)."""


@dataclass
class Finding:
    type: str
    severity: str
    bundle: str
    confidence: str  # "CONFIRMED-IN-USE" or "CANDIDATE"
    evidence: str
    redacted: str
    line: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    bundles: list = field(default_factory=list)
    findings: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "bundles": self.bundles,
            "findings": [f.to_dict() for f in self.findings],
        }


def redact(value: str) -> str:
    """Show a prefix only; mask the rest. Never print a full secret."""
    if len(value) <= 4:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 4)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / len(value)) * math.log2(c / len(value)) for c in counts.values())


def fetch_text(url: str, timeout: float) -> str:
    """Fetch a URL as text. Raises ScanError on any failure."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            charset = resp.headers.get_content_charset() or "utf-8"
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        raise ScanError(f"HTTP {exc.code} fetching {url}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ScanError(f"could not fetch {url}: {exc}") from exc
    try:
        return raw.decode(charset, errors="replace")
    except (LookupError, UnicodeDecodeError):
        return raw.decode("utf-8", errors="replace")


_INLINE_SCRIPT_TYPES = {"", "text/javascript", "application/javascript", "module"}


class _ScriptSrcParser(html.parser.HTMLParser):
    """Collect external bundle URLs and inline script bodies from a page.

    External bundles come from ``<script src>`` plus the two preload
    shapes modern bundlers emit: ``<link rel="modulepreload">`` and
    ``<link rel="preload" as="script">``. Inline ``<script>`` bodies
    (no ``src``) are kept separately; non-JavaScript blocks such as
    ``application/json`` / ``application/ld+json`` are ignored.
    """

    def __init__(self) -> None:
        super().__init__()
        self.srcs: list = []
        self.inline_scripts: list = []
        self._inline_type = None
        self._inline_buf = None

    def handle_starttag(self, tag, attrs):
        attr = {name: (value or "") for name, value in attrs}
        if tag == "script":
            if attr.get("src"):
                self.srcs.append(attr["src"])
            else:
                self._inline_type = attr.get("type", "").strip().lower()
                self._inline_buf = []
        elif tag == "link" and attr.get("href"):
            rel = attr.get("rel", "").lower().split()
            if "modulepreload" in rel or ("preload" in rel and attr.get("as", "").lower() == "script"):
                self.srcs.append(attr["href"])

    def handle_data(self, data):
        if self._inline_buf is not None:
            self._inline_buf.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._inline_buf is not None:
            body = "".join(self._inline_buf)
            if self._inline_type in _INLINE_SCRIPT_TYPES and body.strip():
                self.inline_scripts.append(body)
            self._inline_type = None
            self._inline_buf = None


_BUNDLE_EXTENSIONS = (".js", ".mjs", ".cjs")


def _is_bundle_url(url: str) -> bool:
    return urllib.parse.urlparse(url).path.lower().endswith(_BUNDLE_EXTENSIONS)


def discover_scripts(html_text: str, base_url: str) -> list:
    """Return deduplicated absolute URLs of linked JS bundles.

    Covers ``<script src>``, ``modulepreload`` / ``preload as=script``
    links, and ``.js`` / ``.mjs`` / ``.cjs`` bundles (query strings such
    as ``app.js?v=3`` included).
    """
    parser = _ScriptSrcParser()
    parser.feed(html_text)
    seen, out = set(), []
    for src in parser.srcs:
        if src.startswith(("data:", "blob:")):
            continue
        absolute = urllib.parse.urljoin(base_url, src)
        if not _is_bundle_url(absolute):
            continue
        if absolute not in seen:
            seen.add(absolute)
            out.append(absolute)
    return out


def extract_inline_scripts(html_text: str) -> list:
    """Return inline JavaScript bodies from a page, in document order.

    Secrets are frequently pasted straight into an inline config block
    (``window.__CONFIG__ = {...}``) rather than a bundle file, so these
    are scanned too. JSON / JSON-LD blocks are not JavaScript and are
    skipped.
    """
    parser = _ScriptSrcParser()
    parser.feed(html_text)
    return parser.inline_scripts


# Static imports, re-exports and dynamic import() of sibling chunks.
# Code-split apps reference most of their code this way; those chunks
# never appear as <script> tags in the HTML.
_IMPORT_RE = re.compile(
    r"""(?:\bimport\s*\(|\bimport\s+(?:[^'"]*?\sfrom\s+)?|\bexport\s+[^'"]*?\sfrom\s+)['"]([^'"]+)['"]"""
)


def discover_chunk_imports(bundle_text: str, bundle_url: str) -> list:
    """Return absolute URLs of JS chunks a bundle imports.

    Only relative (``./``, ``../``), root-relative (``/``) and absolute
    http(s) specifiers ending in a bundle extension count; bare package
    specifiers (``react``) and non-JS imports (``./styles.css``) are
    ignored.
    """
    seen, out = set(), []
    for spec in _IMPORT_RE.findall(bundle_text):
        if not spec.startswith(("./", "../", "/", "http://", "https://")):
            continue
        absolute = urllib.parse.urljoin(bundle_url, spec)
        if not _is_bundle_url(absolute) or absolute in seen:
            continue
        seen.add(absolute)
        out.append(absolute)
    return out


_SOURCE_MAP_RE = re.compile(r"[#@]\s*sourceMappingURL=([^\s*]+)")


def source_map_reference(bundle_text: str):
    """Return the raw ``sourceMappingURL`` a bundle declares, or None.

    The last declaration wins, matching browser behaviour. The value
    may be a relative/absolute URL or an inline ``data:`` URI.
    """
    refs = _SOURCE_MAP_RE.findall(bundle_text)
    return refs[-1] if refs else None


def discover_source_map_url(bundle_text: str, bundle_url: str):
    """Resolve a bundle's source map to an absolute URL (or data URI)."""
    ref = source_map_reference(bundle_text)
    if not ref:
        return None
    if ref.startswith("data:"):
        return ref
    return urllib.parse.urljoin(bundle_url, ref)


def decode_inline_source_map(ref: str):
    """Decode a ``data:`` source map to its JSON text, or None."""
    if not ref.startswith("data:"):
        return None
    header, _, payload = ref.partition(",")
    if not payload:
        return None
    try:
        if header.endswith(";base64"):
            return base64.b64decode(payload, validate=False).decode("utf-8", errors="replace")
        return urllib.parse.unquote(payload)
    except (ValueError, UnicodeDecodeError):
        return None


def _source_map_texts_from_obj(obj) -> list:
    if not isinstance(obj, dict):
        return []
    out = []
    # Index maps nest per-section maps under "sections".
    for section in obj.get("sections") or []:
        if isinstance(section, dict):
            out.extend(_source_map_texts_from_obj(section.get("map")))
    sources = obj.get("sources") or []
    contents = obj.get("sourcesContent") or []
    for i, content in enumerate(contents):
        if not isinstance(content, str) or not content.strip():
            continue
        name = sources[i] if i < len(sources) and isinstance(sources[i], str) else f"source-{i}"
        out.append((name, content))
    return out


def extract_source_map_texts(map_text: str) -> list:
    """Return ``(source_name, original_source)`` pairs from a source map.

    A shipped ``.map`` file embeds the *pre-minification* source in
    ``sourcesContent`` — including secrets that were later removed from
    (or never reached) the minified bundle. Invalid JSON, maps without
    ``sourcesContent``, and empty entries yield no pairs.
    """
    try:
        obj = json.loads(map_text)
    except (ValueError, TypeError):
        return []
    return _source_map_texts_from_obj(obj)


def _line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _is_used(text: str, value: str, var_name: str | None) -> str:
    """Return evidence if the secret is used by the app's own code.

    A value counts as CONFIRMED-IN-USE when its variable name (or the
    literal value itself) appears on a line that contains a sink:
    an SDK call, a signing function, or an Authorization-header
    construction. Otherwise it is a CANDIDATE.
    """
    lines = text.splitlines()
    for line in lines:
        if not SINK_RE.search(line):
            continue
        # The definition line itself is not usage.
        if var_name and re.search(rf"\b{re.escape(var_name)}\b\s*[:=]", line):
            continue
        if var_name and re.search(rf"\b{re.escape(var_name)}\b", line):
            return line.strip()[:160]
        if value and value in line:
            return line.strip()[:160]
    # Fallback: variable referenced in any function-call argument.
    if var_name:
        for line in lines:
            if re.search(rf"\b{re.escape(var_name)}\b", line) and "(" in line:
                # Skip the definition line itself.
                if re.search(rf"\b{re.escape(var_name)}\b\s*[:=]", line):
                    continue
                return line.strip()[:160]
    return ""


def extract_findings(bundle_url: str, bundle_text: str) -> list:
    """Extract secret findings from one bundle's text."""
    findings: list = []
    seen: set = set()
    seen_values: set = set()

    # Map literal values back to the variable name that holds them, so
    # usage verification can follow the variable into sink calls.
    value_to_name: dict = {}
    for match in ASSIGNMENT_RE.finditer(bundle_text):
        name, value = match.group(1), match.group(2)
        value_to_name.setdefault(value, name)

    for secret_type, pattern, severity, _desc in PATTERNS:
        for match in pattern.finditer(bundle_text):
            # Group 1 is the secret when the pattern captures it,
            # otherwise the whole match. The generic-assignment pattern
            # captures (name, value), so its secret is group 2.
            if secret_type == "generic-secret-assignment":
                value = match.group(2)
            elif match.lastindex:
                value = match.group(1)
            else:
                value = match.group(0)
            if secret_type == "private-key":
                value = match.group(0)
            # A specific pattern already claimed this value; the generic
            # assignment must not report the same secret a second time.
            if secret_type == "generic-secret-assignment" and value in seen_values:
                continue
            if not value or len(value) < 8:
                continue
            # Generic assignments need real entropy, otherwise a
            # placeholder like "your-secret-here" would be flagged.
            if secret_type == "generic-secret-assignment":
                if shannon_entropy(value) < 3.5:
                    continue
                if value.lower() in {
                    "your-secret-here",
                    "your-api-key-here",
                    "change-me",
                    "placeholder",
                }:
                    continue
            key = (secret_type, value)
            if key in seen:
                continue
            seen.add(key)
            seen_values.add(value)

            var_name = value_to_name.get(value)
            if secret_type == "generic-secret-assignment":
                var_name = match.group(1)
            evidence = _is_used(bundle_text, value, var_name)
            confidence = "CONFIRMED-IN-USE" if evidence else "CANDIDATE"
            # A known-format secret sitting in a sink line is confirmed
            # even if it has no variable name (e.g. a literal Bearer token).
            if not evidence and secret_type in KNOWN_FORMAT_TYPES:
                # Re-check: literal inside any sink line.
                for line in bundle_text.splitlines():
                    if value in line and SINK_RE.search(line):
                        evidence = line.strip()[:160]
                        confidence = "CONFIRMED-IN-USE"
                        break
            # Evidence must never carry the secret itself (e.g. a literal
            # in a sink line). Redact it before storing.
            if evidence and value in evidence:
                evidence = evidence.replace(value, redact(value))
            findings.append(
                Finding(
                    type=secret_type,
                    severity=severity,
                    bundle=bundle_url,
                    confidence=confidence,
                    evidence=evidence or "present in bundle, no in-code usage seen",
                    redacted=redact(value),
                    line=_line_number(bundle_text, match.start()),
                )
            )
    findings.sort(key=lambda f: (f.line, f.type))
    return findings


def scan_url(url: str, timeout: float = 10.0, max_bundles: int = 10) -> ScanResult:
    """Scan a target URL. Raises ScanError on fetch failure.

    Coverage, in scan order: external bundles linked from the page
    (script tags and preloads), JS chunks those bundles import
    (breadth-first, so code-split chunks are reached), each bundle's
    source map (external ``.map`` or inline ``data:`` URI, scanning the
    embedded original sources), and inline ``<script>`` blocks.
    ``max_bundles`` caps external JS files fetched; source maps and
    inline blocks do not count against it. A secret already reported
    from a bundle is not re-reported from its source map or an inline
    block (same type + redacted value), so the bundle location — with
    its usage evidence — is the one kept.
    """
    page = fetch_text(url, timeout)
    result = ScanResult(target=url, bundles=[])
    queue = discover_scripts(page, url)
    seen_urls = set(queue)
    reported = set()  # (type, redacted) already in result.findings

    def add_findings(findings, dedupe=False):
        for finding in findings:
            key = (finding.type, finding.redacted)
            if dedupe and key in reported:
                continue
            reported.add(key)
            result.findings.append(finding)

    index = 0
    scanned = 0
    while index < len(queue) and scanned < max_bundles:
        bundle_url = queue[index]
        index += 1
        try:
            bundle_text = fetch_text(bundle_url, timeout)
        except ScanError:
            continue  # one dead bundle must not kill the whole scan
        scanned += 1
        result.bundles.append(bundle_url)
        add_findings(extract_findings(bundle_url, bundle_text))
        for chunk_url in discover_chunk_imports(bundle_text, bundle_url):
            if chunk_url not in seen_urls:
                seen_urls.add(chunk_url)
                queue.append(chunk_url)
        map_ref = discover_source_map_url(bundle_text, bundle_url)
        if map_ref:
            if map_ref.startswith("data:"):
                map_text = decode_inline_source_map(map_ref)
                map_label = f"{bundle_url} (inline source map)"
            else:
                map_label = map_ref
                try:
                    map_text = fetch_text(map_ref, timeout)
                except ScanError:
                    map_text = None  # a missing map must not kill the scan
            if map_text:
                pairs = extract_source_map_texts(map_text)
                if pairs:
                    result.bundles.append(map_label)
                    for source_name, source_text in pairs:
                        add_findings(
                            extract_findings(f"{map_label}#{source_name}", source_text),
                            dedupe=True,
                        )
    for i, inline in enumerate(extract_inline_scripts(page), start=1):
        label = f"{url}#inline-script-{i}"
        result.bundles.append(label)
        add_findings(extract_findings(label, inline), dedupe=True)
    return result
