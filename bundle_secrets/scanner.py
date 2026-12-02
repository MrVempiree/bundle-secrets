"""Core scanner: fetch a page, discover JS bundles, extract secrets,
and verify which ones the app's own code actually uses.

Only unauthenticated public content is fetched. A found secret is
never used to make an authenticated call — verification is purely
static analysis of the same bundle (is the value passed to an SDK
call, a signing function, or an Authorization-header construction?).
"""

from __future__ import annotations

import html.parser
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


class _ScriptSrcParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.srcs: list = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            for name, value in attrs:
                if name == "src" and value:
                    self.srcs.append(value)


def discover_scripts(html_text: str, base_url: str) -> list:
    """Return deduplicated absolute URLs of linked .js bundles."""
    parser = _ScriptSrcParser()
    parser.feed(html_text)
    seen, out = set(), []
    for src in parser.srcs:
        absolute = urllib.parse.urljoin(base_url, src)
        path = urllib.parse.urlparse(absolute).path
        if not path.lower().endswith(".js"):
            continue
        if absolute not in seen:
            seen.add(absolute)
            out.append(absolute)
    return out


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
    """Scan a target URL. Raises ScanError on fetch failure."""
    page = fetch_text(url, timeout)
    bundle_urls = discover_scripts(page, url)[:max_bundles]
    result = ScanResult(target=url, bundles=bundle_urls)
    for bundle_url in bundle_urls:
        try:
            bundle_text = fetch_text(bundle_url, timeout)
        except ScanError:
            continue  # one dead bundle must not kill the whole scan
        result.findings.extend(extract_findings(bundle_url, bundle_text))
    return result
