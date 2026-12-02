"""Secret pattern library.

Each pattern is a (type, regex, severity) tuple. Patterns are matched
against bundle text. Known-format patterns fire on the value alone;
generic high-entropy assignments only fire when the variable/property
name itself looks secret-like, so ordinary random strings are ignored.
"""

import re

# Variable/property names that suggest a secret. A high-entropy string
# assigned to one of these is a candidate even without a known format.
SECRET_NAME_RE = re.compile(
    r"(secret|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|"
    r"access[_-]?token|private[_-]?key|passwd|password|bearer|"
    r"client[_-]?secret|signing[_-]?key|encryption[_-]?key)",
    re.IGNORECASE,
)

# Lines that show a value being *used*: SDK init, signing, auth headers,
# fetch/axios calls, crypto. A secret whose variable (or literal) appears
# in one of these contexts is CONFIRMED-IN-USE, not just present.
# NOTE: bare vendor names (cloudinary, stripe, ...) are deliberately NOT
# sinks — a variable named CLOUDINARY_API_SECRET contains the vendor
# name, so its own definition line would falsely count as "usage"
# (and would leak the secret into the evidence line).
SINK_RE = re.compile(
    r"(initializeApp|api_sign_request|"
    r"createHmac|createSign|sign\(|Authorization|Bearer|"
    r"headers\s*[:={]|fetch\s*\(|axios|XMLHttpRequest|"
    r"\.config\s*\(|new\s+Stripe|AWS\.|btoa\s*\(|"
    r"crypto\.|hmac|signature)",
    re.IGNORECASE,
)

# (type, compiled regex, severity, description)
PATTERNS = [
    (
        "aws-access-key-id",
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        "High",
        "AWS access key ID",
    ),
    (
        "aws-secret-access-key",
        re.compile(
            r"""(?i)(?:aws[_-]?secret[_-]?access[_-]?key|aws_secret)\s*[:=]\s*['"]([A-Za-z0-9/+=]{40})['"]"""
        ),
        "High",
        "AWS secret access key (40-char base64 assigned to an AWS secret name)",
    ),
    (
        "gcp-api-key",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        "High",
        "Google Cloud / Firebase API key",
    ),
    (
        "stripe-secret-key",
        re.compile(r"\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b"),
        "High",
        "Stripe secret / restricted key",
    ),
    (
        "github-token",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr|github_pat)_[0-9A-Za-z_]{20,})\b"),
        "High",
        "GitHub personal / OAuth / fine-grained token",
    ),
    (
        "slack-token",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        "High",
        "Slack token",
    ),
    (
        "jwt",
        re.compile(r"\b(eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]{10,})\b"),
        "Medium",
        "JSON Web Token",
    ),
    (
        "sendgrid-api-key",
        re.compile(r"\b(SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43})\b"),
        "High",
        "SendGrid API key",
    ),
    (
        "private-key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Critical",
        "PEM private key",
    ),
    (
        "cloudinary-api-secret",
        re.compile(
            r"""(?i)(?:cloudinary[^'"]{0,40}?api[_-]?secret|api[_-]?secret[^'"]{0,40}?cloudinary)\s*[:=]\s*['"]([A-Za-z0-9]{20,})['"]"""
        ),
        "High",
        "Cloudinary API secret",
    ),
    (
        "generic-secret-assignment",
        re.compile(
            r"""(?i)(?:const|let|var)?\s*['"]?([A-Za-z0-9_$]*?(?:secret|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|access[_-]?token|private[_-]?key|password|client[_-]?secret|signing[_-]?key))['"]?\s*[:=]\s*['"]([A-Za-z0-9/+=._\-]{20,})['"]"""
        ),
        "Medium",
        "High-entropy string assigned to a secret-like name",
    ),
    (
        "generic-bearer-token",
        re.compile(r"""(?i)Authorization['"]?\s*[:=]\s*['"]Bearer\s+([A-Za-z0-9\-._~+/=]{20,})['"]"""),
        "High",
        "Bearer token in an Authorization header construction",
    ),
]

# Types whose mere presence in a bundle is already strong evidence
# (known formats, not generic assignments).
KNOWN_FORMAT_TYPES = {
    "aws-access-key-id",
    "gcp-api-key",
    "stripe-secret-key",
    "github-token",
    "slack-token",
    "jwt",
    "sendgrid-api-key",
    "private-key",
    "generic-bearer-token",
}

__all__ = ["PATTERNS", "SECRET_NAME_RE", "SINK_RE", "KNOWN_FORMAT_TYPES"]
