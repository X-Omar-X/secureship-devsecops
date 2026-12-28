"""Best-effort removal of secret values from any text SecureShip keeps.

This is a second line of defence. Adapters never copy raw secret fields; this
catches secrets quoted inside messages, descriptions and error output.
"""

from __future__ import annotations

import re
from typing import Optional

MASK = "[REDACTED]"

_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
]
# user:password@host inside URLs
_URL_CREDENTIALS = re.compile(r"(\b[a-z][a-z0-9+.\-]*://[^/\s:@]*:)[^/\s@]+(@)", re.I)
# password=..., api_key: "...", Authorization: Bearer ...
_ASSIGNMENT = re.compile(
    r"""(?ix)
    \b([\w\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key)[\w\-]*
       \s*[=:]\s*)
    (["']?)([^\s"',;]{4,})\2
    """
)
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9+/_\-.=]{8,}")


def redact(text: Optional[str]) -> Optional[str]:
    if not text:
        return text
    for pattern in _PATTERNS:
        text = pattern.sub(MASK, text)
    text = _URL_CREDENTIALS.sub(r"\1" + MASK + r"\2", text)
    text = _BEARER.sub(r"\1 " + MASK, text)
    return _ASSIGNMENT.sub(r"\1\2" + MASK + r"\2", text)
