"""Secret redaction and untrusted telemetry/log sanitization utilities."""

from __future__ import annotations

import re
from collections.abc import Sequence

REDACTED_MARKER = "[REDACTED]"

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s\"']+"),
    re.compile(r"(?i)(x-chaos-token\s*:\s*)[^\s\"']+"),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|password)\s*[=:]\s*)[^\s\"',;]+"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def _redact_match(match: re.Match[str]) -> str:
    if match.lastindex:
        return f"{match.group(1)}{REDACTED_MARKER}"
    return REDACTED_MARKER


def contains_potential_secret(text: str) -> bool:
    """Return True if text matches any known credential or secret pattern."""
    for pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            matched_value = match.group(0)
            if REDACTED_MARKER not in matched_value:
                return True
    return False


def sanitize_log_excerpt(raw: str, *, max_length: int = 300) -> str:
    """Redact credentials, strip control characters, and bound log line length."""
    cleaned = raw.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned)
    for pattern in _SECRET_PATTERNS:
        cleaned = pattern.sub(_redact_match, cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_length:
        return cleaned[: max(0, max_length - 3)] + "..."
    return cleaned


def sanitize_log_excerpts(
    excerpts: Sequence[str],
    *,
    max_entries: int = 20,
    max_length: int = 300,
) -> tuple[str, ...]:
    """Sanitize and bound a sequence of untrusted log lines."""
    result: list[str] = []
    for entry in excerpts[:max_entries]:
        cleaned = sanitize_log_excerpt(entry, max_length=max_length)
        if cleaned:
            result.append(cleaned)
    return tuple(result)
