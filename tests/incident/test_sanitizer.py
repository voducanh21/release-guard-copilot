"""Tests for secret redaction and untrusted log sanitization."""

from release_guard_copilot.incident.sanitizer import (
    contains_potential_secret,
    sanitize_log_excerpt,
    sanitize_log_excerpts,
)


def test_sanitize_log_excerpt_redacts_tokens_and_credentials() -> None:
    dummy_bearer = "bearer-placeholder-000"
    dummy_chaos = "chaos-placeholder-000"
    dummy_key = "example-key-0000"
    raw = (
        f"ERROR request failed Authorization: Bearer {dummy_bearer} "
        f"X-Chaos-Token: {dummy_chaos} api_key={dummy_key}"
    )

    cleaned = sanitize_log_excerpt(raw)

    assert dummy_bearer not in cleaned
    assert dummy_chaos not in cleaned
    assert dummy_key not in cleaned
    assert "[REDACTED]" in cleaned
    assert contains_potential_secret(cleaned) is False


def test_sanitize_log_excerpt_strips_control_chars_and_truncates() -> None:
    raw = "ERR\x00\x07 line1\nline2 " + ("x" * 400)

    cleaned = sanitize_log_excerpt(raw, max_length=120)

    assert "\x00" not in cleaned
    assert "\x07" not in cleaned
    assert "\n" not in cleaned
    assert len(cleaned) <= 120


def test_sanitize_log_excerpts_bounds_entry_count() -> None:
    entries = [f"log line {i}" for i in range(30)]

    cleaned = sanitize_log_excerpts(entries, max_entries=10)

    assert len(cleaned) == 10


def test_contains_potential_secret_detects_known_patterns() -> None:
    assert contains_potential_secret("Authorization: Bearer abcdef123456") is True
    assert contains_potential_secret("X-Chaos-Token: secret-token-value") is True
    assert contains_potential_secret("HTTP 500 on GET /work latency_ms=350") is False
