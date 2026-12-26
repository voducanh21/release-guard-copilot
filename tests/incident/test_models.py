"""Tests for Milestone 3 incident models and SLO policy validation."""

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from release_guard_copilot.incident.models import SloPolicy, TelemetrySnapshot

T0 = datetime(2026, 12, 26, 3, 0, tzinfo=UTC)


def test_telemetry_snapshot_computes_error_rate_and_validates_bounds() -> None:
    snap = TelemetrySnapshot(
        service="release-guard-copilot",
        repository="ghcr.io/voducanh21/release-guard-copilot",
        window_start=T0 - timedelta(minutes=5),
        window_end=T0,
        total_requests=100,
        error_5xx_count=12,
        p50_ms=15.0,
        p95_ms=420.0,
        p99_ms=600.0,
        healthz_ok=True,
    )

    assert snap.error_5xx_rate == pytest.approx(0.12)


def test_telemetry_snapshot_rejects_invalid_counts_or_window() -> None:
    with pytest.raises(ValidationError, match="error_5xx_count"):
        TelemetrySnapshot(
            service="svc",
            repository="ghcr.io/voducanh21/release-guard-copilot",
            window_start=T0 - timedelta(minutes=5),
            window_end=T0,
            total_requests=10,
            error_5xx_count=11,
            p50_ms=10.0,
            p95_ms=20.0,
            p99_ms=30.0,
            healthz_ok=True,
        )

    with pytest.raises(ValidationError, match="window_end"):
        TelemetrySnapshot(
            service="svc",
            repository="ghcr.io/voducanh21/release-guard-copilot",
            window_start=T0,
            window_end=T0,
            total_requests=10,
            error_5xx_count=0,
            p50_ms=10.0,
            p95_ms=20.0,
            p99_ms=30.0,
            healthz_ok=True,
        )

    with pytest.raises(ValidationError, match="timezone-aware"):
        TelemetrySnapshot(
            service="svc",
            repository="ghcr.io/voducanh21/release-guard-copilot",
            window_start=datetime(2026, 12, 26, 2, 55),
            window_end=datetime(2026, 12, 26, 3, 0),
            total_requests=10,
            error_5xx_count=0,
            p50_ms=10.0,
            p95_ms=20.0,
            p99_ms=30.0,
            healthz_ok=True,
        )


def test_slo_policy_defaults_are_sensible() -> None:
    policy = SloPolicy()

    assert policy.max_error_5xx_rate == pytest.approx(0.01)
    assert policy.max_p95_latency_ms == pytest.approx(200.0)
    assert policy.min_requests_for_triage == 5
