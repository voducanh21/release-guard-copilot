"""Read-only HTTP probe helper producing deterministic TelemetrySnapshot records."""

from __future__ import annotations

import http.client
import math
import time
import urllib.parse
from collections.abc import Callable
from datetime import UTC, datetime

from release_guard_copilot.incident.models import TelemetrySnapshot

ProbeFetcher = Callable[[str, float], tuple[int, float]]


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _default_probe_fetcher(url: str, timeout_seconds: float) -> tuple[int, float]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Unsupported probe URL scheme or host: {url!r}")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    conn_cls = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    start = time.perf_counter()
    conn = conn_cls(parsed.hostname, parsed.port, timeout=timeout_seconds)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        response.read()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return response.status, elapsed_ms
    finally:
        conn.close()


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    index = max(0, min(len(sorted_values) - 1, math.ceil(pct * len(sorted_values)) - 1))
    return round(sorted_values[index], 2)


def probe_service(
    base_url: str,
    *,
    service: str,
    repository: str,
    samples: int = 5,
    work_path: str = "/work",
    timeout_seconds: float = 5.0,
    fetcher: ProbeFetcher = _default_probe_fetcher,
    clock: Callable[[], datetime] = _utc_now,
) -> TelemetrySnapshot:
    """Collect a read-only TelemetrySnapshot by probing /healthz and work_path."""
    if not 1 <= samples <= 100:
        raise ValueError("samples must be between 1 and 100")

    base = base_url.rstrip("/")
    normalized_work_path = work_path if work_path.startswith("/") else f"/{work_path}"
    window_start = clock().astimezone(UTC)

    healthz_status, _ = fetcher(f"{base}/healthz", timeout_seconds)
    healthz_ok = healthz_status == 200

    latencies: list[float] = []
    error_5xx_count = 0
    logs: list[str] = []

    if not healthz_ok:
        logs.append(f"Health probe GET /healthz returned HTTP {healthz_status}")

    for idx in range(1, samples + 1):
        status_code, latency_ms = fetcher(f"{base}{normalized_work_path}", timeout_seconds)
        latencies.append(latency_ms)
        if status_code >= 500:
            error_5xx_count += 1
            logs.append(
                f"Sample {idx}: GET {normalized_work_path} returned HTTP {status_code} "
                f"({latency_ms:.1f}ms)"
            )
        elif status_code >= 400:
            logs.append(
                f"Sample {idx}: GET {normalized_work_path} returned HTTP {status_code} "
                f"({latency_ms:.1f}ms)"
            )

    window_end = clock().astimezone(UTC)
    if window_end <= window_start:
        window_end = datetime.fromtimestamp(window_start.timestamp() + 0.001, tz=UTC)

    sorted_latencies = sorted(latencies)
    return TelemetrySnapshot(
        service=service,
        repository=repository,
        window_start=window_start,
        window_end=window_end,
        total_requests=samples,
        error_5xx_count=error_5xx_count,
        p50_ms=_percentile(sorted_latencies, 0.50),
        p95_ms=_percentile(sorted_latencies, 0.95),
        p99_ms=_percentile(sorted_latencies, 0.99),
        healthz_ok=healthz_ok,
        log_excerpts=tuple(logs),
    )
