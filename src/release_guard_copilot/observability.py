"""Passive observability: secret-safe structured JSON logging and Prometheus metrics."""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from collections import defaultdict
from datetime import UTC, datetime

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from release_guard_copilot.incident.sanitizer import sanitize_log_excerpt

HTTP_LOGGER_NAME = "release_guard_copilot.http"
PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

DEFAULT_LATENCY_BUCKETS: tuple[float, ...] = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
)

_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def resolve_request_id(raw_header: str | None) -> str:
    """Return a validated X-Request-ID or generate a fresh UUID4 hex identifier."""
    if raw_header is not None:
        cleaned = raw_header.strip()
        if _SAFE_REQUEST_ID_RE.fullmatch(cleaned):
            return cleaned
    return uuid.uuid4().hex


class MetricsCollector:
    """Thread-safe, per-app RED metrics collector rendering Prometheus 0.0.4 text format."""

    def __init__(self, buckets: tuple[float, ...] = DEFAULT_LATENCY_BUCKETS) -> None:
        self._buckets = tuple(sorted(buckets))
        self._lock = threading.Lock()
        self._in_flight = 0
        self._requests: dict[tuple[str, str, str], int] = defaultdict(int)
        self._errors: dict[tuple[str, str, str], int] = defaultdict(int)
        self._hist_counts: dict[tuple[str, str], list[int]] = {}
        self._hist_sums: dict[tuple[str, str], float] = defaultdict(float)
        self._hist_totals: dict[tuple[str, str], int] = defaultdict(int)

    def inc_in_flight(self) -> None:
        with self._lock:
            self._in_flight += 1

    def dec_in_flight(self) -> None:
        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)

    def observe(self, *, method: str, path: str, status_code: int, duration_seconds: float) -> None:
        status_str = str(status_code)
        duration = max(0.0, duration_seconds)
        req_key = (method, path, status_str)
        hist_key = (method, path)
        with self._lock:
            self._requests[req_key] += 1
            if status_code >= 500:
                self._errors[req_key] += 1

            bucket_counts = self._hist_counts.get(hist_key)
            if bucket_counts is None:
                bucket_counts = [0] * (len(self._buckets) + 1)
                self._hist_counts[hist_key] = bucket_counts

            for idx, bound in enumerate(self._buckets):
                if duration <= bound:
                    bucket_counts[idx] += 1
            bucket_counts[-1] += 1
            self._hist_sums[hist_key] += duration
            self._hist_totals[hist_key] += 1

    def render_prometheus(self) -> str:
        """Render all collected RED metrics in Prometheus text exposition format."""
        lines: list[str] = []
        with self._lock:
            lines.append("# HELP http_requests_total Total HTTP requests processed.")
            lines.append("# TYPE http_requests_total counter")
            for (method, path, status), count in sorted(self._requests.items()):
                lines.append(
                    f'http_requests_total{{method="{_escape_label(method)}",'
                    f'path="{_escape_label(path)}",status="{_escape_label(status)}"}} {count}'
                )

            lines.append("# HELP http_request_errors_total Total HTTP 5xx error responses.")
            lines.append("# TYPE http_request_errors_total counter")
            for (method, path, status), count in sorted(self._errors.items()):
                lines.append(
                    f'http_request_errors_total{{method="{_escape_label(method)}",'
                    f'path="{_escape_label(path)}",status="{_escape_label(status)}"}} {count}'
                )

            lines.append("# HELP http_requests_in_flight Currently active HTTP requests.")
            lines.append("# TYPE http_requests_in_flight gauge")
            lines.append(f"http_requests_in_flight {self._in_flight}")

            lines.append("# HELP http_request_duration_seconds HTTP request latency in seconds.")
            lines.append("# TYPE http_request_duration_seconds histogram")
            for (method, path), bucket_counts in sorted(self._hist_counts.items()):
                m_lbl = _escape_label(method)
                p_lbl = _escape_label(path)
                for idx, bound in enumerate(self._buckets):
                    lines.append(
                        f'http_request_duration_seconds_bucket{{method="{m_lbl}",'
                        f'path="{p_lbl}",le="{bound}"}} {bucket_counts[idx]}'
                    )
                lines.append(
                    f'http_request_duration_seconds_bucket{{method="{m_lbl}",'
                    f'path="{p_lbl}",le="+Inf"}} {bucket_counts[-1]}'
                )
                lines.append(
                    f'http_request_duration_seconds_sum{{method="{m_lbl}",path="{p_lbl}"}} '
                    f"{self._hist_sums[(method, path)]:.6f}"
                )
                lines.append(
                    f'http_request_duration_seconds_count{{method="{m_lbl}",path="{p_lbl}"}} '
                    f"{self._hist_totals[(method, path)]}"
                )

        return "\n".join(lines) + "\n"


class ObservabilityMiddleware(BaseHTTPMiddleware):
    """Records RED metrics and emits secret-safe structured JSON access logs."""

    def __init__(self, app, *, metrics: MetricsCollector) -> None:  # type: ignore[no-untyped-def]
        super().__init__(app)
        self._metrics = metrics
        self._logger = logging.getLogger(HTTP_LOGGER_NAME)

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = resolve_request_id(request.headers.get("X-Request-ID"))
        is_metrics_scrape = request.url.path == "/metrics"
        start = time.perf_counter()

        if not is_metrics_scrape:
            self._metrics.inc_in_flight()

        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
        finally:
            duration_seconds = time.perf_counter() - start
            if not is_metrics_scrape:
                self._metrics.dec_in_flight()

            route = request.scope.get("route")
            matched_path = getattr(route, "path", None)
            metric_path = matched_path if isinstance(matched_path, str) else "__unmatched__"

            if not is_metrics_scrape:
                self._metrics.observe(
                    method=request.method,
                    path=metric_path,
                    status_code=status_code,
                    duration_seconds=duration_seconds,
                )

            log_record = {
                "timestamp": datetime.now(UTC).isoformat(),
                "event": "http_request",
                "request_id": request_id,
                "method": request.method,
                "path": sanitize_log_excerpt(request.url.path, max_length=120),
                "status_code": status_code,
                "duration_ms": round(duration_seconds * 1000.0, 3),
            }
            self._logger.info(json.dumps(log_record, separators=(",", ":")))

        response.headers["X-Request-ID"] = request_id
        return response
