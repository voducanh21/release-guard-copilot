"""Tests for structured JSON request logging and Prometheus /metrics exposition."""

import json
import logging

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from release_guard_copilot import Settings, create_app

CHAOS_TOKEN = "obs-test-chaos-token"


def _make_sleeper() -> tuple[list[float], object]:
    recorded: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        recorded.append(seconds)

    return recorded, fake_sleep


def test_metrics_endpoint_returns_prometheus_exposition_format() -> None:
    client = TestClient(create_app(settings=Settings()))

    response = client.get("/metrics")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
    body = response.text
    assert "# TYPE http_requests_total counter" in body
    assert "# TYPE http_request_errors_total counter" in body
    assert "# TYPE http_requests_in_flight gauge" in body
    assert "# TYPE http_request_duration_seconds histogram" in body


def test_metrics_increment_on_work_and_chaos_endpoints() -> None:
    _, fake_sleep = _make_sleeper()
    settings = Settings(
        environment="development",
        chaos_enabled=True,
        chaos_token=SecretStr(CHAOS_TOKEN),
    )
    client = TestClient(create_app(settings=settings, sleeper=fake_sleep))

    assert client.get("/work").status_code == 200
    assert client.get("/work").status_code == 200
    assert (
        client.get(
            "/chaos",
            params={"mode": "error_5xx"},
            headers={"X-Chaos-Token": CHAOS_TOKEN},
        ).status_code
        == 500
    )
    assert client.get("/does-not-exist-random-path-123").status_code == 404

    metrics_text = client.get("/metrics").text

    assert 'http_requests_total{method="GET",path="/work",status="200"} 2' in metrics_text
    assert 'http_requests_total{method="GET",path="/chaos",status="500"} 1' in metrics_text
    assert 'http_request_errors_total{method="GET",path="/chaos",status="500"} 1' in metrics_text
    # Unmatched paths are normalized to prevent metric cardinality explosion.
    assert 'http_requests_total{method="GET",path="__unmatched__",status="404"} 1' in metrics_text
    assert "does-not-exist-random-path-123" not in metrics_text
    assert 'http_request_duration_seconds_count{method="GET",path="/work"} 2' in metrics_text
    assert 'http_request_duration_seconds_bucket{method="GET",path="/work",le="+Inf"} 2' in (
        metrics_text
    )
    assert "http_requests_in_flight 0" in metrics_text


def test_request_id_propagation_and_generation() -> None:
    client = TestClient(create_app(settings=Settings()))

    generated = client.get("/healthz")
    assert generated.status_code == 200
    assert "x-request-id" in generated.headers
    assert len(generated.headers["x-request-id"]) >= 16

    propagated = client.get("/healthz", headers={"X-Request-ID": "req-abc-123.45"})
    assert propagated.status_code == 200
    assert propagated.headers["x-request-id"] == "req-abc-123.45"


def test_structured_json_logging_never_leaks_chaos_or_auth_tokens(
    caplog: pytest.LogCaptureFixture,
) -> None:
    _, fake_sleep = _make_sleeper()
    settings = Settings(
        environment="development",
        chaos_enabled=True,
        chaos_token=SecretStr(CHAOS_TOKEN),
    )
    client = TestClient(create_app(settings=settings, sleeper=fake_sleep))

    with caplog.at_level(logging.INFO, logger="release_guard_copilot.http"):
        response = client.get(
            "/chaos",
            params={"mode": "healthy"},
            headers={
                "X-Chaos-Token": CHAOS_TOKEN,
                "Authorization": "Bearer bearer-placeholder-000",
                "X-Request-ID": "trace-42",
            },
        )

    assert response.status_code == 200
    http_records = [r for r in caplog.records if r.name == "release_guard_copilot.http"]
    assert len(http_records) == 1

    payload = json.loads(http_records[0].getMessage())
    assert payload["event"] == "http_request"
    assert payload["request_id"] == "trace-42"
    assert payload["method"] == "GET"
    assert payload["path"] == "/chaos"
    assert payload["status_code"] == 200
    assert isinstance(payload["duration_ms"], float)
    assert payload["duration_ms"] >= 0.0
    assert CHAOS_TOKEN not in caplog.text
    assert "bearer-placeholder-000" not in caplog.text


def test_metrics_are_isolated_per_app_instance() -> None:
    client_a = TestClient(create_app(settings=Settings()))
    client_b = TestClient(create_app(settings=Settings()))

    assert client_a.get("/work").status_code == 200
    metrics_b = client_b.get("/metrics").text

    assert 'path="/work"' not in metrics_b
