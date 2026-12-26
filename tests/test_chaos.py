"""Tests for GET /chaos endpoint and its security controls."""

import logging

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from release_guard_copilot import Settings, create_app

TEST_TOKEN = "unit-test-chaos-token"


def _make_sleeper() -> tuple[list[float], object]:
    recorded: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        recorded.append(seconds)

    return recorded, fake_sleep


def _enabled_settings(
    *,
    environment: str = "development",
    chaos_default_latency_ms: int = 250,
    max_latency_ms: int = 5000,
) -> Settings:
    return Settings(
        environment=environment,
        chaos_enabled=True,
        chaos_token=SecretStr(TEST_TOKEN),
        chaos_default_latency_ms=chaos_default_latency_ms,
        max_latency_ms=max_latency_ms,
    )


def test_chaos_is_disabled_by_default() -> None:
    recorded, fake_sleep = _make_sleeper()
    client = TestClient(create_app(settings=Settings(), sleeper=fake_sleep))

    for params in ({"mode": "healthy"}, {"mode": "invalid"}):
        response = client.get("/chaos", params=params)
        assert response.status_code == 403
        assert response.json() == {"detail": "Chaos endpoint is disabled"}

    assert recorded == []


@pytest.mark.parametrize("mode", ["healthy", "high_latency", "error_5xx"])
def test_chaos_is_always_rejected_in_production(mode: str) -> None:
    recorded, fake_sleep = _make_sleeper()
    settings = _enabled_settings(environment="production")
    client = TestClient(create_app(settings=settings, sleeper=fake_sleep))

    response = client.get(
        "/chaos",
        params={"mode": mode},
        headers={"X-Chaos-Token": TEST_TOKEN},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Chaos endpoint is disabled"}
    assert recorded == []


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-Chaos-Token": ""},
        {"X-Chaos-Token": "wrong-token"},
    ],
)
def test_chaos_rejects_missing_or_invalid_token(
    headers: dict[str, str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    recorded, fake_sleep = _make_sleeper()
    client = TestClient(create_app(settings=_enabled_settings(), sleeper=fake_sleep))

    with caplog.at_level(logging.DEBUG):
        response = client.get("/chaos", params={"mode": "healthy"}, headers=headers)

    assert response.status_code == 403
    assert response.json() == {"detail": "Invalid or missing chaos token"}
    assert TEST_TOKEN not in response.text
    assert TEST_TOKEN not in caplog.text
    assert recorded == []


def test_chaos_healthy_mode_returns_200() -> None:
    recorded, fake_sleep = _make_sleeper()
    client = TestClient(create_app(settings=_enabled_settings(), sleeper=fake_sleep))

    response = client.get(
        "/chaos",
        params={"mode": "healthy"},
        headers={"X-Chaos-Token": TEST_TOKEN},
    )

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "mode": "healthy",
        "latency_ms": 0,
    }
    assert recorded == []


def test_chaos_high_latency_uses_default_configured_delay() -> None:
    recorded, fake_sleep = _make_sleeper()
    settings = _enabled_settings(chaos_default_latency_ms=300)
    client = TestClient(create_app(settings=settings, sleeper=fake_sleep))

    response = client.get(
        "/chaos",
        params={"mode": "high_latency"},
        headers={"X-Chaos-Token": TEST_TOKEN},
    )

    assert response.status_code == 200
    assert response.json() == {
        "status": "degraded",
        "mode": "high_latency",
        "latency_ms": 300,
    }
    assert recorded == [pytest.approx(0.3)]


def test_chaos_high_latency_allows_bounded_override() -> None:
    recorded, fake_sleep = _make_sleeper()
    settings = _enabled_settings(chaos_default_latency_ms=300, max_latency_ms=1000)
    client = TestClient(create_app(settings=settings, sleeper=fake_sleep))

    response = client.get(
        "/chaos",
        params={"mode": "high_latency", "latency_ms": 450},
        headers={"X-Chaos-Token": TEST_TOKEN},
    )

    assert response.status_code == 200
    assert response.json() == {
        "status": "degraded",
        "mode": "high_latency",
        "latency_ms": 450,
    }
    assert recorded == [pytest.approx(0.45)]


def test_chaos_error_5xx_returns_500_schema() -> None:
    recorded, fake_sleep = _make_sleeper()
    client = TestClient(create_app(settings=_enabled_settings(), sleeper=fake_sleep))

    response = client.get(
        "/chaos",
        params={"mode": "error_5xx"},
        headers={"X-Chaos-Token": TEST_TOKEN},
    )

    assert response.status_code == 500
    assert response.json() == {
        "status": "error",
        "mode": "error_5xx",
        "detail": "Simulated 5xx chaos error",
    }
    assert recorded == []


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"mode": "unsupported"},
        {"mode": "high_latency", "latency_ms": -1},
        {"mode": "high_latency", "latency_ms": 600},
    ],
)
def test_chaos_rejects_invalid_mode_or_latency_with_422(params: dict[str, object]) -> None:
    recorded, fake_sleep = _make_sleeper()
    settings = _enabled_settings(max_latency_ms=500)
    client = TestClient(create_app(settings=settings, sleeper=fake_sleep))

    response = client.get(
        "/chaos",
        params=params,
        headers={"X-Chaos-Token": TEST_TOKEN},
    )

    assert response.status_code == 422
    assert recorded == []


def test_chaos_never_logs_or_exposes_token(caplog: pytest.LogCaptureFixture) -> None:
    _, fake_sleep = _make_sleeper()
    client = TestClient(create_app(settings=_enabled_settings(), sleeper=fake_sleep))

    with caplog.at_level(logging.DEBUG):
        response = client.get(
            "/chaos",
            params={"mode": "healthy"},
            headers={"X-Chaos-Token": TEST_TOKEN},
        )

    assert response.status_code == 200
    assert TEST_TOKEN not in response.text
    assert TEST_TOKEN not in str(response.headers)
    assert TEST_TOKEN not in caplog.text
