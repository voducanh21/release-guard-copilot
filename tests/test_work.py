"""Tests for GET /work endpoint."""

import pytest
from fastapi.testclient import TestClient

from release_guard_copilot import Settings, create_app


def _make_sleeper() -> tuple[list[float], object]:
    recorded: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        recorded.append(seconds)

    return recorded, fake_sleep


def test_work_returns_deterministic_payload_without_sleep_by_default() -> None:
    recorded, fake_sleep = _make_sleeper()
    client = TestClient(create_app(settings=Settings(), sleeper=fake_sleep))

    response = client.get("/work")

    assert response.status_code == 200
    assert response.json() == {
        "status": "completed",
        "result": "work-complete",
        "latency_ms": 0,
    }
    assert recorded == []


def test_work_uses_configured_default_latency() -> None:
    recorded, fake_sleep = _make_sleeper()
    settings = Settings(work_default_latency_ms=120)
    client = TestClient(create_app(settings=settings, sleeper=fake_sleep))

    response = client.get("/work")

    assert response.status_code == 200
    assert response.json() == {
        "status": "completed",
        "result": "work-complete",
        "latency_ms": 120,
    }
    assert recorded == [pytest.approx(0.12)]


def test_work_allows_explicit_latency_override_within_bounds() -> None:
    recorded, fake_sleep = _make_sleeper()
    settings = Settings(work_default_latency_ms=120, max_latency_ms=500)
    client = TestClient(create_app(settings=settings, sleeper=fake_sleep))

    response = client.get("/work", params={"latency_ms": 50})

    assert response.status_code == 200
    assert response.json() == {
        "status": "completed",
        "result": "work-complete",
        "latency_ms": 50,
    }
    assert recorded == [pytest.approx(0.05)]


def test_work_zero_latency_override_skips_sleep() -> None:
    recorded, fake_sleep = _make_sleeper()
    settings = Settings(work_default_latency_ms=120)
    client = TestClient(create_app(settings=settings, sleeper=fake_sleep))

    response = client.get("/work", params={"latency_ms": 0})

    assert response.status_code == 200
    assert response.json()["latency_ms"] == 0
    assert recorded == []


@pytest.mark.parametrize("bad_latency", [-1, 501])
def test_work_rejects_out_of_bounds_latency(bad_latency: int) -> None:
    recorded, fake_sleep = _make_sleeper()
    settings = Settings(max_latency_ms=500)
    client = TestClient(create_app(settings=settings, sleeper=fake_sleep))

    response = client.get("/work", params={"latency_ms": bad_latency})

    assert response.status_code == 422
    assert recorded == []
