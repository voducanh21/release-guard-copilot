"""Tests for GET /healthz endpoint."""

from fastapi.testclient import TestClient

from release_guard_copilot import Settings, create_app


def test_healthz_returns_ok_schema() -> None:
    client = TestClient(create_app(settings=Settings()))

    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "release-guard-copilot",
        "version": "0.1.0",
    }


def test_healthz_reflects_configured_service_metadata() -> None:
    settings = Settings(app_name="custom-guard", app_version="1.2.3")
    client = TestClient(create_app(settings=settings))

    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "custom-guard",
        "version": "1.2.3",
    }
