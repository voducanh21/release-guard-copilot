"""FastAPI application factory and HTTP endpoints."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import JSONResponse, PlainTextResponse

from release_guard_copilot.config import HARD_MAX_LATENCY_MS, Settings
from release_guard_copilot.observability import (
    PROMETHEUS_CONTENT_TYPE,
    MetricsCollector,
    ObservabilityMiddleware,
)
from release_guard_copilot.schemas import (
    ChaosErrorResponse,
    ChaosMode,
    ChaosResponse,
    HealthResponse,
    WorkResponse,
)

Sleeper = Callable[[float], Awaitable[None]]


def _resolve_latency_ms(
    requested_ms: int | None,
    *,
    default_ms: int,
    max_latency_ms: int,
) -> int:
    delay_ms = default_ms if requested_ms is None else requested_ms
    if delay_ms < 0 or delay_ms > max_latency_ms:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"latency_ms must be between 0 and {max_latency_ms}",
        )
    return delay_ms


def create_app(
    settings: Settings | None = None,
    sleeper: Sleeper | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application.

    Args:
        settings: Optional pre-validated Settings instance. Defaults to Settings.from_env().
        sleeper: Optional async sleep callable injected for deterministic latency testing.
    """
    active_settings = Settings.from_env() if settings is None else settings
    active_sleeper = asyncio.sleep if sleeper is None else sleeper

    application = FastAPI(
        title=active_settings.app_name,
        version=active_settings.app_version,
    )
    metrics = MetricsCollector()
    application.add_middleware(ObservabilityMiddleware, metrics=metrics)

    def require_chaos_access(
        x_chaos_token: Annotated[str | None, Header(alias="X-Chaos-Token")] = None,
    ) -> None:
        if not active_settings.is_chaos_allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Chaos endpoint is disabled",
            )
        if not active_settings.verify_chaos_token(x_chaos_token):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or missing chaos token",
            )

    @application.get("/healthz", response_model=HealthResponse)
    async def healthz() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service=active_settings.app_name,
            version=active_settings.app_version,
        )

    @application.get("/metrics", include_in_schema=True)
    async def prometheus_metrics() -> PlainTextResponse:
        return PlainTextResponse(
            content=metrics.render_prometheus(),
            media_type=PROMETHEUS_CONTENT_TYPE,
        )

    @application.get("/work", response_model=WorkResponse)
    async def work(
        latency_ms: Annotated[
            int | None,
            Query(ge=0, le=HARD_MAX_LATENCY_MS),
        ] = None,
    ) -> WorkResponse:
        delay_ms = _resolve_latency_ms(
            latency_ms,
            default_ms=active_settings.work_default_latency_ms,
            max_latency_ms=active_settings.max_latency_ms,
        )
        if delay_ms > 0:
            await active_sleeper(delay_ms / 1000)
        return WorkResponse(
            status="completed",
            result="work-complete",
            latency_ms=delay_ms,
        )

    @application.get(
        "/chaos",
        response_model=ChaosResponse,
        responses={
            status.HTTP_403_FORBIDDEN: {"description": "Chaos disabled or unauthorized"},
            status.HTTP_500_INTERNAL_SERVER_ERROR: {"model": ChaosErrorResponse},
        },
        dependencies=[Depends(require_chaos_access)],
    )
    async def chaos(
        mode: Annotated[ChaosMode, Query()],
        latency_ms: Annotated[
            int | None,
            Query(ge=0, le=HARD_MAX_LATENCY_MS),
        ] = None,
    ) -> ChaosResponse | JSONResponse:
        if mode is ChaosMode.HEALTHY:
            return ChaosResponse(
                status="ok",
                mode=ChaosMode.HEALTHY,
                latency_ms=0,
            )

        if mode is ChaosMode.HIGH_LATENCY:
            delay_ms = _resolve_latency_ms(
                latency_ms,
                default_ms=active_settings.chaos_default_latency_ms,
                max_latency_ms=active_settings.max_latency_ms,
            )
            if delay_ms > 0:
                await active_sleeper(delay_ms / 1000)
            return ChaosResponse(
                status="degraded",
                mode=ChaosMode.HIGH_LATENCY,
                latency_ms=delay_ms,
            )

        error_payload = ChaosErrorResponse(
            status="error",
            mode=ChaosMode.ERROR_5XX,
            detail="Simulated 5xx chaos error",
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=error_payload.model_dump(),
        )

    return application


app = create_app()
