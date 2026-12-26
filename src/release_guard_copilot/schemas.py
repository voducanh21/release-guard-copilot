"""Pydantic response schemas and enums for Release Guard Co-Pilot."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel


class ChaosMode(StrEnum):
    """Supported modes for the gated /chaos endpoint."""

    HEALTHY = "healthy"
    HIGH_LATENCY = "high_latency"
    ERROR_5XX = "error_5xx"


class HealthResponse(BaseModel):
    """Response schema for GET /healthz."""

    status: Literal["ok"]
    service: str
    version: str


class WorkResponse(BaseModel):
    """Response schema for GET /work."""

    status: Literal["completed"]
    result: Literal["work-complete"]
    latency_ms: int


class ChaosResponse(BaseModel):
    """Response schema for successful GET /chaos executions."""

    status: Literal["ok", "degraded"]
    mode: ChaosMode
    latency_ms: int


class ChaosErrorResponse(BaseModel):
    """Response schema for simulated 5xx chaos failures."""

    status: Literal["error"]
    mode: Literal[ChaosMode.ERROR_5XX]
    detail: str
