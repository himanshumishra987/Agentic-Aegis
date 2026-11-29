"""Foundation Pydantic v2 schemas for health and standardized error responses."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Health check payload returned by GET /health."""

    status: Literal["ok", "degraded"]
    service: str
    version: str
    environment: str
    database_connected: bool
    timestamp: datetime


class ErrorDetail(BaseModel):
    """Structured error detail inside ErrorEnvelope."""

    code: str = Field(..., description="Machine-readable Aegis error code.")
    message: str = Field(..., description="Human-readable error description.")
    request_id: str = Field(..., description="Correlation request identifier.")
    details: dict[str, Any] | None = Field(default=None)


class ErrorEnvelope(BaseModel):
    """Standard error wrapper returned across all non-2xx API responses."""

    error: ErrorDetail
