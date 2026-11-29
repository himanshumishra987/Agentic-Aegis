"""Health check endpoint for the Agentic Aegis Security Gateway."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from app.core.config import Settings, get_settings
from app.core.database import check_db_health
from app.schemas.common import HealthResponse

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Gateway health check",
    description="Returns service metadata and live SQLite connectivity status.",
)
def get_health(settings: Settings = Depends(get_settings)) -> HealthResponse | JSONResponse:
    """Return gateway operational status and database reachability."""
    db_ok = check_db_health()
    payload = HealthResponse(
        status="ok" if db_ok else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.env,
        database_connected=db_ok,
        timestamp=datetime.now(timezone.utc),
    )
    if not db_ok:
        return JSONResponse(status_code=503, content=payload.model_dump(mode="json"))
    return payload
