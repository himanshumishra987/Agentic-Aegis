"""Endpoint for GET /api/v1/audit/events."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedOperator, require_operator_roles
from app.core.database import get_db
from app.schemas.governance import AuditEventListResponse
from app.services.audit_service import AuditService

router = APIRouter(prefix="/audit", tags=["Audit"])
_audit_service = AuditService()


@router.get("/events", response_model=AuditEventListResponse, summary="Query audit events")
def list_audit_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    severity: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    request_id: str | None = Query(default=None),
    actor_id: str | None = Query(default=None),
    _operator: AuthenticatedOperator = Depends(require_operator_roles("VIEWER", "OPERATOR", "ADMIN")),
    db: Session = Depends(get_db),
) -> AuditEventListResponse:
    """Retrieve paginated, redacted audit telemetry events."""
    return _audit_service.list_events(
        db,
        limit=limit,
        offset=offset,
        severity=severity,
        event_type=event_type,
        request_id=request_id,
        actor_id=actor_id,
    )
