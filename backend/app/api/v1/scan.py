"""Endpoint for POST /api/v1/scan."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedAgent, AuthenticatedOperator, resolve_scan_caller
from app.core.database import get_db
from app.schemas.gateway import ScanRequest, ScanResponse
from app.services.gateway_service import GatewayService

router = APIRouter(prefix="/scan", tags=["Scan"])
_gateway_service = GatewayService()


@router.post("", response_model=ScanResponse, summary="Standalone security scan")
def scan_payload(
    payload: ScanRequest,
    caller: AuthenticatedAgent | AuthenticatedOperator = Depends(resolve_scan_caller),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Evaluate Boundary 1/2 payload without executing any tool."""
    return _gateway_service.handle_scan(db, payload=payload, caller=caller)
