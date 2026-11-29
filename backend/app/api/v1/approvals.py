"""Endpoints for GET /api/v1/approvals/pending and POST /api/v1/approvals/{request_id}."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

import app.core.database as db_module
from app.core.auth import AuthenticatedOperator, require_operator_roles
from app.core.database import get_db
from app.schemas.gateway import (
    ApprovalDecisionPayload,
    ApprovalDecisionResponse,
    PendingApprovalListResponse,
)
from app.services.approval_service import ApprovalService

router = APIRouter(prefix="/approvals", tags=["Approvals"])
_approval_service = ApprovalService()


@router.get("/pending", response_model=PendingApprovalListResponse, summary="List pending approvals")
def list_pending_approvals(
    _operator: AuthenticatedOperator = Depends(require_operator_roles("VIEWER", "OPERATOR", "ADMIN")),
    db: Session = Depends(get_db),
) -> PendingApprovalListResponse:
    """Return all currently pending, unexpired approval requests."""
    return _approval_service.list_pending(db)


@router.post("/{request_id}", response_model=ApprovalDecisionResponse, summary="Submit approval decision")
def decide_approval(
    request_id: str,
    payload: ApprovalDecisionPayload,
    request: Request,
    operator: AuthenticatedOperator = Depends(require_operator_roles("OPERATOR", "ADMIN")),
) -> ApprovalDecisionResponse:
    """Atomically approve or reject a pending CONFIRM request."""
    return _approval_service.process_decision(
        db_module.engine,
        request_id=request_id,
        payload=payload,
        operator=operator,
        executor=request.app.state.executor,
    )
