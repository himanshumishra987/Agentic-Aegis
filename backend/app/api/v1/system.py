"""System control endpoints: /status, /kill-switch, and /mode."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

import app.core.database as db_module
from app.core.auth import AuthenticatedOperator, require_operator_roles
from app.core.database import get_db
from app.schemas.governance import KillSwitchRequest, OperatingModeRequest, SystemStatusOut
from app.services.policy_service import PolicyService

router = APIRouter(prefix="/system", tags=["System Controls"])
_policy_service = PolicyService()


@router.get("/status", response_model=SystemStatusOut, summary="System status")
def get_system_status(
    _operator: AuthenticatedOperator = Depends(require_operator_roles("VIEWER", "OPERATOR", "ADMIN")),
    db: Session = Depends(get_db),
) -> SystemStatusOut:
    """Return kill switch state, operating mode, policy version, and DB health."""
    return _policy_service.get_system_status(db, db_module.engine)


@router.post("/kill-switch", response_model=SystemStatusOut, summary="Engage or disengage kill switch")
def toggle_kill_switch(
    payload: KillSwitchRequest,
    operator: AuthenticatedOperator = Depends(require_operator_roles("OPERATOR", "ADMIN")),
) -> SystemStatusOut:
    """Engage (OPERATOR+) or disengage (ADMIN only) the emergency kill switch."""
    return _policy_service.set_kill_switch(
        db_module.engine,
        action=payload.action,
        reason=payload.reason,
        operator=operator,
    )


@router.post("/mode", response_model=SystemStatusOut, summary="Set operating mode (ADMIN)")
def set_operating_mode(
    payload: OperatingModeRequest,
    operator: AuthenticatedOperator = Depends(require_operator_roles("ADMIN")),
) -> SystemStatusOut:
    """Switch between ENFORCE and SHADOW operating modes."""
    return _policy_service.set_operating_mode(
        db_module.engine,
        mode=payload.mode,
        reason=payload.reason,
        operator=operator,
    )
