"""Endpoint for POST /api/v1/simulator/attack-suite/run."""

from fastapi import APIRouter, Depends, Request

import app.core.database as db_module
from app.core.auth import AuthenticatedOperator, require_operator_roles
from app.schemas.governance import AttackSuiteRunRequest, AttackSuiteRunResponse
from app.services.simulator_service import SimulatorService

router = APIRouter(prefix="/simulator", tags=["Attack Simulator"])
_simulator_service = SimulatorService()


@router.post(
    "/attack-suite/run",
    response_model=AttackSuiteRunResponse,
    summary="Run automated 8-attack suite",
)
def run_attack_suite(
    payload: AttackSuiteRunRequest,
    request: Request,
    _operator: AuthenticatedOperator = Depends(require_operator_roles("OPERATOR", "ADMIN")),
) -> AttackSuiteRunResponse:
    """Execute the canonical 8-attack suite through the gateway and isolated comparison."""
    return _simulator_service.run_suite(
        db_module.engine,
        request=payload,
        executor=request.app.state.executor,
    )
