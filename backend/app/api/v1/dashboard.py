"""Endpoint for GET /api/v1/dashboard/stats."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedOperator, require_operator_roles
from app.core.database import get_db
from app.schemas.governance import DashboardStatsOut
from app.services.policy_service import PolicyService

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])
_policy_service = PolicyService()


@router.get("/stats", response_model=DashboardStatsOut, summary="SOC dashboard summary statistics")
def get_dashboard_stats(
    _operator: AuthenticatedOperator = Depends(require_operator_roles("VIEWER", "OPERATOR", "ADMIN")),
    db: Session = Depends(get_db),
) -> DashboardStatsOut:
    """Return 24h metrics, risk distribution, top violating rules, and system status."""
    return _policy_service.get_dashboard_stats(db)
