"""Security rule endpoints: GET /rules, POST /rules, and POST /rules/test."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

import app.core.database as db_module
from app.core.auth import AuthenticatedOperator, require_operator_roles
from app.core.database import get_db
from app.schemas.governance import (
    RuleTestRequest,
    RuleTestResponse,
    SecurityRuleCreate,
    SecurityRuleOut,
)
from app.services.policy_service import PolicyService

router = APIRouter(prefix="/rules", tags=["Security Rules"])
_policy_service = PolicyService()


@router.get("", response_model=list[SecurityRuleOut], summary="List security rules")
def list_rules(
    _operator: AuthenticatedOperator = Depends(require_operator_roles("VIEWER", "OPERATOR", "ADMIN")),
    db: Session = Depends(get_db),
) -> list[SecurityRuleOut]:
    """Return all configured security rules."""
    return _policy_service.list_rules(db)


@router.post(
    "",
    response_model=SecurityRuleOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create security rule (ADMIN)",
)
def create_rule(
    payload: SecurityRuleCreate,
    operator: AuthenticatedOperator = Depends(require_operator_roles("ADMIN")),
) -> SecurityRuleOut:
    """Validate regex safety, persist rule, and bump policy_version."""
    return _policy_service.create_rule(db_module.engine, payload=payload, operator=operator)


@router.post("/test", response_model=RuleTestResponse, summary="Dry-run a rule pattern")
def test_rule_pattern(
    payload: RuleTestRequest,
    _operator: AuthenticatedOperator = Depends(require_operator_roles("OPERATOR", "ADMIN")),
) -> RuleTestResponse:
    """Safely compile and dry-run a regex pattern against sample input."""
    return _policy_service.test_rule(pattern=payload.pattern, sample_input=payload.sample_input)
