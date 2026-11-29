"""Agent registry and credential issuance endpoints."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

import app.core.database as db_module
from app.core.auth import AuthenticatedOperator, require_operator_roles
from app.core.database import get_db, immediate_transaction
from app.core.errors import AegisAPIError
from app.core.security import generate_agent_token
from app.models import Agent, AgentCredential, Role
from app.schemas.governance import (
    AgentCreateRequest,
    AgentKeyCreateRequest,
    AgentKeyCreateResponse,
    AgentRecord,
)
from app.services.audit_service import AuditService
from app.services.policy_service import PolicyService

router = APIRouter(prefix="/agents", tags=["Agents"])
_audit = AuditService()
_policy = PolicyService(_audit)


@router.get("", response_model=list[AgentRecord], summary="List registered agents")
def list_agents(
    _operator: AuthenticatedOperator = Depends(require_operator_roles("VIEWER", "OPERATOR", "ADMIN")),
    db: Session = Depends(get_db),
) -> list[AgentRecord]:
    """List all registered autonomous agents and their assigned roles."""
    rows = db.execute(select(Agent).options(joinedload(Agent.role)).order_by(Agent.id)).scalars().all()
    return [
        AgentRecord(
            id=a.id,
            name=a.name,
            description=a.description,
            role_id=a.role_id,
            role_name=a.role.name if a.role else a.role_id,
            trust_tier=a.trust_tier,
            is_active=a.is_active,
            created_at=a.created_at,
            updated_at=a.updated_at,
        )
        for a in rows
    ]


@router.post(
    "",
    response_model=AgentRecord,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new agent (ADMIN)",
)
def create_agent(
    payload: AgentCreateRequest,
    operator: AuthenticatedOperator = Depends(require_operator_roles("ADMIN")),
) -> AgentRecord:
    """Register a new autonomous agent bound to an existing RBAC role."""
    with immediate_transaction(db_module.engine) as tx:
        role = tx.get(Role, payload.role_id)
        if role is None:
            raise AegisAPIError(
                status_code=404,
                code="NOT_FOUND",
                message=f"Role '{payload.role_id}' not found.",
            )
        agent_id = payload.id or f"agt_{uuid4().hex[:10]}"
        if tx.get(Agent, agent_id) is not None:
            raise AegisAPIError(
                status_code=409,
                code="DUPLICATE_RESOURCE",
                message=f"Agent '{agent_id}' already exists.",
            )
        now = datetime.now(timezone.utc)
        agent = Agent(
            id=agent_id,
            name=payload.name,
            description=payload.description,
            role_id=role.id,
            trust_tier=payload.trust_tier,
            is_active=True,
            created_at=now,
            updated_at=now,
        )
        tx.add(agent)
        settings = _policy.get_system_settings(tx)
        _audit.record_event(
            tx,
            event_type="AGENT_CREATED",
            severity="INFO",
            actor_type="USER",
            actor_id=operator.operator_id,
            policy_version=settings.policy_version,
            operating_mode=settings.operating_mode,
            details={"agent_id": agent_id, "role_id": role.id},
        )
        return AgentRecord(
            id=agent.id,
            name=agent.name,
            description=agent.description,
            role_id=agent.role_id,
            role_name=role.name,
            trust_tier=agent.trust_tier,
            is_active=agent.is_active,
            created_at=agent.created_at,
            updated_at=agent.updated_at,
        )


@router.post(
    "/{agent_id}/keys",
    response_model=AgentKeyCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Issue an agent Bearer key (ADMIN)",
)
def issue_agent_key(
    agent_id: str,
    payload: AgentKeyCreateRequest,
    operator: AuthenticatedOperator = Depends(require_operator_roles("ADMIN")),
) -> AgentKeyCreateResponse:
    """Issue a new opaque Bearer token for an agent; plaintext returned once."""
    with immediate_transaction(db_module.engine) as tx:
        agent = tx.get(Agent, agent_id)
        if agent is None:
            raise AegisAPIError(
                status_code=404,
                code="NOT_FOUND",
                message=f"Agent '{agent_id}' not found.",
            )
        raw_token, key_prefix, token_hash = generate_agent_token()
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(days=payload.expires_in_days)
        cred_id = f"cred_{uuid4().hex[:12]}"
        tx.add(
            AgentCredential(
                id=cred_id,
                agent_id=agent.id,
                key_prefix=key_prefix,
                token_hash=token_hash,
                label=payload.label,
                is_active=True,
                expires_at=expires_at,
                created_at=now,
            )
        )
        settings = _policy.get_system_settings(tx)
        _audit.record_event(
            tx,
            event_type="CREDENTIAL_ISSUED",
            severity="INFO",
            actor_type="USER",
            actor_id=operator.operator_id,
            policy_version=settings.policy_version,
            operating_mode=settings.operating_mode,
            details={"agent_id": agent.id, "credential_id": cred_id, "key_prefix": key_prefix},
        )
        return AgentKeyCreateResponse(
            credential_id=cred_id,
            agent_id=agent.id,
            token=raw_token,
            key_prefix=key_prefix,
            expires_at=expires_at,
        )
