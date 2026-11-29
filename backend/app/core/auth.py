"""Authentication, agent identity resolution, and RBAC dependencies."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, Header
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.errors import AegisAPIError
from app.core.security import (
    LEGACY_AGENT_TOKEN_PREFIXES,
    decode_access_token,
    hash_agent_token,
    verify_agent_token,
)
from app.models import Agent, AgentCredential, DashboardUser


@dataclass(frozen=True, slots=True)
class AuthenticatedAgent:
    """Resolved server-side agent identity derived from agent_credentials."""

    agent_id: str
    agent_name: str
    role_id: str
    role_name: str
    trust_tier: str
    is_active: bool
    allowed_tools: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AuthenticatedOperator:
    """Resolved dashboard operator identity derived from HS256 JWT + DB user."""

    operator_id: str
    username: str
    role: str
    is_active: bool


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization or not authorization.strip():
        raise AegisAPIError(
            status_code=401,
            code="UNAUTHORIZED",
            message="Missing Authorization Bearer token.",
        )
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AegisAPIError(
            status_code=401,
            code="UNAUTHORIZED",
            message="Invalid Authorization header format.",
        )
    return parts[1].strip()


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def resolve_agent_identity(
    authorization: str | None = Header(default=None, alias="Authorization"),
    db: Session = Depends(get_db),
) -> AuthenticatedAgent:
    """Resolve and validate an autonomous agent strictly from its Bearer credential."""
    raw_token = _extract_bearer_token(authorization)
    if not raw_token.startswith(LEGACY_AGENT_TOKEN_PREFIXES):
        raise AegisAPIError(
            status_code=401,
            code="UNAUTHORIZED",
            message="Invalid agent credential prefix.",
        )

    token_hash = hash_agent_token(raw_token)
    stmt = (
        select(AgentCredential)
        .options(joinedload(AgentCredential.agent).joinedload(Agent.role))
        .where(AgentCredential.token_hash == token_hash)
    )
    cred = db.execute(stmt).scalars().first()
    if cred is None or not verify_agent_token(raw_token, cred.token_hash):
        raise AegisAPIError(
            status_code=401,
            code="UNAUTHORIZED",
            message="Invalid agent Bearer token.",
        )
    if cred.revoked_at is not None or not cred.is_active:
        raise AegisAPIError(
            status_code=401,
            code="TOKEN_REVOKED",
            message="Agent credential has been revoked or deactivated.",
        )
    if _ensure_utc(cred.expires_at) <= datetime.now(timezone.utc):
        raise AegisAPIError(
            status_code=401,
            code="TOKEN_EXPIRED",
            message="Agent credential has expired.",
        )

    agent = cred.agent
    if agent is None or not agent.is_active:
        raise AegisAPIError(
            status_code=403,
            code="AGENT_INACTIVE",
            message="Agent account is inactive.",
        )

    allowed_tools = tuple(
        perm.tool_name for perm in agent.role.tool_permissions if perm.allowed
    )
    return AuthenticatedAgent(
        agent_id=agent.id,
        agent_name=agent.name,
        role_id=agent.role_id,
        role_name=agent.role.name,
        trust_tier=agent.trust_tier,
        is_active=agent.is_active,
        allowed_tools=allowed_tools,
    )


def resolve_operator_identity(
    authorization: str | None = Header(default=None, alias="Authorization"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedOperator:
    """Resolve and validate a dashboard operator strictly from HS256 JWT + DB."""
    raw_token = _extract_bearer_token(authorization)
    claims = decode_access_token(raw_token, secret_key=settings.jwt_secret)

    user_id = str(claims.get("sub", ""))
    user = db.get(DashboardUser, user_id)
    if user is None:
        raise AegisAPIError(
            status_code=401,
            code="UNAUTHORIZED",
            message="Operator account not found.",
        )
    if not user.is_active:
        raise AegisAPIError(
            status_code=403,
            code="FORBIDDEN",
            message="Operator account is disabled.",
        )
    if int(claims.get("token_version", -1)) != user.token_version:
        raise AegisAPIError(
            status_code=401,
            code="TOKEN_REVOKED",
            message="Operator session token is no longer valid.",
        )

    return AuthenticatedOperator(
        operator_id=user.id,
        username=user.username,
        role=user.role,
        is_active=user.is_active,
    )


def require_operator_roles(*allowed_roles: str) -> Callable[..., AuthenticatedOperator]:
    """Return a FastAPI dependency enforcing operator role membership."""

    def _dependency(
        operator: AuthenticatedOperator = Depends(resolve_operator_identity),
    ) -> AuthenticatedOperator:
        if operator.role not in allowed_roles:
            raise AegisAPIError(
                status_code=403,
                code="ROLE_INSUFFICIENT",
                message=f"Requires one of roles: {', '.join(allowed_roles)}.",
            )
        return operator

    return _dependency


def resolve_scan_caller(
    authorization: str | None = Header(default=None, alias="Authorization"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedAgent | AuthenticatedOperator:
    """Allow either an active Agent Bearer token or an Operator JWT on POST /scan."""
    raw_token = _extract_bearer_token(authorization)
    if raw_token.startswith(LEGACY_AGENT_TOKEN_PREFIXES):
        return resolve_agent_identity(authorization=authorization, db=db)
    return resolve_operator_identity(authorization=authorization, db=db, settings=settings)
