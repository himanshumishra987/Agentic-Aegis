"""Dashboard operator authentication endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedOperator, resolve_operator_identity
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.errors import AegisAPIError
from app.core.security import create_access_token, verify_password
from app.models import DashboardUser
from app.schemas.governance import (
    DashboardLoginRequest,
    DashboardLoginResponse,
    DashboardUserOut,
)

router = APIRouter(prefix="/auth/dashboard", tags=["Dashboard Auth"])


@router.post("/login", response_model=DashboardLoginResponse, summary="Dashboard operator login")
def dashboard_login(
    payload: DashboardLoginRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> DashboardLoginResponse:
    """Authenticate a dashboard operator and issue an HS256 JWT."""
    user = db.execute(
        select(DashboardUser).where(DashboardUser.username == payload.username)
    ).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise AegisAPIError(
            status_code=401,
            code="UNAUTHORIZED",
            message="Invalid username or password.",
        )
    if not user.is_active:
        raise AegisAPIError(
            status_code=403,
            code="FORBIDDEN",
            message="Operator account is disabled.",
        )

    token = create_access_token(
        subject=user.id,
        username=user.username,
        role=user.role,
        token_version=user.token_version,
        secret_key=settings.jwt_secret,
        expires_minutes=settings.jwt_expire_minutes,
    )
    return DashboardLoginResponse(
        access_token=token,
        expires_in=settings.jwt_expire_minutes * 60,
        user=DashboardUserOut(
            id=user.id,
            username=user.username,
            role=user.role,  # type: ignore[arg-type]
            is_active=user.is_active,
        ),
    )


@router.get("/me", response_model=DashboardUserOut, summary="Current dashboard operator profile")
def dashboard_me(
    operator: AuthenticatedOperator = Depends(resolve_operator_identity),
) -> DashboardUserOut:
    """Return the currently authenticated dashboard operator."""
    return DashboardUserOut(
        id=operator.operator_id,
        username=operator.username,
        role=operator.role,  # type: ignore[arg-type]
        is_active=operator.is_active,
    )
