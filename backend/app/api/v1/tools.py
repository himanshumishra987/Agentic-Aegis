"""Placeholder router for GET /api/v1/tools."""

from fastapi import APIRouter

from app.core.errors import AegisAPIError
from app.schemas.common import ErrorEnvelope

router = APIRouter(prefix="/tools", tags=["Tools"])


@router.get(
    "",
    status_code=501,
    responses={501: {"model": ErrorEnvelope}},
    summary="List protected tools (placeholder)",
    description="Placeholder for protected mock tool catalog. Pending contract freeze.",
)
def list_tools_placeholder() -> None:
    """Fail closed with 501 until schema freeze."""
    raise AegisAPIError(
        status_code=501,
        code="NOT_IMPLEMENTED",
        message="Protected tools catalog endpoint is awaiting Common Development Contract v1.0 freeze.",
    )
