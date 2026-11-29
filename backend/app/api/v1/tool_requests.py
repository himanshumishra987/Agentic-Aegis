"""Endpoint for POST /api/v1/tool-requests."""

from fastapi import APIRouter, Depends, Request

import app.core.database as db_module
from app.core.auth import AuthenticatedAgent, resolve_agent_identity
from app.core.config import Settings, get_settings
from app.schemas.gateway import ToolRequestPayload, ToolRequestResponse
from app.services.gateway_service import GatewayService

router = APIRouter(prefix="/tool-requests", tags=["Tool Requests"])
_gateway_service = GatewayService()


@router.post("", response_model=ToolRequestResponse, summary="Mediated tool execution request")
def submit_tool_request(
    payload: ToolRequestPayload,
    request: Request,
    agent: AuthenticatedAgent = Depends(resolve_agent_identity),
    settings: Settings = Depends(get_settings),
) -> ToolRequestResponse:
    """Mediate an agent tool request through zero-trust policy and protected execution."""
    client_ip = request.client.host if request.client else None
    return _gateway_service.handle_tool_request(
        db_module.engine,
        payload=payload,
        agent=agent,
        executor=request.app.state.executor,
        approval_ttl_seconds=settings.approval_ttl_seconds,
        client_ip=client_ip,
    )
