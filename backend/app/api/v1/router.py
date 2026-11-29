"""Aggregated /api/v1 router (18 frozen Contract v1.0 endpoints)."""

from fastapi import APIRouter

from app.api.v1 import (
    agents,
    approvals,
    audit,
    auth,
    dashboard,
    rules,
    scan,
    simulator,
    system,
    tool_requests,
)

api_v1_router = APIRouter()
api_v1_router.include_router(auth.router)
api_v1_router.include_router(agents.router)
api_v1_router.include_router(scan.router)
api_v1_router.include_router(tool_requests.router)
api_v1_router.include_router(approvals.router)
api_v1_router.include_router(audit.router)
api_v1_router.include_router(dashboard.router)
api_v1_router.include_router(system.router)
api_v1_router.include_router(rules.router)
api_v1_router.include_router(simulator.router)
