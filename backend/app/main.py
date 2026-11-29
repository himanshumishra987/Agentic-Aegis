"""FastAPI application entry point for Agentic Aegis Security Gateway."""

from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import router as health_router
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.tools.executor import ProtectedToolExecutor


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI gateway application."""
    cfg = settings or get_settings()
    configure_logging("DEBUG" if cfg.debug else "INFO")

    if cfg.env.strip().lower() in ("production", "prod") and (
        not cfg.cors_origins or "*" in cfg.cors_origins
    ):
        raise ValueError("Production startup blocked: invalid wildcard or empty CORS configuration.")

    application = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description="Centralized Zero-Trust REST API Gateway for Autonomous AI Agents (Phase 1 Foundation).",
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )
    application.state.settings = cfg
    application.state.executor = ProtectedToolExecutor(
        sandbox_root=Path(cfg.sandbox_root),
        mock_corp_db_path=Path(cfg.mock_corp_db_path),
    )
    if settings is not None:
        application.dependency_overrides[get_settings] = lambda: cfg

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )

    @application.middleware("http")
    async def attach_request_id(request: Request, call_next) -> Response:
        request_id = request.headers.get("X-Request-ID") or f"req_{uuid4().hex[:12]}"
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response

    register_exception_handlers(application)

    application.include_router(health_router)
    application.include_router(api_v1_router, prefix=cfg.api_v1_prefix)

    return application


app = create_app()
