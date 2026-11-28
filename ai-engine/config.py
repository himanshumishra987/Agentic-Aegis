"""Configuration structure for the Agentic Aegis Security Engine."""

import os
from pydantic import BaseModel, Field


class SecurityEngineConfig(BaseModel):
    """Deterministic security engine configuration (no external LLM required)."""

    engine_version: str = Field(
        default_factory=lambda: os.getenv("AEGIS_ENGINE_VERSION", "0.1.0")
    )
    enable_llm_guard: bool = False  # Phase 3: strictly deterministic
    default_egress_allowlist: list[str] = Field(
        default_factory=lambda: [
            "api.internal.corp",
            "docs.python.org",
            "example.com",
        ]
    )
    default_file_path_allowlist: list[str] = Field(
        default_factory=lambda: [
            "workspace/",
            "public/",
            "reports/",
        ]
    )
    max_content_length: int = Field(
        default_factory=lambda: int(os.getenv("AEGIS_ENGINE_MAX_CONTENT_LENGTH", "32768"))
    )
    max_argument_depth: int = Field(
        default_factory=lambda: int(os.getenv("AEGIS_ENGINE_MAX_ARG_DEPTH", "16"))
    )
    max_evaluation_ms: float = Field(
        default_factory=lambda: float(os.getenv("AEGIS_ENGINE_MAX_EVAL_MS", "200.0"))
    )
    max_history_turns: int = 20
