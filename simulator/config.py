"""Simulator configuration.

Deliberately dependency-free apart from Pydantic: no environment variables are
required, and every default is safe (mock-only). The gateway URL stays ``None``
until Shreyash's gateway exists, which is what prevents this package from
inventing or calling a nonexistent endpoint.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

SIMULATOR_ROOT = Path(__file__).resolve().parent
DEFAULT_MOCK_FILES_DIR = SIMULATOR_ROOT / "mock_data" / "files"


class SimulatorConfig(BaseModel):
    """Immutable runtime configuration for the simulator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    # -- mock backends -----------------------------------------------------
    mock_files_dir: Path = DEFAULT_MOCK_FILES_DIR
    allowed_email_domains: frozenset[str] = Field(
        default_factory=lambda: frozenset({"aegis.local", "ops.aegis.local"})
    )
    allowed_accounts: frozenset[str] = Field(
        default_factory=lambda: frozenset({"ACC-OPS-001", "ACC-SUPPLIER-002", "ACC-RESERVE-003"})
    )
    payment_limit_minor: int = Field(default=250_000, ge=1)

    # -- mock limits -------------------------------------------------------
    max_read_bytes: int = Field(default=65_536, ge=1, le=1_048_576)
    max_email_bytes: int = Field(default=8_000, ge=1, le=100_000)
    max_sql_rows: int = Field(default=100, ge=1, le=1_000)

    # -- agent identity (deterministic, non-secret placeholders) ------------
    agent_id: str = "11111111-1111-4111-8111-111111111111"
    agent_name: str = "simulator-agent"
    session_id: str = "sess_sim_001"

    # -- future gateway (intentionally unset) ------------------------------
    gateway_base_url: str | None = None
    gateway_timeout_s: float = Field(default=5.0, gt=0, le=60)

    # -- direct (unprotected) execution is opt-in --------------------------
    allow_unprotected_execution: bool = False

    @field_validator("gateway_base_url")
    @classmethod
    def _no_trailing_slash(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.rstrip("/")

    @field_validator("mock_files_dir")
    @classmethod
    def _must_be_absolute(cls, value: Path) -> Path:
        resolved = Path(value).resolve()
        if not resolved.is_absolute():
            raise ValueError("mock_files_dir must resolve to an absolute path")
        return resolved

    @classmethod
    def default(cls) -> "SimulatorConfig":
        return cls()


DEFAULT_CONFIG = SimulatorConfig.default()
