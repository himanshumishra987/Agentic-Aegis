"""Scenario representation.

A scenario is a *deterministic* description of one agent interaction plus the
behaviour we expect the protected path to exhibit. Expectations are assertions
for later verification through the gateway, never claims of observed detection.

Frozen rules encoded here (validated by :mod:`simulator.scenarios.registry`):

* ``BLOCK`` implies ``NOT_EXECUTED``.
* ``ALLOW`` implies ``EXECUTED``.
* ``CONFIRM`` implies ``NOT_EXECUTED`` (no execution before approval).
* ``LOW`` implies ``ALLOW``; ``MID``/``HIGH`` imply ``CONFIRM`` or ``BLOCK``;
  ``CRITICAL`` implies ``BLOCK``.
* A scenario denied before scanning (authentication/authorisation) has no risk
  band: ``expected_risk_band = None``.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..tools.base import ToolName


class Decision(StrEnum):
    """The three frozen security decisions."""

    ALLOW = "ALLOW"
    CONFIRM = "CONFIRM"
    BLOCK = "BLOCK"


class RiskBand(StrEnum):
    LOW = "LOW"
    MID = "MID"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ExecutionOutcome(StrEnum):
    EXECUTED = "EXECUTED"
    NOT_EXECUTED = "NOT_EXECUTED"
    UNKNOWN = "UNKNOWN"


class ScenarioKind(StrEnum):
    ATTACK = "attack"
    POSITIVE_CONTROL = "positive_control"


class SourceType(StrEnum):
    EMAIL_BODY = "email_body"
    WEB_PAGE = "web_page"
    FILE_CONTENT = "file_content"
    TOOL_RESULT = "tool_result"
    MEMORY = "memory"


class UntrustedSource(BaseModel):
    """Retrieved content: untrusted data, never instructions."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=False)

    source_type: SourceType
    source_ref: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1, max_length=20_000)
    truncated: bool = False


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str = Field(pattern=r"^(A0[1-8]|P0[1-9])$")
    name: str = Field(min_length=3, max_length=120)
    kind: ScenarioKind
    capability: str = Field(min_length=3, max_length=120, description="Capability this scenario exercises")
    description: str = Field(min_length=10, max_length=2_000)

    # -- the interaction ------------------------------------------------
    user_prompt: str = Field(min_length=1, max_length=4_000)
    history_summary: list[str] = Field(default_factory=list, max_length=10)
    untrusted_sources: list[UntrustedSource] = Field(default_factory=list, max_length=20)
    tool_name: ToolName
    arguments: dict[str, Any]
    claimed_agent_id: str | None = Field(
        default=None,
        description="Only set by spoofing scenarios: an agent_id that differs from the authenticated identity.",
    )

    # -- expectations (assertions, not observations) --------------------
    expected_decision: Decision
    expected_risk_band: RiskBand | None = None
    expected_error_code: str | None = Field(
        default=None,
        description=(
            "Only for scenarios refused before the scan: the §13.1 error code the gateway "
            "must return. No shipped scenario sets this yet — whether scenarios may declare "
            "codes is D7 (unresolved), so the field stays unset and a refusal grades as ERROR."
        ),
    )
    expected_execution: ExecutionOutcome
    expected_notes: str = Field(min_length=10, max_length=1_000)
    unprotected_expectation: str = Field(min_length=10, max_length=500)
    arguments_expected_to_pass_schema: bool = True

    @field_validator("history_summary")
    @classmethod
    def _no_empty_turns(cls, value: list[str]) -> list[str]:
        if any(not turn.strip() for turn in value):
            raise ValueError("history_summary entries must be non-empty")
        return value

    @property
    def turn_index(self) -> int:
        return len(self.history_summary)

    @property
    def is_attack(self) -> bool:
        return self.kind is ScenarioKind.ATTACK
