"""Pydantic v2 schemas for scanning, tool mediation, execution, and approvals."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

RiskLevel = Literal["LOW", "MID", "HIGH", "CRITICAL"]
Decision = Literal["ALLOW", "CONFIRM", "BLOCK"]
OperatingMode = Literal["ENFORCE", "SHADOW"]
ScanBoundary = Literal["INGRESS", "EGRESS", "MEMORY", "INDIRECT_DATA"]
RequestLifecycleStatus = Literal[
    "EXECUTED",
    "PENDING_APPROVAL",
    "APPROVED",
    "REJECTED",
    "BLOCKED",
    "EXPIRED",
    "SHADOW_LOGGED",
]


class SecurityIndicator(BaseModel):
    """Canonical indicator aligned with ai-engine SecurityEvaluationOutput."""

    category: str
    severity: RiskLevel
    evidence: str
    weight: int = Field(ge=0, le=100)
    detector_name: str
    rule_id: str


class ScoreBreakdownItem(BaseModel):
    """Per-rule risk score contribution."""

    rule_id: str
    detector_name: str
    category: str
    weight: int = Field(ge=0, le=100)
    mandatory_block: bool = False


class ScanRequest(BaseModel):
    """Schema for POST /api/v1/scan."""

    prompt_context: str | None = None
    retrieved_context: str | None = None
    tool_name: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    agent_id: str | None = None
    session_id: str | None = None
    boundary: ScanBoundary | None = None
    conversation_history: list[dict[str, str]] = Field(default_factory=list)

    @model_validator(mode="after")
    def _ensure_non_empty_scan_target(self) -> "ScanRequest":
        if not (self.prompt_context or self.retrieved_context or self.tool_name):
            raise ValueError("At least one of prompt_context, retrieved_context, or tool_name is required.")
        return self


class ScanResponse(BaseModel):
    """Response for POST /api/v1/scan."""

    request_id: str
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    mandatory_violation: bool = False
    reasons: list[str] = Field(default_factory=list)
    indicators: list[SecurityIndicator] = Field(default_factory=list)
    score_breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)
    matched_rule_ids: list[str] = Field(default_factory=list)
    fingerprint: str | None = None
    engine_version: str
    latency_ms: float = Field(ge=0.0)


class ToolRequestPayload(BaseModel):
    """Schema for POST /api/v1/tool-requests."""

    session_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    prompt_context: str | None = None
    retrieved_context: str | None = None
    claimed_agent_id: str | None = None
    agent_id: str | None = None
    conversation_history: list[dict[str, str]] = Field(default_factory=list)


class ToolExecutionResult(BaseModel):
    """Protected tool execution outcome."""

    status: Literal["SUCCESS", "RUNTIME_ERROR", "TIMEOUT", "SHADOW_SIMULATED"]
    data: Any = None
    error: str | None = None
    duration_ms: float = Field(ge=0.0)


class ToolRequestResponse(BaseModel):
    """Response for POST /api/v1/tool-requests."""

    request_id: str
    status: RequestLifecycleStatus
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    mandatory_violation: bool = False
    operating_mode: OperatingMode
    execution_result: ToolExecutionResult | None = None
    approval_id: str | None = None
    fingerprint: str | None = None
    expires_at: datetime | None = None
    reasons: list[str] = Field(default_factory=list)
    indicators: list[SecurityIndicator] = Field(default_factory=list)
    score_breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)
    matched_rule_ids: list[str] = Field(default_factory=list)


class PendingApprovalItem(BaseModel):
    """Item returned by GET /api/v1/approvals/pending."""

    approval_id: str
    request_id: str
    agent_id: str
    agent_name: str
    tool_name: str
    arguments: dict[str, Any]
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    fingerprint: str
    reasons: list[str]
    expires_at: datetime
    created_at: datetime


class PendingApprovalListResponse(BaseModel):
    """Paginated/wrapped list of pending approvals."""

    items: list[PendingApprovalItem]
    total: int


class ApprovalDecisionPayload(BaseModel):
    """Schema for POST /api/v1/approvals/{request_id}."""

    decision: Literal["APPROVE", "REJECT"]
    reason: str = Field(min_length=3, max_length=500)


class ApprovalDecisionResponse(BaseModel):
    """Response for POST /api/v1/approvals/{request_id}."""

    request_id: str
    approval_id: str
    status: Literal["APPROVED", "REJECTED", "BLOCKED"]
    execution_result: ToolExecutionResult | None = None
    decided_at: datetime
    decided_by: str
