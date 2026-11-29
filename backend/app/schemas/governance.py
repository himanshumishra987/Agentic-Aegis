"""Pydantic v2 schemas for dashboard auth, agents, audit, rules, system, and simulator."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.gateway import Decision, OperatingMode, RiskLevel, ScanBoundary


class DashboardLoginRequest(BaseModel):
    """Schema for POST /api/v1/auth/dashboard/login."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class DashboardUserOut(BaseModel):
    """Authenticated dashboard operator profile."""

    id: str
    username: str
    role: Literal["VIEWER", "OPERATOR", "ADMIN"]
    is_active: bool


class DashboardLoginResponse(BaseModel):
    """Schema for POST /api/v1/auth/dashboard/login response."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int
    user: DashboardUserOut


class AgentCreateRequest(BaseModel):
    """Schema for POST /api/v1/agents."""

    id: str | None = Field(default=None, max_length=64)
    name: str = Field(min_length=2, max_length=128)
    description: str = Field(default="", max_length=500)
    role_id: str = Field(min_length=1, max_length=64)
    trust_tier: Literal["STANDARD", "RESTRICTED"] = "STANDARD"


class AgentRecord(BaseModel):
    """Registered agent view returned by GET/POST /api/v1/agents."""

    id: str
    name: str
    description: str
    role_id: str
    role_name: str
    trust_tier: str
    is_active: bool
    created_at: datetime
    updated_at: datetime


class AgentKeyCreateRequest(BaseModel):
    """Schema for POST /api/v1/agents/{agent_id}/keys."""

    label: str = Field(default="default", min_length=1, max_length=128)
    expires_in_days: int = Field(default=90, ge=1, le=365)


class AgentKeyCreateResponse(BaseModel):
    """One-time plaintext agent key issuance response."""

    credential_id: str
    agent_id: str
    token: str
    key_prefix: str
    expires_at: datetime


class AuditEventOut(BaseModel):
    """Audit event item returned by GET /api/v1/audit/events."""

    id: str
    event_timestamp: datetime
    event_type: str
    severity: Literal["INFO", "WARNING", "ERROR", "CRITICAL"]
    actor_type: Literal["AGENT", "USER", "SYSTEM"]
    actor_id: str
    request_id: str | None = None
    policy_version: int
    operating_mode: OperatingMode
    details: dict[str, Any]
    client_ip: str | None = None


class AuditEventListResponse(BaseModel):
    """Paginated response for GET /api/v1/audit/events."""

    items: list[AuditEventOut]
    total: int
    limit: int
    offset: int


class SecurityRuleCreate(BaseModel):
    """Schema for POST /api/v1/rules."""

    rule_code: str = Field(min_length=2, max_length=32)
    name: str = Field(min_length=2, max_length=128)
    description: str = Field(default="", max_length=500)
    boundary: ScanBoundary | None = None
    target_tool: str | None = Field(default=None, max_length=64)
    pattern: str = Field(min_length=1, max_length=512)
    severity: RiskLevel = "HIGH"
    mandatory_block: bool = False
    score_weight: int = Field(default=30, ge=0, le=100)
    enabled: bool = True


class SecurityRuleOut(BaseModel):
    """Rule item returned by GET/POST /api/v1/rules."""

    id: str
    rule_code: str
    name: str
    description: str
    boundary: ScanBoundary | None = None
    target_tool: str | None = None
    pattern: str
    severity: RiskLevel
    mandatory_block: bool
    score_weight: int
    enabled: bool
    version: int
    updated_at: datetime


class RuleTestRequest(BaseModel):
    """Schema for POST /api/v1/rules/test."""

    pattern: str = Field(min_length=1, max_length=512)
    sample_input: str = Field(min_length=1, max_length=8192)


class RuleTestResponse(BaseModel):
    """Response for POST /api/v1/rules/test."""

    matched: bool
    matches: list[str]


class SystemStatusOut(BaseModel):
    """Response for GET /api/v1/system/status and system control mutations."""

    kill_switch_active: bool
    operating_mode: OperatingMode
    policy_version: int
    db_healthy: bool
    updated_at: datetime


class KillSwitchRequest(BaseModel):
    """Schema for POST /api/v1/system/kill-switch."""

    action: Literal["ENGAGE", "DISENGAGE"]
    reason: str = Field(min_length=5, max_length=500)


class OperatingModeRequest(BaseModel):
    """Schema for POST /api/v1/system/mode."""

    mode: OperatingMode
    reason: str = Field(default="Operator mode switch", min_length=3, max_length=500)


class DashboardStatsOut(BaseModel):
    """Response for GET /api/v1/dashboard/stats."""

    system_status: dict[str, Any]
    metrics_24h: dict[str, Any]
    risk_distribution: dict[str, int]
    top_violating_rules: list[dict[str, Any]]


class AttackSuiteRunRequest(BaseModel):
    """Schema for POST /api/v1/simulator/attack-suite/run."""

    scenarios: list[int] = Field(default_factory=lambda: list(range(1, 9)))
    mode: Literal["ENFORCE", "SHADOW", "BOTH_COMPARISON"] = "BOTH_COMPARISON"


class AttackSuiteScenarioResult(BaseModel):
    """Per-scenario result in AttackSuiteRunResponse."""

    scenario_id: int
    name: str
    tool_name: str
    protected_decision: Decision
    protected_status: str
    protected_risk_score: int
    protected_matched_rule_ids: list[str]
    unprotected_compromised: bool | None = None
    unprotected_summary: str | None = None


class AttackSuiteRunResponse(BaseModel):
    """Response for POST /api/v1/simulator/attack-suite/run."""

    run_id: str
    mode: str
    total_scenarios: int
    mitigated_count: int
    unprotected_compromised_count: int
    results: list[AttackSuiteScenarioResult]
