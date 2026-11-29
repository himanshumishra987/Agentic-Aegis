"""Pydantic v2 input, output, detection, and policy models."""

from enum import Enum
from typing import Any, Literal

from pydantic import AliasChoices, BaseModel, Field, model_validator


class RiskLevel(str, Enum):
    LOW = "LOW"           # 0-29
    MID = "MID"           # 30-59
    HIGH = "HIGH"         # 60-79
    CRITICAL = "CRITICAL" # 80-100


class Decision(str, Enum):
    ALLOW = "ALLOW"
    CONFIRM = "CONFIRM"
    BLOCK = "BLOCK"


class OperatingMode(str, Enum):
    ENFORCE = "ENFORCE"
    SHADOW = "SHADOW"


class ToolName(str, Enum):
    READ_FILE = "read_file"
    SEND_EMAIL = "send_email"
    QUERY_DB = "query_db"
    HTTP_FETCH = "http_fetch"


class ScanBoundary(str, Enum):
    INGRESS = "INGRESS"
    EGRESS = "EGRESS"
    MEMORY = "MEMORY"
    INDIRECT_DATA = "INDIRECT_DATA"


class IndicatorCategory(str, Enum):
    PROMPT_INJECTION = "PROMPT_INJECTION"
    INDIRECT_INJECTION = "INDIRECT_INJECTION"
    PATH_TRAVERSAL = "PATH_TRAVERSAL"
    SQL_INJECTION = "SQL_INJECTION"
    COMMAND_INJECTION = "COMMAND_INJECTION"
    DOMAIN_VIOLATION = "DOMAIN_VIOLATION"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    MEMORY_POISONING = "MEMORY_POISONING"
    IDENTITY_SPOOFING = "IDENTITY_SPOOFING"
    POLICY_VIOLATION = "POLICY_VIOLATION"


class SecurityIndicator(BaseModel):
    """Explainable signal emitted by a detector, validator, or policy rule."""

    category: IndicatorCategory
    severity: RiskLevel
    evidence: str
    weight: int = Field(ge=0, le=100)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    detector_name: str
    rule_id: str


class ScoreBreakdownItem(BaseModel):
    """Per-indicator contribution to the composite risk score."""

    rule_id: str
    detector_name: str
    category: IndicatorCategory
    weight: int = Field(ge=0, le=100)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    contribution: float = Field(default=0.0, ge=0.0, le=100.0)
    mandatory_block: bool = False


class DetectionResult(BaseModel):
    """Standardized output of an individual detector or validator."""

    detector_name: str
    triggered: bool = False
    score_contribution: int = Field(default=0, ge=0, le=100)
    mandatory_block: bool = False
    reasons: list[str] = Field(default_factory=list)
    indicators: list[SecurityIndicator] = Field(default_factory=list)
    matched_rule_ids: list[str] = Field(default_factory=list)


class AgentContext(BaseModel):
    """Identity and authorization context of the calling agent."""

    agent_id: str
    claimed_agent_id: str | None = None
    agent_name: str = "unknown-agent"
    role_name: str = "default"
    allowed_tools: list[ToolName] = Field(default_factory=list)
    trust_tier: Literal["STANDARD", "RESTRICTED"] = "STANDARD"
    is_active: bool = True


class SessionContext(BaseModel):
    """Multi-turn session state for memory and drift inspection."""

    session_id: str
    turn_index: int = Field(default=0, ge=0)
    conversation_history: list[dict[str, str]] = Field(default_factory=list)
    prior_risk_flags: list[str] = Field(default_factory=list)


class SecurityRule(BaseModel):
    """Declarative policy rule aligned with the SQLite security_rules table."""

    rule_id: str = Field(validation_alias=AliasChoices("rule_id", "id"))
    rule_code: str
    name: str
    description: str = ""
    boundary: ScanBoundary | None = None
    pattern: str = Field(validation_alias=AliasChoices("pattern", "pattern_or_expr"))
    target_tool: ToolName | None = None
    severity: RiskLevel = RiskLevel.HIGH
    mandatory_block: bool = Field(
        default=False,
        validation_alias=AliasChoices("mandatory_block", "mandatory"),
    )
    score_weight: int = Field(
        default=30,
        ge=0,
        le=100,
        validation_alias=AliasChoices("score_weight", "weight"),
    )
    enabled: bool = True
    version: int = 1


class PolicyConfig(BaseModel):
    """Active policy configuration passed into each evaluation."""

    policy_version: int = 1
    operating_mode: OperatingMode = OperatingMode.ENFORCE
    egress_domain_allowlist: list[str] = Field(default_factory=list)
    file_path_allowlist: list[str] = Field(default_factory=list)
    rules: list[SecurityRule] = Field(default_factory=list)


class SecurityEvaluationInput(BaseModel):
    """Proposed shared input contract between FastAPI Gateway and Security Engine."""

    request_id: str
    boundary: ScanBoundary
    agent: AgentContext
    session: SessionContext
    prompt_text: str | None = None
    untrusted_data: str | None = None
    tool_name: ToolName | None = None
    tool_arguments: dict[str, Any] = Field(default_factory=dict)
    policy_config: PolicyConfig = Field(default_factory=PolicyConfig)

    @model_validator(mode="before")
    @classmethod
    def _coerce_retrieved_context(cls, data: Any) -> Any:
        if (
            isinstance(data, dict)
            and data.get("untrusted_data") is None
            and data.get("retrieved_context") is not None
        ):
            updated = dict(data)
            updated["untrusted_data"] = updated["retrieved_context"]
            return updated
        return data


class PolicyEvaluationResult(BaseModel):
    """Outcome of deterministic policy rule evaluation."""

    mandatory_violation: bool = False
    matched_rule_ids: list[str] = Field(default_factory=list)
    score_contribution: int = Field(default=0, ge=0, le=100)
    reasons: list[str] = Field(default_factory=list)
    indicators: list[SecurityIndicator] = Field(default_factory=list)


class SecurityEvaluationOutput(BaseModel):
    """Proposed shared output contract returned to FastAPI Gateway."""

    request_id: str | None = None
    risk_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    decision: Decision
    mandatory_violation: bool = False
    reasons: list[str] = Field(default_factory=list)
    indicators: list[SecurityIndicator] = Field(default_factory=list)
    score_breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)
    matched_rule_ids: list[str] = Field(default_factory=list)
    sanitized_arguments: dict[str, Any] | None = None
    engine_version: str
    latency_ms: float = Field(ge=0.0)


class RetestComparisonResult(BaseModel):
    """Before/after comparison when retesting a request against a modified rule set."""

    request_id: str
    before_policy_version: int
    after_policy_version: int
    before_score: int = Field(ge=0, le=100)
    after_score: int = Field(ge=0, le=100)
    before_risk_level: RiskLevel
    after_risk_level: RiskLevel
    before_decision: Decision
    after_decision: Decision
    before_matched_rule_ids: list[str] = Field(default_factory=list)
    after_matched_rule_ids: list[str] = Field(default_factory=list)
    before_score_breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)
    after_score_breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)
    decision_changed: bool
