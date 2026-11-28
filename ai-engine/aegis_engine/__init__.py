"""Namespaced public API for Agentic Aegis Security Engine."""

from config import SecurityEngineConfig
from engine import SecurityEngine
from policies import InvalidRulePatternError, PolicyEvaluator
from schemas.models import (
    AgentContext,
    Decision,
    IndicatorCategory,
    OperatingMode,
    PolicyConfig,
    RetestComparisonResult,
    RiskLevel,
    ScanBoundary,
    ScoreBreakdownItem,
    SecurityEvaluationInput,
    SecurityEvaluationOutput,
    SecurityIndicator,
    SecurityRule,
    SessionContext,
    ToolName,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AgentContext",
    "Decision",
    "IndicatorCategory",
    "InvalidRulePatternError",
    "OperatingMode",
    "PolicyConfig",
    "PolicyEvaluator",
    "RetestComparisonResult",
    "RiskLevel",
    "ScanBoundary",
    "ScoreBreakdownItem",
    "SecurityEngine",
    "SecurityEngineConfig",
    "SecurityEvaluationInput",
    "SecurityEvaluationOutput",
    "SecurityIndicator",
    "SecurityRule",
    "SessionContext",
    "ToolName",
]
