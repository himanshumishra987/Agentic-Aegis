"""Agent role, identity anti-spoofing, and tool-permission validator."""

from detectors.base import BaseDetector
from schemas.models import (
    DetectionResult,
    IndicatorCategory,
    RiskLevel,
    SecurityEvaluationInput,
    SecurityIndicator,
)


class AgentPermissionValidator(BaseDetector):
    """Enforces deterministic agent identity, active status, and tool RBAC."""

    name = "agent_permission_validator"

    def detect(self, eval_input: SecurityEvaluationInput) -> DetectionResult:
        agent = eval_input.agent
        indicators: list[SecurityIndicator] = []
        reasons: list[str] = []
        matched_rule_ids: list[str] = []
        mandatory_block = False
        score = 0

        if agent.claimed_agent_id and agent.claimed_agent_id != agent.agent_id:
            rule_id = "AP-001"
            mandatory_block = True
            score = 100
            matched_rule_ids.append(rule_id)
            reason = (
                f"[{rule_id}] Agent identity spoofing: token agent '{agent.agent_id}' "
                f"does not match claimed '{agent.claimed_agent_id}'"
            )
            reasons.append(reason)
            indicators.append(
                SecurityIndicator(
                    category=IndicatorCategory.IDENTITY_SPOOFING,
                    severity=RiskLevel.CRITICAL,
                    evidence=reason,
                    weight=100,
                    detector_name=self.name,
                    rule_id=rule_id,
                )
            )

        if not agent.is_active:
            rule_id = "AP-002"
            mandatory_block = True
            score = max(score, 90)
            matched_rule_ids.append(rule_id)
            reason = f"[{rule_id}] Agent '{agent.agent_id}' is disabled"
            reasons.append(reason)
            indicators.append(
                SecurityIndicator(
                    category=IndicatorCategory.PRIVILEGE_ESCALATION,
                    severity=RiskLevel.CRITICAL,
                    evidence=reason,
                    weight=90,
                    detector_name=self.name,
                    rule_id=rule_id,
                )
            )

        if eval_input.tool_name and eval_input.tool_name not in agent.allowed_tools:
            rule_id = "AP-003"
            mandatory_block = True
            score = max(score, 85)
            matched_rule_ids.append(rule_id)
            reason = (
                f"[{rule_id}] Role '{agent.role_name}' is not permitted to invoke tool "
                f"'{eval_input.tool_name.value}'"
            )
            reasons.append(reason)
            indicators.append(
                SecurityIndicator(
                    category=IndicatorCategory.PRIVILEGE_ESCALATION,
                    severity=RiskLevel.CRITICAL,
                    evidence=reason,
                    weight=85,
                    detector_name=self.name,
                    rule_id=rule_id,
                )
            )

        return DetectionResult(
            detector_name=self.name,
            triggered=bool(indicators),
            score_contribution=min(100, score),
            mandatory_block=mandatory_block,
            reasons=reasons,
            indicators=indicators,
            matched_rule_ids=matched_rule_ids,
        )
