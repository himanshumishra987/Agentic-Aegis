"""Main deterministic SecurityEngine orchestrator with fail-closed safety guards."""

import time
from typing import Any

from pydantic import ValidationError

from config import SecurityEngineConfig
from detectors import (
    BaseDetector,
    IndirectInjectionDetector,
    PromptInjectionDetector,
    RetrievedContentInspector,
)
from detectors.retrieved_content import redact_secrets
from memory import SessionMemoryInspector
from policies import PolicyEvaluator
from schemas.models import (
    Decision,
    IndicatorCategory,
    PolicyConfig,
    RetestComparisonResult,
    RiskLevel,
    ScoreBreakdownItem,
    SecurityEvaluationInput,
    SecurityEvaluationOutput,
    SecurityIndicator,
)
from scoring import CompositeScorer
from validators import (
    AgentPermissionValidator,
    EgressAllowlistValidator,
    ToolArgumentValidator,
)


def _dict_depth(obj: Any, current: int = 0) -> int:
    if isinstance(obj, dict):
        if not obj:
            return current + 1
        return max(_dict_depth(v, current + 1) for v in obj.values())
    if isinstance(obj, list):
        if not obj:
            return current + 1
        return max(_dict_depth(v, current + 1) for v in obj)
    return current


class SecurityEngine:
    """Stateless, deterministic zero-trust security and policy engine."""

    def __init__(self, config: SecurityEngineConfig | None = None) -> None:
        self.config = config or SecurityEngineConfig()
        self.policy_evaluator = PolicyEvaluator()
        self.scorer = CompositeScorer()
        self.detectors: list[BaseDetector] = [
            AgentPermissionValidator(),
            PromptInjectionDetector(),
            IndirectInjectionDetector(),
            RetrievedContentInspector(),
            ToolArgumentValidator(),
            EgressAllowlistValidator(self.config.default_egress_allowlist),
            SessionMemoryInspector(),
        ]

    def evaluate(self, eval_input: SecurityEvaluationInput | Any) -> SecurityEvaluationOutput:
        """Run policy rules, detectors, validators, and composite risk scoring (fail-closed)."""
        started = time.perf_counter()

        # Validate input shape (fail-closed on None or malformed input)
        if not isinstance(eval_input, SecurityEvaluationInput):
            try:
                eval_input = SecurityEvaluationInput.model_validate(eval_input)
            except (ValidationError, TypeError) as exc:
                return self._fail_closed(
                    request_id=None,
                    rule_id="SYS-INPUT-001",
                    reason=f"Malformed security evaluation input (fail-closed): {type(exc).__name__}",
                    started=started,
                )

        # Input size guard
        for field_name, content in (
            ("prompt_text", eval_input.prompt_text),
            ("untrusted_data", eval_input.untrusted_data),
        ):
            if content and len(content) > self.config.max_content_length:
                return self._fail_closed(
                    request_id=eval_input.request_id,
                    rule_id="SYS-SIZE-001",
                    reason=(
                        f"{field_name} exceeds max_content_length "
                        f"({len(content)} > {self.config.max_content_length})"
                    ),
                    started=started,
                )

        # Tool arguments nesting depth guard
        if _dict_depth(eval_input.tool_arguments) > self.config.max_argument_depth:
            return self._fail_closed(
                request_id=eval_input.request_id,
                rule_id="SYS-DEPTH-001",
                reason=f"tool_arguments nesting depth exceeds {self.config.max_argument_depth}",
                started=started,
            )

        try:
            policy_result = self.policy_evaluator.evaluate(eval_input)
            detections = [detector.detect(eval_input) for detector in self.detectors]
            scored = self.scorer.score(detections=detections, policy_result=policy_result)
        except Exception as exc:
            return self._fail_closed(
                request_id=eval_input.request_id,
                rule_id="SYS-ERR-001",
                reason=f"Internal security engine error (fail-closed): {type(exc).__name__}",
                started=started,
            )

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        if elapsed_ms > self.config.max_evaluation_ms:
            return self._fail_closed(
                request_id=eval_input.request_id,
                rule_id="SYS-TIMEOUT-001",
                reason=(
                    f"Evaluation exceeded processing-time guard "
                    f"({elapsed_ms}ms > {self.config.max_evaluation_ms}ms)"
                ),
                started=started,
            )

        return SecurityEvaluationOutput(
            request_id=eval_input.request_id,
            risk_score=scored.risk_score,
            risk_level=scored.risk_level,
            decision=scored.decision,
            mandatory_violation=scored.mandatory_violation,
            reasons=scored.reasons,
            indicators=scored.indicators,
            score_breakdown=scored.score_breakdown,
            matched_rule_ids=scored.matched_rule_ids,
            sanitized_arguments=redact_secrets(eval_input.tool_arguments) if eval_input.tool_name else None,
            engine_version=self.config.engine_version,
            latency_ms=elapsed_ms,
        )

    def retest(
        self,
        eval_input: SecurityEvaluationInput,
        modified_policy: PolicyConfig,
    ) -> RetestComparisonResult:
        """Re-evaluate a stored request against a modified rule set and return before/after details."""
        before = self.evaluate(eval_input)
        modified_input = eval_input.model_copy(update={"policy_config": modified_policy})
        after = self.evaluate(modified_input)

        return RetestComparisonResult(
            request_id=eval_input.request_id,
            before_policy_version=eval_input.policy_config.policy_version,
            after_policy_version=modified_policy.policy_version,
            before_score=before.risk_score,
            after_score=after.risk_score,
            before_risk_level=before.risk_level,
            after_risk_level=after.risk_level,
            before_decision=before.decision,
            after_decision=after.decision,
            before_matched_rule_ids=before.matched_rule_ids,
            after_matched_rule_ids=after.matched_rule_ids,
            before_score_breakdown=before.score_breakdown,
            after_score_breakdown=after.score_breakdown,
            decision_changed=before.decision != after.decision,
        )

    def _fail_closed(
        self,
        request_id: str | None,
        rule_id: str,
        reason: str,
        started: float,
    ) -> SecurityEvaluationOutput:
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        indicator = SecurityIndicator(
            category=IndicatorCategory.POLICY_VIOLATION,
            severity=RiskLevel.CRITICAL,
            evidence=reason,
            weight=100,
            detector_name="security_engine_guard",
            rule_id=rule_id,
        )
        return SecurityEvaluationOutput(
            request_id=request_id,
            risk_score=100,
            risk_level=RiskLevel.CRITICAL,
            decision=Decision.BLOCK,
            mandatory_violation=True,
            reasons=[f"[{rule_id}] {reason}"],
            indicators=[indicator],
            score_breakdown=[
                ScoreBreakdownItem(
                    rule_id=rule_id,
                    detector_name="security_engine_guard",
                    category=IndicatorCategory.POLICY_VIOLATION,
                    weight=100,
                    confidence=1.0,
                    contribution=100.0,
                    mandatory_block=True,
                )
            ],
            matched_rule_ids=[rule_id],
            sanitized_arguments=None,
            engine_version=self.config.engine_version,
            latency_ms=elapsed_ms,
        )
