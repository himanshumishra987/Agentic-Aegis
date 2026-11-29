"""Composite risk score aggregator with confidence weighting and mandatory override protection."""

from dataclasses import dataclass

from schemas.models import (
    Decision,
    DetectionResult,
    PolicyEvaluationResult,
    RiskLevel,
    ScoreBreakdownItem,
    SecurityIndicator,
)
from scoring.classifier import classify_decision


@dataclass(frozen=True)
class CompositeScoreResult:
    risk_score: int
    risk_level: RiskLevel
    decision: Decision
    mandatory_violation: bool
    reasons: list[str]
    indicators: list[SecurityIndicator]
    score_breakdown: list[ScoreBreakdownItem]
    matched_rule_ids: list[str]


class CompositeScorer:
    """Aggregates detector, validator, and policy indicators via sum(weight_i * confidence_i)."""

    def score(
        self,
        detections: list[DetectionResult],
        policy_result: PolicyEvaluationResult,
    ) -> CompositeScoreResult:
        mandatory_violation = policy_result.mandatory_violation
        reasons: list[str] = list(policy_result.reasons)
        indicators: list[SecurityIndicator] = list(policy_result.indicators)
        matched_rule_ids: list[str] = list(policy_result.matched_rule_ids)
        score_breakdown: list[ScoreBreakdownItem] = [
            ScoreBreakdownItem(
                rule_id=ind.rule_id,
                detector_name=ind.detector_name,
                category=ind.category,
                weight=ind.weight,
                confidence=ind.confidence,
                contribution=round(ind.weight * ind.confidence, 4),
                mandatory_block=policy_result.mandatory_violation,
            )
            for ind in policy_result.indicators
        ]

        # Only individual indicators are summed; aggregate score_contribution is never double-counted.
        for det in detections:
            if not det.triggered:
                continue
            if det.mandatory_block:
                mandatory_violation = True
            reasons.extend(det.reasons)
            indicators.extend(det.indicators)
            matched_rule_ids.extend(det.matched_rule_ids)
            for ind in det.indicators:
                score_breakdown.append(
                    ScoreBreakdownItem(
                        rule_id=ind.rule_id,
                        detector_name=ind.detector_name,
                        category=ind.category,
                        weight=ind.weight,
                        confidence=ind.confidence,
                        contribution=round(ind.weight * ind.confidence, 4),
                        mandatory_block=det.mandatory_block,
                    )
                )

        # Contract formula: risk_score = min(100, sum(weight_i * confidence_i))
        raw_score = sum(item.weight * item.confidence for item in score_breakdown)
        bounded_score = max(0, min(100, int(round(raw_score))))
        if mandatory_violation:
            bounded_score = max(bounded_score, 80)

        risk_level, decision = classify_decision(bounded_score, mandatory_violation)
        dedup_rules = list(dict.fromkeys(matched_rule_ids))

        return CompositeScoreResult(
            risk_score=bounded_score,
            risk_level=risk_level,
            decision=decision,
            mandatory_violation=mandatory_violation,
            reasons=reasons,
            indicators=indicators,
            score_breakdown=score_breakdown,
            matched_rule_ids=dedup_rules,
        )
