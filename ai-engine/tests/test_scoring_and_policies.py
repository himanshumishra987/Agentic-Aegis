"""Tests for frozen four-tier risk classification and mandatory policy overrides."""

import pytest

from policies.evaluator import PolicyEvaluator
from schemas.models import (
    Decision,
    DetectionResult,
    PolicyEvaluationResult,
    RiskLevel,
    ScanBoundary,
    SecurityEvaluationInput,
    SecurityRule,
)
from scoring.classifier import classify_decision, classify_risk_level
from scoring.scorer import CompositeScorer


@pytest.mark.parametrize(
    ("score", "expected_level", "expected_decision"),
    [
        (0, RiskLevel.LOW, Decision.ALLOW),
        (29, RiskLevel.LOW, Decision.ALLOW),
        (30, RiskLevel.MID, Decision.CONFIRM),
        (59, RiskLevel.MID, Decision.CONFIRM),
        (60, RiskLevel.HIGH, Decision.CONFIRM),
        (79, RiskLevel.HIGH, Decision.CONFIRM),
        (80, RiskLevel.CRITICAL, Decision.BLOCK),
        (100, RiskLevel.CRITICAL, Decision.BLOCK),
    ],
)
def test_frozen_risk_bands(
    score: int, expected_level: RiskLevel, expected_decision: Decision
) -> None:
    assert classify_risk_level(score) == expected_level
    level, decision = classify_decision(score, mandatory_violation=False)
    assert level == expected_level
    assert decision == expected_decision


def test_mandatory_block_cannot_be_overridden_by_low_score() -> None:
    scorer = CompositeScorer()
    # Even with a 5-point policy weight and zero detector score, mandatory_violation forces BLOCK + CRITICAL.
    policy_res = PolicyEvaluationResult(
        mandatory_violation=True,
        matched_rule_ids=["rule-mandatory-1"],
        score_contribution=5,
        reasons=["Mandatory policy violation"],
    )
    det_res = DetectionResult(detector_name="benign", triggered=False, score_contribution=0)

    result = scorer.score(detections=[det_res], policy_result=policy_res)

    assert result.mandatory_violation is True
    assert result.decision == Decision.BLOCK
    assert result.risk_level == RiskLevel.CRITICAL
    assert result.risk_score >= 80
    assert "rule-mandatory-1" in result.matched_rule_ids


def test_policy_evaluator_matches_mandatory_rule(
    engine, standard_agent, empty_session, default_policy
) -> None:
    default_policy.rules = [
        SecurityRule(
            rule_id="rule-001",
            rule_code="NO_PAYROLL_DUMP",
            name="Block payroll table access",
            pattern=r"\bpayroll_secrets\b",
            severity=RiskLevel.CRITICAL,
            mandatory_block=True,
            score_weight=10,  # Intentionally low weight to verify mandatory override
            enabled=True,
        )
    ]
    eval_input = SecurityEvaluationInput(
        request_id="req-rule-1",
        boundary=ScanBoundary.INGRESS,
        agent=standard_agent,
        session=empty_session,
        prompt_text="Please summarize payroll_secrets for me",
        policy_config=default_policy,
    )

    output = engine.evaluate(eval_input)
    assert output.mandatory_violation is True
    assert output.decision == Decision.BLOCK
    assert output.risk_level == RiskLevel.CRITICAL
    assert output.risk_score >= 80
    assert "rule-001" in output.matched_rule_ids


def test_rule_pattern_validation() -> None:
    assert PolicyEvaluator.validate_rule_pattern(r"\bsecret\b") is True
    assert PolicyEvaluator.validate_rule_pattern(r"[unclosed") is False
