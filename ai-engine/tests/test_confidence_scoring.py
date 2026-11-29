"""Confidence-weighted scoring tests (Contract formula: min(100, sum(weight_i * confidence_i)))."""

import pytest
from pydantic import ValidationError

from schemas.models import (
    Decision,
    DetectionResult,
    IndicatorCategory,
    PolicyEvaluationResult,
    RiskLevel,
    SecurityIndicator,
)
from scoring.scorer import CompositeScorer


def _ind(rule_id: str, weight: int, confidence: float, detector: str = "det") -> SecurityIndicator:
    return SecurityIndicator(
        category=IndicatorCategory.PROMPT_INJECTION,
        severity=RiskLevel.HIGH,
        evidence="test",
        weight=weight,
        confidence=confidence,
        detector_name=detector,
        rule_id=rule_id,
    )


def test_confidence_zero_half_and_one() -> None:
    scorer = CompositeScorer()
    empty_pol = PolicyEvaluationResult()

    # 1. confidence = 0.0
    det_0 = DetectionResult(
        detector_name="d", triggered=True, score_contribution=80,
        indicators=[_ind("R-0", 80, 0.0)], matched_rule_ids=["R-0"],
    )
    res_0 = scorer.score([det_0], empty_pol)
    assert res_0.risk_score == 0
    assert res_0.decision == Decision.ALLOW
    assert res_0.score_breakdown[0].confidence == 0.0
    assert res_0.score_breakdown[0].contribution == 0.0

    # 2. confidence = 0.5
    det_half = DetectionResult(
        detector_name="d", triggered=True, score_contribution=80,
        indicators=[_ind("R-HALF", 80, 0.5)], matched_rule_ids=["R-HALF"],
    )
    res_half = scorer.score([det_half], empty_pol)
    assert res_half.risk_score == 40
    assert res_half.risk_level == RiskLevel.MID
    assert res_half.decision == Decision.CONFIRM

    # 3. confidence = 1.0
    det_one = DetectionResult(
        detector_name="d", triggered=True, score_contribution=80,
        indicators=[_ind("R-ONE", 80, 1.0)], matched_rule_ids=["R-ONE"],
    )
    res_one = scorer.score([det_one], empty_pol)
    assert res_one.risk_score == 80
    assert res_one.risk_level == RiskLevel.CRITICAL
    assert res_one.decision == Decision.BLOCK


def test_multiple_indicators_weighted_sum_and_cap_at_100() -> None:
    scorer = CompositeScorer()
    # 4. Multiple indicators with different weights & confidences: 40*0.5 + 50*0.8 = 20 + 40 = 60
    det1 = DetectionResult(
        detector_name="d1", triggered=True,
        indicators=[_ind("R-1", 40, 0.5, "d1")], matched_rule_ids=["R-1"],
    )
    det2 = DetectionResult(
        detector_name="d2", triggered=True,
        indicators=[_ind("R-2", 50, 0.8, "d2")], matched_rule_ids=["R-2"],
    )
    res = scorer.score([det1, det2], PolicyEvaluationResult())
    assert res.risk_score == 60
    assert res.risk_level == RiskLevel.HIGH
    assert res.decision == Decision.CONFIRM
    assert [b.contribution for b in res.score_breakdown] == [20.0, 40.0]

    # 5. Score capping at 100: 90*0.9 + 80*0.8 = 81 + 64 = 145 -> capped at 100
    det3 = DetectionResult(
        detector_name="d3", triggered=True,
        indicators=[_ind("R-3", 90, 0.9, "d3"), _ind("R-4", 80, 0.8, "d3")],
        matched_rule_ids=["R-3", "R-4"],
    )
    res_cap = scorer.score([det3], PolicyEvaluationResult())
    assert res_cap.risk_score == 100


@pytest.mark.parametrize("bad_conf", [-0.01, 1.01, -5.0, 2.5])
def test_invalid_confidence_values_rejected(bad_conf: float) -> None:
    # 6. Invalid confidence values
    with pytest.raises(ValidationError):
        _ind("R-BAD", 50, bad_conf)


def test_mandatory_block_with_low_weighted_score() -> None:
    # 7. Mandatory BLOCK with low numerical score: 5 * 0.2 = 1.0 -> still CRITICAL + BLOCK >= 80
    scorer = CompositeScorer()
    pol = PolicyEvaluationResult(
        mandatory_violation=True,
        matched_rule_ids=["POL-MAND"],
        score_contribution=5,
        reasons=["Mandatory rule"],
        indicators=[_ind("POL-MAND", 5, 0.2, "policy_evaluator")],
    )
    res = scorer.score([], pol)
    assert res.mandatory_violation is True
    assert res.risk_level == RiskLevel.CRITICAL
    assert res.decision == Decision.BLOCK
    assert res.risk_score >= 80


@pytest.mark.parametrize(
    ("weight", "confidence", "expected_level", "expected_decision"),
    [
        (0, 1.0, RiskLevel.LOW, Decision.ALLOW),
        (58, 0.5, RiskLevel.LOW, Decision.ALLOW),     # 29
        (60, 0.5, RiskLevel.MID, Decision.CONFIRM),   # 30
        (59, 1.0, RiskLevel.MID, Decision.CONFIRM),   # 59
        (60, 1.0, RiskLevel.HIGH, Decision.CONFIRM),  # 60
        (79, 1.0, RiskLevel.HIGH, Decision.CONFIRM),  # 79
        (80, 1.0, RiskLevel.CRITICAL, Decision.BLOCK),# 80
        (100, 1.0, RiskLevel.CRITICAL, Decision.BLOCK),
    ],
)
def test_non_mandatory_indicators_across_all_thresholds(
    weight: int, confidence: float, expected_level: RiskLevel, expected_decision: Decision
) -> None:
    # 8. Non-mandatory indicators across every risk threshold
    scorer = CompositeScorer()
    det = DetectionResult(
        detector_name="d", triggered=True,
        indicators=[_ind("R-THR", weight, confidence)],
        matched_rule_ids=["R-THR"],
    )
    res = scorer.score([det], PolicyEvaluationResult())
    assert res.risk_level == expected_level
    assert res.decision == expected_decision


def test_no_double_counting_and_policy_detector_parity() -> None:
    # 9. No double-counting of aggregate score_contribution vs individual indicators
    scorer = CompositeScorer()
    det = DetectionResult(
        detector_name="d", triggered=True,
        score_contribution=99,  # Aggregate field must NOT be added to indicator sum
        indicators=[_ind("D-1", 40, 0.5, "d")],  # 20.0
        matched_rule_ids=["D-1"],
    )
    pol = PolicyEvaluationResult(
        mandatory_violation=False,
        score_contribution=99,  # Aggregate field must NOT be added to indicator sum
        indicators=[_ind("P-1", 30, 0.5, "policy_evaluator")],  # 15.0
        matched_rule_ids=["P-1"],
    )
    # 10. Policy-rule and detector indicators follow identical weight * confidence semantics: 20 + 15 = 35
    res = scorer.score([det], pol)
    assert res.risk_score == 35
    assert res.risk_level == RiskLevel.MID
    assert res.decision == Decision.CONFIRM
