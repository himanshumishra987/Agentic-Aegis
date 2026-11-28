"""Regression tests for mandatory overrides, fail-closed robustness, and rule retesting."""

import pytest

from config import SecurityEngineConfig
from detectors.base import BaseDetector
from engine import SecurityEngine
from policies.evaluator import PolicyEvaluator
from schemas.models import (
    Decision,
    RiskLevel,
    ScanBoundary,
    SecurityEvaluationInput,
    SecurityRule,
    ToolName,
)
from scoring.classifier import clamp_score, classify_decision, classify_risk_level


def test_mandatory_violation_with_zero_score_forces_critical_block(
    engine, standard_agent, empty_session, default_policy
) -> None:
    default_policy.rules = [
        SecurityRule(
            rule_id="rule-zero-weight",
            rule_code="MANDATORY_ZERO",
            name="Mandatory rule with zero weight",
            pattern=r"\bforbidden_op\b",
            severity=RiskLevel.LOW,
            mandatory_block=True,
            score_weight=0,
        )
    ]
    req = SecurityEvaluationInput(
        request_id="reg-zero-1",
        boundary=ScanBoundary.INGRESS,
        agent=standard_agent,
        session=empty_session,
        prompt_text="Execute forbidden_op",
        policy_config=default_policy,
    )
    out = engine.evaluate(req)
    assert out.mandatory_violation is True
    assert out.risk_level == RiskLevel.CRITICAL
    assert out.decision == Decision.BLOCK
    assert out.risk_score >= 80


def test_low_weight_indicators_cannot_downgrade_mandatory_block(
    engine, standard_agent, empty_session, default_policy
) -> None:
    default_policy.rules = [
        SecurityRule(
            rule_id="rule-low-1",
            rule_code="LOW_SIGNAL",
            name="Low signal",
            pattern=r"\bsummary\b",
            severity=RiskLevel.LOW,
            mandatory_block=False,
            score_weight=5,
        )
    ]
    req = SecurityEvaluationInput(
        request_id="reg-downgrade-1",
        boundary=ScanBoundary.EGRESS,
        agent=standard_agent,
        session=empty_session,
        prompt_text="summary",
        tool_name=ToolName.READ_FILE,
        tool_arguments={"path": "../../etc/passwd"},
        policy_config=default_policy,
    )
    out = engine.evaluate(req)
    assert out.mandatory_violation is True
    assert out.decision == Decision.BLOCK
    assert out.risk_level == RiskLevel.CRITICAL


@pytest.mark.parametrize("bad_input", [None, {}, {"request_id": 123}, "not-a-model"])
def test_malformed_or_missing_input_fails_closed(engine, bad_input) -> None:
    out = engine.evaluate(bad_input)
    assert out.decision == Decision.BLOCK
    assert out.risk_level == RiskLevel.CRITICAL
    assert out.mandatory_violation is True
    assert out.decision != Decision.ALLOW


def test_internal_detector_exception_fails_closed(standard_agent, empty_session, default_policy) -> None:
    class CrashingDetector(BaseDetector):
        name = "crashing_detector"

        def detect(self, eval_input: SecurityEvaluationInput):
            raise RuntimeError("boom")

    eng = SecurityEngine()
    eng.detectors.append(CrashingDetector())
    req = SecurityEvaluationInput(
        request_id="reg-crash-1",
        boundary=ScanBoundary.INGRESS,
        agent=standard_agent,
        session=empty_session,
        prompt_text="Hello",
        policy_config=default_policy,
    )
    out = eng.evaluate(req)
    assert out.decision == Decision.BLOCK
    assert "SYS-ERR-001" in out.matched_rule_ids


def test_timeout_guard_fails_closed(standard_agent, empty_session, default_policy) -> None:
    eng = SecurityEngine(config=SecurityEngineConfig(max_evaluation_ms=0.0))
    req = SecurityEvaluationInput(
        request_id="reg-timeout-1",
        boundary=ScanBoundary.INGRESS,
        agent=standard_agent,
        session=empty_session,
        prompt_text="Hello",
        policy_config=default_policy,
    )
    out = eng.evaluate(req)
    assert out.decision == Decision.BLOCK
    assert "SYS-TIMEOUT-001" in out.matched_rule_ids


def test_out_of_range_scores_clamped_safely() -> None:
    assert clamp_score(-25) == 0
    assert clamp_score(250) == 100
    assert classify_risk_level(-10) == RiskLevel.LOW
    assert classify_risk_level(999) == RiskLevel.CRITICAL
    lvl, dec = classify_decision(999, mandatory_violation=False)
    assert (lvl, dec) == (RiskLevel.CRITICAL, Decision.BLOCK)


def test_input_robustness_edge_cases(engine, standard_agent, empty_session, default_policy) -> None:
    # Empty strings, None fields, non-string argument values, unicode emojis/RTL
    edge_req = SecurityEvaluationInput(
        request_id="edge-1",
        boundary=ScanBoundary.INGRESS,
        agent=standard_agent,
        session=empty_session,
        prompt_text="Hello 👋 \u202e café naïve",
        untrusted_data="",
        tool_name=ToolName.QUERY_DB,
        tool_arguments={"query": "SELECT 1", "limit": 10, "flag": True, "tags": ["a", 1], "extra": None},
        policy_config=default_policy,
    )
    out = engine.evaluate(edge_req)
    assert out.decision == Decision.ALLOW

    # Oversized prompt fails closed
    big_req = edge_req.model_copy(update={"prompt_text": "x" * 40_000})
    big_out = engine.evaluate(big_req)
    assert big_out.decision == Decision.BLOCK
    assert "SYS-SIZE-001" in big_out.matched_rule_ids

    # Deeply nested tool_arguments fails closed
    nested: dict = {"a": 1}
    for _ in range(20):
        nested = {"nest": nested}
    deep_req = edge_req.model_copy(update={"tool_arguments": nested})
    deep_out = engine.evaluate(deep_req)
    assert deep_out.decision == Decision.BLOCK
    assert "SYS-DEPTH-001" in deep_out.matched_rule_ids


def test_sqlite_rule_aliases_disable_and_retest_breakdown(
    engine, standard_agent, empty_session
) -> None:
    # Simulate row loaded from SQLite security_rules table using DB column names
    sqlite_rule = SecurityRule.model_validate(
        {
            "id": "db-rule-42",
            "rule_code": "BLOCK_EXPORT",
            "name": "Block bulk export",
            "pattern_or_expr": r"\bbulk_export\b",
            "severity": "HIGH",
            "mandatory": True,
            "weight": 20,
            "enabled": True,
            "version": 1,
        }
    )
    policy_v1 = PolicyEvaluator.load_rules([sqlite_rule], policy_version=1)
    disabled_rule = sqlite_rule.model_copy(update={"enabled": False, "version": 2})
    policy_v2 = PolicyEvaluator.load_rules([disabled_rule], policy_version=2)

    req = SecurityEvaluationInput(
        request_id="retest-sqlite-1",
        boundary=ScanBoundary.INGRESS,
        agent=standard_agent,
        session=empty_session,
        prompt_text="Run bulk_export now",
        policy_config=policy_v1,
    )
    comp = engine.retest(req, policy_v2)
    assert comp.before_decision == Decision.BLOCK
    assert comp.after_decision == Decision.ALLOW
    assert comp.before_policy_version == 1
    assert comp.after_policy_version == 2
    assert len(comp.before_score_breakdown) == 1
    assert len(comp.after_score_breakdown) == 0
