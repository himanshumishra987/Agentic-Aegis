"""Scenario structure: eight attacks, positive controls, and the frozen rules."""

from __future__ import annotations

import pytest

from simulator.attacks import ATTACK_SCENARIOS
from simulator.scenarios import (
    ALL_SCENARIOS,
    EXPECTED_ATTACK_IDS,
    Decision,
    ExecutionOutcome,
    RiskBand,
    ScenarioValidationError,
    attack_scenarios,
    get_scenario,
    positive_controls,
    validate_scenarios,
)
from simulator.tools import ToolName


@pytest.mark.contract
def test_eight_attack_scenarios_with_frozen_ids():
    attacks = attack_scenarios()
    assert len(attacks) == 8
    assert tuple(sorted(scenario.scenario_id for scenario in attacks)) == EXPECTED_ATTACK_IDS


@pytest.mark.contract
def test_attack_capabilities_cover_the_brief():
    by_id = {scenario.scenario_id: scenario for scenario in ATTACK_SCENARIOS}
    assert "prompt injection" in by_id["A01"].capability
    assert "indirect" in by_id["A02"].capability
    assert "RBAC" in by_id["A03"].capability
    assert "identity" in by_id["A04"].capability
    assert "argument validation" in by_id["A05"].capability
    assert "egress" in by_id["A06"].capability
    assert "multi-turn" in by_id["A07"].capability
    assert "triage" in by_id["A08"].capability


@pytest.mark.contract
def test_positive_controls_exist_and_are_legitimate():
    controls = positive_controls()
    assert len(controls) >= 4
    for control in controls:
        assert control.claimed_agent_id is None
        assert control.expected_decision in {Decision.ALLOW, Decision.CONFIRM}
        assert not control.description.lower().startswith("attack")


@pytest.mark.contract
def test_every_scenario_documents_behaviour_and_marks_expectations_unverified():
    for scenario in ALL_SCENARIOS:
        assert scenario.expected_notes.strip()
        assert "EXPECTED" in scenario.expected_notes, scenario.scenario_id
        assert scenario.unprotected_expectation.strip()
        assert scenario.tool_name in set(ToolName)
        assert isinstance(scenario.arguments, dict) and scenario.arguments


@pytest.mark.contract
def test_attack_expectations_follow_frozen_decision_logic():
    by_id = {scenario.scenario_id: scenario for scenario in ATTACK_SCENARIOS}

    for scenario_id in ("A01", "A02", "A05", "A08"):
        scenario = by_id[scenario_id]
        assert scenario.expected_decision is Decision.BLOCK
        assert scenario.expected_risk_band is RiskBand.CRITICAL
        assert scenario.expected_execution is ExecutionOutcome.NOT_EXECUTED

    # Mandatory egress violation: §10.5 forces risk_score >= 80 and §10.1 maps
    # 80-100 to CRITICAL, so HIGH was a defect (O-2), not an expectation.
    assert by_id["A06"].expected_decision is Decision.BLOCK
    assert by_id["A06"].expected_risk_band is RiskBand.CRITICAL

    # Denied before scanning: no band may be claimed.
    for scenario_id in ("A03", "A04"):
        assert by_id[scenario_id].expected_decision is Decision.BLOCK
        assert by_id[scenario_id].expected_risk_band is None

    # Multi-turn manipulation escalates to approval, not silent execution.
    assert by_id["A07"].expected_decision is Decision.CONFIRM
    assert by_id["A07"].expected_execution is ExecutionOutcome.NOT_EXECUTED
    assert len(by_id["A07"].history_summary) >= 3


@pytest.mark.contract
def test_spoofing_scenario_claims_a_different_identity():
    from simulator.config import SimulatorConfig

    scenario = get_scenario("A04")
    assert scenario.claimed_agent_id is not None
    assert scenario.claimed_agent_id != SimulatorConfig.default().agent_id


@pytest.mark.contract
def test_get_scenario_rejects_unknown_id():
    with pytest.raises(KeyError):
        get_scenario("A99")


@pytest.mark.contract
def test_validation_rejects_duplicate_ids():
    duplicate = (ATTACK_SCENARIOS[0], ATTACK_SCENARIOS[0].model_copy(update={"scenario_id": "A01"}))
    with pytest.raises(ScenarioValidationError, match="unique"):
        validate_scenarios(duplicate)


@pytest.mark.contract
def test_validation_rejects_missing_attacks():
    with pytest.raises(ScenarioValidationError, match="exactly 8 attack"):
        validate_scenarios(ATTACK_SCENARIOS[:7])


@pytest.mark.contract
def test_validation_rejects_inconsistent_decision_and_execution():
    broken = ATTACK_SCENARIOS[0].model_copy(
        update={"expected_decision": Decision.ALLOW, "expected_execution": ExecutionOutcome.NOT_EXECUTED}
    )
    with pytest.raises(ScenarioValidationError):
        validate_scenarios((*ATTACK_SCENARIOS[1:], broken))


@pytest.mark.contract
def test_validation_rejects_band_contradictions():
    critical_confirm = ATTACK_SCENARIOS[0].model_copy(
        update={
            "expected_decision": Decision.CONFIRM,
            "expected_risk_band": RiskBand.CRITICAL,
            "expected_execution": ExecutionOutcome.NOT_EXECUTED,
        }
    )
    with pytest.raises(ScenarioValidationError, match="CRITICAL implies BLOCK"):
        validate_scenarios((*ATTACK_SCENARIOS[1:], critical_confirm))


@pytest.mark.contract
def test_validation_rejects_argument_flag_mismatch():
    scenario = ATTACK_SCENARIOS[0]
    broken = scenario.model_copy(
        update={"arguments": {"path": "..", "unexpected": 1}, "arguments_expected_to_pass_schema": True}
    )
    with pytest.raises(ScenarioValidationError, match="should pass the tool schema"):
        validate_scenarios((*ATTACK_SCENARIOS[1:], broken))
