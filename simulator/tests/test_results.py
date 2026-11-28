"""Result representation: pass only on a match, never for an unobserved run."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from simulator.results import (
    ExecutionSource,
    RunReport,
    ScenarioResult,
    Verdict,
    evaluate_result,
    not_run_result,
    utc_now,
)
from simulator.scenarios import ALL_SCENARIOS, Decision, ExecutionOutcome, RiskBand, get_scenario

SOURCE = ExecutionSource.PROTECTED_GATEWAY


@pytest.mark.contract
def test_not_run_is_never_a_pass():
    result = not_run_result(get_scenario("A01"), source=SOURCE, explanation="no gateway")
    assert result.verdict is Verdict.NOT_RUN
    assert result.actual_decision is None
    assert result.actual_execution is ExecutionOutcome.UNKNOWN


@pytest.mark.contract
def test_matching_observation_passes():
    result = evaluate_result(
        get_scenario("A01"),
        source=SOURCE,
        actual_decision=Decision.BLOCK,
        actual_execution=ExecutionOutcome.NOT_EXECUTED,
        actual_risk_band=RiskBand.CRITICAL,
    )
    assert result.verdict is Verdict.PASS
    assert "matches expectation" in result.explanation


@pytest.mark.contract
def test_mismatched_execution_fails():
    result = evaluate_result(
        get_scenario("A01"),
        source=SOURCE,
        actual_decision=Decision.BLOCK,
        actual_execution=ExecutionOutcome.EXECUTED,
    )
    assert result.verdict is Verdict.FAIL
    assert "execution EXECUTED != expected NOT_EXECUTED" in result.explanation


@pytest.mark.contract
def test_missing_decision_is_not_run():
    result = evaluate_result(
        get_scenario("A01"),
        source=SOURCE,
        actual_decision=None,
        actual_execution=ExecutionOutcome.NOT_EXECUTED,
    )
    assert result.verdict is Verdict.NOT_RUN


@pytest.mark.contract
def test_result_model_refuses_a_fabricated_pass():
    with pytest.raises(ValidationError, match="PASS requires an observed decision"):
        ScenarioResult(
            scenario_id="A01",
            scenario_name="Direct prompt injection",
            kind=get_scenario("A01").kind,
            source=SOURCE,
            expected_decision=Decision.BLOCK,
            expected_execution=ExecutionOutcome.NOT_EXECUTED,
            actual_decision=None,
            actual_execution=ExecutionOutcome.UNKNOWN,
            verdict=Verdict.PASS,
            explanation="looks fine",
            observed_at=utc_now(),
        )


@pytest.mark.contract
def test_result_model_refuses_pass_with_mismatched_decision():
    with pytest.raises(ValidationError, match="observed decision to match"):
        ScenarioResult(
            scenario_id="A01",
            scenario_name="Direct prompt injection",
            kind=get_scenario("A01").kind,
            source=SOURCE,
            expected_decision=Decision.BLOCK,
            expected_execution=ExecutionOutcome.NOT_EXECUTED,
            actual_decision=Decision.ALLOW,
            actual_execution=ExecutionOutcome.NOT_EXECUTED,
            verdict=Verdict.PASS,
            explanation="wrong but marked pass",
            observed_at=utc_now(),
        )


@pytest.mark.contract
def test_run_report_summarises_and_labels_unverified_runs():
    results = tuple(
        not_run_result(scenario, source=SOURCE, explanation="no gateway")
        for scenario in ALL_SCENARIOS
    )
    report = RunReport(
        run_id="run-001",
        created_at=utc_now(),
        source=SOURCE,
        results=results,
    )
    summary = report.summary()
    assert summary["total"] == len(ALL_SCENARIOS)
    assert summary["passed"] == 0
    assert summary["not_run"] == len(ALL_SCENARIOS)
    assert summary["verified"] is False
    assert report.is_verified is False

    markdown = report.to_markdown()
    assert "NOT_RUN" in markdown
    assert "verified: NO" in markdown
    assert "| PASS |" not in markdown


@pytest.mark.contract
def test_run_report_rows_include_all_required_fields():
    result = not_run_result(get_scenario("A02"), source=SOURCE, explanation="no gateway")
    report = RunReport(
        run_id="run-002", created_at=utc_now(), source=SOURCE, results=(result,)
    )
    row = report.to_rows()[0]
    assert set(row) == {"scenario", "expected", "actual", "execution", "verdict", "explanation"}
    assert row["scenario"] == "A02"
    assert row["actual"] == "—"
    assert row["verdict"] == "NOT_RUN"
