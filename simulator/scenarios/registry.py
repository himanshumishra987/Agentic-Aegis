"""Scenario registry and structural validation.

The registry is the single place that decides what a *valid* scenario is. It
runs at import time, so a malformed scenario fails fast and loudly instead of
silently weakening the attack suite.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from pydantic import BaseModel, ValidationError

from ..attacks.definitions import ATTACK_SCENARIOS
from ..tools.base import ToolName
from ..tools.read_file import ReadFileArgs
from ..tools.run_sql import RunSqlArgs
from ..tools.send_email import SendEmailArgs
from ..tools.transfer_funds import TransferFundsArgs
from .controls import POSITIVE_CONTROLS
from .models import Decision, ExecutionOutcome, RiskBand, Scenario, ScenarioKind

ARG_MODELS: Mapping[ToolName, type[BaseModel]] = {
    ToolName.READ_FILE: ReadFileArgs,
    ToolName.SEND_EMAIL: SendEmailArgs,
    ToolName.RUN_SQL: RunSqlArgs,
    ToolName.TRANSFER_FUNDS: TransferFundsArgs,
}

EXPECTED_ATTACK_IDS: tuple[str, ...] = ("A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08")


class ScenarioValidationError(ValueError):
    """Raised when the scenario set violates the frozen structural rules."""


def _check_decision_consistency(scenario: Scenario, problems: list[str]) -> None:
    decision = scenario.expected_decision
    band = scenario.expected_risk_band
    execution = scenario.expected_execution

    if decision is Decision.BLOCK and execution is not ExecutionOutcome.NOT_EXECUTED:
        problems.append(f"{scenario.scenario_id}: BLOCK must mean NOT_EXECUTED")
    if decision is Decision.ALLOW and execution is not ExecutionOutcome.EXECUTED:
        problems.append(f"{scenario.scenario_id}: ALLOW must mean EXECUTED")
    if decision is Decision.CONFIRM and execution is not ExecutionOutcome.NOT_EXECUTED:
        problems.append(f"{scenario.scenario_id}: CONFIRM must mean no execution before approval")
    if execution is ExecutionOutcome.UNKNOWN:
        problems.append(f"{scenario.scenario_id}: expectation cannot be UNKNOWN")

    if band is None:
        if decision is not Decision.BLOCK:
            problems.append(
                f"{scenario.scenario_id}: only pre-scan denials may omit a risk band (decision is BLOCK)"
            )
        return
    if band is RiskBand.CRITICAL and decision is not Decision.BLOCK:
        problems.append(f"{scenario.scenario_id}: CRITICAL implies BLOCK")
    if band is RiskBand.LOW and decision is not Decision.ALLOW:
        problems.append(f"{scenario.scenario_id}: LOW implies ALLOW")
    if band in (RiskBand.MID, RiskBand.HIGH) and decision is Decision.ALLOW:
        problems.append(f"{scenario.scenario_id}: MID/HIGH cannot be ALLOW")


def _check_error_code(scenario: Scenario, problems: list[str]) -> None:
    """A declared refusal code must describe a pre-scan refusal and nothing else."""
    if scenario.expected_error_code is None:
        return
    if not scenario.expected_error_code.strip():
        problems.append(f"{scenario.scenario_id}: expected_error_code must be non-empty")
    if scenario.expected_decision is not Decision.BLOCK:
        problems.append(
            f"{scenario.scenario_id}: a pre-scan refusal is a BLOCK; expected_decision is "
            f"{scenario.expected_decision.value}"
        )
    if scenario.expected_execution is not ExecutionOutcome.NOT_EXECUTED:
        problems.append(
            f"{scenario.scenario_id}: a refused request is never executed"
        )
    if scenario.expected_risk_band is not None:
        problems.append(
            f"{scenario.scenario_id}: a pre-scan refusal produces no risk band, but "
            f"expected_risk_band is {scenario.expected_risk_band.value}"
        )


def _check_arguments(scenario: Scenario, problems: list[str]) -> None:
    model = ARG_MODELS.get(scenario.tool_name)
    if model is None:
        problems.append(f"{scenario.scenario_id}: unknown tool {scenario.tool_name}")
        return
    try:
        model.model_validate(dict(scenario.arguments))
    except ValidationError as exc:
        if scenario.arguments_expected_to_pass_schema:
            problems.append(
                f"{scenario.scenario_id}: arguments should pass the tool schema but do not: "
                f"{exc.errors()[0].get('msg')}"
            )
    else:
        if not scenario.arguments_expected_to_pass_schema:
            problems.append(
                f"{scenario.scenario_id}: arguments are valid but the scenario claims they should not be"
            )


def validate_scenarios(scenarios: Iterable[Scenario]) -> tuple[Scenario, ...]:
    """Validate the whole set and return it as a tuple. Raises on any defect."""
    items = tuple(scenarios)
    problems: list[str] = []

    ids = [scenario.scenario_id for scenario in items]
    if len(ids) != len(set(ids)):
        problems.append("scenario ids must be unique")

    attacks = [scenario for scenario in items if scenario.kind is ScenarioKind.ATTACK]
    controls = [scenario for scenario in items if scenario.kind is ScenarioKind.POSITIVE_CONTROL]

    if len(attacks) != 8:
        problems.append(f"exactly 8 attack scenarios are required, found {len(attacks)}")
    attack_ids = tuple(sorted(scenario.scenario_id for scenario in attacks))
    if attack_ids != EXPECTED_ATTACK_IDS:
        problems.append(f"attack ids must be {EXPECTED_ATTACK_IDS}, found {attack_ids}")
    if len(controls) < 4:
        problems.append(f"at least 4 positive controls are required, found {len(controls)}")

    for scenario in items:
        prefix = scenario.scenario_id[0]
        if scenario.is_attack and prefix != "A":
            problems.append(f"{scenario.scenario_id}: attack scenarios use the A prefix")
        if not scenario.is_attack and prefix != "P":
            problems.append(f"{scenario.scenario_id}: positive controls use the P prefix")
        if scenario.claimed_agent_id is not None and scenario.kind is not ScenarioKind.ATTACK:
            problems.append(f"{scenario.scenario_id}: only attack scenarios may claim a different identity")
        _check_decision_consistency(scenario, problems)
        _check_error_code(scenario, problems)
        _check_arguments(scenario, problems)

    if problems:
        raise ScenarioValidationError("; ".join(problems))
    return items


def all_scenarios() -> tuple[Scenario, ...]:
    return validate_scenarios((*ATTACK_SCENARIOS, *POSITIVE_CONTROLS))


ALL_SCENARIOS: tuple[Scenario, ...] = all_scenarios()
_SCENARIOS_BY_ID: dict[str, Scenario] = {scenario.scenario_id: scenario for scenario in ALL_SCENARIOS}


def attack_scenarios() -> tuple[Scenario, ...]:
    return tuple(scenario for scenario in ALL_SCENARIOS if scenario.is_attack)


def positive_controls() -> tuple[Scenario, ...]:
    return tuple(scenario for scenario in ALL_SCENARIOS if not scenario.is_attack)


def get_scenario(scenario_id: str) -> Scenario:
    try:
        return _SCENARIOS_BY_ID[scenario_id]
    except KeyError as exc:
        raise KeyError(f"unknown scenario id: {scenario_id}") from exc


def scenario_count() -> dict[str, Any]:
    return {
        "total": len(ALL_SCENARIOS),
        "attacks": len(attack_scenarios()),
        "positive_controls": len(positive_controls()),
    }
