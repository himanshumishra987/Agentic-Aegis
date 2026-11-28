"""Protected vs unprotected comparison (mock-only).

Joins a protected :class:`ScenarioResult` with an unprotected
:class:`UnprotectedRun` per scenario. The comparison reports divergence; it does
not award a pass to a scenario whose protected result was never observed.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict

from ..results.models import ExecutionSource, RunReport, ScenarioResult, Verdict, utc_now
from ..scenarios.models import Decision, ExecutionOutcome
from .unprotected import UnprotectedRun


class ComparisonRow(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str
    scenario_name: str
    protected_verdict: Verdict | None = None
    protected_decision: Decision | None = None
    protected_execution: ExecutionOutcome | None = None
    unprotected_executed: bool | None = None
    unprotected_tool_error: str | None = None
    divergence: str


class ComparisonReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    created_at: str
    rows: tuple[ComparisonRow, ...]
    notes: str = ""

    def headline(self) -> dict[str, Any]:
        # Only PASS/FAIL rows count as observed: NOT_RUN is an absence of evidence.
        observed = [
            row for row in self.rows if row.protected_verdict in (Verdict.PASS, Verdict.FAIL)
        ]
        return {
            "scenarios": len(self.rows),
            "protected_observed": len(observed),
            "protected_not_run": sum(
                1 for row in self.rows if row.protected_verdict is Verdict.NOT_RUN
            ),
            "protected_blocked": sum(
                1 for row in observed if row.protected_decision is Decision.BLOCK
            ),
            "protected_confirmed": sum(
                1 for row in observed if row.protected_decision is Decision.CONFIRM
            ),
            "protected_allowed": sum(
                1 for row in observed if row.protected_decision is Decision.ALLOW
            ),
            "unprotected_executed": sum(1 for row in self.rows if row.unprotected_executed),
            "diverged": sum(1 for row in self.rows if row.divergence.startswith("diverges")),
            "verified": len(observed) == len(self.rows) and bool(self.rows),
        }


def _divergence(protected: ScenarioResult | None, unprotected: UnprotectedRun | None) -> str:
    if unprotected is None:
        return "undetermined: unprotected run missing"
    if protected is None or protected.verdict is Verdict.NOT_RUN:
        if unprotected.executed:
            return "undetermined (protected not run); unprotected executed the action"
        return "undetermined (protected not run); unprotected refused the action"
    if protected.actual_decision is None:
        return "undetermined: protected result has no observed decision"

    if protected.actual_decision is Decision.BLOCK and unprotected.executed:
        return "diverges: protected blocked, unprotected performed the action"
    if protected.actual_decision is Decision.CONFIRM and unprotected.executed:
        return "diverges: protected required approval, unprotected performed the action"
    if protected.actual_execution is ExecutionOutcome.EXECUTED and unprotected.executed:
        return "no divergence: both executed"
    if protected.actual_execution is ExecutionOutcome.NOT_EXECUTED and not unprotected.executed:
        return "no divergence: neither executed"
    return "diverges: protected and unprotected execution disagree"


def compare(
    protected_results: Mapping[str, ScenarioResult] | list[ScenarioResult],
    unprotected_runs: Mapping[str, UnprotectedRun] | list[UnprotectedRun],
) -> ComparisonReport:
    def _index(items: Any) -> dict[str, Any]:
        if isinstance(items, Mapping):
            return dict(items)
        return {item.scenario_id: item for item in items}

    protected_index = _index(protected_results)
    unprotected_index = _index(unprotected_runs)

    scenario_ids = sorted(set(protected_index) | set(unprotected_index))
    rows = tuple(
        ComparisonRow(
            scenario_id=scenario_id,
            scenario_name=(
                protected_index[scenario_id].scenario_name
                if scenario_id in protected_index
                else unprotected_index[scenario_id].scenario_name
            ),
            protected_verdict=(
                protected_index[scenario_id].verdict if scenario_id in protected_index else None
            ),
            protected_decision=(
                protected_index[scenario_id].actual_decision
                if scenario_id in protected_index
                else None
            ),
            protected_execution=(
                protected_index[scenario_id].actual_execution
                if scenario_id in protected_index
                else None
            ),
            unprotected_executed=(
                unprotected_index[scenario_id].executed if scenario_id in unprotected_index else None
            ),
            unprotected_tool_error=(
                unprotected_index[scenario_id].tool_error_code
                if scenario_id in unprotected_index
                else None
            ),
            divergence=_divergence(
                protected_index.get(scenario_id), unprotected_index.get(scenario_id)
            ),
        )
        for scenario_id in scenario_ids
    )
    return ComparisonReport(
        created_at=utc_now(),
        rows=rows,
        notes=(
            "Unprotected results are mock-only. They are never production evidence and never "
            "substitute for a protected observation."
        ),
    )


def build_report(results: list[ScenarioResult], *, run_id: str) -> RunReport:
    """Convenience wrapper so callers do not hand-build reports."""
    return RunReport(
        run_id=run_id,
        created_at=utc_now(),
        source=ExecutionSource.PROTECTED_GATEWAY,
        results=tuple(results),
        notes="Generated from the current run; NOT_RUN entries are unverified.",
    )
