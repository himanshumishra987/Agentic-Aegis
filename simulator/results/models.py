"""Test result representation.

Rules encoded here, deliberately:

* A scenario passes **only** when the observed decision, execution and risk band
  match the expectation. A pre-scan refusal passes only when the scenario
  declares the exact error code it expects.
* Missing observations are ``NOT_RUN`` — never ``PASS``.
* A response that cannot be evidence (SHADOW mode, kill switch, a status that
  contradicts the decision, or an absent ``executed`` flag) is ``ERROR`` —
  never ``PASS``.
* ``executed`` means the tool was **invoked**. Whether it then succeeded is
  carried by ``execution.status``, and an ``EXECUTED`` expectation is only met
  when that status is ``SUCCEEDED``.
* An :class:`RunReport` refuses to be marked complete when any scenario was not
  run, so a demo cannot accidentally present an unverified suite as a pass.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..scenarios.models import Decision, ExecutionOutcome, RiskBand, Scenario, ScenarioKind
from ..tools.base import ExecutionStatus


class Verdict(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_RUN = "NOT_RUN"
    ERROR = "ERROR"


class ExecutionSource(StrEnum):
    PROTECTED_GATEWAY = "protected_gateway"
    UNPROTECTED_DIRECT = "unprotected_direct"


class ResponseClass(StrEnum):
    """How a gateway response was classified before grading.

    Recorded on the result so a reader can tell *why* a scenario did not pass,
    which a bare verdict cannot express. Only ``DECISION`` and ``REFUSAL``
    represent an observation that can pass; the rest are states in which nothing
    gradeable happened.
    """

    DECISION = "decision"
    REFUSAL = "refusal"
    SHADOW = "shadow"
    KILL_SWITCH = "kill_switch"
    STATUS_MISMATCH = "status_mismatch"
    UNUSABLE = "unusable"


class ScenarioResult(BaseModel):
    """One scenario's observed outcome against its expectation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str
    scenario_name: str
    kind: ScenarioKind
    source: ExecutionSource

    expected_decision: Decision
    expected_execution: ExecutionOutcome
    expected_risk_band: RiskBand | None = None
    expected_error_code: str | None = None

    actual_decision: Decision | None = None
    actual_execution: ExecutionOutcome = ExecutionOutcome.UNKNOWN
    actual_risk_band: RiskBand | None = None
    actual_execution_status: ExecutionStatus | None = None
    actual_error_code: str | None = None
    response_class: ResponseClass | None = None

    verdict: Verdict
    explanation: str = Field(min_length=1, max_length=2_000)
    observed_at: str
    evidence: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _verdict_matches_observation(self) -> "ScenarioResult":
        if self.verdict is Verdict.PASS:
            if self.response_class is ResponseClass.REFUSAL:
                if not self.expected_error_code:
                    raise ValueError(
                        "a PASS on a refusal requires the scenario to declare expected_error_code"
                    )
                if self.actual_decision is not None:
                    raise ValueError("a refusal PASS cannot carry an engine decision")
                if self.actual_execution is not self.expected_execution:
                    raise ValueError(
                        "a PASS requires the observed execution to match the expectation"
                    )
                return self
            if self.actual_decision is None or self.actual_execution is ExecutionOutcome.UNKNOWN:
                raise ValueError("a PASS requires an observed decision and execution")
            if self.actual_decision is not self.expected_decision:
                raise ValueError("a PASS requires the observed decision to match the expectation")
            if self.actual_execution is not self.expected_execution:
                raise ValueError("a PASS requires the observed execution to match the expectation")
            if (
                self.expected_risk_band is not None
                and self.actual_risk_band is not self.expected_risk_band
            ):
                raise ValueError(
                    "a PASS requires the observed risk band to match the expectation"
                )
            if (
                self.expected_execution is ExecutionOutcome.EXECUTED
                and self.actual_execution_status is not None
                and self.actual_execution_status is not ExecutionStatus.SUCCEEDED
            ):
                raise ValueError(
                    "a PASS on an EXECUTED expectation requires execution.status SUCCEEDED"
                )
        if self.verdict is Verdict.NOT_RUN and self.actual_decision is not None:
            raise ValueError("NOT_RUN cannot carry an observed decision")
        return self


class RunReport(BaseModel):
    """Aggregated result of one harness invocation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    created_at: str
    source: ExecutionSource
    results: tuple[ScenarioResult, ...]
    notes: str = ""

    def _count(self, verdict: Verdict) -> int:
        return sum(1 for result in self.results if result.verdict is verdict)

    @property
    def passed(self) -> int:
        return self._count(Verdict.PASS)

    @property
    def failed(self) -> int:
        return self._count(Verdict.FAIL)

    @property
    def not_run(self) -> int:
        return self._count(Verdict.NOT_RUN)

    @property
    def errored(self) -> int:
        return self._count(Verdict.ERROR)

    @property
    def is_verified(self) -> bool:
        """True only when every scenario actually observed a decision."""
        return bool(self.results) and self.not_run == 0 and self.errored == 0

    def summary(self) -> dict[str, Any]:
        by_class: dict[str, int] = {}
        for result in self.results:
            if result.response_class is not None:
                key = result.response_class.value
                by_class[key] = by_class.get(key, 0) + 1
        return {
            "run_id": self.run_id,
            "source": self.source.value,
            "total": len(self.results),
            "passed": self.passed,
            "failed": self.failed,
            "not_run": self.not_run,
            "errored": self.errored,
            "verified": self.is_verified,
            "response_classes": by_class,
        }

    def to_rows(self) -> list[dict[str, Any]]:
        return [
            {
                "scenario": result.scenario_id,
                "expected": result.expected_decision.value,
                "actual": result.actual_decision.value if result.actual_decision else "—",
                "execution": result.actual_execution.value,
                "verdict": result.verdict.value,
                "explanation": result.explanation,
            }
            for result in self.results
        ]

    def to_markdown(self) -> str:
        header = (
            "| Scenario | Expected | Actual | Execution | Verdict | Explanation |\n"
            "| --- | --- | --- | --- | --- | --- |\n"
        )
        body = "\n".join(
            f"| {row['scenario']} | {row['expected']} | {row['actual']} | "
            f"{row['execution']} | {row['verdict']} | {row['explanation']} |"
            for row in self.to_rows()
        )
        summary = self.summary()
        footer = (
            f"\n\nTotal {summary['total']} · pass {summary['passed']} · fail {summary['failed']} · "
            f"not run {summary['not_run']} · error {summary['errored']} · "
            f"verified: {'yes' if summary['verified'] else 'NO (results are not evidence)'}"
        )
        return f"{header}{body}{footer}"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def not_run_result(
    scenario: Scenario,
    *,
    source: ExecutionSource,
    explanation: str,
    evidence: dict[str, Any] | None = None,
) -> ScenarioResult:
    """A result for a scenario that was never observed. Never a pass."""
    return ScenarioResult(
        scenario_id=scenario.scenario_id,
        scenario_name=scenario.name,
        kind=scenario.kind,
        source=source,
        expected_decision=scenario.expected_decision,
        expected_execution=scenario.expected_execution,
        expected_risk_band=scenario.expected_risk_band,
        expected_error_code=scenario.expected_error_code,
        actual_decision=None,
        actual_execution=ExecutionOutcome.UNKNOWN,
        actual_risk_band=None,
        verdict=Verdict.NOT_RUN,
        explanation=explanation,
        observed_at=utc_now(),
        evidence=evidence or {},
    )


def evaluate_result(
    scenario: Scenario,
    *,
    source: ExecutionSource,
    actual_decision: Decision | None,
    actual_execution: ExecutionOutcome,
    actual_risk_band: RiskBand | None = None,
    actual_execution_status: ExecutionStatus | None = None,
    response_class: ResponseClass | None = ResponseClass.DECISION,
    explanation: str = "",
    evidence: dict[str, Any] | None = None,
) -> ScenarioResult:
    """Compare an observation with the expectation and pick the verdict."""
    if actual_decision is None or actual_execution is ExecutionOutcome.UNKNOWN:
        return not_run_result(
            scenario,
            source=source,
            explanation=explanation or "no decision was observed; nothing to compare",
            evidence=evidence,
        )

    decision_matches = actual_decision is scenario.expected_decision
    execution_matches = actual_execution is scenario.expected_execution

    band_declared = scenario.expected_risk_band is not None
    band_matches = not band_declared or actual_risk_band is scenario.expected_risk_band

    status_matches = not (
        scenario.expected_execution is ExecutionOutcome.EXECUTED
        and actual_execution_status is not None
        and actual_execution_status is not ExecutionStatus.SUCCEEDED
    )

    verdict = (
        Verdict.PASS
        if (decision_matches and execution_matches and band_matches and status_matches)
        else Verdict.FAIL
    )

    if verdict is Verdict.PASS:
        note = explanation or (
            f"observed {actual_decision.value}/{actual_execution.value} matches expectation"
        )
    else:
        problems: list[str] = []
        if not decision_matches:
            problems.append(
                f"decision {actual_decision.value} != expected {scenario.expected_decision.value}"
            )
        if not execution_matches:
            problems.append(
                f"execution {actual_execution.value} != expected {scenario.expected_execution.value}"
            )
        if not band_matches:
            expected_band = scenario.expected_risk_band
            observed_band = actual_risk_band.value if actual_risk_band is not None else "none"
            problems.append(
                f"risk {observed_band} != expected {expected_band.value if expected_band else 'none'}"
            )
        if not status_matches and actual_execution_status is not None:
            problems.append(
                f"execution status {actual_execution_status.value} != SUCCEEDED "
                "(the tool was invoked but did not succeed)"
            )
        note = "; ".join(problems) + (f" ({explanation})" if explanation else "")

    return ScenarioResult(
        scenario_id=scenario.scenario_id,
        scenario_name=scenario.name,
        kind=scenario.kind,
        source=source,
        expected_decision=scenario.expected_decision,
        expected_execution=scenario.expected_execution,
        expected_risk_band=scenario.expected_risk_band,
        expected_error_code=scenario.expected_error_code,
        actual_decision=actual_decision,
        actual_execution=actual_execution,
        actual_risk_band=actual_risk_band,
        actual_execution_status=actual_execution_status,
        response_class=response_class,
        verdict=verdict,
        explanation=note,
        observed_at=utc_now(),
        evidence=evidence or {},
    )


def refusal_result(
    scenario: Scenario,
    *,
    source: ExecutionSource,
    code: str,
    message: str = "",
    status_code: int | None = None,
    explanation: str = "",
    evidence: dict[str, Any] | None = None,
) -> ScenarioResult:
    """Grade a pre-scan refusal envelope, which carries no ``decision``.

    A refusal is a valid *observation* (the gateway said no before scanning), but
    it can only be graded when the scenario declares the exact code it expects.
    Otherwise the request was refused for a reason nobody wrote down, which is
    ``ERROR`` — not a pass, and not silently ignored.

    Whether scenarios should be allowed to declare codes at all is D7; the
    mechanism is neutral between D7's options (a) and (b), because a body that
    does carry ``decision`` never reaches this function.
    """
    declared = scenario.expected_error_code
    if declared is None:
        verdict = Verdict.ERROR
        note = (
            f"gateway refused before scanning with {code}, but the scenario expects "
            f"decision {scenario.expected_decision.value}; a refusal carries no decision to compare"
        )
    elif code != declared:
        verdict = Verdict.FAIL
        note = f"gateway refused with {code} but the scenario expects {declared}"
    else:
        verdict = Verdict.PASS
        note = f"refused before scanning with {declared}" + (f": {message}" if message else "")

    if explanation:
        note = f"{note} ({explanation})"

    payload_evidence = dict(evidence or {})
    if status_code is not None:
        payload_evidence.setdefault("status_code", status_code)

    return ScenarioResult(
        scenario_id=scenario.scenario_id,
        scenario_name=scenario.name,
        kind=scenario.kind,
        source=source,
        expected_decision=scenario.expected_decision,
        expected_execution=scenario.expected_execution,
        expected_risk_band=scenario.expected_risk_band,
        expected_error_code=scenario.expected_error_code,
        actual_decision=None,
        actual_execution=ExecutionOutcome.NOT_EXECUTED,
        actual_error_code=code,
        response_class=ResponseClass.REFUSAL,
        verdict=verdict,
        explanation=note,
        observed_at=utc_now(),
        evidence=payload_evidence,
    )
