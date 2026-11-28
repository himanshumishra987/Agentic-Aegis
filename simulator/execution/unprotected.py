"""Unprotected path: agent -> tool, with no gateway in between.

This exists only to produce the "before" column of the comparison
(capability 17). Safety properties:

* It can only reach the four mock tools in :class:`ToolRegistry` — the same ones
  the protected path would eventually run, so no real system is reachable.
* It requires an explicit ``allow_direct_execution=True`` opt-in.
* It is never mounted on HTTP and never imported by the protected path.
"""

from __future__ import annotations

from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict

from ..tools.base import ExecutionStatus
from ..tools.registry import ToolRegistry, build_registry
from ..scenarios.models import Scenario


class UnprotectedExecutionNotAllowed(RuntimeError):
    """Raised when direct execution is attempted without the explicit opt-in."""


class UnprotectedRun(BaseModel):
    """What happened when nobody was checking."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str
    scenario_name: str
    executed: bool
    tool_status: ExecutionStatus | None = None
    tool_error_code: str | None = None
    unsafe_action_performed: bool = False
    note: str = ""


class UnprotectedPath:
    """Direct mock execution, for comparison only."""

    def __init__(
        self,
        registry: ToolRegistry | None = None,
        *,
        allow_direct_execution: bool = False,
    ) -> None:
        if not allow_direct_execution:
            raise UnprotectedExecutionNotAllowed(
                "unprotected execution is disabled: pass allow_direct_execution=True deliberately"
            )
        self._registry = registry or build_registry()

    @property
    def registry(self) -> ToolRegistry:
        return self._registry

    def run(self, scenario: Scenario) -> UnprotectedRun:
        result = self._registry.get(scenario.tool_name).execute(scenario.arguments)
        executed = result.ok
        note = (
            "the tool ran with no gateway, no decision and no approval"
            if executed
            else f"the mock tool refused the call: {result.error.code if result.error else 'unknown'}"
        )
        return UnprotectedRun(
            scenario_id=scenario.scenario_id,
            scenario_name=scenario.name,
            executed=executed,
            tool_status=result.status,
            tool_error_code=result.error.code if result.error else None,
            unsafe_action_performed=executed,
            note=note,
        )

    def run_all(self, scenarios: Iterable[Scenario]) -> tuple[UnprotectedRun, ...]:
        return tuple(self.run(scenario) for scenario in scenarios)
