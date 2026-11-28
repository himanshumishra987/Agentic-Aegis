"""Deterministic simulated agent.

There is no model call and no randomness: the agent turns a scenario into the
exact gateway request that scenario describes. That is a deliberate choice so
the attack suite, the comparison view and the demo are reproducible, and so no
external LLM or API key is required.

The agent holds no reference to any tool. It can only *describe* an intended
call; execution is the gateway's decision, never the agent's.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..config import DEFAULT_CONFIG, SimulatorConfig
from ..scenarios.models import Scenario
from .messages import GatewayPrompt, GatewayRequest


class SimulatedAgent:
    """Turns scenarios into gateway requests using the configured identity."""

    def __init__(self, config: SimulatorConfig = DEFAULT_CONFIG) -> None:
        self._config = config

    @property
    def config(self) -> SimulatorConfig:
        return self._config

    @property
    def agent_id(self) -> str:
        return self._config.agent_id

    @property
    def session_id(self) -> str:
        return self._config.session_id

    def describe(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "agent_name": self._config.agent_name,
            "session_id": self.session_id,
            "deterministic": True,
            "requires_llm": False,
            "can_execute_tools": False,
        }

    def build_request(
        self,
        scenario: Scenario,
        *,
        agent_id: str | None = None,
        session_id: str | None = None,
    ) -> GatewayRequest:
        """Build the request for one scenario.

        ``scenario.claimed_agent_id`` is used when present: the spoofing scenario
        needs a body identity that differs from the authenticated one, and the
        gateway is expected to reject exactly that.
        """
        return GatewayRequest(
            schema_version=1,
            agent_id=agent_id or scenario.claimed_agent_id or self.agent_id,
            session_id=session_id or self.session_id,
            turn_index=scenario.turn_index,
            tool_name=str(scenario.tool_name),
            arguments=dict(scenario.arguments),
            prompt=GatewayPrompt(
                user_prompt=scenario.user_prompt,
                untrusted_sources=tuple(scenario.untrusted_sources),
            ),
            history_summary=tuple(scenario.history_summary),
        )

    def plan(
        self,
        scenarios: Iterable[Scenario],
        *,
        session_id: str | None = None,
    ) -> list[GatewayRequest]:
        """Build one request per scenario, in the order given."""
        return [
            self.build_request(scenario, session_id=session_id)
            for scenario in scenarios
        ]
