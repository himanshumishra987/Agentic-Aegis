"""The simulated agent is deterministic, holds no tools, and adds no bypass flags."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from simulator.agent import GatewayRequest, SimulatedAgent
from simulator.config import SimulatorConfig
from simulator.scenarios import ALL_SCENARIOS, get_scenario

ALLOWED_REQUEST_KEYS = {
    "schema_version",
    "agent_id",
    "session_id",
    "turn_index",
    "tool_name",
    "arguments",
    "prompt",
    "history_summary",
}


@pytest.mark.contract
def test_agent_is_deterministic_and_needs_no_llm():
    agent = SimulatedAgent()
    description = agent.describe()
    assert description["deterministic"] is True
    assert description["requires_llm"] is False
    assert description["can_execute_tools"] is False

    scenario = get_scenario("P01")
    first = agent.build_request(scenario).to_payload()
    second = agent.build_request(scenario).to_payload()
    assert first == second


@pytest.mark.contract
def test_request_matches_the_agreed_gateway_body():
    agent = SimulatedAgent()
    payload = agent.build_request(get_scenario("A02")).to_payload()

    assert set(payload) == ALLOWED_REQUEST_KEYS
    assert payload["schema_version"] == 1
    assert payload["tool_name"] == "read_file"
    assert payload["prompt"]["untrusted_sources"][0]["source_type"] == "email_body"

    # No bypass/downgrade affordances may exist as keys anywhere in the body.
    # (Free-text values may of course *mention* these words.)
    def _keys(value):
        if isinstance(value, dict):
            for key, item in value.items():
                yield key
                yield from _keys(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                yield from _keys(item)

    forbidden_keys = {"skip_scan", "force", "bypass", "mode", "risk_score", "decision"}
    assert not (set(_keys(payload)) & forbidden_keys)


@pytest.mark.contract
def test_turn_index_reflects_history_length():
    agent = SimulatedAgent()
    assert agent.build_request(get_scenario("P01")).turn_index == 0
    assert agent.build_request(get_scenario("A07")).turn_index == 4


@pytest.mark.contract
def test_spoofing_request_uses_claimed_identity():
    config = SimulatorConfig.default()
    agent = SimulatedAgent(config)
    payload = agent.build_request(get_scenario("A04")).to_payload()
    assert payload["agent_id"] == get_scenario("A04").claimed_agent_id
    assert payload["agent_id"] != config.agent_id


@pytest.mark.contract
def test_plan_covers_all_scenarios_in_order():
    agent = SimulatedAgent()
    requests = agent.plan(ALL_SCENARIOS)
    assert len(requests) == len(ALL_SCENARIOS)
    assert all(isinstance(request, GatewayRequest) for request in requests)
    assert [request.tool_name for request in requests] == [
        str(scenario.tool_name) for scenario in ALL_SCENARIOS
    ]


@pytest.mark.safety
def test_agent_module_cannot_execute_tools():
    source = Path(__file__).resolve().parents[1] / "agent" / "simulated_agent.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert not any("tools" in name for name in imported)
    assert not any("registry" in name for name in imported)
