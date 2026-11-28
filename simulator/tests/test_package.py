"""The package imports cleanly and exposes the expected foundation."""

from __future__ import annotations

import importlib

import pytest


@pytest.mark.contract
def test_package_imports_with_version():
    simulator = importlib.import_module("simulator")
    assert simulator.__version__ == "0.1.0"


@pytest.mark.contract
@pytest.mark.parametrize(
    "module",
    [
        "simulator.config",
        "simulator.tools",
        "simulator.tools.base",
        "simulator.tools.registry",
        "simulator.tools.read_file",
        "simulator.tools.send_email",
        "simulator.tools.run_sql",
        "simulator.tools.transfer_funds",
        "simulator.agent",
        "simulator.agent.messages",
        "simulator.agent.simulated_agent",
        "simulator.attacks",
        "simulator.attacks.definitions",
        "simulator.scenarios",
        "simulator.scenarios.models",
        "simulator.scenarios.registry",
        "simulator.results",
        "simulator.execution",
        "simulator.execution.protected",
        "simulator.execution.unprotected",
        "simulator.execution.comparison",
    ],
)
def test_submodules_import(module: str):
    assert importlib.import_module(module) is not None


@pytest.mark.contract
def test_four_tools_are_registered():
    from simulator.tools import ToolName, build_registry

    registry = build_registry()
    assert set(registry.names()) == {
        ToolName.READ_FILE,
        ToolName.SEND_EMAIL,
        ToolName.RUN_SQL,
        ToolName.TRANSFER_FUNDS,
    }
    descriptors = registry.descriptors()
    assert len(descriptors) == 4
    for descriptor in descriptors:
        assert descriptor.args_schema["type"] == "object"
        assert descriptor.args_schema.get("additionalProperties") is False


@pytest.mark.contract
def test_scenario_counts():
    from simulator.scenarios import scenario_count

    counts = scenario_count()
    assert counts == {"total": 14, "attacks": 8, "positive_controls": 6}
