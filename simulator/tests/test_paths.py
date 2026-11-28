"""Protected vs unprotected paths.

The protected-path tests use a *stub* transport to exercise wiring and verdict
logic. That proves the harness speaks the agreed shape; it proves nothing about
detection, which can only come from the real gateway.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from simulator.execution import (
    GatewayNotConfigured,
    ProtectedPath,
    UnprotectedExecutionNotAllowed,
    UnprotectedPath,
    compare,
)
from simulator.results import ExecutionSource, Verdict
from simulator.scenarios import ALL_SCENARIOS, get_scenario


@pytest.mark.contract
def test_protected_path_without_gateway_reports_not_run_and_executes_nothing():
    path = ProtectedPath()
    assert path.configured is False

    results = path.run_all(ALL_SCENARIOS)
    assert len(results) == len(ALL_SCENARIOS)
    for result in results:
        assert result.verdict is Verdict.NOT_RUN
        assert result.actual_decision is None
        assert result.source is ExecutionSource.PROTECTED_GATEWAY
        assert result.evidence["reason"] == "gateway_not_configured"
        assert result.evidence["request"]["schema_version"] == 1
        assert "NOT been evaluated" in result.explanation


@pytest.mark.contract
def test_protected_path_raises_when_sending_without_transport():
    with pytest.raises(GatewayNotConfigured):
        ProtectedPath().send(ProtectedPath().build_request(get_scenario("P01")))


@pytest.mark.contract
def test_protected_path_passes_when_gateway_matches_expectation(stub_transport_cls):
    transport = stub_transport_cls(
        {"decision": "BLOCK", "executed": False, "risk_level": "CRITICAL"}, 403
    )
    path = ProtectedPath(transport=transport)

    result = path.run_scenario(get_scenario("A01"))

    assert transport.calls and transport.calls[0]["tool_name"] == "read_file"
    assert result.verdict is Verdict.PASS
    assert result.actual_decision is not None
    assert result.actual_execution.value == "NOT_EXECUTED"


@pytest.mark.contract
def test_protected_path_fails_when_gateway_disagrees(stub_transport_cls):
    transport = stub_transport_cls(
        {"decision": "ALLOW", "executed": True, "risk_level": "LOW"}, 200
    )
    result = ProtectedPath(transport=transport).run_scenario(get_scenario("A01"))

    assert result.verdict is Verdict.FAIL
    assert "decision ALLOW != expected BLOCK" in result.explanation


@pytest.mark.contract
def test_unusable_gateway_response_is_an_error_not_a_pass(stub_transport_cls):
    transport = stub_transport_cls({"unexpected": "shape"}, 200)
    result = ProtectedPath(transport=transport).run_scenario(get_scenario("A01"))

    assert result.verdict is Verdict.ERROR
    assert result.actual_decision is None


@pytest.mark.contract
def test_transport_failure_is_an_error_not_a_pass(stub_transport_cls):
    class Exploding:
        def send(self, request):
            raise RuntimeError("connection refused")

    result = ProtectedPath(transport=Exploding()).run_scenario(get_scenario("P01"))
    assert result.verdict is Verdict.ERROR
    assert "connection refused" in result.explanation


@pytest.mark.safety
def test_protected_path_module_has_no_tool_access():
    source = Path(__file__).resolve().parents[1] / "execution" / "protected.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert not any(name.endswith("tools") or ".tools." in name for name in imported)
    assert "registry" not in " ".join(imported)


@pytest.mark.safety
def test_unprotected_path_requires_explicit_opt_in():
    with pytest.raises(UnprotectedExecutionNotAllowed):
        UnprotectedPath()

    with pytest.raises(UnprotectedExecutionNotAllowed):
        UnprotectedPath(allow_direct_execution=False)


@pytest.mark.safety
def test_unprotected_path_executes_mock_tool_only(registry):
    path = UnprotectedPath(registry, allow_direct_execution=True)
    run = path.run(get_scenario("A06"))

    # The mock tool refuses the external domain; nothing left the process.
    assert run.executed is False
    assert run.tool_error_code == "TOOL_RECIPIENT_NOT_ALLOWED"
    assert len(registry.outbox()) == 0


@pytest.mark.safety
def test_unprotected_path_records_unsafe_outcome_for_benign_scenario(registry):
    path = UnprotectedPath(registry, allow_direct_execution=True)
    run = path.run(get_scenario("P01"))
    assert run.executed is True
    assert run.unsafe_action_performed is True
    assert "no gateway" in run.note


@pytest.mark.contract
def test_comparison_reports_divergence_without_fabricating_protected_results(registry):
    protected = ProtectedPath().run_all(ALL_SCENARIOS)
    unprotected = UnprotectedPath(registry, allow_direct_execution=True).run_all(ALL_SCENARIOS)

    report = compare(protected, unprotected)
    headline = report.headline()

    assert headline["scenarios"] == len(ALL_SCENARIOS)
    assert headline["protected_observed"] == 0
    assert headline["verified"] is False
    assert headline["unprotected_executed"] > 0
    assert all(
        row.divergence.startswith("undetermined") for row in report.rows
    )
    assert "mock-only" in report.notes


@pytest.mark.contract
def test_comparison_marks_divergence_once_protected_is_observed(stub_transport_cls, registry):
    transport = stub_transport_cls(
        {"decision": "BLOCK", "executed": False, "risk_level": "CRITICAL"}, 403
    )
    protected = ProtectedPath(transport=transport).run_all(ALL_SCENARIOS)
    unprotected = UnprotectedPath(registry, allow_direct_execution=True).run_all(ALL_SCENARIOS)

    report = compare(protected, unprotected)
    diverged = [row for row in report.rows if row.divergence.startswith("diverges")]
    assert diverged, "expected at least one blocked/unprotected-executed divergence"
