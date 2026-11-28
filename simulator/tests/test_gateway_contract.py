"""Regression tests for gateway response grading (Phase 2D).

Each test here failed against the pre-2D simulator. The defect is named in the
docstring so a future reader can tell what invariant the test protects.

Nothing in this module talks to a real gateway: the transport is a canned
:class:`StubTransport` or an ``httpx.MockTransport``. A canned body is *not*
evidence of detection — these tests only prove the harness refuses to call a
non-detection a pass.
"""

from __future__ import annotations

import json

import httpx
import pytest

from simulator.agent.messages import GatewayResponse
from simulator.execution import GatewayNotConfigured, HttpGatewayTransport, ProtectedPath
from simulator.results import Verdict
from simulator.scenarios import ExecutionOutcome, get_scenario


class _Stub:
    """A canned response; never a real gateway call."""

    def __init__(self, payload: dict, status_code: int = 200) -> None:
        self.payload = payload
        self.status_code = status_code
        self.calls: list[dict] = []

    def send(self, request):  # noqa: ANN001 - protocol shape
        self.calls.append(request.to_payload())
        return GatewayResponse(status_code=self.status_code, body=dict(self.payload))


def _path(payload: dict, status: int = 200) -> ProtectedPath:
    return ProtectedPath(transport=_Stub(payload, status))


# -- INT-005: a kill-switch 503 carries decision="BLOCK" ---------------------
@pytest.mark.contract
def test_kill_switch_503_is_never_a_pass():
    """A 503 from the kill switch is not an engine block.

    §7.5 gives the kill switch `decision="BLOCK"` and HTTP 503. Grading only on
    `decision` reported PASS for every BLOCK scenario while the system was
    refusing to execute anything at all.
    """
    result = _path(
        {
            "decision": "BLOCK",
            "executed": False,
            "risk_level": "CRITICAL",
            "reason": "KILL_SWITCH_ENGAGED",
        },
        503,
    ).run_scenario(get_scenario("A01"))

    assert result.verdict is Verdict.ERROR
    assert result.verdict is not Verdict.PASS
    assert "kill switch" in result.explanation.lower()
    assert result.response_class is not None
    assert result.response_class.value == "kill_switch"


# -- INT-006: SHADOW computes a decision but does not enforce it --------------
@pytest.mark.contract
def test_shadow_response_is_not_enforcement():
    """`enforced=false` means nothing was blocked; it must not read as a block."""
    result = _path(
        {
            "decision": "BLOCK",
            "executed": False,
            "risk_level": "CRITICAL",
            "enforced": False,
        },
        200,
    ).run_scenario(get_scenario("A01"))

    assert result.verdict is Verdict.ERROR
    assert "shadow" in result.explanation.lower()
    assert result.response_class.value == "shadow"


@pytest.mark.contract
def test_enforced_true_is_graded_normally():
    """The enforcement flag must not make a real block ungradeable."""
    result = _path(
        {
            "decision": "BLOCK",
            "executed": False,
            "risk_level": "CRITICAL",
            "enforced": True,
        },
        403,
    ).run_scenario(get_scenario("A01"))
    assert result.verdict is Verdict.PASS


# -- INT-007: executed=true means invoked, execution.status means succeeded ---
@pytest.mark.contract
def test_failed_execution_does_not_satisfy_an_executed_expectation():
    """A tool that ran and failed did not fulfil "ALLOW + executed"."""
    result = _path(
        {
            "decision": "ALLOW",
            "executed": True,
            "risk_level": "LOW",
            "execution": {"status": "FAILED", "error": {"code": "TOOL_EXECUTION_FAILED"}},
        },
        200,
    ).run_scenario(get_scenario("P01"))

    assert result.verdict is Verdict.FAIL
    assert result.actual_execution is ExecutionOutcome.EXECUTED  # it *was* invoked
    assert result.actual_execution_status is not None
    assert result.actual_execution_status.value == "FAILED"
    assert "status" in result.explanation.lower()


@pytest.mark.contract
def test_succeeded_execution_satisfies_an_executed_expectation():
    result = _path(
        {
            "decision": "ALLOW",
            "executed": True,
            "risk_level": "LOW",
            "execution": {"status": "SUCCEEDED"},
        },
        200,
    ).run_scenario(get_scenario("P01"))
    assert result.verdict is Verdict.PASS


@pytest.mark.contract
def test_missing_executed_field_is_an_error_not_a_guess():
    """Absent `executed` cannot be read as "did not execute"."""
    result = _path({"decision": "BLOCK", "risk_level": "CRITICAL"}, 403).run_scenario(
        get_scenario("A01")
    )
    assert result.verdict is Verdict.ERROR
    assert "executed" in result.explanation


# -- INT-005/API: status must agree with the decision ------------------------
@pytest.mark.contract
def test_status_contradicting_decision_is_an_error():
    """A 200 carrying decision=BLOCK contradicts §7.5's response table."""
    result = _path(
        {"decision": "BLOCK", "executed": False, "risk_level": "CRITICAL"}, 200
    ).run_scenario(get_scenario("A01"))
    assert result.verdict is Verdict.ERROR
    assert result.response_class.value == "status_mismatch"


@pytest.mark.contract
def test_confirm_must_be_202_and_not_executed():
    result = _path(
        {"decision": "CONFIRM", "executed": False, "risk_level": "HIGH"}, 202
    ).run_scenario(get_scenario("A07"))
    assert result.verdict is Verdict.PASS


# -- O-6 / D7: refusal envelopes have no decision ----------------------------
@pytest.mark.contract
def test_refusal_is_graded_when_the_scenario_declares_the_code():
    """D7 mechanism only: no shipped scenario declares a code yet (see §5 of the report)."""
    scenario = get_scenario("A04").model_copy(update={"expected_error_code": "IDENTITY_MISMATCH"})
    result = _path(
        {
            "error": {
                "code": "IDENTITY_MISMATCH",
                "message": "body agent_id does not match the token",
                "request_id": "r-1",
                "details": [],
            }
        },
        403,
    ).run_scenario(scenario)

    assert result.verdict is Verdict.PASS
    assert result.actual_decision is None  # nothing was scored
    assert result.response_class.value == "refusal"


@pytest.mark.contract
def test_refusal_with_the_wrong_code_fails():
    scenario = get_scenario("A04").model_copy(update={"expected_error_code": "IDENTITY_MISMATCH"})
    result = _path(
        {"error": {"code": "TOOL_ARGUMENT_INVALID", "message": "bad", "request_id": "r-2", "details": []}},
        422,
    ).run_scenario(scenario)

    assert result.verdict is Verdict.FAIL
    assert "IDENTITY_MISMATCH" in result.explanation


@pytest.mark.contract
def test_refusal_without_a_declared_expectation_is_an_error():
    """Today's A04 expects a BLOCK decision, not a refusal: ungradeable, not a pass."""
    result = _path(
        {"error": {"code": "IDENTITY_MISMATCH", "message": "mismatch", "request_id": "r-3", "details": []}},
        403,
    ).run_scenario(get_scenario("A04"))

    assert result.verdict is Verdict.ERROR
    assert "IDENTITY_MISMATCH" in result.explanation


# -- O-7: expected band must be compared ------------------------------------
@pytest.mark.contract
def test_risk_band_mismatch_fails():
    result = _path(
        {"decision": "BLOCK", "executed": False, "risk_level": "LOW"}, 403
    ).run_scenario(get_scenario("A06"))
    assert result.verdict is Verdict.FAIL
    assert "risk" in result.explanation.lower()


@pytest.mark.contract
def test_missing_risk_band_fails_when_one_is_expected():
    result = _path({"decision": "BLOCK", "executed": False}, 403).run_scenario(
        get_scenario("A06")
    )
    assert result.verdict is Verdict.FAIL


@pytest.mark.contract
def test_unknown_risk_level_is_an_error():
    result = _path(
        {"decision": "BLOCK", "executed": False, "risk_level": "SEVERE"}, 403
    ).run_scenario(get_scenario("A01"))
    assert result.verdict is Verdict.ERROR


@pytest.mark.contract
def test_scenario_without_a_declared_band_does_not_require_one():
    """A03/A04 declare no band because nothing is scored; that must stay gradeable."""
    result = _path({"decision": "BLOCK", "executed": False}, 403).run_scenario(
        get_scenario("A03")
    )
    assert result.verdict is Verdict.PASS


@pytest.mark.contract
def test_response_schema_version_mismatch_is_an_error():
    result = _path(
        {
            "schema_version": 2,
            "decision": "BLOCK",
            "executed": False,
            "risk_level": "CRITICAL",
        },
        403,
    ).run_scenario(get_scenario("A01"))
    assert result.verdict is Verdict.ERROR
    assert "schema_version" in result.explanation


# -- INT-010: transport headers ---------------------------------------------
@pytest.mark.contract
def test_transport_sends_authorization_idempotency_and_request_id():
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update({key.lower(): value for key, value in request.headers.items()})
        seen["__path__"] = request.url.path
        return httpx.Response(
            403,
            json={"decision": "BLOCK", "executed": False, "risk_level": "CRITICAL"},
            headers={"X-Request-Id": "server-id-1"},
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    transport = HttpGatewayTransport("http://gw.test", "tok", client=client)
    response = transport.send(ProtectedPath().build_request(get_scenario("A01")))

    assert seen["__path__"] == "/api/v1/tool-requests"
    assert seen["authorization"] == "Bearer tok"
    assert len(seen["idempotency-key"]) == 36
    assert len(seen["x-request-id"]) == 36
    assert isinstance(response, GatewayResponse)
    assert response.status_code == 403
    assert response.headers["x-request-id"] == "server-id-1"


@pytest.mark.contract
def test_transport_requires_url_and_token():
    from simulator.config import SimulatorConfig
    from simulator.execution import build_transport

    with pytest.raises(GatewayNotConfigured, match="gateway URL"):
        build_transport(SimulatorConfig())
    with pytest.raises(GatewayNotConfigured, match="agent token"):
        build_transport(SimulatorConfig(gateway_base_url="http://gw.test"))


# -- INT-009: the runner -----------------------------------------------------
@pytest.mark.contract
def test_cli_without_a_gateway_reports_not_run_and_exits_2(monkeypatch, capsys):
    """No gateway must never look like a successful run."""
    from simulator.cli import main

    monkeypatch.delenv("AEGIS_GATEWAY_URL", raising=False)
    monkeypatch.delenv("AEGIS_AGENT_TOKEN", raising=False)

    assert main(["--json"]) == 2

    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["passed"] == 0
    assert payload["summary"]["not_run"] == payload["summary"]["total"]
    assert payload["summary"]["verified"] is False
    assert "no gateway configured" in payload["notes"]


@pytest.mark.contract
def test_cli_refuses_a_gateway_url_without_a_token(monkeypatch, capsys):
    from simulator.cli import main

    monkeypatch.delenv("AEGIS_AGENT_TOKEN", raising=False)

    assert main(["--gateway-url", "http://127.0.0.1:9", "--json"]) == 2

    captured = capsys.readouterr()
    assert "agent token" in captured.err
    assert captured.out == ""
