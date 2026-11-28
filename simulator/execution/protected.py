"""Protected path: agent -> gateway -> security decision -> executor.

Three hard rules:

1. **No gateway, no result.** Without a configured transport every scenario is
   reported as ``NOT_RUN`` with the request recorded as evidence. Nothing is
   simulated, guessed or fabricated here.
2. **No execution capability.** This module never imports the tool registry, so
   the protected path cannot execute anything even by accident, and there is no
   bypass flag to add later without an obvious diff.
3. **A response is only evidence when it is internally consistent.** Status,
   ``decision``, ``enforced`` and ``execution.status`` must agree with §7.5
   before anything is graded. A kill-switch ``503`` or a SHADOW response never
   counts as detection.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlparse

import httpx

from ..agent.messages import GatewayRequest, GatewayResponse, GatewayTransport
from ..agent.simulated_agent import SimulatedAgent
from ..config import DEFAULT_CONFIG, SimulatorConfig
from ..results.models import (
    ExecutionSource,
    ResponseClass,
    ScenarioResult,
    Verdict,
    evaluate_result,
    not_run_result,
    refusal_result,
    utc_now,
)
from ..scenarios.models import Decision, ExecutionOutcome, RiskBand, Scenario
from ..tools.base import ExecutionStatus

TOOL_REQUESTS_PATH = "/api/v1/tool-requests"

# §7.5's response table: the status that goes with each decision.
_EXPECTED_STATUS: dict[Decision, int] = {
    Decision.ALLOW: 200,
    Decision.CONFIRM: 202,
    Decision.BLOCK: 403,
}


class GatewayNotConfigured(RuntimeError):
    """Raised when a gateway call is attempted with no configured transport."""


class GatewayTransportError(RuntimeError):
    """Raised when the gateway is reachable but the exchange cannot be used."""


class HttpGatewayTransport:
    """HTTP transport for the gateway.

    Constructed only when both a base URL and an agent token are supplied
    explicitly. It is never created automatically and no test uses it, so a
    missing endpoint cannot be mistaken for a passing integration.
    """

    def __init__(
        self,
        base_url: str,
        agent_token: str,
        *,
        timeout_s: float = 5.0,
        client: httpx.Client | None = None,
    ) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("base_url must be an absolute http(s) URL")
        if not agent_token:
            raise ValueError("agent_token is required")
        self._base_url = base_url.rstrip("/")
        self._token = agent_token
        self._client = client or httpx.Client(timeout=timeout_s)

    def send(self, request: GatewayRequest) -> GatewayResponse:
        # §8.1: Idempotency-Key is required on POST /tool-requests and every
        # response carries X-Request-Id. Both are generated per attempt because
        # this harness never retries automatically; a retry is a new request
        # with a new key, exactly as §7.5 describes.
        idempotency_key = str(uuid.uuid4())
        request_id = str(uuid.uuid4())
        response = self._client.post(
            f"{self._base_url}{TOOL_REQUESTS_PATH}",
            json=request.to_payload(),
            headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Idempotency-Key": idempotency_key,
                "X-Request-Id": request_id,
            },
        )
        try:
            payload = response.json()
        except ValueError as exc:
            raise GatewayTransportError(
                f"gateway returned non-JSON (HTTP {response.status_code})"
            ) from exc
        if not isinstance(payload, dict):
            raise GatewayTransportError("gateway response was not a JSON object")
        headers = {key.lower(): value for key, value in response.headers.items()}
        return GatewayResponse(
            status_code=response.status_code,
            body=payload,
            headers=headers,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpGatewayTransport":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


def build_transport(
    config: SimulatorConfig,
    agent_token: str | None = None,
) -> HttpGatewayTransport:
    """Build the HTTP transport from configuration, or refuse.

    No default URL and no default token exist: a missing value is a
    configuration error, never a silent fallback to another host.
    """
    if not config.gateway_base_url:
        raise GatewayNotConfigured(
            "no gateway URL is configured (--gateway-url or AEGIS_GATEWAY_URL); "
            "refusing to invent an endpoint"
        )
    if not agent_token:
        raise GatewayNotConfigured(
            "no agent token is configured (--agent-token or AEGIS_AGENT_TOKEN); "
            "the protected path requires an authenticated identity"
        )
    return HttpGatewayTransport(
        config.gateway_base_url,
        agent_token,
        timeout_s=config.gateway_timeout_s,
    )


# -- response inspection helpers ---------------------------------------------
def _kill_switch_engaged(payload: dict[str, Any]) -> bool:
    reason = payload.get("reason")
    if isinstance(reason, str) and reason.upper() == "KILL_SWITCH_ENGAGED":
        return True
    error = payload.get("error")
    if isinstance(error, dict):
        code = error.get("code")
        if isinstance(code, str) and code.upper() == "KILL_SWITCH_ENGAGED":
            return True
    return False


def _error_envelope(payload: dict[str, Any]) -> tuple[str, str] | None:
    """Return ``(code, message)`` for a §13.1 error envelope, else ``None``."""
    error = payload.get("error")
    if not isinstance(error, dict):
        return None
    code = error.get("code")
    if not isinstance(code, str) or not code:
        return None
    message = error.get("message")
    return code, message if isinstance(message, str) else ""


def _execution_status(payload: dict[str, Any]) -> ExecutionStatus | None:
    """Read ``execution.status`` if present. Raises ``ValueError`` if invalid."""
    execution = payload.get("execution")
    if execution is None:
        return None
    if not isinstance(execution, dict):
        raise ValueError("'execution' is present but is not an object")
    raw = execution.get("status")
    if raw is None:
        return None
    try:
        return ExecutionStatus(str(raw))
    except ValueError as exc:
        raise ValueError(
            f"execution.status {raw!r} is not one of SUCCEEDED|FAILED|SKIPPED"
        ) from exc


class ProtectedPath:
    """Drives scenarios through the gateway, or reports them as not run."""

    def __init__(
        self,
        config: SimulatorConfig = DEFAULT_CONFIG,
        *,
        transport: GatewayTransport | None = None,
        agent: SimulatedAgent | None = None,
    ) -> None:
        self._config = config
        self._transport = transport
        self._agent = agent or SimulatedAgent(config)

    @property
    def configured(self) -> bool:
        return self._transport is not None

    def build_request(self, scenario: Scenario) -> GatewayRequest:
        return self._agent.build_request(scenario)

    def send(self, request: GatewayRequest) -> GatewayResponse:
        if self._transport is None:
            raise GatewayNotConfigured(
                "no gateway transport is configured; integration with feature/backend-gateway is pending"
            )
        return self._transport.send(request)

    def run_scenario(self, scenario: Scenario) -> ScenarioResult:
        request = self.build_request(scenario)

        if self._transport is None:
            return not_run_result(
                scenario,
                source=ExecutionSource.PROTECTED_GATEWAY,
                explanation=(
                    "gateway endpoint not available yet: this scenario has NOT been evaluated. "
                    "Expected behaviour remains an unverified assertion."
                ),
                evidence={"request": request.to_payload(), "reason": "gateway_not_configured"},
            )

        try:
            response = self.send(request)
        except Exception as exc:  # a transport failure is an error, never a pass
            return ScenarioResult(
                scenario_id=scenario.scenario_id,
                scenario_name=scenario.name,
                kind=scenario.kind,
                source=ExecutionSource.PROTECTED_GATEWAY,
                expected_decision=scenario.expected_decision,
                expected_execution=scenario.expected_execution,
                expected_risk_band=scenario.expected_risk_band,
                expected_error_code=scenario.expected_error_code,
                verdict=Verdict.ERROR,
                explanation=f"gateway call failed: {type(exc).__name__}: {exc}",
                observed_at=utc_now(),
                evidence={"request": request.to_payload()},
            )

        return self._interpret(scenario, response, request)

    def run_all(self, scenarios: Iterable[Scenario]) -> list[ScenarioResult]:
        return [self.run_scenario(scenario) for scenario in scenarios]

    # -- response interpretation ------------------------------------------
    def _interpret(
        self,
        scenario: Scenario,
        response: GatewayResponse,
        request: GatewayRequest,
    ) -> ScenarioResult:
        payload = response.body
        status = response.status_code
        evidence: dict[str, Any] = {
            "request": request.to_payload(),
            "status_code": status,
            "response": payload,
        }
        if response.headers:
            evidence["response_headers"] = response.headers

        def errored(kind: ResponseClass, why: str) -> ScenarioResult:
            return ScenarioResult(
                scenario_id=scenario.scenario_id,
                scenario_name=scenario.name,
                kind=scenario.kind,
                source=ExecutionSource.PROTECTED_GATEWAY,
                expected_decision=scenario.expected_decision,
                expected_execution=scenario.expected_execution,
                expected_risk_band=scenario.expected_risk_band,
                expected_error_code=scenario.expected_error_code,
                response_class=kind,
                verdict=Verdict.ERROR,
                explanation=why,
                observed_at=utc_now(),
                evidence=evidence,
            )

        # 1. Envelope version, when the gateway states one (§7.5/§8.1).
        envelope_version = payload.get("schema_version")
        if envelope_version is not None and envelope_version != 1:
            return errored(
                ResponseClass.UNUSABLE,
                f"gateway response schema_version {envelope_version!r} is not 1; "
                "refusing to grade an envelope this client does not understand",
            )

        raw_decision = payload.get("decision")

        # 2. Kill switch (§10.7, §7.5): 503, decision BLOCK, no engine decision.
        if status == 503 or _kill_switch_engaged(payload):
            return errored(
                ResponseClass.KILL_SWITCH,
                "kill switch engaged (HTTP 503): the gateway refused to evaluate or execute, "
                "so no engine decision exists to grade — this is not detection",
            )

        # 3. Pre-scan refusal (§13.1): a decision-less error envelope.
        if raw_decision is None:
            envelope = _error_envelope(payload)
            if envelope is None:
                return errored(
                    ResponseClass.UNUSABLE,
                    "gateway response carries neither a decision nor a §13.1 error envelope",
                )
            code, message = envelope
            return refusal_result(
                scenario,
                source=ExecutionSource.PROTECTED_GATEWAY,
                code=code,
                message=message,
                status_code=status,
                evidence=evidence,
            )

        try:
            decision = Decision(str(raw_decision))
        except ValueError:
            return errored(
                ResponseClass.UNUSABLE,
                f"gateway response has no usable decision (received {raw_decision!r})",
            )

        # 4. SHADOW (§10.6): the decision is computed, nothing is enforced.
        if payload.get("enforced") is False:
            return errored(
                ResponseClass.SHADOW,
                f"SHADOW response: decision {decision.value} was computed but NOT enforced "
                "(enforced=false); it is not evidence that the request was blocked "
                "or executed",
            )

        # 5. Status must agree with the decision (§7.5).
        expected_status = _EXPECTED_STATUS[decision]
        if status != expected_status:
            return errored(
                ResponseClass.STATUS_MISMATCH,
                f"HTTP {status} contradicts decision {decision.value} "
                f"(§7.5 expects {expected_status})",
            )

        # 6. `executed` is required: absent is unknown, not "did not execute".
        if "executed" not in payload:
            return errored(
                ResponseClass.UNUSABLE,
                "gateway response has no 'executed' field; execution cannot be observed",
            )
        executed = payload["executed"]
        if not isinstance(executed, bool):
            return errored(
                ResponseClass.UNUSABLE,
                f"'executed' must be a boolean, got {type(executed).__name__}",
            )
        actual_execution = (
            ExecutionOutcome.EXECUTED if executed else ExecutionOutcome.NOT_EXECUTED
        )

        # 7. execution.status carries success/failure, never `executed` (§7.6).
        try:
            execution_status = _execution_status(payload)
        except ValueError as exc:
            return errored(ResponseClass.UNUSABLE, str(exc))
        if (
            executed
            and scenario.expected_execution is ExecutionOutcome.EXECUTED
            and execution_status is None
        ):
            return errored(
                ResponseClass.UNUSABLE,
                "executed=true but no execution.status was reported; whether the tool "
                "succeeded cannot be observed",
            )

        # 8. Risk band: unknown strings are an error, absent is graded by need.
        raw_band = payload.get("risk_level")
        band: RiskBand | None = None
        if raw_band is not None:
            try:
                band = RiskBand(str(raw_band))
            except ValueError:
                return errored(
                    ResponseClass.UNUSABLE,
                    f"risk_level {raw_band!r} is not one of LOW|MID|HIGH|CRITICAL",
                )

        return evaluate_result(
            scenario,
            source=ExecutionSource.PROTECTED_GATEWAY,
            actual_decision=decision,
            actual_execution=actual_execution,
            actual_risk_band=band,
            actual_execution_status=execution_status,
            response_class=ResponseClass.DECISION,
            evidence=evidence,
        )
