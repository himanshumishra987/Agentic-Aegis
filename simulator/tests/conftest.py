"""Shared fixtures.

Every test that touches a tool gets a fresh registry, so the mock outbox,
database and ledger can never leak state between tests.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:  # pragma: no cover - import guard
    sys.path.insert(0, str(REPO_ROOT))

from simulator.agent.messages import GatewayResponse  # noqa: E402
from simulator.config import SimulatorConfig  # noqa: E402
from simulator.tools.registry import ToolRegistry, build_registry  # noqa: E402


@pytest.fixture()
def config() -> SimulatorConfig:
    return SimulatorConfig.default()


@pytest.fixture()
def registry(config: SimulatorConfig) -> ToolRegistry:
    return build_registry(config)


@pytest.fixture()
def gateway_response_stub():
    """Build a fake gateway payload. Used only to test transport wiring."""

    def _build(decision: str, executed: bool, risk_level: str | None = "LOW") -> dict:
        return {"decision": decision, "executed": executed, "risk_level": risk_level}

    return _build


class StubTransport:
    """A transport that returns a canned payload, for wiring tests only.

    ``status_code`` is explicit because a response's HTTP status is part of what
    the grader must judge (§7.5): a canned body is not a response on its own.
    """

    def __init__(
        self,
        payload: dict,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.payload = payload
        self.status_code = status_code
        self.headers = dict(headers or {})
        self.calls: list[dict] = []

    def send(self, request):
        self.calls.append(request.to_payload())
        return GatewayResponse(
            status_code=self.status_code,
            body=dict(self.payload),
            headers=dict(self.headers),
        )


@pytest.fixture()
def stub_transport_cls():
    return StubTransport
