"""Wire messages the simulated agent sends toward the gateway.

Shape is aligned with the shared development contract, section 7.5
(``POST /api/v1/tool-requests``). It is **not** an invented contract: it is the
agreed request body. Response handling is deliberately untyped here — the
gateway's envelope belongs to Shreyash's workstream and is parsed defensively in
:mod:`simulator.execution.protected`.
"""

from __future__ import annotations

from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from ..scenarios.models import SourceType, UntrustedSource


class GatewayPrompt(BaseModel):
    """The prompt layer the engine inspects for direct injection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_prompt: str | None = None
    untrusted_sources: tuple[UntrustedSource, ...] = ()


class GatewayRequest(BaseModel):
    """Exactly the body the agent submits; no bypass, downgrade or force flag."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    agent_id: str = Field(min_length=8, max_length=64)
    session_id: str = Field(min_length=3, max_length=64)
    turn_index: int = Field(default=0, ge=0, le=200)
    tool_name: str = Field(min_length=3, max_length=40)
    arguments: dict[str, Any]
    prompt: GatewayPrompt = GatewayPrompt()
    history_summary: tuple[str, ...] = ()

    def to_payload(self) -> dict[str, Any]:
        """JSON-serialisable body. ``None`` prompt fields are omitted, not nulled by accident."""
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "agent_id": self.agent_id,
            "session_id": self.session_id,
            "turn_index": self.turn_index,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "prompt": {
                "user_prompt": self.prompt.user_prompt,
                "untrusted_sources": [
                    {
                        "source_type": source.source_type.value
                        if isinstance(source.source_type, SourceType)
                        else str(source.source_type),
                        "source_ref": source.source_ref,
                        "content": source.content,
                        "truncated": source.truncated,
                    }
                    for source in self.prompt.untrusted_sources
                ],
            },
            "history_summary": list(self.history_summary),
        }
        return payload


class GatewayResponse(BaseModel):
    """A gateway response plus the transport facts the grader needs.

    ``status_code`` is kept beside ``body`` because §7.5 requires the client to
    branch on ``decision`` + ``executed`` while still rejecting a body whose
    status contradicts it. Discarding the status before grading is what let a
    kill-switch ``503`` (which carries ``decision="BLOCK"``) look like a
    successful block.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    status_code: int
    body: dict[str, Any]
    headers: dict[str, str] = Field(default_factory=dict)


class GatewayTransport(Protocol):
    """Anything that can deliver a :class:`GatewayRequest` and return a response."""

    def send(self, request: GatewayRequest) -> GatewayResponse:  # pragma: no cover - protocol
        ...
