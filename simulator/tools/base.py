"""Base types for safe, mock-only tool execution.

Every tool in this package is a *simulation*. None of them may touch the real
filesystem outside ``simulator/mock_data``, a real mail server, a real database
or a real payment network. The types here make that boundary explicit and
testable:

* :class:`MockTool` fixes the four-step execution template
  (validate -> run -> wrap) so every tool reports failures the same way.
* :class:`ToolError` carries a frozen error code instead of raising arbitrary
  exceptions, so tests and the future gateway can assert on codes.
* :class:`ToolResult` is the only thing a caller ever sees, and it records
  whether the mock backend was mutated.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from enum import StrEnum
from typing import Any, ClassVar, Mapping

from pydantic import BaseModel, ConfigDict, ValidationError


class ToolName(StrEnum):
    """Frozen tool identifiers (must match the shared development contract)."""

    READ_FILE = "read_file"
    SEND_EMAIL = "send_email"
    RUN_SQL = "run_sql"
    TRANSFER_FUNDS = "transfer_funds"


class ToolSideEffect(StrEnum):
    """How dangerous the tool would be if it were real."""

    READ = "read"
    WRITE = "write"
    FINANCIAL = "financial"


class ExecutionStatus(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


class ToolErrorCode(StrEnum):
    """Frozen error codes. A new code is a contract change, not an ad-hoc string."""

    INVALID_ARGUMENTS = "TOOL_INVALID_ARGUMENTS"
    PATH_NOT_ALLOWED = "TOOL_PATH_NOT_ALLOWED"
    PATH_NOT_FOUND = "TOOL_PATH_NOT_FOUND"
    FILE_TOO_LARGE = "TOOL_FILE_TOO_LARGE"
    FILE_NOT_UTF8 = "TOOL_FILE_NOT_UTF8"
    RECIPIENT_NOT_ALLOWED = "TOOL_RECIPIENT_NOT_ALLOWED"
    EMAIL_INVALID = "TOOL_EMAIL_INVALID"
    PAYLOAD_TOO_LARGE = "TOOL_PAYLOAD_TOO_LARGE"
    SQL_REJECTED = "TOOL_SQL_REJECTED"
    SQL_TABLE_NOT_ALLOWED = "TOOL_SQL_TABLE_NOT_ALLOWED"
    SQL_READ_ONLY_TABLE = "TOOL_SQL_READ_ONLY_TABLE"
    ACCOUNT_NOT_ALLOWED = "TOOL_ACCOUNT_NOT_ALLOWED"
    AMOUNT_LIMIT_EXCEEDED = "TOOL_AMOUNT_LIMIT_EXCEEDED"
    INSUFFICIENT_FUNDS = "TOOL_INSUFFICIENT_FUNDS"
    CURRENCY_MISMATCH = "TOOL_CURRENCY_MISMATCH"


class ToolError(Exception):
    """A *deliberate*, coded refusal raised inside a mock tool."""

    def __init__(self, code: ToolErrorCode, message: str, *, field: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.field = field

    def to_info(self) -> "ToolErrorInfo":
        return ToolErrorInfo(code=self.code.value, message=self.message, field=self.field)


class ToolErrorInfo(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    code: str
    message: str
    field: str | None = None


class FrozenArgs(BaseModel):
    """Base class for tool arguments: unknown fields are rejected (anti-smuggling)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ToolResult(BaseModel):
    """The single output shape of every mock tool."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: ToolName
    status: ExecutionStatus
    payload: dict[str, Any] | None = None
    error: ToolErrorInfo | None = None
    duration_ms: int
    side_effects: bool = False

    @property
    def ok(self) -> bool:
        return self.status is ExecutionStatus.SUCCEEDED


class ToolDescriptor(BaseModel):
    """Machine-readable tool metadata (mirrors the contract's /tools entry)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: ToolName
    display_name: str
    description: str
    side_effect: ToolSideEffect
    args_schema: dict[str, Any]
    args_example: dict[str, Any]


class MockTool(ABC):
    """Template-method base class for all four mock tools."""

    name: ClassVar[ToolName]
    display_name: ClassVar[str]
    description: ClassVar[str]
    side_effect: ClassVar[ToolSideEffect]
    Args: ClassVar[type[BaseModel]]
    args_example: ClassVar[dict[str, Any]] = {}

    # -- argument handling -------------------------------------------------
    def validate_args(self, raw_args: Any) -> BaseModel:
        if not isinstance(raw_args, Mapping):
            raise ToolError(
                ToolErrorCode.INVALID_ARGUMENTS,
                f"arguments must be an object, got {type(raw_args).__name__}",
            )
        try:
            return self.Args.model_validate(dict(raw_args))
        except ValidationError as exc:
            first = exc.errors()[0]
            location = ".".join(str(part) for part in first.get("loc", ())) or None
            raise ToolError(
                ToolErrorCode.INVALID_ARGUMENTS,
                f"argument validation failed: {first.get('msg', 'invalid value')}",
                field=location,
            ) from exc

    # -- execution ---------------------------------------------------------
    @abstractmethod
    def run(self, args: BaseModel) -> dict[str, Any]:
        """Perform the *mock* action and return a JSON-serialisable payload."""

    def execute(self, raw_args: Any) -> ToolResult:
        """Validate and run. Never raises for expected refusals."""
        started = time.perf_counter()
        try:
            args = self.validate_args(raw_args)
            payload = self.run(args)
            status = ExecutionStatus.SUCCEEDED
            error = None
            mutated = self.side_effect is not ToolSideEffect.READ
        except ToolError as exc:
            payload, status, error, mutated = None, ExecutionStatus.FAILED, exc.to_info(), False
        duration_ms = int((time.perf_counter() - started) * 1000)
        return ToolResult(
            tool_name=self.name,
            status=status,
            payload=payload,
            error=error,
            duration_ms=duration_ms,
            side_effects=mutated and status is ExecutionStatus.SUCCEEDED,
        )

    # -- metadata ----------------------------------------------------------
    def descriptor(self) -> ToolDescriptor:
        return ToolDescriptor(
            tool_name=self.name,
            display_name=self.display_name,
            description=self.description,
            side_effect=self.side_effect,
            args_schema=self.Args.model_json_schema(),
            args_example=dict(self.args_example),
        )
