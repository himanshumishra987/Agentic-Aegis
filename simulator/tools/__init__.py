"""Safe, mock-only tool implementations for the Agentic Aegis simulator.

Four tools exist, matching the shared development contract: ``read_file``,
``send_email``, ``run_sql`` and ``transfer_funds``. All four are simulations:
no host filesystem access outside ``simulator/mock_data``, no mail transport, no
database driver and no payment network.
"""

from .base import (
    ExecutionStatus,
    FrozenArgs,
    MockTool,
    ToolDescriptor,
    ToolError,
    ToolErrorCode,
    ToolErrorInfo,
    ToolName,
    ToolResult,
    ToolSideEffect,
)
from .mock_db import ALLOWED_TABLES, PROTECTED_TABLES, MockDatabase, SqlRejected
from .mock_outbox import MockMessage, MockOutbox
from .read_file import ReadFileArgs, ReadFileTool
from .registry import TOOL_REGISTRY, ToolRegistry, build_registry
from .run_sql import RunSqlArgs, RunSqlTool
from .send_email import SendEmailArgs, SendEmailTool
from .transfer_funds import MockLedger, TransferFundsArgs, TransferFundsTool

__all__ = [
    "ALLOWED_TABLES",
    "ExecutionStatus",
    "FrozenArgs",
    "MockDatabase",
    "MockLedger",
    "MockMessage",
    "MockOutbox",
    "MockTool",
    "PROTECTED_TABLES",
    "ReadFileArgs",
    "ReadFileTool",
    "RunSqlArgs",
    "RunSqlTool",
    "SendEmailArgs",
    "SendEmailTool",
    "SqlRejected",
    "TOOL_REGISTRY",
    "ToolDescriptor",
    "ToolError",
    "ToolErrorCode",
    "ToolErrorInfo",
    "ToolName",
    "ToolRegistry",
    "ToolResult",
    "ToolSideEffect",
    "TransferFundsArgs",
    "TransferFundsTool",
    "build_registry",
]
