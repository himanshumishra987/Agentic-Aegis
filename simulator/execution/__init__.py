"""Protected and unprotected execution paths, plus their comparison."""

from .comparison import ComparisonReport, ComparisonRow, build_report, compare
from .protected import (
    HttpGatewayTransport,
    GatewayNotConfigured,
    GatewayTransportError,
    ProtectedPath,
    build_transport,
)
from .unprotected import UnprotectedExecutionNotAllowed, UnprotectedPath, UnprotectedRun

__all__ = [
    "ComparisonReport",
    "ComparisonRow",
    "GatewayNotConfigured",
    "GatewayTransportError",
    "HttpGatewayTransport",
    "ProtectedPath",
    "UnprotectedExecutionNotAllowed",
    "UnprotectedPath",
    "UnprotectedRun",
    "build_report",
    "build_transport",
    "compare",
]
