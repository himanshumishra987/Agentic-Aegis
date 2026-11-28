"""Command-line runner for the protected attack suite.

    python -m simulator --gateway-url http://127.0.0.1:8000 --agent-token <token>
    python -m simulator          # no gateway: every scenario is NOT_RUN

Exit codes:

* ``0`` — every scenario passed and the run is verified.
* ``1`` — at least one scenario failed or errored.
* ``2`` — nothing was verified: no gateway configured, no token, or the
  transport refused. A missing gateway can never produce ``0``.

The runner never invents a URL or a token. If either is absent it reports what
is missing and exits ``2``; it does not fall back to a default host, and it does
not treat "no gateway" as "nothing to see".
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from collections.abc import Sequence

from .config import SimulatorConfig
from .execution.protected import GatewayNotConfigured, ProtectedPath, build_transport
from .results.models import ExecutionSource, RunReport, utc_now
from .scenarios.registry import ALL_SCENARIOS, attack_scenarios

EXIT_OK = 0
EXIT_FAILURES = 1
EXIT_UNVERIFIED = 2

ENV_URL = "AEGIS_GATEWAY_URL"
ENV_TOKEN = "AEGIS_AGENT_TOKEN"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m simulator",
        description="Run the protected attack suite against a gateway (read-only).",
    )
    parser.add_argument(
        "--gateway-url",
        default=None,
        help=f"gateway base URL (or {ENV_URL}). Omitted: every scenario reports NOT_RUN",
    )
    parser.add_argument(
        "--agent-token",
        default=None,
        help=f"agent bearer token (or {ENV_TOKEN}). Required when a URL is given",
    )
    parser.add_argument(
        "--attacks-only",
        action="store_true",
        help="run the eight attacks without the positive controls",
    )
    parser.add_argument("--json", action="store_true", help="emit JSON instead of Markdown")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    gateway_url = args.gateway_url or os.environ.get(ENV_URL) or None
    agent_token = args.agent_token or os.environ.get(ENV_TOKEN) or None

    config = SimulatorConfig(gateway_base_url=gateway_url) if gateway_url else SimulatorConfig()

    transport = None
    if gateway_url:
        try:
            transport = build_transport(config, agent_token)
        except GatewayNotConfigured as exc:
            print(f"configuration error: {exc}", file=sys.stderr)
            return EXIT_UNVERIFIED

    scenarios = attack_scenarios() if args.attacks_only else ALL_SCENARIOS
    path = ProtectedPath(config, transport=transport)
    results = path.run_all(scenarios)

    notes = (
        "no gateway configured: every scenario is NOT_RUN and nothing was tested"
        if transport is None
        else "run against the configured gateway; verdicts describe that gateway only"
    )
    report = RunReport(
        run_id=f"run-{uuid.uuid4()}",
        created_at=utc_now(),
        source=ExecutionSource.PROTECTED_GATEWAY,
        results=tuple(results),
        notes=notes,
    )

    if args.json:
        payload = {"summary": report.summary(), "notes": report.notes, "rows": report.to_rows()}
        print(json.dumps(payload, indent=2))
    else:
        print(report.to_markdown())
        print(f"\n{report.notes}")

    if report.not_run:
        return EXIT_UNVERIFIED
    if report.errored or report.failed:
        return EXIT_FAILURES
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover - module entry point
    sys.exit(main())
