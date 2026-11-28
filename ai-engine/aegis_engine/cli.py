"""Standard-library JSON CLI for Agentic Aegis Security Engine (fail-closed)."""

import argparse
import json
import sys
from typing import Any

from pydantic import ValidationError

from aegis_engine import (
    Decision,
    PolicyConfig,
    RiskLevel,
    SecurityEngine,
    SecurityEvaluationInput,
    SecurityEvaluationOutput,
)

MAX_STDIN_BYTES = 1_048_576  # 1 MiB hard stdin cap


def _fail_closed_json(reason: str, rule_id: str = "SYS-CLI-001") -> str:
    out = SecurityEvaluationOutput(
        request_id=None,
        risk_score=100,
        risk_level=RiskLevel.CRITICAL,
        decision=Decision.BLOCK,
        mandatory_violation=True,
        reasons=[f"[{rule_id}] {reason}"],
        indicators=[],
        score_breakdown=[],
        matched_rule_ids=[rule_id],
        sanitized_arguments=None,
        engine_version=SecurityEngine().config.engine_version,
        latency_ms=0.0,
    )
    return out.model_dump_json()


def _read_bounded_stdin() -> str:
    raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
    if len(raw_bytes) > MAX_STDIN_BYTES:
        raise ValueError(f"stdin payload exceeds {MAX_STDIN_BYTES} bytes")
    return raw_bytes.decode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis_engine.cli")
    parser.add_argument("command", choices=["evaluate", "retest"])
    args = parser.parse_args(argv)

    try:
        raw_text = _read_bounded_stdin()
        payload: Any = json.loads(raw_text)
    except Exception as exc:
        print(_fail_closed_json(f"Invalid or oversized JSON input: {type(exc).__name__}", "SYS-CLI-001"))
        return 1

    engine = SecurityEngine()

    if args.command == "evaluate":
        try:
            eval_input = SecurityEvaluationInput.model_validate(payload)
        except ValidationError as exc:
            print(_fail_closed_json(f"Schema validation failed: {exc.error_count()} error(s)", "SYS-CLI-002"))
            return 1
        output = engine.evaluate(eval_input)
        print(output.model_dump_json())
        return 0

    # retest command expects {"eval_input": ..., "modified_policy": ...}
    if not isinstance(payload, dict) or "eval_input" not in payload or "modified_policy" not in payload:
        print(_fail_closed_json("Retest requires 'eval_input' and 'modified_policy' keys", "SYS-CLI-002"))
        return 1

    try:
        eval_input = SecurityEvaluationInput.model_validate(payload["eval_input"])
        modified_policy = PolicyConfig.model_validate(payload["modified_policy"])
    except ValidationError as exc:
        print(_fail_closed_json(f"Retest schema validation failed: {exc.error_count()} error(s)", "SYS-CLI-002"))
        return 1

    retest_out = engine.retest(eval_input, modified_policy)
    print(retest_out.model_dump_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
