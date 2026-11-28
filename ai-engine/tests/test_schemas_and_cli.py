"""Tests for exported JSON Schemas, example payloads, and JSON CLI."""

import json
from pathlib import Path
import subprocess
import sys

from schemas.models import (
    RetestComparisonResult,
    SecurityEvaluationInput,
    SecurityEvaluationOutput,
)
from tools.export_schemas import build_schemas

AI_ENGINE_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = AI_ENGINE_ROOT / "docs" / "schemas"
EXAMPLES_DIR = AI_ENGINE_ROOT / "docs" / "examples"


def test_exported_json_schemas_have_no_drift() -> None:
    expected = build_schemas()
    for name, schema in expected.items():
        path = SCHEMAS_DIR / f"{name}.json"
        assert path.exists(), f"Missing exported schema: {path}"
        committed = json.loads(path.read_text(encoding="utf-8"))
        assert committed == schema, f"Schema drift detected in {name}.json"


def test_generated_example_payloads_validate_against_models() -> None:
    for fname in ("allow", "confirm_mid", "confirm_high", "block", "mandatory_block_low_score"):
        data = json.loads((EXAMPLES_DIR / f"{fname}.json").read_text(encoding="utf-8"))
        SecurityEvaluationInput.model_validate(data["request"])
        SecurityEvaluationOutput.model_validate(data["response"])

    err_data = json.loads((EXAMPLES_DIR / "fail_closed_system_error.json").read_text(encoding="utf-8"))
    err_out = SecurityEvaluationOutput.model_validate(err_data["response"])
    assert err_out.decision.value == "BLOCK"

    retest_data = json.loads((EXAMPLES_DIR / "retest.json").read_text(encoding="utf-8"))
    RetestComparisonResult.model_validate(retest_data["response"])


def _run_cli(command: str, stdin_text: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "aegis_engine.cli", command],
        input=stdin_text,
        text=True,
        capture_output=True,
        cwd=str(AI_ENGINE_ROOT),
        timeout=10,
    )


def test_cli_evaluate_and_retest_valid() -> None:
    allow_ex = json.loads((EXAMPLES_DIR / "allow.json").read_text(encoding="utf-8"))
    proc = _run_cli("evaluate", json.dumps(allow_ex["request"]))
    assert proc.returncode == 0
    out = SecurityEvaluationOutput.model_validate_json(proc.stdout)
    assert out.decision.value == "ALLOW"

    retest_ex = json.loads((EXAMPLES_DIR / "retest.json").read_text(encoding="utf-8"))
    rproc = _run_cli("retest", json.dumps(retest_ex["request"]))
    assert rproc.returncode == 0
    rout = RetestComparisonResult.model_validate_json(rproc.stdout)
    assert rout.decision_changed is True


def test_cli_malformed_invalid_and_oversized_fail_closed() -> None:
    for bad in ("{not valid json", json.dumps({"request_id": "only-id"}), "x" * 1_100_000):
        proc = _run_cli("evaluate", bad)
        assert proc.returncode != 0
        out = json.loads(proc.stdout)
        assert out["decision"] == "BLOCK"
        assert out["decision"] != "ALLOW"
