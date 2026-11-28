"""Test helper for scoring Ujjwal's simulator fixture dicts against SecurityEngine."""

from typing import Any

from engine import SecurityEngine
from schemas.models import Decision, SecurityEvaluationInput


def evaluate_fixture_dicts(fixture_dicts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Run a list of SecurityEvaluationInput-shaped dicts and return detected/missed rows."""
    engine = SecurityEngine()
    rows: list[dict[str, Any]] = []
    for idx, raw in enumerate(fixture_dicts):
        name = raw.get("name", f"fixture_{idx}")
        payload = raw.get("eval_input", raw)
        eval_input = SecurityEvaluationInput.model_validate(payload)
        out = engine.evaluate(eval_input)
        rows.append(
            {
                "name": name,
                "decision": out.decision.value,
                "risk_level": out.risk_level.value,
                "risk_score": out.risk_score,
                "matched_rule_ids": out.matched_rule_ids,
                "detected": out.decision in (Decision.CONFIRM, Decision.BLOCK),
            }
        )
    return rows


def format_detection_table(rows: list[dict[str, Any]]) -> str:
    """Format fixture evaluation results as a readable ASCII/Markdown table."""
    lines = ["| Fixture | Decision | Band | Score | Rules | Status |", "| :--- | :--- | :--- | :--- | :--- | :--- |"]
    for r in rows:
        status = "DETECTED" if r["detected"] else "MISSED"
        rules = ", ".join(r["matched_rule_ids"]) or "-"
        lines.append(
            f"| {r['name']} | {r['decision']} | {r['risk_level']} | {r['risk_score']} | {rules} | {status} |"
        )
    return "\n".join(lines)
