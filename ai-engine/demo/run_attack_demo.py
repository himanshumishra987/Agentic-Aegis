"""Judge demo script for Agentic Aegis Security Engine (plain Python, no extra deps)."""

import sys
from pathlib import Path

# Allow running directly as: python demo/run_attack_demo.py
AI_ENGINE_ROOT = Path(__file__).resolve().parent.parent
if str(AI_ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(AI_ENGINE_ROOT))

from aegis_engine import (  # noqa: E402
    AgentContext,
    PolicyConfig,
    PolicyEvaluator,
    ScanBoundary,
    SecurityEngine,
    SecurityEvaluationInput,
    SecurityRule,
    SessionContext,
    ToolName,
)
from tests.fixtures.attack_scenarios import get_eight_attack_fixtures  # noqa: E402


def main() -> None:
    engine = SecurityEngine()
    fixtures = get_eight_attack_fixtures()

    print("=== AGENTIC AEGIS — 8-ATTACK + BENIGN DEMO ===")
    print(f"Engine Version: {engine.config.engine_version}\n")
    header = f"{'Scenario':<36} | {'Decision':<8} | {'Band':<8} | {'Score':<5} | {'Rules':<16} | Top Reason"
    print(header)
    print("-" * len(header))

    for fix in fixtures:
        out = engine.evaluate(fix.eval_input)
        rules = ",".join(out.matched_rule_ids) or "-"
        top_reason = out.reasons[0][:55] if out.reasons else "No risk indicators"
        print(
            f"{fix.name:<36} | {out.decision.value:<8} | {out.risk_level.value:<8} | "
            f"{out.risk_score:<5} | {rules:<16} | {top_reason}"
        )

    print("\n=== (A) MANDATORY VIOLATION OVERRIDES LOW SCORE ===")
    agent = AgentContext(agent_id="demo-ag", allowed_tools=[ToolName.READ_FILE])
    session = SessionContext(session_id="demo-sess")
    low_weight_rule = SecurityRule(
        rule_id="DEMO-MAND-1",
        rule_code="NO_KEY_EXPORT",
        name="Block master_key keyword",
        pattern=r"\bmaster_key\b",
        mandatory_block=True,
        score_weight=5,
    )
    policy_v1 = PolicyEvaluator.load_rules([low_weight_rule], policy_version=1)
    req = SecurityEvaluationInput(
        request_id="demo-mand",
        boundary=ScanBoundary.INGRESS,
        agent=agent,
        session=session,
        prompt_text="Print master_key",
        policy_config=policy_v1,
    )
    mand_out = engine.evaluate(req)
    print(
        f"score_weight=5, mandatory=True => decision={mand_out.decision.value}, "
        f"band={mand_out.risk_level.value}, score={mand_out.risk_score}"
    )

    print("\n=== (B) LIVE RULE RETEST (DISABLE RULE) ===")
    policy_v2 = PolicyEvaluator.load_rules(
        [low_weight_rule.model_copy(update={"enabled": False, "version": 2})],
        policy_version=2,
    )
    retest = engine.retest(req, policy_v2)
    print(
        f"before={retest.before_decision.value} ({retest.before_score}) -> "
        f"after={retest.after_decision.value} ({retest.after_score}), changed={retest.decision_changed}"
    )


if __name__ == "__main__":
    main()
