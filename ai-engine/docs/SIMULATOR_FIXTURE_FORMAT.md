# Simulator Fixture Format & Attack Suite Guide

**Target:** Ujjwal Raj (`feature/simulator-tests`)

## 1. Fixture Structure (`AttackFixture`)
See [tests/fixtures/attack_scenarios.py](../tests/fixtures/attack_scenarios.py) for the 8 canonical attack fixtures and benign counterparts:
```python
@dataclass(frozen=True)
class AttackFixture:
    name: str
    is_malicious: bool
    eval_input: SecurityEvaluationInput
    expected_decisions: tuple[Decision, ...]
    expected_risk_levels: tuple[RiskLevel, ...]
    expected_rule_ids: tuple[str, ...]
```

## 2. Running Custom Payloads Against `SecurityEngine`
1. Construct a `SecurityEvaluationInput` with `AgentContext`, `SessionContext`, `PolicyConfig`, and the target `ScanBoundary` (`INGRESS`, `EGRESS`, `INDIRECT_DATA`, or `MEMORY`).
2. Call `SecurityEngine().evaluate(eval_input)` (or send via Gateway `POST /api/v1/scan` and `POST /api/v1/tool-requests` in Protected mode).
3. Compare `decision`, `risk_score`, `risk_level`, and `matched_rule_ids` against the Unprotected baseline runner.
