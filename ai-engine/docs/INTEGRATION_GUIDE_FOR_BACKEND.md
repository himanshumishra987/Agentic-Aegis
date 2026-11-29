# Backend Integration Guide (`backend` ↔ `ai-engine`)

**Target:** Shreyash Sharma (`feature/backend-gateway`)  
**Engine Version:** `0.1.0`

## 1. Recommended Import Path
Install `ai-engine/` as a local editable package inside `backend/`'s Python 3.12 virtual environment:
```bash
pip install -e ../ai-engine
```
Alternatively, add `ai-engine/` to `PYTHONPATH` in local dev. Always import from `aegis_engine` to avoid colliding with backend modules (`schemas`, `policies`, `config`, `engine`):

### Optional CLI Fallback (Subprocess)
If in-process import is unavailable, the Gateway or Simulator can invoke the standard-library JSON CLI:
```bash
python -m aegis_engine.cli evaluate < request.json
python -m aegis_engine.cli retest < retest_request.json
```
Malformed JSON, invalid schemas, or inputs > 1 MiB fail closed with a `BLOCK` JSON payload and exit code `1`. In-process import remains recommended for latency.

## 2. Constructing `SecurityEvaluationInput` from Gateway & SQLite
1. Derive `agent_id` strictly from the verified Bearer token (`agent_credentials`), and pass any payload-supplied `agent_id` as `claimed_agent_id` so `AgentPermissionValidator` (`AP-001`) detects spoofing.
2. Load active rules from SQLite `security_rules` via `PolicyEvaluator.load_rules(rules, policy_version)` — `SecurityRule` accepts SQLite column aliases (`id` -> `rule_id`, `pattern_or_expr` -> `pattern`, `mandatory` -> `mandatory_block`, `weight` -> `score_weight`).
3. Invoke `SecurityEngine().evaluate(eval_input)` synchronously (or via `asyncio.to_thread()` inside an async `evaluate_request()` Gateway adapter).

```python
import asyncio
from aegis_engine import (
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

engine = SecurityEngine()
rules = [SecurityRule.model_validate(row) for row in db_rule_rows]
policy = PolicyEvaluator.load_rules(rules, policy_version=current_version)
policy.egress_domain_allowlist = ["api.internal.corp", "docs.python.org"]

eval_input = SecurityEvaluationInput(
    request_id=req_id,
    boundary=ScanBoundary.EGRESS,
    agent=AgentContext(
        agent_id=auth_agent.id,
        claimed_agent_id=payload.agent_id,
        agent_name=auth_agent.name,
        role_name=auth_agent.role.name,
        allowed_tools=allowed_tool_names,
        is_active=auth_agent.is_active,
    ),
    session=SessionContext(session_id=payload.session_id, conversation_history=history),
    prompt_text=payload.prompt_context,
    tool_name=ToolName(payload.tool_name),
    tool_arguments=payload.arguments,
    policy_config=policy,
)
# Smallest async Gateway adapter:
output = await asyncio.to_thread(engine.evaluate, eval_input)
```

## 3. Handling `SecurityEvaluationOutput` & Fail-Closed Behaviour
- `Decision.BLOCK` (or `mandatory_violation=True`): Do **not** execute tool; persist `BLOCKED` and return `403` / `BLOCK` response.
- `Decision.CONFIRM`: Persist `PENDING_APPROVAL` with `approval_expires_at` and request fingerprint; do **not** execute until explicit `APPROVE` revalidation.
- `Decision.ALLOW`: Execute mock tool only if Kill Switch is inactive and mode is `ENFORCE` (or log `SHADOW_LOGGED` in `SHADOW` mode).
- **Retesting:** Call `engine.retest(stored_eval_input, modified_policy)` for `POST /api/v1/policies/retest`.
- **Fail-Closed & Timeout Note:** `evaluate()` catches internal errors, oversized inputs (`SYS-SIZE-001`), deep nesting (`SYS-DEPTH-001`), malformed inputs (`SYS-INPUT-001`), and post-evaluation time overruns (`SYS-TIMEOUT-001`), returning `Decision.BLOCK` (`CRITICAL`). Because `SYS-TIMEOUT-001` checks elapsed time *after* detector execution returns (not a hard preemptive timeout), the Gateway should enforce its own request-size and worker timeout around `evaluate()`.
