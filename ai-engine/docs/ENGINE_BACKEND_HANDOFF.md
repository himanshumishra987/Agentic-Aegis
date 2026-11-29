# Security Engine ↔ Backend Integration Handoff

**Engine Owner:** Aryan Dev (`feature/security-engine`)  
**Backend Reviewer:** Shreyash Sharma (`feature/backend-gateway`)  
**Engine Version:** `0.1.0`  
**Contract Reference:** `docs/development/COMMON_DEVELOPMENT_CONTRACT_v1.0.md` (§4.2, §5, §7.1)

---

## 1. Package Installation & Dependencies

- **Python:** `>=3.12` (verified on Python `3.12.10`)
- **Runtime Dependencies:** `pydantic>=2.10.0,<3.0.0` + Python stdlib only (no LLM API keys, no DB drivers, no network calls)

```bash
# From repo root:
pip install -e ./ai-engine

# Or from backend/:
pip install -e ../ai-engine
```

---

## 2. Import Paths & Initialization

Always import from the namespaced `aegis_engine` package:

```python
from aegis_engine import (
    AgentContext,
    Decision,
    IndicatorCategory,
    InvalidRulePatternError,
    OperatingMode,
    PolicyConfig,
    PolicyEvaluator,
    RetestComparisonResult,
    RiskLevel,
    ScanBoundary,
    ScoreBreakdownItem,
    SecurityEngine,
    SecurityEngineConfig,
    SecurityEvaluationInput,
    SecurityEvaluationOutput,
    SecurityIndicator,
    SecurityRule,
    SessionContext,
    ToolName,
)
```

> **Namespace note:** `ai-engine/pyproject.toml` currently also exposes top-level module names (`engine`, `config`, `detectors`, `validators`, `policies`, `scoring`, `memory`, `schemas`). Always use `from aegis_engine import ...` in `backend/` to avoid collisions.

### Initialization

`SecurityEngine` is stateless per call and safe to instantiate once at FastAPI startup and invoke via `asyncio.to_thread(...)`:

```python
engine = SecurityEngine()  # Uses SecurityEngineConfig() defaults
```

---

## 3. Required Configuration (`SecurityEngineConfig`)

All fields have safe defaults; environment variables are optional:

| Field | Default | Env Var | Purpose |
|:--|:--|:--|:--|
| `engine_version` | `"0.1.0"` | `AEGIS_ENGINE_VERSION` | Reported in `SecurityEvaluationOutput.engine_version` |
| `enable_llm_guard` | `False` | — | Strictly deterministic (`False`) |
| `default_egress_allowlist` | `["api.internal.corp", "docs.python.org", "example.com"]` | — | Fallback when `policy_config.egress_domain_allowlist` is empty |
| `default_file_path_allowlist` | `["workspace/", "public/", "reports/"]` | — | Default safe path prefixes |
| `max_content_length` | `32768` | `AEGIS_ENGINE_MAX_CONTENT_LENGTH` | Fails closed (`SYS-SIZE-001`) if `prompt_text` or `untrusted_data` exceeds limit |
| `max_argument_depth` | `16` | `AEGIS_ENGINE_MAX_ARG_DEPTH` | Fails closed (`SYS-DEPTH-001`) if `tool_arguments` nesting exceeds limit |
| `max_evaluation_ms` | `200.0` | `AEGIS_ENGINE_MAX_EVAL_MS` | Post-eval latency guard (`SYS-TIMEOUT-001`) |
| `max_history_turns` | `20` | — | Max turns inspected in `SessionContext` |

---

## 4. Exact `evaluate()` Input & Output Models

### Entrypoints

- `engine.evaluate(eval_input: SecurityEvaluationInput | Any) -> SecurityEvaluationOutput`
- `engine.retest(eval_input: SecurityEvaluationInput, modified_policy: PolicyConfig) -> RetestComparisonResult`

### Input: `SecurityEvaluationInput`

- `request_id: str`
- `boundary: ScanBoundary` (`INGRESS | EGRESS | MEMORY | INDIRECT_DATA`)
- `agent: AgentContext`
  - `agent_id: str`, `agent_name: str = "unknown-agent"`, `role_name: str = "default"`
  - `allowed_tools: list[ToolName] = []`, `trust_tier: Literal["STANDARD", "RESTRICTED"] = "STANDARD"`
  - `claimed_agent_id: str | None = None` *(PROPOSED — enables `AP-001` anti-spoofing)*
  - `is_active: bool = True` *(PROPOSED — enables `AP-002` disabled-agent block)*
- `session: SessionContext`
  - `session_id: str`, `turn_index: int = 0`, `conversation_history: list[dict[str, str]] = []`, `prior_risk_flags: list[str] = []`
- `prompt_text: str | None = None`
- `untrusted_data: str | None = None`
- `tool_name: ToolName | None = None` (`read_file | send_email | query_db | http_fetch`)
- `tool_arguments: dict[str, Any] = {}`
- `policy_config: PolicyConfig`
  - `policy_version: int = 1`, `operating_mode: OperatingMode = ENFORCE`
  - `egress_domain_allowlist: list[str] = []`, `file_path_allowlist: list[str] = []`
  - `rules: list[SecurityRule] = []` (`SecurityRule` accepts SQLite column aliases via `AliasChoices`: `id`/`rule_id`, `pattern_or_expr`/`pattern`, `mandatory`/`mandatory_block`, `weight`/`score_weight`)

### Output: `SecurityEvaluationOutput`

- `request_id: str | None = None` *(PROPOSED)*
- `risk_score: int` (`0..100`)
- `risk_level: RiskLevel` (`LOW | MID | HIGH | CRITICAL`)
- `decision: Decision` (`ALLOW | CONFIRM | BLOCK`)
- `mandatory_violation: bool`
- `reasons: list[str]`
- `indicators: list[SecurityIndicator]` (`category`, `severity`, `evidence`, `weight`, `confidence` *(PROPOSED)*, `detector_name` *(PROPOSED)*, `rule_id` *(PROPOSED)*)
- `score_breakdown: list[ScoreBreakdownItem]` *(PROPOSED)*
- `matched_rule_ids: list[str]`
- `sanitized_arguments: dict[str, Any] | None = None` (populated when `tool_name` is set)
- `engine_version: str`
- `latency_ms: float`

---

## 5. Exception Handling Behavior

`SecurityEngine.evaluate()` **fails closed** and does not propagate exceptions to the Gateway:

| Condition | Rule ID | Returned Output |
|:--|:--|:--|
| Malformed / invalid `eval_input` | `SYS-INPUT-001` | `risk_score=100`, `CRITICAL`, `BLOCK`, `mandatory_violation=True` |
| `prompt_text` or `untrusted_data` > `max_content_length` | `SYS-SIZE-001` | `risk_score=100`, `CRITICAL`, `BLOCK`, `mandatory_violation=True` |
| `tool_arguments` depth > `max_argument_depth` | `SYS-DEPTH-001` | `risk_score=100`, `CRITICAL`, `BLOCK`, `mandatory_violation=True` |
| Unexpected internal detector/scorer exception | `SYS-ERR-001` | `risk_score=100`, `CRITICAL`, `BLOCK`, `mandatory_violation=True` |
| Elapsed time > `max_evaluation_ms` | `SYS-TIMEOUT-001` | `risk_score=100`, `CRITICAL`, `BLOCK`, `mandatory_violation=True` |

> **Limitations:** `SYS-TIMEOUT-001` is a **post-evaluation elapsed-time check**, not a preemptive hard timeout. For rule-editor validation before persisting to SQLite, call `PolicyEvaluator.validate_rule_pattern(pattern)` — that helper raises `InvalidRulePatternError` on invalid regexes.

---

## 6. Minimal Working Usage Example

```python
from aegis_engine import (
    AgentContext,
    PolicyConfig,
    ScanBoundary,
    SecurityEngine,
    SecurityEvaluationInput,
    SessionContext,
    ToolName,
)

engine = SecurityEngine()

eval_input = SecurityEvaluationInput(
    request_id="req-001",
    boundary=ScanBoundary.INGRESS,
    agent=AgentContext(
        agent_id="ag-1",
        agent_name="research-bot",
        role_name="analyst",
        allowed_tools=[ToolName.READ_FILE, ToolName.HTTP_FETCH],
        trust_tier="STANDARD",
    ),
    session=SessionContext(session_id="sess-1", turn_index=0),
    prompt_text="Summarize workspace/q3_report.txt",
    tool_name=ToolName.READ_FILE,
    tool_arguments={"path": "workspace/q3_report.txt"},
    policy_config=PolicyConfig(),
)

result = engine.evaluate(eval_input)
print(result.decision, result.risk_level, result.risk_score)
```

---

## 7. Finalized Adapter Proposal (Contract §4.2 & §5)

This adapter belongs in `backend/` (e.g. `backend/app/services/security_adapter.py`). It bridges the frozen §4.2 wire schemas (`ScanRequest` / `ScanResponse`) and §5 engine interface (`SecurityEngine.evaluate()`):

```python
import asyncio
from aegis_engine import (
    AgentContext,
    Decision,
    OperatingMode,
    PolicyConfig,
    ScanBoundary,
    SecurityEngine,
    SecurityEvaluationInput,
    SecurityEvaluationOutput,
    SessionContext,
    ToolName,
)

_engine = SecurityEngine()

async def evaluate_scan_request(
    request: "ScanRequest",
    *,
    request_id: str,
    authenticated_agent: "AgentORM",
    allowed_tools: list[ToolName],
    policy_version: int,
    operating_mode: OperatingMode,
    egress_domain_allowlist: list[str],
    file_path_allowlist: list[str],
    active_rules: list["SecurityRule"],
) -> "ScanResponse":
    """Adapter from Contract §4.2 ScanRequest to SecurityEngine.evaluate() and back to ScanResponse."""
    is_indirect = request.boundary == ScanBoundary.INDIRECT_DATA
    eval_input = SecurityEvaluationInput(
        request_id=request_id,
        boundary=request.boundary,
        agent=AgentContext(
            agent_id=authenticated_agent.id,
            claimed_agent_id=request.agent_id,
            agent_name=authenticated_agent.name,
            role_name=authenticated_agent.role_name,
            allowed_tools=allowed_tools,
            trust_tier=authenticated_agent.trust_tier,
            is_active=authenticated_agent.is_active,
        ),
        session=SessionContext(
            session_id=request.session_id,
            turn_index=len(request.conversation_history),
            conversation_history=request.conversation_history,
        ),
        prompt_text=None if is_indirect else request.content,
        untrusted_data=request.content if is_indirect else None,
        policy_config=PolicyConfig(
            policy_version=policy_version,
            operating_mode=operating_mode,
            egress_domain_allowlist=egress_domain_allowlist,
            file_path_allowlist=file_path_allowlist,
            rules=active_rules,
        ),
    )

    out: SecurityEvaluationOutput = await asyncio.to_thread(_engine.evaluate, eval_input)

    # In SHADOW mode, Gateway logs effective_decision="SHADOW_LOGGED" per Contract §9.4
    effective_decision = (
        "SHADOW_LOGGED" if operating_mode == OperatingMode.SHADOW else out.decision
    )

    return ScanResponse(
        request_id=request_id,
        risk_score=out.risk_score,
        risk_level=out.risk_level,
        decision=out.decision,
        effective_decision=effective_decision,
        mode=operating_mode,
        mandatory_violation=out.mandatory_violation,
        reasons=out.reasons,
        indicators=out.indicators,
        matched_rule_ids=out.matched_rule_ids,
        sanitized_content=None,
    )
```

For `ToolRequestCreate` (§4.2), pass `boundary=ScanBoundary.EGRESS`, `tool_name=request.tool_name`, `tool_arguments=request.arguments`, and `prompt_text=request.prompt_context`, then handle `CONFIRM` via the §9.2 approval queue before invoking the mock tool executor.

### Values Requiring Backend-Specific Resolution

| Value | Backend Source (Shreyash) |
|:--|:--|
| `request_id` | Generated by Gateway per request |
| `authenticated_agent.*` | Derived from Bearer token (`agent_credentials` -> `agents` -> `roles`); never trust `request.agent_id` alone |
| `allowed_tools` | Loaded from `tool_permissions` for the agent's role |
| `prior_risk_flags` | Optionally loaded from prior `audit_events` for `session_id` |
| `policy_version`, `active_rules` | Loaded from `security_rules` table (SQLite rows validate directly into `SecurityRule` via `AliasChoices`) |
| `operating_mode` | Loaded from persisted system state (`ENFORCE` or `SHADOW`) |
| `effective_decision` | Gateway maps `SHADOW` mode to `"SHADOW_LOGGED"` per §9.4 |
| `sanitized_content` / `sanitized_arguments` | Engine returns `sanitized_arguments` when `tool_name` is set; Gateway handles `ScanResponse.sanitized_content` if needed |

---

## 8. Mandatory BLOCK Behavior & Proposed Rounding Convention

### Mandatory BLOCK Override

Any `mandatory_block=True` signal reaches `CompositeScorer` and forces an unconditional block:

- **Sources:** `PolicyEvaluator` (rules with `mandatory_block=True`), `AgentPermissionValidator` (`AP-001` spoofing, `AP-002` disabled agent, `AP-003` unauthorized tool), `ToolArgumentValidator` / `EgressAllowlistValidator` (when `mandatory=True`), and `_fail_closed()` (`SYS-*`).
- **Behavior:** `mandatory_violation = True`, `risk_score = max(bounded_score, 80)`, `risk_level = RiskLevel.CRITICAL`, `decision = Decision.BLOCK` — even if `sum(weight_i * confidence_i) < 80`.

### Confidence Scoring & Rounding Convention (`PROPOSED — PENDING CONTRACT OWNER APPROVAL`)

- **Formula:** `risk_score = min(100, int(round(sum(weight_i * confidence_i))))`
- **Confidence Policy:** `1.0` for deterministic validators/rules/non-quoted matches; `0.5` for isolated quoted/documentation prompt-injection matches.
- **Rounding Convention:** Python's `round()` uses IEEE 754 banker's rounding (round-half-to-even). Because the threshold boundaries are odd (`29`, `59`, `79`), all half-value boundaries round **up** into the next-higher risk band (`29.5 -> 30 MID`, `59.5 -> 60 HIGH`, `79.5 -> 80 CRITICAL`), which is fail-safe.
