# Engine Interface Alignment Proposal (`ai-engine` ↔ `backend`)

**Author:** Aryan Dev (`feature/security-engine`)  
**Target Reviewer:** Shreyash Sharma (`feature/backend-gateway`)  
**Reference:** `docs/development/COMMON_DEVELOPMENT_CONTRACT_v1.0.md` (Section 5 & Section 7.1)

---

## 1. Final Field Differences vs. Contract Section 5

| Field | Contract value | `ai-engine` value | Reason | Needs approval from |
| :--- | :--- | :--- | :--- | :--- |
| `AgentContext.claimed_agent_id` | Not in Section 5 | `str \| None = None` | Enables deterministic anti-spoofing check (`AP-001`) against Bearer-derived `agent_id`. | Shreyash |
| `AgentContext.is_active` | Not in Section 5 | `bool = True` | Enables fail-closed check (`AP-002`) when an agent is disabled. | Shreyash |
| `SecurityIndicator.category` | 9 literal values | 11 enum values (adds `POLICY_VIOLATION`, `COMMAND_INJECTION`) | Distinguishes custom policy rule hits and shell command injection (`TA-004`). | Shreyash, Himanshu |
| `SecurityIndicator.confidence` | Not in Section 5 | `float = Field(default=1.0, ge=0.0, le=1.0)` | Enables `risk_score = min(100, sum(weight_i * confidence_i))`. | Shreyash, Himanshu |
| `SecurityIndicator.detector_name` | Not in Section 5 | `str` | Identifies which detector/validator emitted the indicator for SOC auditability. | Shreyash, Himanshu |
| `SecurityIndicator.rule_id` | Not in Section 5 | `str` | Provides stable rule ID (`PI-001`, `TA-001`, etc.) for UI badges and audit logs. | Shreyash, Himanshu |
| `SecurityEvaluationOutput.request_id` | Not in Section 5 | `str \| None = None` | Correlates engine output directly to the Gateway `request_id`. | Shreyash |
| `SecurityEvaluationOutput.score_breakdown` | Not in Section 5 | `list[ScoreBreakdownItem] = []` | Exposes per-indicator `weight`, `confidence`, and `contribution` for the SOC Risk Gauge. | Shreyash, Himanshu |
| `SecurityRule.pattern` / `mandatory_block` / `score_weight` | `SecurityRuleSchema` (not expanded in Sec 5; DB uses `pattern_or_expr`) | `AliasChoices` supporting both `ai-engine` and SQLite column names | Allows loading SQLite `security_rules` rows directly without translation boilerplate. | Shreyash |
| `RetestComparisonResult` | Not in Section 5 | Pydantic model with `before_*`, `after_*`, `score_breakdown`, `decision_changed` | Supports `POST /api/v1/policies/retest` before/after diffing. | Shreyash, Himanshu |

---

## 2. Confidence Assignment Policy (PROPOSED — PENDING CONTRACT OWNER APPROVAL)

`CompositeScorer` computes `risk_score = min(100, int(round(sum(weight_i * confidence_i))))`. Because `COMMON_DEVELOPMENT_CONTRACT_v1.0.md` does not yet specify per-detector confidence assignments, `ai-engine` applies the following deterministic policy pending team approval:
- **`confidence = 1.0`:** Deterministic structural checks (`AP-*`, `TA-*`, `EG-*`, `RC-*`, `SYS-*`), explicit `PolicyEvaluator` rules, and direct/indirect/memory pattern matches (`PI-*`, `II-*`, `MEM-*`) in non-quoted contexts.
- **`confidence = 0.5`:** Isolated prompt-injection phrase matches inside quoted/documentation prose (`PromptInjectionDetector` when `isolated_prompt and is_doc and not is_instr_pos`).

---

## 3. Async `evaluate_request()` Interface Gap & Smallest Adapter

- **Gap:** Contract Section 8.1 specifies an asynchronous `evaluate_request()` interface using backend shared models, whereas `ai-engine` exposes synchronous `SecurityEngine.evaluate(SecurityEvaluationInput) -> SecurityEvaluationOutput` with zero backend coupling.
- **Smallest Adapter (in `backend/`):** Wrap `SecurityEngine.evaluate()` in an async Gateway function using `await asyncio.to_thread(engine.evaluate, eval_input)` and map backend request/ORM objects into `SecurityEvaluationInput`.

---

## 4. Import-Path Recommendation (`ai-engine/` vs `backend/app/security_engine/`)

- **Implemented Packaging:** `ai-engine/aegis_engine/__init__.py` (`__version__ = "0.1.0"`) re-exports `SecurityEngine`, `SecurityEngineConfig`, `PolicyEvaluator`, `SecurityEvaluationInput`, `SecurityEvaluationOutput`, `PolicyConfig`, `SecurityRule`, `RetestComparisonResult`, and core enums.
- **Top-Level Names & Collision Risk:** `pyproject.toml` currently exposes `aegis_engine` plus 8 generic top-level names (`engine`, `config`, `detectors`, `validators`, `policies`, `scoring`, `memory`, `schemas`). `backend/` must import from `aegis_engine` until consolidated.
- **Exact Steps to Make `aegis_engine` Sole Canonical Path (Decision for Shreyash):**
  1. Move `detectors/`, `validators/`, `policies/`, `scoring/`, `memory/`, `schemas/`, `engine.py`, `config.py` under `ai-engine/aegis_engine/`.
  2. Update internal imports to `aegis_engine.*` and leave thin backward-compatibility shims at top level only for local tests.
  3. Set `packages = ["aegis_engine"]` (removing `py-modules` and generic packages) in `pyproject.toml`.
