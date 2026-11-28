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
| `SecurityIndicator.detector_name` | Not in Section 5 | `str` | Identifies which detector/validator emitted the indicator for SOC auditability. | Shreyash, Himanshu |
| `SecurityIndicator.rule_id` | Not in Section 5 | `str` | Provides stable rule ID (`PI-001`, `TA-001`, etc.) for UI badges and audit logs. | Shreyash, Himanshu |
| `SecurityEvaluationOutput.request_id` | Not in Section 5 | `str \| None = None` | Correlates engine output directly to the Gateway `request_id`. | Shreyash |
| `SecurityEvaluationOutput.score_breakdown` | Not in Section 5 | `list[ScoreBreakdownItem] = []` | Exposes per-indicator weights for the SOC Risk Gauge breakdown. | Shreyash, Himanshu |
| `SecurityRule.pattern` / `mandatory_block` / `score_weight` | `SecurityRuleSchema` (not expanded in Sec 5; DB uses `pattern_or_expr`) | `AliasChoices` supporting both `ai-engine` and SQLite column names | Allows loading SQLite `security_rules` rows directly without translation boilerplate. | Shreyash |
| `RetestComparisonResult` | Not in Section 5 | Pydantic model with `before_*`, `after_*`, `score_breakdown`, `decision_changed` | Supports `POST /api/v1/policies/retest` before/after diffing. | Shreyash, Himanshu |

---

## 2. Import-Path Recommendation (`ai-engine/` vs `backend/app/security_engine/`)

- **Implemented Packaging Fix (Phase 5 & 6):** Added `ai-engine/aegis_engine/__init__.py` (`__version__ = "0.1.0-phase6"`) re-exporting `SecurityEngine`, `SecurityEngineConfig`, `PolicyEvaluator`, `SecurityEvaluationInput`, `SecurityEvaluationOutput`, `PolicyConfig`, `SecurityRule`, `RetestComparisonResult`, and core enums.
- **Top-Level Names & Collision Risk:** `pyproject.toml` currently exposes `aegis_engine` plus 8 generic top-level names (`engine`, `config`, `detectors`, `validators`, `policies`, `scoring`, `memory`, `schemas`). `git ls-tree` on `origin/feature/backend-gateway` and `origin/develop` confirmed no backend code is pushed yet (`2026-11-28`), so there are no current collisions, but `backend/app/schemas/` or `policies/` could collide later if imported at top level.
- **Exact Steps to Make `aegis_engine` Sole Canonical Path (Decision for Shreyash):**
  1. Move `detectors/`, `validators/`, `policies/`, `scoring/`, `memory/`, `schemas/`, `engine.py`, `config.py` under `ai-engine/aegis_engine/`.
  2. Update internal imports to `aegis_engine.*` and leave thin backward-compatibility shims at top level only for local tests.
  3. Set `packages = ["aegis_engine"]` (removing `py-modules` and generic packages) in `pyproject.toml`.
