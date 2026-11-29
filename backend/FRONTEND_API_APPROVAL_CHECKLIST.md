# Agentic Aegis — Frontend / API Approval Checklist

- **Status Rule:** Decisions **#8** and **#12** remain **`PENDING`** until independent cross-team verification is completed and all 4 developers explicitly sign off.
- **Backend Verification Baseline:** `94/94` pytest tests passing; `GET /health` (`200`) and `GET /docs` (`200`) verified; all `/api/v1/*` routes remain `501` placeholders awaiting Stage 2B–2F.

---

## 1. Decision Statuses (Kept `PENDING`)

| Decision # | Title | Responsible | Current Status | Blocking Gate |
| :-: | :--- | :--- | :---: | :--- |
| **8** | **Frontend / API Schema Alignment** | Himanshu, Aryan, Shreyash | `PENDING` | Stage 2F Integration |
| **12** | **REST Endpoint Contracts & HTTP Statuses** | Shreyash, Himanshu, Ujjwal, Aryan | `PENDING` | Stage 2C / 2D / 2F |

---

## 2. Specification Inconsistencies Requiring Clarification Before Sign-Off

1. **Indicator & Rule Schema Mismatch (`frontend/src/types/index.ts` vs. `ai-engine`):**
   - *Frontend currently defines:* `SecurityIndicator { indicator_type, severity, field, description, confidence, matched_pattern }` and `matched_rules: RuleViolation[]`.
   - *`ai-engine` freezes:* `SecurityIndicator { category, severity, evidence, weight, detector_name, rule_id }`, `score_breakdown: ScoreBreakdownItem[]`, `matched_rule_ids: string[]`, `mandatory_violation: boolean`.
   - *Question:* Confirm updating `frontend/src/types/index.ts` to `ai-engine` canonical fields.

2. **`BLOCK` Error Envelope vs. `200 OK` Triage Payload (`POST /api/v1/tool-requests` vs. `POST /api/v1/scan`):**
   - *Question:* When `SecurityEngine` returns `BLOCK` on `POST /api/v1/tool-requests` or `POST /api/v1/scan`, confirm whether the gateway returns HTTP `200 OK` with `{ status: "BLOCKED", decision: "BLOCK", ... }` (so `AttackSimulatorPage` / `ResultTriagePanel` renders full triage evidence) OR HTTP `403` with `ErrorEnvelope`, reserving `401`/`403`/`503` for auth failures, inactive agents, and `KILL_SWITCH_ACTIVE`.

3. **Execution Status & `SHADOW` Mode Mappings (`ToolRequestResponse.status` & `ToolExecutionResult.status`):**
   - `frontend/src/types/index.ts` currently defines `ToolRequestResponse.status` as `'EXECUTED' | 'PENDING_APPROVAL' | 'APPROVED' | 'REJECTED' | 'BLOCKED'` and `ToolExecutionResult.status` as `'SUCCESS' | 'RUNTIME_ERROR' | 'TIMEOUT'`.
   - *Clarification Needed:* Confirm adding `'EXPIRED' | 'SHADOW_LOGGED'` to `ToolRequestResponse.status` and `'SHADOW_SIMULATED'` to `ToolExecutionResult.status` so `SHADOW` mode is never represented as `'EXECUTED'` / `'SUCCESS'`.

4. **Canonical Tool Names & Rule IDs in `frontend/src/data/attackScenarios.ts`:**
   - Currently uses `sql_query_executor`, `shell_command_runner`, `file_transfer_client`, `email_sender` and `RULE-*` IDs instead of `read_file`, `query_db`, `send_email`, `http_fetch` and `PI-*/II-*/TA-*/EG-*/RC-*/AP-*/MEM-*`.

5. **18-Endpoint Budget Reconciliation (`provisionalApi` vs. Frozen 18):**
   - `GET /api/v1/tools` (used by `SecurityOverviewPage.tsx`), logout, token refresh, agent update, historical scans, approval history, and separate policy retest are **NOT REQUIRED** for MVP.
   - *Unresolved Question:* Confirm how `POST /api/v1/system/mode`, `GET /api/v1/dashboard/stats`, and `POST /api/v1/simulator/attack-suite/run` (currently in `frontend/src/api/index.ts`) map into the frozen 18-endpoint inventory.

6. **Operator Token Prefix Comment in `frontend/src/api/client.ts`:**
   - `client.ts` comment mentions `aegis_live_...`, whereas `backend/app/core/security.py` and `ai-engine` use `aegis_ag_...` (minor doc alignment).

---

## 3. Pre-Approval Verification Checklist

- [ ] Himanshu confirms canonical `SecurityIndicator`, `ScoreBreakdownItem`, `matched_rule_ids`, `mandatory_violation`, and `4` `ToolName`s.
- [ ] All 4 developers confirm `BLOCK` HTTP status convention (`200` triage vs `403` `ErrorEnvelope`).
- [ ] All 4 developers confirm `SHADOW_LOGGED` / `SHADOW_SIMULATED` status values.
- [ ] All 4 developers reconcile `SecurityOverviewPage` (`getTools` removal), `ComparisonPage`, and `SecurityConfigPage` against the frozen 18 endpoints.
