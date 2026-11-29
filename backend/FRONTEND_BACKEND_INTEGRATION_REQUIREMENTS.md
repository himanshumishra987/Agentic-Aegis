# Agentic Aegis — Frontend ↔ Backend Integration Requirements

- **Frontend Branch Inspected:** `origin/feature/frontend-dashboard` (`bfee471`)
- **Backend Branch:** `feature/backend-gateway` (`94/94` pytest tests passing; Phase 1 + Stage 2A + Independent Hardening)
- **Live Updates Strategy:** REST polling for MVP (SSE and WebSockets deferred to post-MVP enhancements).

---

## 1. Existing Frontend Architecture & Routes Inspected

**Router (`frontend/src/routes/index.tsx`) under `AppLayout`:**
- `/` → `SecurityOverviewPage.tsx`
- `/simulator` → `AttackSimulatorPage.tsx`
- `/monitor` → `LiveMonitorPage.tsx`
- `/approvals` → `ApprovalCenterPage.tsx`
- `/agents` → `AgentManagementPage.tsx`
- `/audit` → `AuditReportsPage.tsx`
- `/rules` → `SecurityConfigPage.tsx`
- `/comparison` → `ComparisonPage.tsx`
- `*` → `NotFoundPage.tsx`

---

## 2. API Client & Authentication Assumptions (`frontend/src/api/client.ts` & `index.ts`)

- **Base URL:** `import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api/v1'` (with `GET /health` stripping `/api/v1` to hit root `/health`).
- **Operator Auth Isolation:** `client.ts` attaches `sessionStorage.getItem('aegis_operator_token')` as `Authorization: Bearer <jwt>` and explicitly forbids storing or using Agent Bearer tokens (`aegis_ag_*`) in the frontend.
- **Error Normalization:** `normalizeApiError()` already supports both Aegis's `{ error: { code, message, request_id, details } }` envelope (already implemented in `backend/app/core/errors.py`) and FastAPI's `{ detail }` format.
- **CORS:** Backend `Settings.cors_origins` defaults to `["http://localhost:5173", "http://127.0.0.1:5173"]`, matching Vite's default port `5173`.

---

## 3. Page-by-Page Integration & Mock-Data Dependencies

| Page / Module | Current Backend Calls | Current Mock Data / Simulation Dependencies | Integration Requirement |
| :--- | :--- | :--- | :--- |
| `SecurityOverviewPage.tsx` | `getHealth()`, `getAuditEvents()`, `getTools()` | Fallback error banners when gateway offline | Replace `getTools()` dependency (marked **NOT REQUIRED** for MVP) with static canonical 4-tool catalog (`read_file`, `query_db`, `send_email`, `http_fetch`) or align via Change Request. |
| `LiveMonitorPage.tsx` | `getHealth()`, `getAuditEvents(params)` | Empty state on error | Uses REST polling + `limit`/`offset`/`severity`/`event_type` query params. |
| `AttackSimulatorPage.tsx` | `postScan()` (`ResultTriagePanel.tsx`, `ExecutionStatusPanel.tsx`, `ApprovalStatusPanel.tsx`) | `ATTACK_SCENARIOS` (`attackScenarios.ts`), `mockSimulatorTriage.ts` | Align `attackScenarios.ts` tool names (`read_file`, `query_db`, `send_email`, `http_fetch`) and rule IDs (`PI-*/TA-*/EG-*/RC-*/AP-*/MEM-*`); keep `POST /scan` inspection separate from `POST /tool-requests` execution. |
| `ApprovalCenterPage.tsx` | Inspection mode (no live `POST /approvals/{id}` yet) | `mockApprovalData.ts` (`PENDING`, `APPROVED`, `REJECTED`, `EXPIRED`) | Wire `GET /api/v1/approvals/pending` and `POST /api/v1/approvals/{request_id}`; note historical `APPROVED`/`REJECTED`/`EXPIRED` tabs are not backed by a frozen approval-history endpoint. |
| `AgentManagementPage.tsx` | UI shell referencing `GET /api/v1/agents` | Static/placeholder copy | Wire `GET /agents`, `POST /agents`, `POST /agents/{id}/credentials`, `DELETE /agents/{id}/credentials/{cred_id}` (`ADMIN` role). |
| `AuditReportsPage.tsx` | UI shell | — | Wire `GET /api/v1/audit/events` with REST polling/filters. |
| `SecurityConfigPage.tsx` | UI shell | — | Wire `GET /rules`, `POST /rules`, `PATCH /rules/{id}`, `POST /rules/test`, `GET /system/status`, `POST /system/kill-switch`. |
| `ComparisonPage.tsx` | UI shell | Static comparison copy | Requires clarification on `POST /api/v1/simulator/attack-suite/run` & `GET /api/v1/dashboard/stats` status within the 18-endpoint cap. |

---

## 4. Non-Negotiable Execution & `SHADOW` Mode UI Invariants

1. `POST /api/v1/scan` returning `ALLOW` **never** implies tool execution (`ExecutionStatusPanel.tsx` invariant preserved).
2. `BLOCK` **never** renders as executed.
3. `CONFIRM` → `APPROVE` must only show `EXECUTED` if the backend returns `execution_result.status === "SUCCESS"`.
4. `SHADOW` mode (`operating_mode === "SHADOW"`) must display `SHADOW_LOGGED` / `SHADOW_SIMULATED` clearly as simulated monitoring, never as an actual tool execution.
