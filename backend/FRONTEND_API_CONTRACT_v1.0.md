# Agentic Aegis — Frontend API Contract Reference (v1.0 Alignment)

- **Source of Truth:** `Common Development Contract v1.0` (18-endpoint frozen baseline; zero new endpoints, fields, roles, or response formats introduced here).
- **API Prefix:** `/api/v1` (except `GET /health`)
- **Transport:** REST JSON + polling for MVP (SSE and WebSockets are future enhancements).
- **Strict Execution & SHADOW Mode Semantics:**
  - Policy evaluation decisions (`ALLOW` / `CONFIRM` / `BLOCK`) are distinct from human approval decisions (`APPROVE` / `REJECT`) and actual execution results (`ToolExecutionResult`).
  - `SHADOW` mode logs `shadow_would_be_decision` and returns `status = "SHADOW_LOGGED"` with `ToolExecutionResult.status = "SHADOW_SIMULATED"` — **never** represented as an actual tool execution.
  - `APPROVE` on `POST /api/v1/approvals/{request_id}` must **never** report execution success unless `ProtectedToolExecutor` actually completes execution after revalidation.

---

## 1. Frozen 18-Endpoint Inventory & Frontend Mapping

| # | Method & Path | Auth & Required Role | Frontend Consumer(s) |
| :-: | :--- | :--- | :--- |
| 1 | `GET /health` | Public (none) | `SecurityOverviewPage.tsx`, `LiveMonitorPage.tsx` |
| 2 | `POST /api/v1/auth/login` | Public (username/password) | Operator Login / Session Gate |
| 3 | `GET /api/v1/auth/me` | Dashboard JWT (`VIEWER`+) | `AppLayout.tsx`, `Header.tsx`, RBAC UI guards |
| 4 | `POST /api/v1/scan` | Dashboard JWT (`OPERATOR`+) or Agent Bearer | `AttackSimulatorPage.tsx` (`ResultTriagePanel.tsx`) |
| 5 | `POST /api/v1/tool-requests` | Agent Bearer ONLY (`aegis_ag_*`) | Simulator / Agent Runner (`ExecutionStatusPanel` boundary notice; never called with operator JWT) |
| 6 | `GET /api/v1/approvals/pending` | Dashboard JWT (`VIEWER`+) | `ApprovalCenterPage.tsx` |
| 7 | `POST /api/v1/approvals/{request_id}` | Dashboard JWT (`OPERATOR` \| `ADMIN`) | `ApprovalCenterPage.tsx` |
| 8 | `GET /api/v1/audit/events` | Dashboard JWT (`VIEWER`+) | `SecurityOverviewPage.tsx`, `LiveMonitorPage.tsx`, `AuditReportsPage.tsx` |
| 9 | `GET /api/v1/agents` | Dashboard JWT (`VIEWER`+) | `AgentManagementPage.tsx` |
| 10 | `POST /api/v1/agents` | Dashboard JWT (`ADMIN`) | `AgentManagementPage.tsx` |
| 11 | `POST /api/v1/agents/{agent_id}/credentials` | Dashboard JWT (`ADMIN`) | `AgentManagementPage.tsx` |
| 12 | `DELETE /api/v1/agents/{agent_id}/credentials/{credential_id}` | Dashboard JWT (`ADMIN`) | `AgentManagementPage.tsx` |
| 13 | `GET /api/v1/rules` | Dashboard JWT (`VIEWER`+) | `SecurityConfigPage.tsx` |
| 14 | `POST /api/v1/rules` | Dashboard JWT (`ADMIN`) | `SecurityConfigPage.tsx` |
| 15 | `PATCH /api/v1/rules/{rule_id}` | Dashboard JWT (`ADMIN`) | `SecurityConfigPage.tsx` |
| 16 | `POST /api/v1/rules/test` | Dashboard JWT (`OPERATOR` \| `ADMIN`) | `SecurityConfigPage.tsx` |
| 17 | `GET /api/v1/system/status` | Dashboard JWT (`VIEWER`+) | `Header.tsx`, `SecurityOverviewPage.tsx`, `SecurityConfigPage.tsx` |
| 18 | `POST /api/v1/system/kill-switch` | Dashboard JWT (`ENGAGE`: `OPERATOR` \| `ADMIN`; `DISENGAGE`: `ADMIN`) | `Header.tsx` / `SecurityConfigPage.tsx` |

*(Note: `POST /api/v1/system/mode`, `GET /api/v1/dashboard/stats`, and `POST /api/v1/simulator/attack-suite/run` appear in `frontend/src/api/index.ts` as `provisionalApi` and are flagged in Section 3 & `FRONTEND_API_APPROVAL_CHECKLIST.md` for reconciliation against the 18-endpoint cap.)*

---

## 2. Endpoint Contracts, Examples & Error Handling

**Unified Error Envelope (`4xx` / `5xx`):**
```json
{
  "error": {
    "code": "FORBIDDEN",
    "message": "Operator role ADMIN is required.",
    "request_id": "req_01abc123def4",
    "details": {}
  }
}
```

### 2.1 Health & Auth (`#1–#3`)
- **`GET /health`** → `200 OK` (`503` if DB unreachable)
  - Response: `{"status": "ok", "service": "Agentic Aegis Security Gateway", "version": "0.1.0-foundation", "environment": "development", "database_connected": true, "timestamp": "2026-11-29T00:00:00Z"}`
- **`POST /api/v1/auth/login`** → `200 OK` (`401` invalid credentials, `403` inactive user)
  - Request: `{"username": "soc_admin", "password": "..."}`
  - Response: `{"access_token": "<jwt>", "token_type": "bearer", "expires_in": 3600, "user": {"id": "usr_1", "username": "soc_admin", "role": "ADMIN"}}`
- **`GET /api/v1/auth/me`** → `200 OK` (`401` expired/invalid JWT)
  - Response: `{"id": "usr_1", "username": "soc_admin", "role": "ADMIN", "is_active": true}`

### 2.2 Scanning & Mediated Tool Execution (`#4–#5`)
- **`POST /api/v1/scan`** → `200 OK` (`401`/`403`/`422`)
  - Request: `{"prompt_context": "Summarize handbook", "tool_name": "read_file", "arguments": {"path": "public/company_handbook.txt"}, "session_id": "sess_1"}`
  - Response: `{"request_id": "req_123", "decision": "ALLOW", "risk_score": 5, "risk_level": "LOW", "mandatory_violation": false, "reasons": [], "indicators": [], "score_breakdown": [], "matched_rule_ids": [], "engine_version": "0.1.0", "latency_ms": 1.2}`
- **`POST /api/v1/tool-requests`** → `200 OK` (evaluated) | `401` (invalid token) | `403` (inactive agent) | `422` (schema) | `503` (`KILL_SWITCH_ACTIVE`)
  - Request: `{"session_id": "sess_1", "tool_name": "read_file", "arguments": {"path": "public/company_handbook.txt"}, "prompt_context": "Read handbook"}`
  - Response (`ALLOW` + `ENFORCE`): `{"request_id": "req_124", "status": "EXECUTED", "decision": "ALLOW", "risk_score": 5, "risk_level": "LOW", "mandatory_violation": false, "operating_mode": "ENFORCE", "execution_result": {"status": "SUCCESS", "data": {"path": "public/company_handbook.txt", "content": "...", "bytes_read": 120}, "duration_ms": 1.4}, "reasons": [], "indicators": [], "score_breakdown": [], "matched_rule_ids": []}`
  - Response (`SHADOW`): `status: "SHADOW_LOGGED"`, `execution_result: {"status": "SHADOW_SIMULATED", "data": {"simulated_bypass": true, "would_have_decision": "BLOCK"}, "duration_ms": 0.0}`.

### 2.3 Approvals (`#6–#7`)
- **`GET /api/v1/approvals/pending`** → `200 OK` (`401`)
  - Response: `{"items": [{"approval_id": "apr_1", "request_id": "req_125", "agent_id": "agt_finance_01", "agent_name": "Finance Bot", "tool_name": "send_email", "arguments": {"to": "ext@partner.com"}, "risk_score": 65, "risk_level": "HIGH", "fingerprint": "<sha256>", "reasons": ["..."], "expires_at": "...", "created_at": "..."}], "total": 1}`
- **`POST /api/v1/approvals/{request_id}`** → `200 OK` (`401`/`403` `VIEWER` or Agent token/`404`/`409` expired, replay, fingerprint mismatch, or revalidation `BLOCK`/`503` kill switch)
  - Request: `{"decision": "APPROVE", "reason": "Verified business request"}`
  - Response: `{"request_id": "req_125", "approval_id": "apr_1", "status": "APPROVED", "execution_result": {"status": "SUCCESS", "data": {...}, "duration_ms": 2.1}, "decided_at": "...", "decided_by": "usr_1"}`

### 2.4 Audit, Agents, Rules & System (`#8–#18`)
- **`GET /api/v1/audit/events`** (`?limit=50&offset=0&severity=&event_type=`) → `200 OK` (`{"items": [...], "total": int, "limit": int, "offset": int}`)
- **`GET /api/v1/agents`** → `200 OK` (`AgentRecord[]`)
- **`POST /api/v1/agents`** (`ADMIN`) → `201 Created` (`{"name": "...", "role_id": "...", "trust_tier": "STANDARD"}`)
- **`POST /api/v1/agents/{agent_id}/credentials`** (`ADMIN`) → `201 Created` (plaintext `aegis_ag_*` returned once)
- **`DELETE /api/v1/agents/{agent_id}/credentials/{credential_id}`** (`ADMIN`) → `200 OK` (`{"revoked": true}`)
- **`GET /api/v1/rules`** → `200 OK` (`SecurityRule[]`)
- **`POST /api/v1/rules`** (`ADMIN`) → `201 Created` (`422` on ReDoS/invalid pattern)
- **`PATCH /api/v1/rules/{rule_id}`** (`ADMIN`) → `200 OK`
- **`POST /api/v1/rules/test`** (`OPERATOR`+) → `200 OK` (`{"matched": bool, "matches": [...]}`)
- **`GET /api/v1/system/status`** → `200 OK` (`{"kill_switch_active": bool, "operating_mode": "ENFORCE"|"SHADOW", "db_healthy": bool}`)
- **`POST /api/v1/system/kill-switch`** (`ENGAGE`: `OPERATOR`+, `DISENGAGE`: `ADMIN`) → `200 OK` (`403` if non-`ADMIN` disengages)

---

## 3. Out-of-Scope / NOT REQUIRED MVP Endpoints

The following are **NOT REQUIRED for the current MVP** (not part of the frozen 18-endpoint inventory):
- `GET /api/v1/tools` *(currently referenced by `SecurityOverviewPage.tsx` — must be replaced with static canonical 4-tool metadata or formally requested)*
- `POST /api/v1/auth/logout` *(tab-scoped `sessionStorage` clear handles client logout)*
- Token refresh endpoints
- Agent update (`PATCH /api/v1/agents/{agent_id}`)
- Historical scans (`GET /api/v1/scans`)
- Approval history (`GET /api/v1/approvals/history`)
- Separate policy retest (`POST /api/v1/policies/retest`)

Also requires formal clarification if `provisionalApi` methods (`POST /api/v1/system/mode`, `GET /api/v1/dashboard/stats`, `POST /api/v1/simulator/attack-suite/run`) are mapped inside the 18-endpoint budget or deferred/consolidated.
