# Agentic Aegis — Backend API & Service Architecture Readiness Review

- **Owner:** Shreyash Sharma (`feature/backend-gateway`)
- **Verified Baseline:** Phase 1 Foundation + Stage 2A + Independent Hardening (`79/79` pytest tests passing; `GET /health` & `GET /docs` healthy)
- **Contract Gate:** All 12 cross-team decisions in `FOUR_WAY_APPROVAL_TRACKING.md` remain `PENDING`.

---

## 1. Existing API Inventory (`backend/app/api/`)

### 1.1 Registered Endpoints

| Method & Route | File | Status | Request Schema | Response Schema | Auth Requirement | Expected Service Dependency | Type | Missing Functionality | Pending Cross-Team Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `GET /health` | `api/health.py` | **Implemented (`200`/`503`)** | None | `HealthResponse` | Public (none) | `check_db_health()` (`core/database.py`) | **Functional** | None for Phase 1; optionally expose `engine_version` after Stage 2E. | None |
| `POST /api/v1/scan` | `api/v1/scan.py` | `501 NOT_IMPLEMENTED` | None (pending freeze) | `ErrorEnvelope` (`501`) | Agent Bearer OR Dashboard JWT (pending) | `GatewayService` → `SecurityEngineClient` | **Placeholder** | Request validation, auth resolution, Boundary 1/2 scan invocation, audit logging. | Decisions #6, #7, #8, #12 (Aryan, Himanshu) |
| `POST /api/v1/tool-requests` | `api/v1/tool-requests.py` | `501 NOT_IMPLEMENTED` | None (pending freeze) | `ErrorEnvelope` (`501`) | Agent Bearer ONLY (`aegis_ag_*`) | `GatewayService`, `PolicyService`, `SecurityEngineClient`, `ApprovalService`, `AuditService`, `ProtectedToolExecutor` | **Placeholder** | Full zero-trust mediation pipeline, DB persistence, Boundary 2 output scan, `SHADOW` mode handling. | Decisions #1–#12 (All 4) |
| `POST /api/v1/approvals/{request_id}` | `api/v1/approvals.py` | `501 NOT_IMPLEMENTED` | None (pending freeze) | `ErrorEnvelope` (`501`) | Dashboard JWT (`OPERATOR` \| `ADMIN`) | `ApprovalService`, `PolicyService`, `SecurityEngineClient`, `ProtectedToolExecutor`, `AuditService` | **Placeholder** | `BEGIN IMMEDIATE` atomic consumption, TTL expiry, fingerprint & policy revalidation, single execution. | Decisions #1, #4, #5, #8, #12 (All 4) |
| `GET /api/v1/audit/events` | `api/v1/audit.py` | `501 NOT_IMPLEMENTED` | Query params (pending) | `ErrorEnvelope` (`501`) | Dashboard JWT (`VIEWER`+) | `AuditService` | **Placeholder** | Paginated/filtered SQLite query over `audit_events`. | Decisions #1, #3, #8, #12 (Shreyash, Himanshu) |
| `GET /api/v1/agents` | `api/v1/agents.py` | `501 NOT_IMPLEMENTED` | None | `ErrorEnvelope` (`501`) | Dashboard JWT (`VIEWER`+) | Agent/DB repository (pending) | **Placeholder** | Querying `agents` + `roles` + credential metadata. | Decisions #1, #8, #12 (Shreyash, Himanshu) |
| `GET /api/v1/tools` | `api/v1/tools.py` | `501 NOT_IMPLEMENTED` | None | `ErrorEnvelope` (`501`) | Agent Bearer OR Dashboard JWT | `PolicyService` + tool catalog | **Placeholder** | Returning canonical 4 mock tools + role permissions. | Decisions #8, #9, #12 (All 4) |

### 1.2 Contracted Routes Without Router Files Yet (Not Implemented)
Per the draft contract, the following routes have **no** router files in `backend/app/api/v1/` yet:
- Dashboard auth: `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`
- Agent/credential CRUD: `POST /api/v1/agents`, `PATCH /api/v1/agents/{id}`, `POST /api/v1/agents/{id}/credentials`, `DELETE /api/v1/agents/{id}/credentials/{cred_id}`
- Approval queries: `GET /api/v1/approvals/pending`, `GET /api/v1/approvals/{request_id}`
- Rules & retest: `GET /api/v1/rules`, `POST /api/v1/rules`, `PATCH /api/v1/rules/{rule_id}`, `POST /api/v1/rules/test`, `POST /api/v1/policies/retest`
- System & stats: `GET /api/v1/system/status`, `POST /api/v1/system/kill-switch`, `POST /api/v1/system/mode`, `GET /api/v1/dashboard/stats`
- Simulator: `POST /api/v1/simulator/attack-suite/run`, `GET /api/v1/simulator/attack-suite/runs/{run_id}`

---

## 2. Existing Service Inventory (`backend/app/services/`)

All 5 service modules in `backend/app/services/` are currently **placeholder stubs** raising `AegisAPIError(status_code=501, code="NOT_IMPLEMENTED")`:

| Service File | Current State | Missing Business Logic | SQLAlchemy Model Dependencies | Aryan (`ai-engine`) Dependencies | Himanshu (`frontend`) Dependencies | Ujjwal (`simulator`) Dependencies |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `gateway_service.py` | Placeholder (`handle_scan`, `handle_tool_request` raise `501`) | End-to-end orchestration: auth → kill switch → RBAC → Boundary 1/2 eval → `requests` persistence → tool execution → output scan → `SHADOW` handling. | `agents`, `roles`, `tool_permissions`, `requests`, `approvals`, `tool_executions`, `audit_events`, `system_settings` | `aegis_engine` (`SecurityEvaluationInput`, `SecurityEvaluationOutput`, `ScanBoundary.INDIRECT_DATA`) | `ScanResponse`, `ToolRequestResponse`, HTTP `200` vs `401`/`403`/`503` contract | Canonical 4 tools & `aegis_ag_*` Bearer client behavior |
| `security_engine_client.py` | Placeholder (`evaluate` raises `501`) | Loading `security_rules` into `PolicyConfig`, mapping `AgentContext`/`SessionContext`, fail-closed wrapper, `retest()` support. | `security_rules`, `system_settings` | Canonical `aegis_engine` package refactor + frozen models | `ScoreBreakdownItem`, `SecurityIndicator`, `RetestComparisonResult` fields | Attack-suite fixture shapes |
| `policy_service.py` | Placeholder (`ensure_execution_permitted` raises `501`) | DB `tool_permissions` RBAC, `system_settings` kill-switch/mode reads & updates, rule CRUD + `policy_version` bumping. | `tool_permissions`, `security_rules`, `system_settings` | `SecurityRule` column alias compatibility | `/rules*` & `/system/*` payloads, `ADMIN` vs `OPERATOR` permissions | `ENFORCE` vs `SHADOW` test expectations |
| `approval_service.py` | Placeholder (`process_decision` raises `501`) | `BEGIN IMMEDIATE` atomic consumption, TTL expiry (`EXPIRED`), fingerprint verification, policy/RBAC revalidation, single execution trigger. | `approvals`, `requests`, `tool_executions`, `audit_events`, `dashboard_users`, `system_settings` | Revalidation via `SecurityEngine.evaluate()` | `/approvals/pending`, `/approvals/{id}` decision payload | `CONFIRM` scenario verification |
| `audit_service.py` | Placeholder (`list_events` raises `501`) | Redacted append-only `audit_events` writer (`redact_mapping`) and paginated query builder. | `audit_events` | Rule/indicator metadata for `details_json` | `AuditEvent` fields & pagination wrapper | Simulator telemetry assertions |

---

## 3. Conceptual Backend Request Lifecycle (`POST /api/v1/tool-requests`)

| Step | Lifecycle Stage | Status | Existing Building Blocks vs. Missing Wiring |
| :-: | :--- | :--- | :--- |
| 1 | **Receive agent tool request** | **PARTIALLY IMPLEMENTED** | FastAPI router, `X-Request-ID`, and `ErrorEnvelope` exist; request Pydantic schema & route handler are `501` placeholders. |
| 2 | **Validate request payload** | **NOT IMPLEMENTED** | Pydantic v2 validation infrastructure exists, but `ToolRequestPayload` schema is awaiting contract freeze. |
| 3 | **Authenticate caller** | **PARTIALLY IMPLEMENTED** | `security.py` (`hash_agent_token`, `verify_agent_token`) is implemented; `auth.py` DB lookup against `agent_credentials` is a `501` placeholder. |
| 4 | **Check permissions & kill switch** | **NOT IMPLEMENTED** | `system_settings` and `tool_permissions` ORM models and `PolicyService` do not exist yet. |
| 5 | **Evaluate via security engine** | **NOT IMPLEMENTED** | `SecurityEngineClient` is a `501` placeholder; awaiting `aegis_engine` packaging & contract freeze. |
| 6 | **Determine approval requirement** | **PARTIALLY IMPLEMENTED** | `fingerprint.py` (`generate_request_fingerprint`) is implemented; `ALLOW`/`CONFIRM`/`BLOCK` branching & `approvals` persistence are not implemented. |
| 7 | **Handle approval or denial** | **PARTIALLY IMPLEMENTED** | `database.py` (`immediate_transaction` `BEGIN IMMEDIATE`) & `fingerprint.py` exist; `ApprovalService` state machine & revalidation are not implemented. |
| 8 | **Execute permitted mock tool** | **PARTIALLY IMPLEMENTED** | `ProtectedToolExecutor.execute_tool()` (`read_file`, `query_db`, `send_email`, `http_fetch`) is implemented & tested; gateway wiring + Boundary 2 output scan are not implemented. |
| 9 | **Record audit events** | **PARTIALLY IMPLEMENTED** | `redaction.py` is implemented & tested; `AuditService` DB persistence is not implemented. |
| 10 | **Return structured result** | **PARTIALLY IMPLEMENTED** | `ErrorEnvelope` & `X-Request-ID` are implemented; `ToolRequestResponse` serialization is awaiting contract freeze. |

---

## 4. Independent Work vs. Blocked Work

### Can Proceed Safely Without Waiting (Optional Pre-Stage-2B)
- **`pattern_safety.py` enhancement:** Add bounded-quantifier ReDoS detection (e.g. `(a{1,5})+`) + unit tests.
- **`executor.py` SQLite CPU guard:** Add `sqlite3.Connection.set_progress_handler()` inside `_exec_query_db()` to abort runaway `CROSS JOIN` / `RANDOMBLOB` queries.
- **`config.py` / `logging.py` operational tests:** Add tests for `.env` file loading and `X-Request-ID` + `RedactingLogFilter` integration through `TestClient`.

### Strictly Blocked Until Approvals & Cross-Team Deliverables
- **Blocked by DB Approval (Decisions #1–#5):** All SQLAlchemy ORM models, Alembic initialization, `0001_initial_schema.py`, dev seeders, and `AuditService`/`ApprovalService`/`PolicyService` persistence.
- **Blocked by Engine Contract (Decisions #6–#7):** `SecurityEngineClient` (`aegis_engine` import & `retest()`).
- **Blocked by Frontend/Simulator Contracts (Decisions #8–#12):** All `/api/v1/*` request/response schemas, `/auth/*`, `/rules*`, `/system/*`, `/dashboard/stats`, and `/simulator/attack-suite/*`.

---

## 5. Missing Service & Endpoint Implementation Plans

| Task ID | Purpose | Expected Files | Dependencies | Required Approval | Acceptance Criteria | Proposed Test Cases | Priority |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `API-AUTH-01` | Dashboard `/auth/login`, `/logout`, `/me` + Agent auth & credential CRUD | `schemas/{auth,agents}.py`, `api/v1/auth.py`, `core/auth.py`, `api/v1/agents.py` | Stage 2B (`dashboard_users`, `agents`, `agent_credentials`), `core/security.py` | Decisions #1, #12 | Argon2id login, `token_version` logout invalidation, one-time `aegis_ag_*` reveal, `401`/`403` fail-closed. | Login/logout, expired/revoked token, RBAC `403`, spoofing `claimed_agent_id`. | `P0` |
| `SVC-AUD-01` | `AuditService` + `GET /api/v1/audit/events` | `schemas/audit.py`, `services/audit_service.py`, `api/v1/audit.py` | Stage 2B (`audit_events`), `core/redaction.py`, `API-AUTH-01` | Decisions #3, #8, #12 | Append-only writes with mandatory `redact_mapping()`; paginated `{items, total, limit, offset}`. | Redaction in DB row, severity/type filters, `401` unauth. | `P1` |
| `SVC-POL-01` | `PolicyService`, `/rules*`, `/system/*`, `/tools`, `/dashboard/stats` | `schemas/{rules,system,tools}.py`, `services/policy_service.py`, `api/v1/{rules,system,tools,dashboard}.py` | Stage 2B (`security_rules`, `tool_permissions`, `system_settings`), `pattern_safety.py`, `SVC-AUD-01` | Decisions #1, #2, #9, #11, #12 | Persistent kill switch (`ADMIN` disengage) & `ENFORCE`/`SHADOW` mode; rule CRUD bumps `policy_version`. | Rule CRUD, ReDoS `422`, kill-switch persistence, non-`ADMIN` `403`. | `P1` |
| `SVC-ENG-01` | `SecurityEngineClient` + `POST /api/v1/policies/retest` | `requirements.txt`, `services/security_engine_client.py`, `api/v1/rules.py` | Aryan's `aegis_engine` package, `SVC-POL-01` | Decisions #6, #7 | Zero `sys.path` collisions; fail-closed `BLOCK` on engine error; `retest()` returns `RetestComparisonResult`. | Import isolation, `AP-001` spoofing, fail-closed exception, retest diff. | `P0` |
| `SVC-APP-01` | `ApprovalService` + `/approvals/pending`, `/approvals/{id}` | `schemas/approvals.py`, `services/approval_service.py`, `api/v1/approvals.py` | Stage 2B, `immediate_transaction()`, `fingerprint.py`, `SVC-ENG-01`, `ProtectedToolExecutor` | Decisions #4, #5, #8, #12 | Kill-switch check, TTL `EXPIRED`, atomic `WHERE status='PENDING'`, fingerprint & policy revalidation. | Approve/reject, TTL expiry, double-approve race `409`, policy-tighten block. | `P0` |
| `SVC-GW-01` | `GatewayService` + `POST /scan` & `POST /tool-requests` | `schemas/gateway.py`, `services/gateway_service.py`, `api/v1/{scan,tool_requests}.py` | `API-AUTH-01`, `SVC-POL-01`, `SVC-ENG-01`, `SVC-APP-01`, `SVC-AUD-01` | Decisions #4–#12 | `BLOCK` zero execution; `CONFIRM` pending; `ALLOW` executes + `INDIRECT_DATA` output scan; `SHADOW` non-destructive. | `ALLOW`/`CONFIRM`/`BLOCK` E2E, Boundary 2 output flag, kill-switch `503`, `SHADOW` dry-run. | `P0` |
| `API-SIM-01` | `SimulatorService` + `/simulator/attack-suite/*` | `schemas/simulator.py`, `services/simulator_service.py`, `api/v1/simulator.py` | Ujjwal's 8-attack fixtures & comparison harness, `SVC-GW-01` | Decisions #9, #10, #11, #12 | Runs 1..8 scenarios in `ENFORCE`, `SHADOW`, or `BOTH_COMPARISON`; 8/8 attacks mitigated in `ENFORCE`. | `ENFORCE` 8/8 block/confirm, `BOTH_COMPARISON` report, `VIEWER` `403`. | `P1` |

---

## 6. Recommended Next Implementation Milestone

1. **Immediate Next Gate:** Obtain explicit 4-way sign-off in `FOUR_WAY_APPROVAL_TRACKING.md` (at minimum Decisions #1–#5 to unblock **Stage 2B Database Models & Alembic `0001_initial_schema.py`**).
2. **First Implementation Milestone Once Approved:** Execute **Stage 2B** (11 SQLAlchemy ORM models, `alembic/` initialization, `0001_initial_schema.py` with `CHECK` constraints and partial unique index, and dev seeders + DB tests).
