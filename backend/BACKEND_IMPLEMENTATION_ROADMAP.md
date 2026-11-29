# AGENTIC AEGIS — BACKEND IMPLEMENTATION ROADMAP

- **Owner:** Shreyash Sharma (`feature/backend-gateway`)
- **Current Gate:** Stage 2B–2G Planning Only (**BLOCKED** on 12 `PENDING` items in `FOUR_WAY_APPROVAL_TRACKING.md`)
- **Verified Baseline:** Phase 1 Foundation + Stage 2A Core Utilities & Protected Mock Tools (`58/58` pytest tests passing)

---

## 1. Status Legend & Current Baseline

| Status Tag | Meaning |
| :--- | :--- |
| `ALREADY IMPLEMENTED` | Completed and verified in Phase 1 / Stage 2A. |
| `PLANNED (NOT IMPLEMENTED)` | Scoped for future stage; ready once upstream stage/gate opens. |
| `BLOCKED BY APPROVAL` | Cannot start until explicit 4-way sign-off in `FOUR_WAY_APPROVAL_TRACKING.md`. |
| `DEPENDENT ON ANOTHER DEVELOPER` | Requires deliverable or schema alignment from Aryan, Himanshu, or Ujjwal. |

### Already Implemented Baseline (Phase 1 & Stage 2A)
- **`ALREADY IMPLEMENTED` — FastAPI Foundation:** `app/main.py` (`create_app`, CORS, `X-Request-ID`, global error handlers), `app/core/config.py`, `app/core/errors.py`, `app/api/health.py` (`GET /health`), and 6 `/api/v1` `501` placeholders (`scan`, `tool-requests`, `approvals/{request_id}`, `audit/events`, `agents`, `tools`).
- **`ALREADY IMPLEMENTED` — Database Engine & Base:** `app/core/database.py` (SQLite WAL, FK, `busy_timeout=5000`, `check_db_health()`, `immediate_transaction()` `BEGIN IMMEDIATE`) and `app/models/base.py` (`DeclarativeBase` with naming conventions, 0 tables).
- **`ALREADY IMPLEMENTED` — Stage 2A Security & Utility Modules:** `app/core/redaction.py`, `app/core/fingerprint.py`, `app/core/security.py` (agent token SHA-256, Argon2id, HS256 JWT), `app/core/pattern_safety.py`.
- **`ALREADY IMPLEMENTED` — Protected Mock Tools & Seeders:** `app/tools/executor.py` (`read_file`, `query_db`, `send_email`, `http_fetch` with path/symlink/SQLite-RO/SSRF/redirect protections) and `app/tools/seed.py` (`mock_corp.db`, `sandbox_files/`, `DEFAULT_HTTP_REGISTRY`).

---

## 2. Stage 2B — Database (`BLOCKED BY APPROVAL`)

> **Gate:** Decisions #1 (Option A 11 tables), #2 (singleton `system_settings`), #3 (audit retention/FKs), and #5 (`tool_executions` partial unique index) must be `APPROVED`.

### Task `2B-1`: SQLAlchemy 2.x ORM Models (`BLOCKED BY APPROVAL`)
- **Description:** Define the 11 SQLAlchemy 2.x ORM models (`roles`, `agents`, `agent_credentials`, `tool_permissions`, `security_rules`, `requests`, `approvals`, `tool_executions`, `audit_events`, `dashboard_users`, `system_settings`) with relationships, FKs (`ON DELETE SET NULL` on `audit_events.request_id`, `ON DELETE RESTRICT` on `approvals`/`tool_executions`), and `CHECK` constraints.
- **Expected Files:** Create `backend/app/models/{auth,agent,policy,request,audit,system}.py`; modify `backend/app/models/__init__.py`.
- **Dependencies:** `app/models/base.py` (`ALREADY IMPLEMENTED`).
- **Required Approval / Contract:** Decisions #1, #2, #3, #5 (`DATABASE_CONTRACT_v1.0_FINAL_REVIEW.md`).
- **Acceptance Criteria:** `Base.metadata.tables` contains all 11 tables with exact `CHECK` constraints, FKs, and indexes; `system_settings.id` enforces `CHECK (id = 1)`.
- **Test Cases:** Model metadata inspection; `CHECK` constraint rejection for invalid roles, `risk_score > 100`, invalid `operating_mode`, and duplicate `system_settings` row (`id != 1`); FK enforcement on `PRAGMA foreign_keys=ON`.
- **Priority:** `P0 (Critical Path)`

### Task `2B-2`: Alembic Initialization & Initial Migration (`BLOCKED BY APPROVAL`)
- **Description:** Initialize Alembic in `backend/`, configure `env.py` with `Base.metadata` and `render_as_batch=True` for SQLite, and generate `0001_initial_schema.py` including partial unique index `uq_tool_executions_single_success`.
- **Expected Files:** Create `backend/alembic.ini`, `backend/alembic/env.py`, `backend/alembic/script.py.mako`, `backend/alembic/versions/0001_initial_schema.py`.
- **Dependencies:** Task `2B-1`.
- **Required Approval / Contract:** Decisions #1, #2, #3, #5.
- **Acceptance Criteria:** `alembic upgrade head` and `alembic downgrade base` run cleanly on a fresh SQLite DB; partial unique index permits multiple `RUNTIME_ERROR` attempts but blocks a second `SUCCESS` on the same `request_id`.
- **Test Cases:** Upgrade/downgrade round-trip test; partial unique index enforcement test (`SUCCESS` + `SUCCESS` fails, `RUNTIME_ERROR` + `SUCCESS` succeeds).
- **Priority:** `P0 (Critical Path)`

### Task `2B-3`: Idempotent Dev Seeding & Audit Archival CLI (`BLOCKED BY APPROVAL`)
- **Description:** Create idempotent dev seed script (`roles`, `tool_permissions`, baseline `security_rules`, demo `agents`, `system_settings(id=1)`, env-configured `dashboard_users`) and offline compressed NDJSON `audit_events` archival CLI.
- **Expected Files:** Create `backend/app/db/{__init__.py, seed.py, archive_audit.py}`.
- **Dependencies:** Tasks `2B-1`, `2B-2`, `app/core/security.py`, `app/core/redaction.py`.
- **Required Approval / Contract:** Decisions #1, #3, #9, #10.
- **Acceptance Criteria:** Running seed twice causes zero duplicates; archival exports expired `audit_events` to `.ndjson.gz` + SHA-256 manifest before pruning; no secrets hardcoded.
- **Test Cases:** Seed idempotency test; audit archival + FK integrity test (`requests` intact, expired `audit_events` archived & pruned).
- **Priority:** `P1 (High)`

---

## 3. Stage 2C — Authentication & RBAC (`BLOCKED BY APPROVAL` / `PLANNED`)

> **Gate:** Decisions #1 (`dashboard_users`), #8 (Frontend/API alignment), and #12 (REST contracts).

### Task `2C-1`: Dashboard Operator Auth & Session Endpoints (`BLOCKED BY APPROVAL`)
- **Description:** Implement `POST /api/v1/auth/login`, `POST /api/v1/auth/logout` (bumps `token_version`), and `GET /api/v1/auth/me` using Argon2id and HS256 JWTs from `app/core/security.py`.
- **Expected Files:** Create `backend/app/schemas/auth.py`, `backend/app/api/v1/auth.py`; modify `backend/app/core/auth.py`, `backend/app/core/config.py` (JWT secret & TTL settings), `backend/app/api/v1/router.py`.
- **Dependencies:** Stage 2B (`dashboard_users`), `app/core/security.py`.
- **Required Approval / Contract:** Decisions #1, #12; Himanshu's `/auth/*` integration contract.
- **Acceptance Criteria:** Valid credentials return JWT; logout invalidates existing JWT via `token_version`; inactive users fail closed (`401`/`403`).
- **Test Cases:** Login success/wrong-password (`401`), inactive user (`403`), logout token invalidation (`401`), `/auth/me` role verification.
- **Priority:** `P0 (Critical Path)`

### Task `2C-2`: Agent Bearer Identity Resolution & Credential Management (`BLOCKED BY APPROVAL`)
- **Description:** Implement server-side `resolve_agent_identity` (`agent_credentials` SHA-256 lookup, active/expiry/revocation checks) and `ADMIN`-only endpoints (`POST /agents`, `PATCH /agents/{id}`, `POST /agents/{id}/credentials`, `DELETE /agents/{id}/credentials/{cred_id}`).
- **Expected Files:** Create `backend/app/schemas/agents.py`; modify `backend/app/core/auth.py`, `backend/app/api/v1/agents.py`.
- **Dependencies:** Stage 2B (`agents`, `agent_credentials`, `roles`), Task `2C-1`.
- **Required Approval / Contract:** Decisions #1, #12.
- **Acceptance Criteria:** Plaintext `aegis_ag_*` token returned once on creation; only SHA-256 hash stored; expired/revoked/disabled agents fail closed (`401`/`403`); body `claimed_agent_id` never overrides token-derived `agent_id`.
- **Test Cases:** Token issuance & one-time reveal, expiry rejection, revocation rejection, spoofing preservation (`claimed_agent_id != auth_agent_id`), non-`ADMIN` `403`.
- **Priority:** `P0 (Critical Path)`

### Task `2C-3`: RBAC Dependency Guards (`VIEWER`, `OPERATOR`, `ADMIN`) (`PLANNED (NOT IMPLEMENTED)`)
- **Description:** Implement FastAPI `require_roles(...)` dependencies enforcing strict separation between Agent Bearer tokens and Dashboard Operator JWTs.
- **Expected Files:** Modify `backend/app/core/auth.py`.
- **Dependencies:** Tasks `2C-1`, `2C-2`.
- **Required Approval / Contract:** Decisions #1, #12.
- **Acceptance Criteria:** Agent tokens rejected (`401`/`403`) on all operator routes; `VIEWER` blocked (`403`) from mutations/approvals/kill-switch; `OPERATOR` blocked (`403`) from `DISENGAGE` kill switch, mode changes, rule writes, and agent/credential CRUD.
- **Test Cases:** Parametrized RBAC matrix tests across all role/endpoint combinations.
- **Priority:** `P0 (Critical Path)`

---

## 4. Stage 2D — Backend Services (`BLOCKED BY APPROVAL` / `PLANNED`)

### Task `2D-1`: `AuditService` & `GET /api/v1/audit/events` (`BLOCKED BY APPROVAL`)
- **Description:** Implement append-only audit writer (always redacting via `redact_mapping()` before insert) and paginated/filtered query service (`limit`, `offset`, `severity`, `event_type`, `request_id`, `actor_id`).
- **Expected Files:** Create `backend/app/schemas/audit.py`; modify `backend/app/services/audit_service.py`, `backend/app/api/v1/audit.py`.
- **Dependencies:** Stage 2B (`audit_events`), `app/core/redaction.py`, Task `2C-3`.
- **Required Approval / Contract:** Decisions #3, #8, #12.
- **Acceptance Criteria:** No secrets persisted in `audit_events.details_json`; pagination returns `{items, total, limit, offset}`.
- **Test Cases:** Secret redaction in persisted DB row; filter & pagination accuracy; `401` unauthenticated access.
- **Priority:** `P1 (High)`

### Task `2D-2`: `PolicyService`, Rule CRUD & System Controls (`BLOCKED BY APPROVAL`)
- **Description:** Implement `PolicyService` for DB-backed `tool_permissions` RBAC, `security_rules` loading/versioning, `system_settings` kill-switch (`ENGAGE`/`DISENGAGE`) and `ENFORCE`/`SHADOW` mode endpoints, plus `GET /rules`, `POST /rules`, `PATCH /rules/{id}`, `POST /rules/test` (using `validate_regex_pattern`).
- **Expected Files:** Create `backend/app/schemas/{rules,system,tools}.py`, `backend/app/api/v1/{rules,system,dashboard}.py`; modify `backend/app/services/policy_service.py`, `backend/app/api/v1/{tools,router}.py`.
- **Dependencies:** Stage 2B, `app/core/pattern_safety.py`, Task `2C-3`, Task `2D-1`.
- **Required Approval / Contract:** Decisions #1, #2, #9, #11, #12.
- **Acceptance Criteria:** Rule mutations bump `policy_version`; ReDoS/invalid patterns rejected (`422`); kill-switch/mode state persists across restarts; non-`ADMIN` cannot `DISENGAGE` kill switch or change mode.
- **Test Cases:** Rule CRUD + `policy_version` increment, ReDoS rejection, kill-switch engage (`OPERATOR`) vs disengage (`ADMIN` only), `system_settings` persistence across new `SessionLocal`.
- **Priority:** `P1 (High)`

### Task `2D-3`: `ApprovalService` & Atomic Approval Endpoints (`BLOCKED BY APPROVAL`)
- **Description:** Implement `GET /api/v1/approvals/pending`, `GET /api/v1/approvals/{request_id}`, and `POST /api/v1/approvals/{request_id}` using `immediate_transaction()` with kill-switch check, TTL expiry (`EXPIRED`), atomic `WHERE status = 'PENDING'` consumption, SHA-256 fingerprint verification, and policy/RBAC revalidation before single-use tool execution.
- **Expected Files:** Create `backend/app/schemas/approvals.py`; modify `backend/app/services/approval_service.py`, `backend/app/api/v1/approvals.py`.
- **Dependencies:** Stage 2B, `app/core/database.py`, `app/core/fingerprint.py`, Tasks `2D-1`, `2D-2`, Stage 2E (`SecurityEngineClient`).
- **Required Approval / Contract:** Decisions #4, #5, #8, #12.
- **Acceptance Criteria:** Timeout transitions to `EXPIRED` (never `APPROVED`); concurrent `APPROVE` requests allow only 1 execution (`409` for second); tampered fingerprint or newly-blocking policy aborts execution (`409` + `BLOCKED`).
- **Test Cases:** Happy-path `APPROVE`/`REJECT`, TTL expiry, concurrent double-approve race test, fingerprint tamper, policy-tightening revalidation block, kill-switch active block (`503`).
- **Priority:** `P0 (Critical Path)`

### Task `2D-4`: `GatewayService` & Request/Execution Lifecycle (`BLOCKED BY APPROVAL`)
- **Description:** Implement `POST /api/v1/scan` and `POST /api/v1/tool-requests` orchestrating agent auth, kill-switch check (`503`), RBAC, Boundary 1 + Boundary 2 security evaluation, request persistence, `ALLOW`→`ProtectedToolExecutor.execute_tool()`→`INDIRECT_DATA` output scan, `CONFIRM`→`PENDING_APPROVAL`, `BLOCK`→`BLOCKED`, and `SHADOW`→`SHADOW_LOGGED` / `SHADOW_SIMULATED`.
- **Expected Files:** Create `backend/app/schemas/gateway.py`; modify `backend/app/services/gateway_service.py`, `backend/app/tools/executor.py`, `backend/app/api/v1/{scan,tool_requests}.py`.
- **Dependencies:** Tasks `2C-2`, `2D-1`, `2D-2`, `2D-3`, Stage 2E (`SecurityEngineClient`).
- **Required Approval / Contract:** Decisions #4, #5, #7, #9, #11, #12.
- **Acceptance Criteria:** `BLOCK` never calls `ProtectedToolExecutor`; `CONFIRM` never executes before approval; output containing indirect injection is caught at Boundary 2 (`INDIRECT_DATA`) before returning to caller.
- **Test Cases:** `ALLOW` end-to-end execution, `CONFIRM` pending creation, `BLOCK` zero execution, Boundary 2 indirect output catch, `KILL_SWITCH_ACTIVE` (`503`), `SHADOW` mode non-destructive logging.
- **Priority:** `P0 (Critical Path)`

---

## 5. Stage 2E — Security-Engine Integration (`DEPENDENT ON ANOTHER DEVELOPER`)

> **Gate:** Decisions #6 (`aegis_engine` namespace), #7 (frozen I/O schemas), and #11 (`SHADOW` mode) + Aryan's `ai-engine` package refactor.

### Task `2E-1`: `SecurityEngineClient` Adapter (`DEPENDENT ON ANOTHER DEVELOPER`)
- **Description:** Install `ai-engine` (`aegis_engine`) as editable package in `backend/.venv`; implement `SecurityEngineClient.evaluate()` and `retest()` translating SQLite `security_rules`, `AgentContext` (with `agent_id` vs `claimed_agent_id`), `SessionContext`, and `PolicyConfig` into `SecurityEvaluationInput`, failing closed (`BLOCK`, `CRITICAL`) on any engine error.
- **Expected Files:** Modify `backend/requirements.txt`, `backend/app/services/security_engine_client.py`.
- **Dependencies:** Aryan's `aegis_engine` namespace consolidation (`ai-engine/`).
- **Required Approval / Contract:** Decisions #6, #7, #11.
- **Acceptance Criteria:** Zero `sys.path` import collisions with `backend/app/schemas`; engine exceptions/timeouts fail closed (`BLOCK`); `POST /api/v1/policies/retest` returns `RetestComparisonResult`.
- **Test Cases:** `aegis_engine` import isolation test; spoofing `claimed_agent_id != agent_id` (`AP-001`); fail-closed mock exception test; `retest()` before/after diff test.
- **Priority:** `P0 (Critical Path)`

### Task `2E-2`: Live Rule Retest & Dashboard Stats Aggregation (`BLOCKED BY APPROVAL`)
- **Description:** Implement `POST /api/v1/policies/retest` (using `SecurityEngineClient.retest()`) and `GET /api/v1/dashboard/stats` (24h metrics, risk distribution, top violating rules, system status).
- **Expected Files:** Modify `backend/app/api/v1/{rules,dashboard}.py`, `backend/app/schemas/{rules,system}.py`.
- **Dependencies:** Tasks `2D-2`, `2E-1`.
- **Required Approval / Contract:** Decisions #7, #8, #12.
- **Acceptance Criteria:** Retesting a historical `request_id` with modified rules returns accurate `before_*`/`after_*`/`decision_changed` without mutating historical request records.
- **Test Cases:** Rule-toggle retest diff verification; dashboard stats counts accuracy across `ALLOW`/`CONFIRM`/`BLOCK`/`SHADOW_LOGGED`.
- **Priority:** `P1 (High)`

---

## 6. Stage 2F — Frontend & Simulator Integration (`DEPENDENT ON ANOTHER DEVELOPER`)

> **Gate:** Decisions #8 (Frontend alignment), #9 (4 canonical tools), #10 (8 canonical attack fixtures), and #12 (REST contracts).

### Task `2F-1`: Frontend API Contract Alignment & CORS Smoke Verification (`DEPENDENT ON ANOTHER DEVELOPER`)
- **Description:** Verify all backend `/api/v1/*` responses (`ErrorEnvelope`, `ScanResponse`, `ToolRequestResponse`, `AuditEvent`, `DashboardStats`, `PendingApprovalItem`, `SecurityRule`, `SystemStatus`) match Himanshu's aligned TypeScript types and Axios client.
- **Expected Files:** Modify `backend/app/schemas/*.py` (if minor field serialization adjustments needed).
- **Dependencies:** Himanshu aligning `frontend/src/types/index.ts` and `frontend/src/data/attackScenarios.ts`.
- **Required Approval / Contract:** Decisions #8, #9, #12.
- **Acceptance Criteria:** Zero schema mismatches across all SOC pages (Overview, Live Monitor, Approvals, Attack Simulator, Rules, Agents, Audit, Comparison).
- **Test Cases:** Contract-shape assertion tests validating JSON keys/types against `COMMON_DEVELOPMENT_CONTRACT_v1.0.md`.
- **Priority:** `P1 (High)`

### Task `2F-2`: Attack-Suite Execution & Comparison Endpoint (`DEPENDENT ON ANOTHER DEVELOPER`)
- **Description:** Implement `POST /api/v1/simulator/attack-suite/run` and `GET /api/v1/simulator/attack-suite/runs/{run_id}` bridging Ujjwal's 8 canonical attack fixtures and Protected vs. Unprotected isolated comparison runner.
- **Expected Files:** Create `backend/app/schemas/simulator.py`, `backend/app/services/simulator_service.py`, `backend/app/api/v1/simulator.py`; modify `backend/app/api/v1/router.py`.
- **Dependencies:** Ujjwal's canonical 8-attack fixtures & comparison harness (`simulator/`).
- **Required Approval / Contract:** Decisions #9, #10, #11, #12.
- **Acceptance Criteria:** Runs 1..8 scenarios in `ENFORCE`, `SHADOW`, or `BOTH_COMPARISON`; all 8 attacks blocked/confirmed in `ENFORCE` with 0 unsafe executions; unprotected baseline runs safely in isolated ephemeral state.
- **Test Cases:** 8-attack `ENFORCE` run, `SHADOW` run (`SHADOW_SIMULATED`), `BOTH_COMPARISON` report structure, `VIEWER` `403` rejection on `/run`.
- **Priority:** `P1 (High)`

---

## 7. Stage 2G — Testing & Validation (`PLANNED (NOT IMPLEMENTED)`)

### Task `2G-1`: Comprehensive Backend Verification Suite (`PLANNED (NOT IMPLEMENTED)`)
- **Description:** Expand `backend/tests/` to cover full-stack integration, concurrency, RBAC, fail-closed security, and end-to-end workflows against real SQLite temp DB + real `aegis_engine` + real `ProtectedToolExecutor`.
- **Expected Files:** Create `backend/tests/{test_auth_rbac,test_gateway_e2e,test_approvals_concurrency,test_audit_redaction,test_rules_retest,test_simulator_api}.py`.
- **Dependencies:** Stages 2B–2F.
- **Required Approval / Contract:** All 12 decisions `APPROVED`.
- **Acceptance Criteria:** 100% pass rate with zero skipped/relaxed assertions; `GET /health` & `GET /docs` healthy; all 17 MVP capabilities verified end-to-end on the backend.
- **Test Cases:**
  - Unit: schema validation, RBAC matrix, redaction, fingerprinting, pattern safety.
  - Database transactions: `BEGIN IMMEDIATE` approval race condition, partial unique index on `tool_executions`, FK constraints, rollback on mid-flight error.
  - Security: agent token spoofing (`AP-001`), expired/revoked JWT & Bearer tokens, kill-switch halt/reset, path/SQLi/SSRF rejection, Boundary 2 indirect output catch.
  - End-to-End: `CONFIRM` → `APPROVE` → single execution; `CONFIRM` → TTL expire → `409`; `CONFIRM` → rule tightened → revalidation `BLOCK`; 8-attack suite `BOTH_COMPARISON`.
- **Priority:** `P0 (Critical Path)`

---

## 8. Missing Documentation & Unknown Dependencies

1. **Missing Repo Files:**
   - `docs/development/COMMON_DEVELOPMENT_CONTRACT_v1.0.md` is not yet committed in the repository (only draft artifacts exist).
   - `backend/HANDOFF.md` does not exist.
2. **External Developer Deliverables Needed Before Execution:**
   - **Aryan:** `ai-engine/aegis_engine/` namespace consolidation commit on `feature/security-engine`.
   - **Himanshu:** Alignment of `frontend/src/types/index.ts` and `frontend/src/data/attackScenarios.ts` to canonical schemas/tools.
   - **Ujjwal:** Canonical 8-attack fixtures and comparison harness interface on `feature/simulator-tests`.
3. **Unresolved Runtime Question (Minor):**
   - Whether `simulator` runs inside `POST /api/v1/simulator/attack-suite/run` in-process (via installed/importable `simulator` package) or via Gateway-owned runner invoking the 8 canonical fixtures through `GatewayService` + isolated `unprotected_runner` (to be confirmed with Ujjwal in Decision #10).
