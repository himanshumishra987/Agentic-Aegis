# Agentic Aegis — Approval Coordination & Stage 2B Readiness

- **Owner:** Shreyash Sharma (`feature/backend-gateway`)
- **Single Source of Truth for Approvals:** `FOUR_WAY_APPROVAL_TRACKING.md` (`12 / 12 PENDING`)
- **Status:** **IMPLEMENTATION PAUSED** — No ORM models, Alembic setup, migrations, or Stage 2B–2F code may begin until required approvals are explicitly recorded.

---

## 1. Current Backend Completion Status

- **Phase 1 Foundation:** Completed and verified (`GET /health` `200`/`503`, `/docs`, `ErrorEnvelope`, `X-Request-ID`, 6 `/api/v1/*` `501` placeholders).
- **Stage 2A Core Utilities & Protected Mock Tools:** Completed (`redaction.py`, `fingerprint.py`, `security.py`, `pattern_safety.py`, `database.py` `immediate_transaction()`, `ProtectedToolExecutor.execute_tool()` for `read_file`, `query_db`, `send_email`, `http_fetch`, deterministic seeders).
- **Independent Security Hardening:** Completed (`RedactingLogFilter`, URI/`Basic`/`x-api-key`/prefixed-secret redaction, streaming `read_file` size cap, `query_db` `MAX_QUERY_ROWS=100` + SQLite `set_progress_handler` CPU budget, `send_email` CRLF/line caps, `pattern_safety.py` bounded/complexity ReDoS checks, `500` `X-Request-ID` header fix, production CORS/debug guard).
- **Latest Verification (`FINAL_INDEPENDENT_SECURITY_REPORT.md`):**
  - `94 collected, 94 passed, 0 failed, 0 skipped` (`1.79s`, 1 third-party Starlette `BlockingPortal` deprecation warning).
  - Live `uvicorn app.main:app`: `GET /health` → `200 OK`, `GET /docs` → `200 OK`.
  - Zero real network access or external SMTP introduced; static regex heuristics documented as risk-reducing rather than mathematically complete ReDoS proof.

---

## 2. Four-Way Approval Tracker Review (`12 / 12 PENDING`)

| # | Decision Title | Status | Responsible Team Member(s) | Exact Confirmation Required | Blocks Stage |
| :-: | :--- | :---: | :--- | :--- | :--- |
| 1 | **Database Option A (11 Tables)** | `PENDING` | Shreyash, Aryan, Himanshu, Ujjwal | Approve expanding 9-table `aegis.db` with `dashboard_users` + `system_settings` and `CHECK` constraints. | **Stage 2B (Database)** |
| 2 | **Singleton `system_settings` Design** | `PENDING` | Shreyash, Himanshu | Approve `id INTEGER PRIMARY KEY CHECK (id = 1)` singleton updated atomically via `BEGIN IMMEDIATE`. | **Stage 2B (Database)** |
| 3 | **Audit Retention & FK Strategy** | `PENDING` | Shreyash, Aryan, Himanshu | Approve append-only API, `AEGIS_AUDIT_RETENTION_DAYS` offline archival, `ON DELETE SET NULL` on `audit_events.request_id`, `ON DELETE RESTRICT` on `approvals`/`tool_executions`, and soft-deactivation of `dashboard_users`. | **Stage 2B (Database)** |
| 4 | **Atomic Approval Workflow** | `PENDING` | Shreyash, Himanshu, Aryan | Approve `BEGIN IMMEDIATE` consumption (`WHERE status='PENDING'`), TTL expiry (`EXPIRED`), SHA-256 fingerprint verification, and live policy/RBAC revalidation. | **Stage 2B / 2D** |
| 5 | **`tool_executions` Retry & Partial Unique Index** | `PENDING` | Shreyash, Ujjwal | Approve `attempt_number >= 1` + `UNIQUE(request_id, attempt_number)` + partial unique index `uq_tool_executions_single_success` on `('SUCCESS', 'SHADOW_SIMULATED')`. | **Stage 2B (Database)** |
| 6 | **Canonical `aegis_engine` Namespace** | `PENDING` | Aryan, Shreyash | Confirm `ai-engine/aegis_engine/` as sole canonical import package to avoid `sys.path` collisions. | **Stage 2E (Engine)** |
| 7 | **Frozen Security-Engine I/O Schemas** | `PENDING` | Aryan, Shreyash, Himanshu | Freeze `SecurityEvaluationInput`, `SecurityEvaluationOutput`, `SecurityRule`, `PolicyConfig`, `SecurityIndicator`, `ScoreBreakdownItem`, `RetestComparisonResult`. | **Stage 2D / 2E** |
| 8 | **Frontend / API Schema Alignment** | `PENDING` | Himanshu, Aryan, Shreyash | Confirm aligning `frontend/src/types/index.ts` and `attackScenarios.ts` to canonical `ai-engine` fields and rule IDs. | **Stage 2F (Integration)** |
| 9 | **Canonical Four Tool Names** | `PENDING` | Aryan, Shreyash, Himanshu, Ujjwal | Freeze `read_file`, `query_db`, `send_email`, `http_fetch` across all 4 workstreams. | **Stage 2D / 2F** |
| 10 | **Eight Canonical Simulator Attack Fixtures** | `PENDING` | Ujjwal, Aryan, Himanshu, Shreyash | Freeze 8 canonical attack payloads + benign counterparts mapped to the 4 tools and `aegis_ag_*` tokens. | **Stage 2F (Integration)** |
| 11 | **`SHADOW` Mode Semantics** | `PENDING` | Shreyash, Aryan, Himanshu, Ujjwal | Confirm logging `shadow_would_be_decision` and returning `SHADOW_LOGGED` / `SHADOW_SIMULATED` without unsafe/mutating operations on `CONFIRM`/`BLOCK`. | **Stage 2D / 2E / 2F** |
| 12 | **REST Endpoint Contracts & HTTP Statuses** | `PENDING` | Shreyash, Himanshu, Ujjwal, Aryan | Freeze `/api/v1/*` schemas, `ErrorEnvelope`, `401`/`403` auth separation, `503` kill switch, and `200` triage payload on `POST /tool-requests`. | **Stage 2C / 2D / 2F** |

---

## 3. Approval Action List (By Owner)

### Decisions Must Be Resolved Before Stage 2B (Database) Can Begin
- **Decisions #1, #2, #3, #4, #5** (all 5 database architecture & approval-state decisions).

### Action Items by Person
- **Your Personal Sign-Offs (Lead / Coordinator + Shreyash Backend Scope):**
  - Explicitly confirm **Option A** (11 tables, `CHECK` constraints, singleton `system_settings(id=1)`, `ON DELETE SET NULL` on `audit_events.request_id`, `tool_executions` partial unique index, and `BEGIN IMMEDIATE` atomic approval workflow — **Decisions #1–#5**).
  - Confirm **Decisions #9, #11, #12** (`ToolName`s, `SHADOW` semantics, REST HTTP statuses) to unblock Stage 2C/2D schemas.
  - Record explicit team responses in `FOUR_WAY_APPROVAL_TRACKING.md` (never assume approval from silence).
- **Required from Aryan (`feature/security-engine`):**
  - Approve **Decisions #1, #3, #4** (DB & audit/approval design).
  - Confirm **Decision #6** (`ai-engine/aegis_engine/` package refactor) and **Decision #7** (frozen engine I/O schemas).
  - Co-sign **Decisions #9, #11, #12**.
- **Required from Himanshu (`feature/frontend-dashboard`):**
  - Approve **Decisions #1, #2, #3, #4** (DB, `system_settings`, approval/audit design).
  - Confirm **Decision #8** (aligning `frontend/src/types/index.ts` and `attackScenarios.ts` to canonical schemas/tools).
  - Co-sign **Decisions #7, #9, #11, #12**.
- **Required from Ujjwal (`feature/simulator-tests`):**
  - Approve **Decisions #1, #5** (DB Option A & `tool_executions` retry/partial unique index).
  - Confirm **Decision #10** (8 canonical attack fixtures & comparison harness interface).
  - Co-sign **Decisions #9, #11, #12**.
- **Joint 4-Way Confirmation Required:** **Decisions #1, #9, #11, #12**.

---

## 4. Stage 2B Entry Criteria & Planned Scope (Not Yet Created)

**Mandatory Entry Conditions (All 5 Must Be `APPROVED` in `FOUR_WAY_APPROVAL_TRACKING.md`):**
1. Approved 11-table database schema (Option A) with `CHECK` constraints.
2. Approved `system_settings` singleton (`id = 1`) design.
3. Approved audit-event retention, archival CLI strategy, and FK `ON DELETE` rules (`SET NULL` on `audit_events.request_id`, `RESTRICT` on `approvals`/`tool_executions`).
4. Approved atomic approval workflow (`BEGIN IMMEDIATE`, TTL expiry, SHA-256 fingerprint & policy revalidation).
5. Approved `tool_executions` retry (`attempt_number`) and partial unique index (`uq_tool_executions_single_success`) rules.

**Planned Stage 2B Deliverables (Do NOT Create Until Approved):**
- **Expected Files:**
  - `backend/app/models/{auth,agent,policy,request,audit,system}.py` + `backend/app/models/__init__.py`
  - `backend/alembic.ini`, `backend/alembic/env.py` (`render_as_batch=True`), `backend/alembic/script.py.mako`, `backend/alembic/versions/0001_initial_schema.py`
  - `backend/app/db/{__init__.py, seed.py, archive_audit.py}`
  - `backend/tests/test_database_models_and_migrations.py`
- **Expected Tasks:** `2B-1` (ORM models + `CHECK` constraints), `2B-2` (Alembic init + `0001_initial_schema.py` + partial unique index), `2B-3` (idempotent dev seeder + audit archival CLI).

---

## 5. Risks, Unresolved Questions & Pause Guarantee

- **Cross-Branch Drift Risk:** `origin/feature/frontend-dashboard` currently uses non-canonical tool names (`sql_query_executor`, `shell_command_runner`, etc.) and `RULE-*` IDs; delaying Decision #8/#9 increases integration rework.
- **Uncommitted Contract Doc:** `docs/development/COMMON_DEVELOPMENT_CONTRACT_v1.0.md` is not yet committed to `develop`.
- **Simulator Integration Mode:** Confirm with Ujjwal whether `POST /api/v1/simulator/attack-suite/run` imports `simulator` in-process or invokes a Gateway-hosted fixture runner.
- **Pause Statement:** Backend implementation remains **strictly paused** at the end of independent hardening. No Stage 2B ORM models, Alembic files, migrations, or Stage 2C–2F code will be created until the required approvals are explicitly received and recorded.
