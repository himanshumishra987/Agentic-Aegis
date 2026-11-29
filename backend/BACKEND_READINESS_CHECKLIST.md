# Agentic Aegis — Backend Readiness Checklist

- **Owner:** Shreyash Sharma (`feature/backend-gateway`)
- **Last Verified:** `94/94` pytest tests passing; `GET /health` (`200 OK`) and `GET /docs` (`200 OK`) verified.

---

## 1. Verified and Completed
- [x] FastAPI application factory (`app/main.py`), CORS middleware, `X-Request-ID` header propagation.
- [x] Unified `ErrorEnvelope` exception handlers (`AegisAPIError`, `StarletteHTTPException`, `RequestValidationError`, unhandled `500`).
- [x] Environment configuration (`app/core/config.py`, `backend/.env.example`) with `AEGIS_*` prefix.
- [x] `GET /health` endpoint checking live SQLite connectivity (`200 ok` / `503 degraded`).
- [x] Placeholder `/api/v1/*` routers (`scan`, `tool-requests`, `approvals/{request_id}`, `audit/events`, `agents`, `tools`) failing closed with `501`.
- [x] SQLite engine foundation (`WAL`, `foreign_keys=ON`, `busy_timeout=5000`) and `immediate_transaction()` (`BEGIN IMMEDIATE`).
- [x] `DeclarativeBase` with naming conventions (`app/models/base.py`).
- [x] Core security utilities: `redaction.py`, `fingerprint.py`, `security.py`, `pattern_safety.py`.
- [x] Isolated mock tool executors (`read_file`, `query_db`, `send_email`, `http_fetch`) and deterministic seeders (`mock_corp.db`, `sandbox_files/`, `DEFAULT_HTTP_REGISTRY`).
- [x] Centralized redacting logging filter (`app/core/logging.py`), hardened `redaction.py` (URI credentials, `Basic` auth, `x-api-key`, prefixed `*_secret`/`*_token` keys, query boundaries), streaming `read_file` caps, `query_db` row caps + SQLite `set_progress_handler` CPU budget, `send_email` CRLF/line caps, `pattern_safety.py` bounded/complexity ReDoS checks, `X-Request-ID` on `500` error envelopes, and production CORS/debug safeguards.
- [x] 94 passing unit, foundation, security, hardening, and integration tests across 6 test modules.

## 2. Remaining Independent Backend Work (Optional Pre-Stage-2B Hardening)
- None required before Stage 2B; all identified independent backend security improvements are complete.

## 3. Blocked by Database Approval (Stage 2B)
- [ ] 4-way sign-off on Option A (`11` tables: 9 core + `dashboard_users` + `system_settings`) in `FOUR_WAY_APPROVAL_TRACKING.md`.
- [ ] Implement SQLAlchemy 2.x ORM models with `CHECK` constraints, singleton `system_settings(id=1)`, FKs, and `tool_executions` partial unique index.
- [ ] Initialize `backend/alembic/` (`render_as_batch=True`) and generate `0001_initial_schema.py`.
- [ ] Implement idempotent dev seeder (`app/db/seed.py`) and offline audit archival CLI (`app/db/archive_audit.py`).

## 4. Dependent on Aryan (`feature/security-engine`)
- [ ] Consolidate `ai-engine` modules under canonical `ai-engine/aegis_engine/` package namespace.
- [ ] Freeze `SecurityEvaluationInput`, `SecurityEvaluationOutput`, `SecurityRule`, `PolicyConfig`, and `RetestComparisonResult`.
- [ ] Wire `SecurityEngineClient` (`Stage 2E`) and `POST /api/v1/policies/retest`.

## 5. Dependent on Himanshu (`feature/frontend-dashboard`)
- [ ] Align `frontend/src/types/index.ts` and `frontend/src/data/attackScenarios.ts` to canonical `ai-engine` schemas and 4 `ToolName`s.
- [ ] Confirm `/api/v1/auth/*`, `/system/*`, `/rules*`, `/approvals/*`, and `/dashboard/stats` contracts.
- [ ] Confirm `POST /api/v1/tool-requests` HTTP `200` triage payload vs `401`/`403`/`503` error status semantics.

## 6. Dependent on Ujjwal (`feature/simulator-tests`)
- [ ] Deliver canonical 8-attack fixtures aligned to `read_file`, `query_db`, `send_email`, `http_fetch`.
- [ ] Confirm `POST /api/v1/simulator/attack-suite/run` (`ENFORCE` | `SHADOW` | `BOTH_COMPARISON`) and `SHADOW_SIMULATED` contract.

## 7. Integration & Final Testing (Stage 2G)
- [ ] End-to-end `POST /api/v1/tool-requests` + Boundary 2 `INDIRECT_DATA` output scan tests.
- [ ] Concurrent `POST /api/v1/approvals/{request_id}` race-condition, TTL expiry, and policy-revalidation tests.
- [ ] Full RBAC matrix tests (`VIEWER`, `OPERATOR`, `ADMIN`, Agent Bearer isolation).
- [ ] 8-attack suite + Protected vs. Unprotected comparison verification.
