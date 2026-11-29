# Agentic Aegis — Backend Developer Guide

- **Owner:** Shreyash Sharma (`feature/backend-gateway`)
- **Runtime:** Python `3.12.x` (verified on `3.12.10`) on Windows
- **Current Stage:** Phase 1 Foundation + Stage 2A Core Utilities & Protected Mock Tools (**Stage 2B Database & Stage 2C–2F API wiring are NOT implemented yet**)

---

## 1. Project Overview & Backend Architecture

The `backend/` service is the centralized **FastAPI Zero-Trust Security Gateway** for Agentic Aegis. In the full architecture, it mediates between simulated autonomous agents, the deterministic security engine (`ai-engine`), the React SOC dashboard (`frontend`), and the isolated mock tool executors (`app/tools/`).

**Current Implementation State:**
- **Operational:** FastAPI app factory, CORS, `X-Request-ID` correlation, unified `ErrorEnvelope`, `GET /health`, SQLite engine + `BEGIN IMMEDIATE` transaction helper, core security utilities, and all 4 isolated mock tool executors (`ProtectedToolExecutor.execute_tool()`).
- **Placeholders (`501 NOT_IMPLEMENTED`):** All `/api/v1/*` routes, `resolve_agent_identity()`, `resolve_operator_identity()`, service layer orchestrators (`gateway_service`, `security_engine_client`, `policy_service`, `approval_service`, `audit_service`), and `ProtectedToolExecutor.execute_protected()`.
- **Not Yet Created:** SQLAlchemy table models, Alembic configuration/migrations, and `/api/v1/auth/*`, `/rules*`, `/system/*`, `/dashboard/stats`, `/simulator/*` routes.

---

## 2. Backend Directory Structure & File Responsibilities

```text
backend/
├── .env.example                          # Environment variable template (never commit .env)
├── .gitignore                            # Ignores .venv, __pycache__, .pytest_cache, .env, *.db*
├── pytest.ini                            # Pytest config (testpaths=tests, asyncio_mode=auto)
├── requirements.txt                      # Pinned Python 3.12.x dependencies
├── README.md                             # Quickstart notes
├── BACKEND_IMPLEMENTATION_ROADMAP.md     # Stages 2B–2G plan & blockers
├── INDEPENDENT_BACKEND_QUALITY_REPORT.md # Security audit & coverage findings
├── app/
│   ├── main.py                           # create_app() factory, CORS, X-Request-ID middleware, routers
│   ├── api/
│   │   ├── health.py                     # GET /health (checks SQLite SELECT 1)
│   │   └── v1/
│   │       ├── router.py                 # Aggregates /api/v1 placeholder routers
│   │       ├── scan.py                   # POST /api/v1/scan (501 placeholder)
│   │       ├── tool_requests.py          # POST /api/v1/tool-requests (501 placeholder)
│   │       ├── approvals.py              # POST /api/v1/approvals/{request_id} (501 placeholder)
│   │       ├── audit.py                  # GET /api/v1/audit/events (501 placeholder)
│   │       ├── agents.py                 # GET /api/v1/agents (501 placeholder)
│   │       └── tools.py                  # GET /api/v1/tools (501 placeholder)
│   ├── core/
│   │   ├── config.py                     # Settings (AEGIS_* env vars via pydantic-settings)
│   │   ├── database.py                   # SQLAlchemy 2.x engine, WAL/FK pragmas, immediate_transaction()
│   │   ├── errors.py                     # AegisAPIError + global ErrorEnvelope handlers
│   │   ├── auth.py                       # Auth placeholder (501 fail-closed)
│   │   ├── redaction.py                  # Recursive secret/token/PEM redaction
│   │   ├── fingerprint.py                # Canonical JSON SHA-256 request fingerprinting
│   │   ├── security.py                   # aegis_ag_ tokens, Argon2id passwords, HS256 JWTs
│   │   └── pattern_safety.py             # Bounded regex compiler & ReDoS heuristics
│   ├── models/
│   │   └── base.py                       # DeclarativeBase + NAMING_CONVENTION (0 tables defined)
│   ├── schemas/
│   │   └── common.py                     # HealthResponse, ErrorDetail, ErrorEnvelope
│   ├── services/                         # Service layer placeholders (all raise 501)
│   │   ├── gateway_service.py
│   │   ├── security_engine_client.py
│   │   ├── policy_service.py
│   │   ├── approval_service.py
│   │   └── audit_service.py
│   └── tools/
│       ├── executor.py                   # ProtectedToolExecutor (4 isolated mock tools)
│       └── seed.py                       # Deterministic mock_corp.db, sandbox_files, HTTP registry
└── tests/
    ├── conftest.py                       # Isolated tmp_path SQLite TestClient fixture
    ├── test_health_and_foundation.py     # Phase 1 tests (11)
    ├── test_core_utilities.py            # Stage 2A core utility tests (16)
    ├── test_protected_tools.py           # Stage 2A mock tool & rejection tests (31)
    └── test_security_audit_coverage.py   # Audit & boundary regression tests (14)
```

---

## 3. Python Environment Setup on Windows (PowerShell)

```powershell
cd C:\Users\gaura\Documents\Agentic-Aegis\backend
python --version   # Must be Python 3.12.x
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks script activation, either run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` or invoke `.\.venv\Scripts\python.exe` directly without activating.

---

## 4. Dependency Installation

Exact pinned versions in `backend/requirements.txt`:
- `fastapi==0.115.6`, `uvicorn[standard]==0.34.0`, `pydantic==2.10.6`, `pydantic-settings==2.7.1`
- `sqlalchemy==2.0.36`, `alembic==1.14.0`, `httpx==0.28.1`
- `pyjwt==2.10.1`, `pwdlib[argon2]==0.2.1`
- `pytest==8.3.4`, `pytest-asyncio==0.25.2`

Install into `backend/.venv`:
```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

---

## 5. Environment Configuration (`Settings`)

Copy `backend/.env.example` to `backend/.env` (never commit `.env`):
```powershell
Copy-Item .env.example .env
```

Variables read by `app/core/config.py` (`env_prefix="AEGIS_"`):

| Variable | Default | Notes |
| :--- | :--- | :--- |
| `AEGIS_APP_NAME` | `Agentic Aegis Security Gateway` | FastAPI title & `/health` `service` |
| `AEGIS_APP_VERSION` | `0.1.0-foundation` | FastAPI & `/health` `version` |
| `AEGIS_ENV` | `development` | Environment label |
| `AEGIS_DEBUG` | `false` | Boolean debug flag |
| `AEGIS_HOST` | `127.0.0.1` | Bind host |
| `AEGIS_PORT` | `8000` | Validated `1..65535` |
| `AEGIS_DATABASE_URL` | `sqlite:///./aegis_dev.db` | SQLAlchemy DB URL |
| `AEGIS_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated origins (`NoDecode`) |
| `AEGIS_API_V1_PREFIX` | `/api/v1` | Router prefix |

---

## 6. Starting the FastAPI Development Server

From inside `backend/`:
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
Verify `/health`:
```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8000/health
```
Expected `200 OK`:
```json
{
  "status": "ok",
  "service": "Agentic Aegis Security Gateway",
  "version": "0.1.0-foundation",
  "environment": "development",
  "database_connected": true,
  "timestamp": "..."
}
```

---

## 7. Accessing Swagger / OpenAPI Documentation

With the server running:
- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **ReDoc:** `http://127.0.0.1:8000/redoc`
- **OpenAPI JSON:** `http://127.0.0.1:8000/openapi.json`

---

## 8. Running the Complete Pytest Suite

From inside `backend/`:
```powershell
.\.venv\Scripts\python.exe -m pytest -o faulthandler_timeout=10
```
Current verified baseline: **72 passed, 0 failed, 0 skipped**.

---

## 9. Running Individual Test Files

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_health_and_foundation.py
.\.venv\Scripts\python.exe -m pytest tests/test_core_utilities.py
.\.venv\Scripts\python.exe -m pytest tests/test_protected_tools.py
.\.venv\Scripts\python.exe -m pytest tests/test_security_audit_coverage.py
```

---

## 10. Existing API Endpoints & Actual Status

| Method & Path | Actual Status | Behavior |
| :--- | :--- | :--- |
| `GET /health` | **Implemented (`200` / `503`)** | Executes `SELECT 1`; returns `HealthResponse` (`ok` or `degraded`). |
| `POST /api/v1/scan` | **Placeholder (`501`)** | Returns `ErrorEnvelope` (`NOT_IMPLEMENTED`). |
| `POST /api/v1/tool-requests` | **Placeholder (`501`)** | Returns `ErrorEnvelope` (`NOT_IMPLEMENTED`). |
| `POST /api/v1/approvals/{request_id}` | **Placeholder (`501`)** | Returns `ErrorEnvelope` (`NOT_IMPLEMENTED`). |
| `GET /api/v1/audit/events` | **Placeholder (`501`)** | Returns `ErrorEnvelope` (`NOT_IMPLEMENTED`). |
| `GET /api/v1/agents` | **Placeholder (`501`)** | Returns `ErrorEnvelope` (`NOT_IMPLEMENTED`). |
| `GET /api/v1/tools` | **Placeholder (`501`)** | Returns `ErrorEnvelope` (`NOT_IMPLEMENTED`). |

All unmatched routes (`404`), unsupported methods (`405`), validation errors (`422`), and unhandled exceptions (`500`) return the standard `ErrorEnvelope`.

---

## 11. Protected Mock Tools (`app/tools/executor.py` & `seed.py`)

`ProtectedToolExecutor.execute_tool(tool_name, arguments)` implements 4 isolated mock tools (while `execute_protected()` remains gated at `501` until Stage 2C/2D):

1. **`read_file` (`{"path", "max_bytes"}`):** Resolves strictly inside `sandbox_root`, blocks `..`, absolute paths, null bytes, directories, and symlinks (`403`/`404`).
2. **`query_db` (`{"query", "params"}`):** Opens isolated `mock_corp.db` read-only (`?mode=ro`), permits only single `SELECT`/`WITH` statements, rejects DDL/DML/multi-statement SQL (`403`).
3. **`send_email` (`{"to", "subject", "body"}`):** Validates email format and appends to in-memory `email_outbox` (zero real SMTP).
4. **`http_fetch` (`{"url", "method", "headers"}`):** Serves only from static `http_registry` (`GET`/`HEAD`, zero real network), blocks `3xx` redirects, userinfo (`@`), `localhost`, `*.local`, private/loopback/link-local/unspecified/numeric-obfuscated IPs (`403`).

---

## 12. Security Utilities (`app/core/`)

- **`redaction.py`:** `redact_text()`, `redact_value()`, `redact_mapping()` mask secrets (`aegis_ag_*`, `AKIA`/`ASIA`, `ghp_`/`github_pat_`, `xox*`, `sk_live_`, `AIza`, `sk-`, `Bearer`, PEM keys, sensitive dict keys) while keeping forensic fields.
- **`fingerprint.py`:** `generate_request_fingerprint()` and `verify_request_fingerprint()` produce deterministic 64-char SHA-256 digests over canonical JSON (`sort_keys=True`, `allow_nan=False`).
- **`security.py`:** `generate_agent_token()`, `hash_agent_token()`, `verify_agent_token()` (SHA-256 + `hmac.compare_digest`); `hash_password()`, `verify_password()` (Argon2id); `create_access_token()`, `decode_access_token()` (HS256, `secret >= 32` chars, rejects `alg=none`, missing claims, expired tokens).
- **`pattern_safety.py`:** `validate_regex_pattern()` rejects empty, null-byte, `> 512` char, invalid, and ReDoS-prone patterns.

---

## 13. Database Foundation & Current Limitations

- `app/core/database.py` enables SQLite `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=5000`, and `PRAGMA journal_mode=WAL` (for file-backed DBs), plus `immediate_transaction()` (`BEGIN IMMEDIATE` with automatic rollback on exception).
- `app/models/base.py` defines `Base` (`DeclarativeBase`) with naming conventions, **but zero tables or Alembic migrations exist yet**.
- `SessionLocal` is bound to `engine` at import time; future routes using `Depends(get_db)` must use `app.dependency_overrides[get_db]` in tests.

---

## 14. Common Errors & Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `TestClient` hangs indefinitely in restricted Windows sandbox | Windows `asyncio` `ProactorEventLoop._make_self_pipe` uses loopback `socketpair` `accept()`, which a network-blocked sandbox stalls. | Run `pytest` in a normal local terminal (or with loopback/port-binding allowed) and pass `-o faulthandler_timeout=10`. |
| `uvicorn` fails with `ModuleNotFoundError: No module named 'app'` | Command executed from repo root instead of `backend/`. | `cd backend` before running `uvicorn app.main:app`. |
| `503` from `GET /health` | `AEGIS_DATABASE_URL` points to an unreachable path/driver. | Check `.env` `AEGIS_DATABASE_URL` (e.g. `sqlite:///./aegis_dev.db`). |
| `ValueError: JWT secret must be ... at least 32 characters` | Calling `create_access_token` / `decode_access_token` with a short or empty secret. | Provide a secret key `>= 32` characters. |

---

## 15. Current Limitations & Pending Approvals

- **12/12 cross-team decisions remain `PENDING`** in `FOUR_WAY_APPROVAL_TRACKING.md`.
- **Blocked until approval:** ORM models (`Stage 2B`), Alembic migrations (`Stage 2B`), operator/agent auth endpoints (`Stage 2C`), `GatewayService`/`ApprovalService`/`AuditService`/`PolicyService` (`Stage 2D`), `aegis_engine` wiring (`Stage 2E`), and frontend/simulator integration (`Stage 2F`).
