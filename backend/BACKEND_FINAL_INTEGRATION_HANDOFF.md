# Agentic Aegis — Backend Final Integration Handoff

- **Backend Branch:** `feature/backend-gateway` (base commit `39c09b5`, local `backend/` preserved, `101/101` pytest tests passing)
- **Purpose:** Concise, factual compatibility and startup guide for collective integration across `ai-engine/`, `backend/`, `frontend/`, and `simulator/`.

---

## 1. AI-Engine Compatibility Review (`ai-engine/` ↔ `backend/`)

- **Inspection Note:** `ai-engine/docs/ENGINE_BACKEND_HANDOFF.md` was **not found** on `origin/feature/security-engine` (`ba51759`). Compatibility was verified directly against `ai-engine/aegis_engine/__init__.py`, `ai-engine/schemas/models.py`, `ai-engine/pyproject.toml`, and `ai-engine/docs/INTEGRATION_GUIDE_FOR_BACKEND.md`.
- **Verified Matches (`backend/app/services/security_engine_client.py`):**
  - Imports match `aegis_engine.__all__` (`AgentContext`, `PolicyConfig`, `PolicyEvaluator`, `ScanBoundary`, `SecurityEngine`, `SecurityEvaluationInput`, `SecurityRule`, `SessionContext`, `ToolName`).
  - `SecurityRule.model_validate(...)` uses exact SQLite `AliasChoices` (`id`, `pattern_or_expr`, `mandatory`, `weight`).
  - `PolicyEvaluator.load_rules(engine_rules, policy_version=...)` and `SecurityEngine().evaluate(eval_input)` match signatures; fail-closed wrapper catches all exceptions and returns `BLOCK` (`CRITICAL`, `SYS-FAILCLOSED-001`).
- **Identified Incompatibilities / Caveats:**
  1. **Unknown Tool Names (`ToolName(tool_name)`):** `security_engine_client.py` passes `ToolName(tool_name)` directly. Non-enum tools (`admin_system_diagnostics`, `transfer_funds`) raise `ValueError`, triggering `SYS-FAILCLOSED-001` (`BLOCK`) instead of `AP-003` (`Role is not permitted`).
  2. **`OperatingMode` Enum Assignment:** `policy.operating_mode = operating_mode` assigns a `str` (`"ENFORCE"`/`"SHADOW"`), which works via `OperatingMode(str, Enum)` but should be wrapped as `OperatingMode(operating_mode)` when tightening.
  3. **Top-Level Package Exports (`pyproject.toml`):** `ai-engine/pyproject.toml` still exports top-level `schemas`, `policies`, `detectors`, `validators`, `scoring`, `memory`, `engine`, `config` alongside `aegis_engine` (no collision with `backend`'s `app.schemas` / `app.policies`, but still un-namespaced in `site-packages`).
- **`pip install -e ..\ai-engine` Verdict:** **Compatible** with `backend/.venv` (Python `3.12.10` meets `>=3.12`; `pydantic==2.10.6` meets `>=2.10.0,<3.0.0`) once `ai-engine/` is present alongside `backend/` on `develop`.

---

## 2. Simulator Integration (`simulator/` ↔ `backend/`)

- **Branch Status:** `origin/feature/simulator-tests` (`39c09b5`) currently contains no `simulator/` files; interface documented against `backend/app/services/simulator_service.py` and `gateway_service.py`.
- **Gateway Tool Execution (`POST /api/v1/tool-requests`):**
  - Requires `Authorization: Bearer aegis_live_<token>` (or legacy `aegis_ag_<token>`).
  - Payload: `{"session_id": str, "tool_name": str, "arguments": dict, "prompt_context"?: str, "retrieved_context"?: str, "claimed_agent_id"?: str, "conversation_history"?: list}`.
  - `GatewayService` executes canonical `read_file`, `query_db`, `send_email`, `http_fetch` (and normalizes `run_sql` `statement` → `query_db` `query`).
- **Attack Suite Endpoint (`POST /api/v1/simulator/attack-suite/run`):**
  - Requires Dashboard JWT (`OPERATOR` or `ADMIN`).
  - Request: `{"scenarios": [1..8], "mode": "ENFORCE" | "SHADOW" | "BOTH_COMPARISON"}`.
  - Response (`AttackSuiteRunResponse`): `{"run_id", "mode", "total_scenarios", "mitigated_count", "unprotected_compromised_count", "results": [{"scenario_id", "name", "tool_name", "protected_decision", "protected_status", "protected_risk_score", "protected_matched_rule_ids", "unprotected_compromised", "unprotected_summary"}]}`.
- **Missing Dependency:** Ujjwal's `simulator/` package (`simulator/tools/base.py`, `simulator/attacks/definitions.py`) is not yet pushed/merged into the integrated workspace.

---

## 3. Frontend Integration (`frontend/` ↔ `backend/`)

- **Auth & CORS:** Login via `POST /api/v1/auth/dashboard/login` → store JWT in `sessionStorage` (`aegis_operator_token`); verify via `GET /api/v1/auth/dashboard/me`; CORS allows `http://localhost:5173` and `http://127.0.0.1:5173`.
- **Confirmed Mismatches in `origin/feature/frontend-dashboard` (`bfee471`):**
  1. `frontend/src/types/index.ts` uses legacy `SecurityIndicator` (`indicator_type`, `field`, `description`) and `RuleViolation[]` instead of `ai-engine`/`backend` canonical `SecurityIndicator` (`category`, `severity`, `evidence`, `weight`, `detector_name`, `rule_id`), `ScoreBreakdownItem[]`, `matched_rule_ids`, and `mandatory_violation`.
  2. `frontend/src/types/index.ts` lacks `'EXPIRED' | 'SHADOW_LOGGED'` on `ToolRequestResponse.status` and `'SHADOW_SIMULATED'` on `ToolExecutionResult.status`.
  3. `frontend/src/data/attackScenarios.ts` uses legacy §11.1 tool names (`sql_query_executor`, `shell_command_runner`, `file_transfer_client`, `email_sender`) instead of `read_file`, `query_db`, `send_email`, `http_fetch`.
  4. `frontend/src/pages/SecurityOverviewPage.tsx` calls `GET /api/v1/tools` (not in the 18-endpoint backend router); `frontend/src/api/index.ts` uses `/auth/login` / `/auth/me` / `/agents/{id}/credentials` instead of `/auth/dashboard/login` / `/auth/dashboard/me` / `/agents/{id}/keys`.

---

## 4. Contract Alignment Status (Flagged — Not Unilaterally Changed)

| Item | Current Backend State | Alignment Status |
| :--- | :--- | :--- |
| **9 vs. 11 DB Tables** | Implemented 11 Option A tables (`9` core + `dashboard_users` + `system_settings`) via Alembic `0001_initial`. | Flagged for 4-way confirmation. |
| **`run_sql` vs. `query_db`** | `ProtectedToolExecutor` implements `query_db`; `GatewayService` normalizes `run_sql` (`statement`) → `query_db` (`query`). | Flagged for Aryan & Ujjwal sign-off. |
| **`aegis_live_` vs. `aegis_ag_`** | Backend issues `aegis_live_` (Contract v1.0) and accepts/redacts both `aegis_live_` and `aegis_ag_`. | Flagged (`ai-engine` `RC-001` only matches `aegis_ag_`). |
| **`SHADOW` Execution Guarantees** | `SHADOW` evaluates all rules, logs `SHADOW_WOULD_BLOCK`/`CONFIRM`, and returns `SHADOW_LOGGED` + `SHADOW_SIMULATED` (zero unsafe execution). | Implemented & ready for team sign-off. |
| **`transfer_funds` MVP Scope** | Not in `ProtectedToolExecutor`; triggers `AP-003` (`BLOCK`) unless added as a 5th tool. | Flagged for Aryan & Ujjwal decision. |

---

## 5. Final Integration Startup Order & Minimal E2E Sequence

### Startup Order
1. **Merge/checkout `ai-engine/`, `backend/`, `frontend/`, `simulator/` together on `develop`**.
2. **Backend + AI-Engine (`backend/`):**
   ```powershell
   cd backend
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   .\.venv\Scripts\python.exe -m pip install -e ..\ai-engine
   Copy-Item .env.example .env
   .\.venv\Scripts\python.exe -m alembic upgrade head
   .\.venv\Scripts\python.exe -c "from pathlib import Path; from sqlalchemy.orm import Session; from app.core.config import get_settings; from app.core.database import engine; from app.db.seed import seed_database, seed_mock_assets; cfg=get_settings(); seed_mock_assets(sandbox_root=Path(cfg.sandbox_root), mock_corp_db_path=Path(cfg.mock_corp_db_path)); s=Session(bind=engine); seed_database(s); s.close()"
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```
3. **Frontend (`frontend/`):**
   ```powershell
   cd frontend
   npm install
   # Set VITE_API_BASE_URL=http://localhost:8000/api/v1 in .env
   npm run dev
   ```
4. **Simulator (`simulator/`):** Run against `http://127.0.0.1:8000/api/v1` using seeded token `aegis_live_dev_finance_01_local_token_do_not_use_in_prod`.

### Minimal E2E Integration Test Sequence
1. `GET /health` → verify `200 OK` and `database_connected: true`.
2. `POST /api/v1/auth/dashboard/login` (`admin` / `AdminAegis!2026`) → verify JWT returned.
3. `POST /api/v1/scan` (with operator JWT + prompt injection) → verify `BLOCK` + `PI-001`.
4. `POST /api/v1/tool-requests` (with seeded agent token + `read_file` `public/company_handbook.txt`) → verify `200 EXECUTED`.
5. `POST /api/v1/tool-requests` (SQLi on `query_db` / `run_sql`) → verify `200 BLOCKED`.
6. `POST /api/v1/simulator/attack-suite/run` (`mode="BOTH_COMPARISON"`) → verify `8/8` mitigated.
7. Open `http://localhost:5173` and verify live `/audit/events` and `/system/status` polling.

### Remaining Blockers
- `ai-engine/docs/ENGINE_BACKEND_HANDOFF.md` and `simulator/` are not yet present in `origin` branches (`feature/security-engine` @ `ba51759`, `feature/simulator-tests` @ `39c09b5`).
- Frontend `types/index.ts`, `api/index.ts`, `SecurityOverviewPage.tsx`, and `attackScenarios.ts` require alignment to the frozen 18-endpoint contract and canonical tool/indicator schemas.
