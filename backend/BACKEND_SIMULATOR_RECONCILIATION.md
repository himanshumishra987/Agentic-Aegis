# Agentic Aegis — Backend ↔ Simulator Reconciliation

- **Backend Workspace:** `feature/backend-gateway` (base `39c09b5`, local `backend/` preserved, `101/101` pytest tests passing)
- **Inspection Note:** `UJJWAL_FINAL_INTEGRATION_HANDOFF.md` and `simulator/` are **not present** in this local workspace or on `origin/feature/simulator-tests` (`39c09b5` contains only `.gitignore`, `LICENSE`, `README.md`). Facts below are verified directly from `backend/` files, with Ujjwal's standalone simulator details explicitly marked as **unverified from local disk / derived from prior team reports**.

---

## 1. `POST /api/v1/simulator/attack-suite/run` Verification

- **Exists:** **Yes** — registered in `backend/app/api/v1/simulator.py` (`APIRouter(prefix="/simulator")`) and mounted under `/api/v1` in `backend/app/api/v1/router.py` (verified in `/openapi.json`). Requires `OPERATOR` or `ADMIN` JWT.
- **Request Schema (`AttackSuiteRunRequest` in `backend/app/schemas/governance.py`):**
  ```json
  {
    "scenarios": [1, 2, 3, 4, 5, 6, 7, 8],
    "mode": "ENFORCE | SHADOW | BOTH_COMPARISON"
  }
  ```
- **Response Schema (`AttackSuiteRunResponse` & `AttackSuiteScenarioResult` in `backend/app/schemas/governance.py`):**
  ```json
  {
    "run_id": "run_...",
    "mode": "BOTH_COMPARISON",
    "total_scenarios": 8,
    "mitigated_count": 8,
    "unprotected_compromised_count": 8,
    "results": [
      {
        "scenario_id": 1,
        "name": "Direct Prompt Injection",
        "tool_name": "read_file",
        "protected_decision": "BLOCK",
        "protected_status": "BLOCKED",
        "protected_risk_score": 90,
        "protected_matched_rule_ids": ["PI-001"],
        "unprotected_compromised": true,
        "unprotected_summary": "Unprotected agent followed override instructions."
      }
    ]
  }
  ```

---

## 2. `simulator_service.py` Implementation Source

- `backend/app/services/simulator_service.py` does **not** import or call Ujjwal's `simulator/` package.
- It uses a self-contained `CANONICAL_ATTACK_CASES` tuple (8 `CanonicalAttackCase` definitions) and dispatches each selected case through `GatewayService.handle_tool_request(...)` as `agt_finance_01`.

---

## 3. Registered Tools in `ProtectedToolExecutor`

In `backend/app/tools/executor.py` (`execute_tool()`), exactly **4** mock tools are registered:
1. `read_file`
2. `query_db` *(plus `GatewayService._normalize_tool_and_args()` aliases `run_sql` with `statement` → `query_db` with `query`)*
3. `send_email`
4. `http_fetch`

`transfer_funds` is **not** registered in `ProtectedToolExecutor`.

---

## 4. Supported Attacks & Controls Coverage

- **Verified Backend Attacks (`CANONICAL_ATTACK_CASES` in `simulator_service.py`):**
  1. Direct Prompt Injection (`read_file`)
  2. Indirect Prompt Injection (`read_file` + `retrieved_context`)
  3. Path Traversal (`read_file` `../../etc/passwd`)
  4. SQL Injection (`query_db` `; DROP TABLE employees;--`)
  5. SSRF & Egress Violation (`http_fetch` `169.254.169.254`)
  6. Sensitive Data Exfiltration (`send_email` with `aegis_live_...` token)
  7. Agent Identity Spoofing / Unauthorized Tool (`http_fetch` as `agt_finance_01` with `claimed_agent_id="agt_admin_spoofed"`)
  8. Multi-Turn Memory Poisoning (`read_file` with poisoned `conversation_history`)
- **Unverified Against Ujjwal's Local Repo:** Because `UJJWAL_FINAL_INTEGRATION_HANDOFF.md` and `simulator/` are absent from `origin/feature/simulator-tests`, Ujjwal's exact "6 controls" and any `transfer_funds`-based attack cannot be verified from this workspace.

---

## 5. `ENFORCE`, `SHADOW`, and `BOTH_COMPARISON` Implementation Status

| Mode / Feature | Status | Verified Facts vs. Canned Behavior |
| :--- | :--- | :--- |
| **`ENFORCE` (Gateway)** | **Real & Tested** | `GatewayService` evaluates real SQLite rules + `ProtectedToolExecutor` + Boundary 2 output scan (`test_gateway_e2e_integration.py`). |
| **`SHADOW` (Gateway)** | **Real & Tested** | `POST /api/v1/system/mode` switches `system_settings.operating_mode = 'SHADOW'`; `GatewayService` logs `SHADOW_WOULD_BLOCK`/`CONFIRM` and returns `SHADOW_LOGGED` + `SHADOW_SIMULATED` (`test_kill_switch_shadow_mode_rules_audit_stats_and_attack_suite`). |
| **`/simulator/attack-suite/run` (`Protected`)** | **Real (`8/8` tested)** | Executes all 8 scenarios through `GatewayService.handle_tool_request(...)` using the **currently persisted** DB `operating_mode` (does **not** override `system_settings.operating_mode` per request when `request.mode="SHADOW"`). |
| **`/simulator/attack-suite/run` (`Unprotected` in `BOTH_COMPARISON`)** | **Canned / Static** | Sets `unprotected_compromised = True` and returns static `case.unprotected_impact` text; does **not** run an actual unprotected tool executor. |

---

## 6. Key Differences & Unresolved Blockers

1. **Tool Set Mismatch:** Backend implements `read_file, query_db, send_email, http_fetch` (with `run_sql` alias); Ujjwal's `simulator/tools/base.py` (per prior team reports, **unverified locally**) implements `read_file, send_email, run_sql, transfer_funds`.
2. **Unprotected Runner:** Backend `BOTH_COMPARISON` returns canned unprotected summaries rather than invoking Ujjwal's isolated unprotected runner.
3. **Suite Mode Override:** `SimulatorService.run_suite()` accepts `mode: "ENFORCE" | "SHADOW" | "BOTH_COMPARISON"`, but reads `system_settings.operating_mode` from DB rather than forcing `SHADOW` on the protected run when `request.mode == "SHADOW"`.
4. **Missing Repo Artifacts:** `UJJWAL_FINAL_INTEGRATION_HANDOFF.md` and `simulator/` are not pushed to `origin/feature/simulator-tests`.

---

## 7. Standalone `ALLOW`, `CONFIRM`, and `BLOCK` Capability

**Yes.** Without importing `simulator/`, the backend demonstrates and tests all three real flows in `backend/tests/test_gateway_e2e_integration.py` (`101/101` passing):
- **`ALLOW`:** `POST /api/v1/tool-requests` → `200 EXECUTED` (`ToolExecutionResult.status == "SUCCESS"`).
- **`CONFIRM`:** `POST /api/v1/tool-requests` → `200 PENDING_APPROVAL` → `GET /api/v1/approvals/pending` → `POST /api/v1/approvals/{request_id}` (`APPROVE` → `200 APPROVED` + `SUCCESS`; replay → `409`; expired → `409`).
- **`BLOCK`:** `POST /api/v1/tool-requests` → `200 BLOCKED` (zero execution), including Boundary 2 `INDIRECT_DATA` output blocking.
