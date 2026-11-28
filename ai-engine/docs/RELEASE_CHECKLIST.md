# Release Checklist — `agentic-aegis-engine v0.1.0`

- **Package Version:** `0.1.0` (`pyproject.toml` & `aegis_engine.__version__`)
- **Test Count:** `231 passed` (from both `ai-engine/` and repository root)
- **Python Versions Tested:** `Python 3.14.7` (`pydantic 2.14.4`, `pytest 9.2.0`). **Blocker:** Python `3.12.x` unavailable on build host; all files passed 3.12 AST audit.
- **Exported JSON Schemas (`ai-engine/docs/schemas/`):**
  - `SecurityEvaluationInput.json`
  - `SecurityEvaluationOutput.json`
  - `PolicyConfig.json`
  - `SecurityRule.json`
  - `RetestComparisonResult.json`
  - `SecurityIndicator.json`
  - `ScoreBreakdownItem.json`
- **Install & Call Commands for Shreyash (`backend/`):**
  ```bash
  pip install -e ../ai-engine
  ```
  ```python
  from aegis_engine import SecurityEngine, SecurityEvaluationInput, PolicyConfig, SecurityRule
  engine = SecurityEngine()
  output = engine.evaluate(eval_input)
  ```
  Optional CLI fallback:
  ```bash
  python -m aegis_engine.cli evaluate < request.json
  python -m aegis_engine.cli retest < retest_request.json
  ```
- **Open Decisions:**
  - **Shreyash:** Approve Contract Section 5 field additions (`ENGINE_INTERFACE_PROPOSAL.md`), decide on long-term `aegis_engine/` package consolidation, implement runtime executor guards (`EXECUTOR_REQUIREMENTS.md`), and verify in Python `3.12.x`.
  - **Himanshu:** Confirm `FRONTEND_FIELD_REFERENCE.md` and generate TS types from `docs/schemas/*.json`.
  - **Ujjwal:** Supply final 8 attack payloads to update `ATTACK_SUITE_MAPPING.md` via `mapping_runner.py`.
