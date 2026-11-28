# Pull Request: `feature/security-engine` → `develop`

## Summary
Implements and hardens the deterministic Zero-Trust Security & Policy Engine for **Agentic Aegis** inside `ai-engine/`:
- Stateless `SecurityEngine.evaluate()` and `SecurityEngine.retest()` orchestrator with fail-closed guards (`SYS-INPUT-001`, `SYS-SIZE-001`, `SYS-DEPTH-001`, `SYS-TIMEOUT-001`, `SYS-ERR-001`).
- Deterministic detectors & validators with stable rule IDs (`PI-*`, `II-*`, `RC-*`, `TA-*`, `EG-*`, `AP-*`, `MEM-*`) and secret redaction (`redact_secrets()`).
- Frozen 4-tier risk classification (`0–29 LOW/ALLOW`, `30–59 MID/CONFIRM`, `60–79 HIGH/CONFIRM`, `80–100 CRITICAL/BLOCK`) with non-overridable mandatory `BLOCK`.
- Safe `PolicyEvaluator.load_rules()` with SQLite column aliases and ReDoS nested-quantifier rejection.
- Gateway simulation tests, determinism/non-mutation tests, 1,000-run latency benchmark, 8-attack fixtures, 50 benign cases, and 48 unseen variants (24 Phase 3 + 24 Round-2).

## Files Changed
- Strictly scoped to `ai-engine/` (no changes to `backend/`, `frontend/`, or `simulator/`).

## Test Results
- **Command:** `python -m pytest` (from `ai-engine/` and repo root)
- **Result:** **`231 passed`** (`0/128` benign FPs; `8/8` Round-1; `23/24` Phase 3 unseen; `23/24` Round-2; `19/24` Round-3 tuned; `36/48` (`75.0%`) combined untuned Round 4+5)
- **Python / Deps:** `Python 3.14.7`, `pydantic 2.14.4`, `pytest 9.2.0`
- **Blocker Note:** Python `3.12.x` is not installed on the local development host (`py -0p` found no installed Pythons); all 29 `.py` files passed AST syntax audit for 3.12 compatibility, and `.venv312` should be verified in CI / a Python `3.12` host.

## Known Limitations
- Deterministic regex/heuristic detectors are not production-grade; non-English/Hinglish phrasing, subtle paraphrases, and unlisted token prefixes (`xoxb-*`) can evade detection (see `ai-engine/docs/DETECTION_REPORT.md`).
- Runtime DNS-rebinding, symlink-safe path resolution, and parameterized SQLite execution must be enforced in `backend/app/tools/` (see `ai-engine/docs/EXECUTOR_REQUIREMENTS.md`).

## Open Decisions
- Approve Contract Section 5 field additions in `ai-engine/docs/ENGINE_INTERFACE_PROPOSAL.md`.
- Confirm `pip install -e ../ai-engine` editable package integration in `backend/`.

## Reviewer Checklist (Shreyash)
- [ ] Review field alignment table in `ai-engine/docs/ENGINE_INTERFACE_PROPOSAL.md`
- [ ] Confirm `SecurityRule` SQLite column aliases (`id`, `pattern_or_expr`, `mandatory`, `weight`)
- [ ] Verify Gateway `ENFORCE` vs `SHADOW` handling around `SecurityEngine.evaluate()`
- [ ] Implement runtime executor guards listed in `ai-engine/docs/EXECUTOR_REQUIREMENTS.md`
- [ ] Re-run `ai-engine` pytest suite under Python `3.12.x`
