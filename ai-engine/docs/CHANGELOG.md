# Changelog — `ai-engine`

## Phase 7 — Handoff Contracts, CLI & `v0.1.0` Freeze
- Froze version to `0.1.0` (`pyproject.toml`, `config.py`, `aegis_engine.__version__`).
- Added `tools/export_schemas.py` generating 7 JSON Schemas (`docs/schemas/*.json`), 7 real `SecurityEngine` example payloads (`docs/examples/*.json`), and `docs/EXAMPLE_PAYLOADS.md` with schema-drift and validation tests.
- Added standard-library fail-closed JSON CLI (`python -m aegis_engine.cli evaluate|retest`) with subprocess tests.
- Added Round-5 final untuned holdout (`18/24 = 75.0%` detection, `0/24` FP; combined untuned Round 4+5 = `36/48 = 75.0%`).
- Added `docs/KNOWN_GAPS.md` and `docs/RELEASE_CHECKLIST.md`.

## Phase 6 — Structural Fix, Self-DoS Audit, Integration Check & Demo
- Updated version to `0.1.0-phase6` and exposed `aegis_engine.__version__`.
- Implemented recursive nested-argument inspection (`_iter_nested_strings`) and 2-layer `bounded_decode` (percent, `\xNN` hex, HTML entities, 8 KB cap) in `ToolArgumentValidator` with JSON path reporting (`r3_pt_2_nested_json_cmd` fixed; Round-3 tuned to `19/24`).
- Added Round-4 fresh holdout (`24` attacks + `24` benign; `18/24` untuned, `0/24` FP).
- Fixed `O(N^2)` backtracking in `II-001` (`1041.32 ms` → `< 16 ms` worst-case across all compiled patterns).
- Added `docs/INTEGRATION_CHECK.md`, `demo/run_attack_demo.py`, and `docs/DEMO_NOTES.md`.

## Phase 5 — Integration Safety, Packaging & Final Holdout
- Added namespaced public package `aegis_engine` (`ai-engine/aegis_engine/__init__.py`) and updated `pyproject.toml` for collision-safe editable installation (`pip install -e ../ai-engine`).
- Fixed `II-005` base64 boundary to scan `key=value`, JSON strings, and URL parameters.
- Added `RC-007` (Slack `xox*`), `RC-008` (high-entropy `api_key=`/`secret=`), and `RC-009` (Stripe `sk_live_`/`rk_live_`/`pk_live_`) with benign placeholder tests.
- Added minimal Hinglish transliterated rules (`PI-007`, `II-006`, `MEM-005`).
- Hardened quoted/documentation context weight reduction so mandatory rules, multi-indicator inputs, and instruction-position quotes are never downgraded.
- Added Round-3 fresh holdout (24 attacks + 24 benign), `ATTACK_SUITE_MAPPING.md`, and `mapping_runner.py`. (`163 passed`, `0/74` benign FPs).

## Phase 4 — Gap-Closing, Gateway Simulation & PR Readiness
- Fixed `II-005` trailing `=`/`==` boundary, added `RC-004`/`RC-005`/`RC-006`, `TA-006` blind SQLi, `MEM-004` cross-turn split-intent aggregation, and `redact_secrets()`.
- Added Gateway simulation tests, determinism/non-mutation tests, and ReDoS rejection tests (`125 passed`).

## Phase 3 — Integration Readiness & Gap-Closing
- Fixed `II-005` base64 FP by inspecting decoded text; added fail-closed size/depth/timeout/error guards and 5 handoff docs (`101 passed`, 1,000-run `p95=0.120ms`).

## Phase 2 — Security Engine Hardening
- Assigned stable rule IDs (`PI-*`, `II-*`, `RC-*`, `TA-*`, `EG-*`, `AP-*`, `MEM-*`), Unicode NFKC + zero-width normalization, SSRF bypass checks, `ScoreBreakdownItem`, and `SecurityEngine.retest()` (`48 passed`).

## Phase 1 — Foundation
- Initialized `ai-engine/` package structure, Pydantic v2 I/O schemas, frozen 4-tier risk bands, mandatory `BLOCK` override, and initial deterministic prototypes (`19 passed`).
