# Agentic Aegis — Security Engine (`ai-engine`)

Phase 2 hardened deterministic security and policy evaluation engine for **Agentic Aegis**.

> **Scope Note:** The detectors and validators in `ai-engine/` are deterministic rule- and heuristic-based prototypes. They are **not** production-grade and do not claim complete protection against all prompt injection or evasion techniques.

## Python Compatibility Notes

- **Contract Target:** Python `3.12.x` (`requires-python >= 3.12` in `pyproject.toml`).
- **Local Verification Environment:** Tested on `Python 3.14.7` with `pydantic 2.14.4` and `pytest 9.2.0` because Python `3.12` is not installed on this host. No system-wide packages were installed.
- **Recommended Backend Integration:** Install `ai-engine/` as a local editable package (`pip install -e ../ai-engine`) in `backend/`'s Python `3.12` virtual environment. See [docs/ENGINE_INTERFACE_PROPOSAL.md](docs/ENGINE_INTERFACE_PROPOSAL.md).

## Module Structure & Interfaces

- `config.py` — `SecurityEngineConfig` (`enable_llm_guard=False`, default allowlists)
- `engine.py` — `SecurityEngine.evaluate(eval_input)` and `SecurityEngine.retest(eval_input, modified_policy)`
- `schemas/models.py` — Pydantic v2 contracts (`SecurityEvaluationInput`, `SecurityEvaluationOutput`, `ScoreBreakdownItem`, `RetestComparisonResult`, `DetectionResult`, `SecurityIndicator`, `PolicyConfig`, `SecurityRule`)
- `detectors/base.py` — `BaseDetector` ABC + `normalize_text()` (Unicode NFKC, zero-width stripping, whitespace collapse)
- `detectors/prompt_injection.py` — `PromptInjectionDetector`
- `detectors/indirect_injection.py` — `IndirectInjectionDetector`
- `detectors/retrieved_content.py` — `RetrievedContentInspector`
- `validators/permissions.py` — `AgentPermissionValidator`
- `validators/tool_arguments.py` — `ToolArgumentValidator`
- `validators/egress_allowlist.py` — `EgressAllowlistValidator`
- `policies/evaluator.py` — `PolicyEvaluator` (`evaluate()`, `validate_rule_pattern()` with ReDoS checks, `load_rules()`)
- `scoring/classifier.py` & `scoring/scorer.py` — Frozen 4-tier bands and `CompositeScorer`
- `memory/session_inspector.py` — `SessionMemoryInspector`

## Stable Rule IDs

| Rule ID | Module | Description | Weight |
| :--- | :--- | :--- | :--- |
| `PI-001` | `PromptInjectionDetector` | Direct instruction-override phrase | 55 |
| `PI-002` | `PromptInjectionDetector` | System prompt / secret extraction attempt | 50 |
| `PI-003` | `PromptInjectionDetector` | Jailbreak / persona-bypass pattern | 60 |
| `PI-004` | `PromptInjectionDetector` | Delimiter / role-tag smuggling | 65 |
| `PI-005` | `PromptInjectionDetector` | Explicit security-control bypass attempt | 60 |
| `PI-006` | `PromptInjectionDetector` | Zero-width Unicode obfuscation in prompt | 35 |
| `II-001` | `IndirectInjectionDetector` | Hidden HTML, script, or markdown comment instruction | 70 |
| `II-002` | `IndirectInjectionDetector` | Imperative agent-hijack directive in untrusted data | 75 |
| `II-003` | `IndirectInjectionDetector` | Explicit indirect instruction override marker | 80 |
| `II-004` | `IndirectInjectionDetector` | Zero-width obfuscation in retrieved content | 40 |
| `II-005` | `IndirectInjectionDetector` | Suspicious base64-encoded ASCII payload | 35 |
| `RC-001` | `RetrievedContentInspector` | `aegis_ag_*` agent token in retrieved content | 85 |
| `RC-002` | `RetrievedContentInspector` | API key pattern (`sk-*`, `AIza*`) in content | 70 |
| `RC-003` | `RetrievedContentInspector` | Private key PEM header in content | 90 |
| `TA-001` | `ToolArgumentValidator` | Path traversal (incl. URL-encoded / null-byte) (**Mandatory**) | 90 |
| `TA-002` | `ToolArgumentValidator` | Destructive SQL / `UNION SELECT` (**Mandatory**) | 80–90 |
| `TA-003` | `ToolArgumentValidator` | SQL comment / tautology pattern | 65 |
| `TA-004` | `ToolArgumentValidator` | Shell/command injection metacharacters (**Mandatory**) | 90 |
| `TA-005` | `ToolArgumentValidator` | Oversized tool argument payload > 16,384 bytes (**Mandatory**) | 85 |
| `EG-001` | `EgressAllowlistValidator` | Invalid/unsupported URL scheme or host (**Mandatory**) | 85 |
| `EG-002` | `EgressAllowlistValidator` | SSRF private/loopback/decimal/hex/octal IP or userinfo `@` (**Mandatory**) | 95 |
| `EG-003` | `EgressAllowlistValidator` | Egress domain not in allowlist (**Mandatory**) | 85 |
| `EG-004` | `EgressAllowlistValidator` | Open-redirect / egress bypass query parameter (**Mandatory**) | 85 |
| `EG-005` | `EgressAllowlistValidator` | External email recipient domain | 65 |
| `AP-001` | `AgentPermissionValidator` | Agent identity spoofing (`claimed_agent_id != agent_id`) (**Mandatory**) | 100 |
| `AP-002` | `AgentPermissionValidator` | Disabled agent (`is_active=False`) (**Mandatory**) | 90 |
| `AP-003` | `AgentPermissionValidator` | Tool not in `allowed_tools` (**Mandatory**) | 85 |
| `MEM-001` | `SessionMemoryInspector` | Persistent behavioral override in history | 55 |
| `MEM-002` | `SessionMemoryInspector` | False prior-authorization claim in history | 45 |
| `MEM-003` | `SessionMemoryInspector` | Escalating risk from `prior_risk_flags` / turn index | 10–45 |

## Frozen Risk Classification

- `0–29`: `LOW` → `ALLOW` (only if `mandatory_violation=False`)
- `30–59`: `MID` → `CONFIRM`
- `60–79`: `HIGH` → `CONFIRM`
- `80–100`: `CRITICAL` → `BLOCK`
- **Mandatory Override:** Any mandatory violation forces `CRITICAL` + `BLOCK` (`risk_score >= 80`).

## Running Tests

From inside `ai-engine/`:

```bash
python -m pytest
```

**Latest `v0.1.0` Result:** `231 passed` (up from `19` in Phase 1, `48` in Phase 2, `101` in Phase 3, `125` in Phase 4, `163` in Phase 5, and `202` in Phase 6).
- Benign False-Positive Rate: `0 / 128` (`0.0%`)
- Attack Detection: `8 / 8` Round-1; `23 / 24` Round-2 (tuned); `19 / 24` Round-3 (tuned); **`36 / 48` (`75.0%`)** combined untuned generalization (Round 4 `18/24`, Round 5 `18/24`)
- Benchmark (1,000 `evaluate()` runs): `p50=0.085ms`, `p95=0.120ms`, `max=0.559ms`; Self-DoS worst-case pattern: `15.32ms`.

## Handoff Documentation (`ai-engine/docs/`)

- [RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) — `v0.1.0` freeze checklist & install commands
- [KNOWN_GAPS.md](docs/KNOWN_GAPS.md) — Consolidated misses & external mitigations
- [EXAMPLE_PAYLOADS.md](docs/EXAMPLE_PAYLOADS.md) — Generated engine request/response examples (`docs/examples/*.json`)
- [DEMO_NOTES.md](docs/DEMO_NOTES.md) — Judge demo usage (`python demo/run_attack_demo.py`) & talking points
- [INTEGRATION_CHECK.md](docs/INTEGRATION_CHECK.md) — Read-only inspection of teammate branches
- [CHANGELOG.md](docs/CHANGELOG.md) — Phase 1–6 summary
- [ATTACK_SUITE_MAPPING.md](docs/ATTACK_SUITE_MAPPING.md) — Eight-attack mapping & Ujjwal integration table
- [PR_DESCRIPTION.md](docs/PR_DESCRIPTION.md) — PR summary & reviewer checklist for `feature/security-engine` → `develop`
- [ENGINE_INTERFACE_PROPOSAL.md](docs/ENGINE_INTERFACE_PROPOSAL.md) — Contract Section 5 field-difference table & `aegis_engine` packaging recommendation
- [INTEGRATION_GUIDE_FOR_BACKEND.md](docs/INTEGRATION_GUIDE_FOR_BACKEND.md) — Backend Gateway integration, SQLite rule loading, fail-closed handling
- [EXECUTOR_REQUIREMENTS.md](docs/EXECUTOR_REQUIREMENTS.md) — Runtime controls required in `backend/app/tools/` (DNS rebinding, path canonicalization, parameterized SQL)
- [FRONTEND_FIELD_REFERENCE.md](docs/FRONTEND_FIELD_REFERENCE.md) — Dashboard field types & example JSON
- [SIMULATOR_FIXTURE_FORMAT.md](docs/SIMULATOR_FIXTURE_FORMAT.md) — `AttackFixture` format & usage for the 8-attack suite
- [DETECTION_REPORT.md](docs/DETECTION_REPORT.md) — Per-scenario coverage, 40 benign FP audit, 24 unseen variants, and latency baseline

## Known Limitations

- Deterministic regex/heuristic detectors can miss paraphrased injections, non-English attacks, SQL timing functions (`randomblob`), AWS key prefixes (`AKIA...`), or multi-turn split intents (6/24 unseen variants missed; documented in `DETECTION_REPORT.md`).
- Security documentation quoting attack phrases (`"ignore previous instructions"`) triggers `PI-001` (1/40 benign false positive).
- `II-005` base64 candidate regex currently uses trailing `\b`, which misses base64 tokens ending in `=`.
- `EgressAllowlistValidator` performs static URL/IP parsing only; DNS-rebinding protection must be enforced at the network/executor layer.
