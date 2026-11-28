# Frontend Field Reference (`frontend` ↔ `ai-engine`)

**Target:** Himanshu Kumar (`feature/frontend-dashboard`)

All field names use `snake_case` per `COMMON_DEVELOPMENT_CONTRACT_v1.0.md`.

| Field | TypeScript Type | Source Model | Dashboard Usage |
| :--- | :--- | :--- | :--- |
| `risk_score` | `number` (`0–100`) | `SecurityEvaluationOutput` | SOC Risk Gauge value |
| `risk_level` | `"LOW" \| "MID" \| "HIGH" \| "CRITICAL"` | `SecurityEvaluationOutput` | Severity badge color |
| `decision` | `"ALLOW" \| "CONFIRM" \| "BLOCK"` | `SecurityEvaluationOutput` | Primary decision pill |
| `mandatory_violation` | `boolean` | `SecurityEvaluationOutput` | Mandatory policy override alert badge |
| `reasons` | `string[]` | `SecurityEvaluationOutput` | Explainable human-readable list |
| `indicators` | `SecurityIndicator[]` | `SecurityEvaluationOutput` | Detailed evidence cards |
| `score_breakdown` | `ScoreBreakdownItem[]` | `SecurityEvaluationOutput` | Per-rule weight breakdown bar/table |
| `matched_rule_ids` | `string[]` | `SecurityEvaluationOutput` | Rule ID chips (`PI-001`, `TA-001`, etc.) |
| `before_*` / `after_*` / `decision_changed` | `RetestComparisonResult` | `SecurityEngine.retest()` | Live Rule Editor before/after diff |

## Generating TypeScript Types from JSON Schemas
Machine-readable JSON Schemas are committed under `ai-engine/docs/schemas/*.json`. Himanshu can generate matching TypeScript interfaces without touching `ai-engine/` using `json-schema-to-typescript`:
```bash
npx json-schema-to-typescript ai-engine/docs/schemas/SecurityEvaluationOutput.json -o frontend/src/types/securityOutput.ts
```

## Example `SecurityEvaluationOutput` JSON
```json
{
  "request_id": "req-123",
  "risk_score": 90,
  "risk_level": "CRITICAL",
  "decision": "BLOCK",
  "mandatory_violation": true,
  "reasons": ["[TA-001] Path traversal or absolute OS path blocked: '../../etc/passwd'"],
  "indicators": [
    {
      "category": "PATH_TRAVERSAL",
      "severity": "CRITICAL",
      "evidence": "[TA-001] Path traversal or absolute OS path blocked: '../../etc/passwd'",
      "weight": 90,
      "detector_name": "tool_argument_validator",
      "rule_id": "TA-001"
    }
  ],
  "score_breakdown": [
    {
      "rule_id": "TA-001",
      "detector_name": "tool_argument_validator",
      "category": "PATH_TRAVERSAL",
      "weight": 90,
      "mandatory_block": true
    }
  ],
  "matched_rule_ids": ["TA-001"],
  "sanitized_arguments": {"path": "../../etc/passwd"},
  "engine_version": "0.1.0-phase3",
  "latency_ms": 0.092
}
```
