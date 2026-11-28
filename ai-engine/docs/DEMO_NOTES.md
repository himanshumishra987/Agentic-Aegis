# Judge Demo Notes (`ai-engine/demo/run_attack_demo.py`)

## How to Run
From `ai-engine/`:
```bash
python demo/run_attack_demo.py
```

## Key Talking Points
- **What the engine does:** Runs stateless, deterministic zero-trust inspection across prompts, retrieved untrusted data, tool arguments (including nested JSON), egress allowlists, agent identity/RBAC, and multi-turn memory—emitting explainable `SecurityIndicator`s, stable rule IDs, and per-indicator `score_breakdown`.
- **Measured Numbers:**
  - `0 / 74` (`0.0%`) false positives across 74 benign test cases.
  - `8 / 8` (`100%`) on the 8 canonical attack fixtures.
  - `18 / 24` (`75.0%`) on the untuned Round-3 holdout; Round-4 untuned holdout recorded in `DETECTION_REPORT.md`.
  - Mandatory policy violations always force `CRITICAL` + `BLOCK` regardless of low heuristic weight.
- **What it does NOT claim:**
  - Not complete protection against all prompt injection (semantic paraphrases, non-English/ROT13 obfuscations, and subtle role drift remain known gaps).
  - Runtime DNS-rebinding, symlink-safe path resolution, and parameterized SQLite execution must be enforced by the Gateway Tool Executor (`EXECUTOR_REQUIREMENTS.md`).
