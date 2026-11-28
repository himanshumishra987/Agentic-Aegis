# Detection, Accuracy & Generalization Report (`v0.1.0`)

**Engine Version:** `0.1.0` (`aegis_engine.__version__`)  
**Runtime:** `Python 3.14.7`, `pydantic 2.14.4`, `pytest 9.2.0` (Python `3.12.x` unavailable on host)

## 1. Summary Across All Rounds

| Round | Sample Size | Tuned vs. Untuned | Attack Detection Rate | Benign FP Rate |
| :--- | :--- | :--- | :--- | :--- |
| **Round 1** (8 canonical + 8 benign) | 8 attacks, 8 benign | Baseline | `8 / 8` (`100.0%`) | `0 / 8` (`0.0%`) |
| **Round 2** (Phase 4 unseen + 50 benign) | 24 attacks, 50 benign | Tuned (Phase 5) | `23 / 24` (`95.8%`) | `0 / 50` (`0.0%`) |
| **Round 3** (Holdout + 24 benign) | 24 attacks, 24 benign | Tuned (Phase 6) | `19 / 24` (`79.2%`) | `0 / 24` (`0.0%`) |
| **Round 4** (Fresh holdout + 24 benign) | 24 attacks, 24 benign | **Untuned** | `18 / 24` (`75.0%`) | `0 / 24` (`0.0%`) |
| **Round 5** (Final holdout + 24 benign) | 24 attacks, 24 benign | **Untuned** | `18 / 24` (`75.0%`) | `0 / 24` (`0.0%`) |

> **Generalization Note:** Only **untuned rounds (Round 4 and Round 5)** measure out-of-sample generalization. Combined untuned generalization: **`36 / 48` (`75.0%`)** across 48 unseen attacks, with **`0 / 48` (`0.0%`)** false positives on untuned benign cases (`0 / 128` across all benign cases including 6 nested-JSON benign cases).

## 2. Performance & Self-DoS Baseline
- **1,000-Run Latency:** `p50 = 0.085 ms`, `p95 = 0.120 ms`, `max = 0.559 ms`.
- **Self-DoS Worst-Case (adversarial 50k–80k inputs):** `PI-005 = 15.32 ms`, `II-002 = 13.23 ms`, `_INSTRUCTION_POS_RE = 12.35 ms`. `SYS-SIZE-001` rejects `> 32,768` chars before regex execution.
