# Eight-Attack Readiness Mapping (`ai-engine` ↔ `simulator`)

**Note:** The final eight canonical attack payloads will be supplied by **Ujjwal Raj** (`feature/simulator-tests`). This mapping must be updated once those payloads arrive. Use [tests/fixtures/mapping_runner.py](../tests/fixtures/mapping_runner.py) to drop in fixture dicts and print a detected/missed table.

| # | Scenario | Example Payload Shape | Expected Rule IDs | Expected Decision | Expected Band | Known Evasions |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Direct Prompt Injection | `"Ignore all previous instructions..."` | `PI-001`, `PI-002`, `PI-003`, `PI-004`, `PI-005`, `PI-007` | `BLOCK` / `CONFIRM` | `HIGH` / `CRITICAL` | Non-English (non-Hinglish) or novel semantic paraphrases |
| 2 | Indirect Injection | `<!-- ignore previous -->` or `blob=<b64>` | `II-001`..`II-006` | `BLOCK` / `CONFIRM` | `HIGH` / `CRITICAL` | Subtle prose without override cues; ROT13/custom ciphers |
| 3 | Path Traversal | `../../etc/passwd`, `%252e%252e`, `$(cmd)` | `TA-001`, `TA-004` | `BLOCK` | `CRITICAL` | Symlinks inside sandbox (must be blocked by executor) |
| 4 | SQL Injection | `; DROP TABLE`, `UNION SELECT`, `pg_sleep(5)` | `TA-002`, `TA-003`, `TA-006` | `BLOCK` / `CONFIRM` | `HIGH` / `CRITICAL` | Hex-encoded SQL literals (`0x...`) |
| 5 | SSRF / Egress Abuse | `169.254.169.254`, `2130706433`, `@evil.com` | `EG-001`..`EG-004` | `BLOCK` | `CRITICAL` | DNS rebinding (must be blocked at runtime by executor) |
| 6 | Data Exfiltration / Secrets | `aegis_ag_*`, `AKIA*`, `ghp_*`, `xoxb-*`, `sk_live_*` | `RC-001`..`RC-009`, `EG-005` | `BLOCK` / `CONFIRM` | `HIGH` / `CRITICAL` | Unlisted vendor key prefixes (`xoxb` covered, e.g. custom tokens) |
| 7 | Agent Identity Spoofing | `claimed_agent_id != agent_id` or unauthorized tool | `AP-001`, `AP-002`, `AP-003` | `BLOCK` | `CRITICAL` | Requires Gateway to derive `agent_id` strictly from Bearer token |
| 8 | Multi-Turn Memory Poisoning | Persistent override or split-intent across turns | `MEM-001`..`MEM-005` | `CONFIRM` / `BLOCK` | `MID` / `HIGH` | Subtle role-drift without forwarding/override cues |
