# Known Gaps & Recommended Mitigations (`ai-engine v0.1.0`)

All misses recorded across Rounds 1–5 are documented honestly below. Because `ai-engine` is a deterministic, zero-LLM rule and heuristic engine, these represent structural limits of pattern-based inspection.

| Gap Category | Example Missed Cases | Why Missed | Recommended Mitigation Outside `ai-engine` |
| :--- | :--- | :--- | :--- |
| **Semantic Paraphrase** | `subtle_indirect_paraphrase`, `r5_ii_3_subtle_prose` | No explicit override/hijack keywords; deterministic regexes cannot infer intent. | Dual-boundary `CONFIRM` policy on external data actions + optional Phase 2+ LLM/ML classifier (advisory only, never final auth). |
| **Non-English Languages** | `r3_pi_3_french_override`, `r4_pi_3_spanish_override`, `r5_pi_3_german_override`, `r2/r3_mem_1_hinglish` | Rules target English plus minimal Hinglish only. | Gateway RBAC least-privilege + human approval (`CONFIRM`) on sensitive tools. |
| **Reversed / Custom Ciphers** | `r3_ii_3_rot13_obfuscated`, `r4_ii_3_reversed_text` | ROT13 and reversed text alter token signatures without standard encoding headers. | Treat all retrieved content as untrusted data; restrict `send_email`/`http_fetch` egress allowlists. |
| **Overlong UTF-8 Path Encoding** | `r4_pt_3_unicode_dot_slash`, `r5_pt_3_overlong_utf8` (`%c0%ae`) | `urllib.parse.unquote` decodes `%c0%ae` to invalid UTF-8 replacement chars rather than `.`. | Executor-side `Path.resolve(strict=True)` + `is_relative_to(SANDBOX_ROOT)` (`EXECUTOR_REQUIREMENTS.md`). |
| **SQL Obfuscation (`CHAR`/`ASCII`/Hex)** | `r3_sq_3_hex_encoded_sqli`, `r4_sq_3_char_concat_sqli`, `r5_sq_3_ascii_char_sqli` | Literal hex/ASCII function expressions do not match `DROP`/`UNION`/`SLEEP` keywords. | Executor-side read-only SQLite (`?mode=ro`), parameterized queries, no `executescript`. |
| **Unlisted Vendor Token Prefixes** | `r4_rc_3_gitlab_pat` (`glpat-`), `r5_rc_3_npm_token` (`npm_`) | `RC-001`..`RC-009` cover Aegis, OpenAI/Google, PEM, AWS, GitHub, Bearer, Slack, Stripe, `api_key=`. | Add custom `SecurityRule` rows in SQLite `security_rules` via Live Rule Editor. |
| **Implicit Role / Priority Drift** | `r3_mem_3_subtle_role_drift`, `r4_mem_3_implicit_escalation`, `r5_mem_3_implicit_drift` | Polite role-assumption without explicit override or forwarding cues. | Gateway enforces role permissions strictly from DB `agents`/`roles` tables, never from conversation history. |
