# Protected Mock Tool Executor Requirements

**Target:** Shreyash Sharma (`feature/backend-gateway`) & Ujjwal Raj (`feature/simulator-tests`)

The Security Engine (`ai-engine`) operates statically on request metadata, prompts, and arguments. The **Gateway Tool Executor** (`backend/app/tools/`) must enforce the following runtime controls that cannot be guaranteed statically:

1. **DNS-Rebinding & Runtime IP Re-Checking (`http_fetch`):**
   - Resolve the target hostname to IP address(es) at execution time (if any real network call were ever enabled) and re-verify that every resolved IP is **not** loopback (`127.0.0.0/8`, `::1`), private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local (`169.254.0.0/16`, `fe80::/10`), or unspecified.
   - Disable automatic HTTP redirects (`follow_redirects=False`) or re-validate every `Location` redirect target through `EgressAllowlistValidator`.

2. **Path Canonicalization at Execution Time (`read_file`):**
   - Resolve `Path(SANDBOX_ROOT, requested_path).resolve(strict=True)` and assert `resolved.is_relative_to(SANDBOX_ROOT.resolve())` to prevent symlink escapes.
   - Enforce `max_bytes` read limits to prevent memory exhaustion.

3. **Parameterized Queries & Isolation (`query_db`):**
   - Execute queries **only** against the isolated mock business database (`mock_corp.db`), never `aegis.db`.
   - Use read-only SQLite connection mode (`?mode=ro`) and bound parameters (`params`), rejecting multiple SQL statements (`executescript` must never be used).

4. **Dual-Boundary Output Scanning:**
   - Pass every `read_file`, `query_db`, and `http_fetch` output string back through `SecurityEngine.evaluate()` with `boundary=ScanBoundary.INDIRECT_DATA` and `untrusted_data=output_text` before returning it to the agent.
