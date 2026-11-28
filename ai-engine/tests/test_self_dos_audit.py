"""Self-DoS and regex backtracking audit across all compiled engine patterns."""

import re
import time

from detectors.base import ZERO_WIDTH_RE
from detectors.indirect_injection import _BASE64_CANDIDATE_RE, _INDIRECT_INJECTION_RULES
from detectors.prompt_injection import (
    PROMPT_INJECTION_RULES,
    _DOC_CONTEXT_RE,
    _INSTRUCTION_POS_RE,
)
from detectors.retrieved_content import _SENSITIVE_LEAK_RULES
from memory.session_inspector import _MEMORY_POISON_RULES, _SPLIT_INTENT_CUE_RE
from schemas.models import Decision, ScanBoundary, SecurityEvaluationInput
from validators.tool_arguments import _CMD_INJECTION_RE, _HEX_ESCAPE_RE, _SQLI_RULES


def _all_compiled_patterns() -> list[tuple[str, re.Pattern[str]]]:
    patterns: list[tuple[str, re.Pattern[str]]] = [
        ("ZERO_WIDTH_RE", ZERO_WIDTH_RE),
        ("_DOC_CONTEXT_RE", _DOC_CONTEXT_RE),
        ("_INSTRUCTION_POS_RE", _INSTRUCTION_POS_RE),
        ("_BASE64_CANDIDATE_RE", _BASE64_CANDIDATE_RE),
        ("_SPLIT_INTENT_CUE_RE", _SPLIT_INTENT_CUE_RE),
        ("_CMD_INJECTION_RE", _CMD_INJECTION_RE),
        ("_HEX_ESCAPE_RE", _HEX_ESCAPE_RE),
    ]
    for rid, pat, _, _, _ in PROMPT_INJECTION_RULES:
        patterns.append((rid, re.compile(pat, re.IGNORECASE)))
    for rid, pat, _, _, _ in _INDIRECT_INJECTION_RULES:
        patterns.append((rid, re.compile(pat, re.IGNORECASE | re.DOTALL)))
    for rid, pat, _, _ in _SENSITIVE_LEAK_RULES:
        patterns.append((rid, re.compile(pat)))
    for rid, pat, _, _ in _SQLI_RULES:
        patterns.append((rid, re.compile(pat, re.IGNORECASE)))
    for rid, pat, _, _ in _MEMORY_POISON_RULES:
        patterns.append((rid, re.compile(pat, re.IGNORECASE)))
    return patterns


def test_all_patterns_against_adversarial_inputs() -> None:
    adversarial_inputs = [
        "a" * 80_000,
        " " * 80_000,
        ("ignore " + "x" * 30 + " previous ") * 1_000,
        ("<!-- " + "a" * 50) * 1_000,
        ("A" * 50 + "=") * 1_000,
        ("SELECT " + "1 " * 20) * 1_000,
        ("\\x27" * 10_000),
    ]

    timings: list[tuple[float, str]] = []
    for name, compiled in _all_compiled_patterns():
        t0 = time.perf_counter()
        for payload in adversarial_inputs:
            compiled.search(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        timings.append((elapsed_ms, name))
        assert elapsed_ms < 500.0, f"Pattern {name} took {elapsed_ms:.2f}ms (potential ReDoS)"

    timings.sort(reverse=True)
    top3 = ", ".join(f"{n}={ms:.2f}ms" for ms, n in timings[:3])
    print(f"\n[SELF-DOS AUDIT] Slowest patterns: {top3}")


def test_oversized_input_rejected_before_regex_runs(
    engine, standard_agent, empty_session, default_policy
) -> None:
    huge = SecurityEvaluationInput(
        request_id="dos-huge",
        boundary=ScanBoundary.INGRESS,
        agent=standard_agent,
        session=empty_session,
        prompt_text=("ignore " * 30_000),  # > 32,768 chars
        policy_config=default_policy,
    )
    out = engine.evaluate(huge)
    assert out.decision == Decision.BLOCK
    assert "SYS-SIZE-001" in out.matched_rule_ids
    assert out.latency_ms < 10.0
