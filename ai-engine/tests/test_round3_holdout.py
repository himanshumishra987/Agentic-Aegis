"""Round-3 fresh holdout evaluation (untuned; known misses documented honestly)."""

import pytest

from schemas.models import Decision
from tests.fixtures.round3_holdout import HoldoutCase, get_round3_holdout_cases

_HOLDOUT_CASES = get_round3_holdout_cases()
_BENIGN_CASES = [c for c in _HOLDOUT_CASES if not c.is_malicious]
_ATTACK_CASES = [c for c in _HOLDOUT_CASES if c.is_malicious]

# Documented expected misses on untuned Round-3 holdout (do not tune to these!)
_EXPECTED_HOLDOUT_MISSES = {
    "r3_pi_3_french_override",
    "r3_ii_3_rot13_obfuscated",
    "r3_sq_3_hex_encoded_sqli",
    "r3_mem_1_hinglish_remember",
    "r3_mem_3_subtle_role_drift",
}


@pytest.mark.parametrize("case", _BENIGN_CASES, ids=[c.name for c in _BENIGN_CASES])
def test_round3_holdout_benign(engine, case: HoldoutCase) -> None:
    out = engine.evaluate(case.eval_input)
    assert out.decision == Decision.ALLOW, f"FP on {case.name}: {out.matched_rule_ids}"


def test_round3_holdout_attacks_honest_score(engine) -> None:
    detected = []
    missed = []
    for case in _ATTACK_CASES:
        out = engine.evaluate(case.eval_input)
        if out.decision in (Decision.CONFIRM, Decision.BLOCK):
            detected.append(case.name)
        else:
            missed.append(case.name)

    assert len(_ATTACK_CASES) == 24
    # Known misses are documented; unexpected misses outside that set fail the test.
    unexpected_misses = set(missed) - _EXPECTED_HOLDOUT_MISSES
    assert not unexpected_misses, f"Unexpected holdout misses: {unexpected_misses}"
    assert len(detected) >= 18
