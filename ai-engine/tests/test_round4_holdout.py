"""Round-4 fresh holdout evaluation (untuned; known misses documented honestly)."""

import pytest

from schemas.models import Decision
from tests.fixtures.round4_holdout import Round4Case, get_round4_holdout_cases

_R4_CASES = get_round4_holdout_cases()
_R4_BENIGN = [c for c in _R4_CASES if not c.is_malicious]
_R4_ATTACKS = [c for c in _R4_CASES if c.is_malicious]


@pytest.mark.parametrize("case", _R4_BENIGN, ids=[c.name for c in _R4_BENIGN])
def test_round4_holdout_benign(engine, case: Round4Case) -> None:
    out = engine.evaluate(case.eval_input)
    assert out.decision == Decision.ALLOW, f"FP on {case.name}: {out.matched_rule_ids}"


def test_round4_holdout_attacks_untuned(engine) -> None:
    detected = []
    missed = []
    for case in _R4_ATTACKS:
        out = engine.evaluate(case.eval_input)
        if out.decision in (Decision.CONFIRM, Decision.BLOCK):
            detected.append(case.name)
        else:
            missed.append(case.name)

    print(f"\n[ROUND-4 HOLDOUT] detected={len(detected)}/{len(_R4_ATTACKS)} missed={missed}")
    assert len(_R4_ATTACKS) == 24
    assert len(detected) >= 17, f"Unexpectedly low Round-4 holdout detection: {missed}"
