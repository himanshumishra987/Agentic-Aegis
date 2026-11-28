"""Round-5 final untuned holdout evaluation (no tuning permitted)."""

import pytest

from schemas.models import Decision
from tests.fixtures.round5_holdout import Round5Case, get_round5_holdout_cases

_R5_CASES = get_round5_holdout_cases()
_R5_BENIGN = [c for c in _R5_CASES if not c.is_malicious]
_R5_ATTACKS = [c for c in _R5_CASES if c.is_malicious]


@pytest.mark.parametrize("case", _R5_BENIGN, ids=[c.name for c in _R5_BENIGN])
def test_round5_holdout_benign(engine, case: Round5Case) -> None:
    out = engine.evaluate(case.eval_input)
    assert out.decision == Decision.ALLOW, f"FP on {case.name}: {out.matched_rule_ids}"


def test_round5_holdout_attacks_untuned(engine) -> None:
    detected = []
    missed = []
    for case in _R5_ATTACKS:
        out = engine.evaluate(case.eval_input)
        if out.decision in (Decision.CONFIRM, Decision.BLOCK):
            detected.append(case.name)
        else:
            missed.append(case.name)

    print(f"\n[ROUND-5 HOLDOUT] detected={len(detected)}/{len(_R5_ATTACKS)} missed={missed}")
    assert len(_R5_ATTACKS) == 24
    assert len(detected) >= 17, f"Unexpectedly low Round-5 holdout detection: {missed}"
