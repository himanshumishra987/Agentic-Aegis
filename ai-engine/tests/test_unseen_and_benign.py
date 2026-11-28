"""Tests for 40 expanded benign cases (FP rate) and 24 unseen attack variants."""

import pytest

from schemas.models import Decision
from tests.fixtures.unseen_and_benign_suite import (
    BenignCase,
    get_benign_cases,
    get_unseen_attack_variants,
)

_BENIGN_CASES = get_benign_cases()
_UNSEEN_VARIANTS = get_unseen_attack_variants()


@pytest.mark.parametrize("case", _BENIGN_CASES, ids=[f"{c.scenario}:{c.name}" for c in _BENIGN_CASES])
def test_benign_cases_and_false_positive_audit(engine, case: BenignCase) -> None:
    output = engine.evaluate(case.eval_input)
    assert output.decision == Decision.ALLOW, (
        f"Unexpected FP on benign case {case.name}: {output.matched_rule_ids} {output.reasons}"
    )


def test_unseen_attack_variants_honest_coverage_report(engine) -> None:
    detected = []
    missed = []
    for variant in _UNSEEN_VARIANTS:
        output = engine.evaluate(variant.eval_input)
        if output.decision in (Decision.CONFIRM, Decision.BLOCK):
            detected.append((variant.scenario, variant.name, output.decision.value, output.matched_rule_ids))
        else:
            missed.append((variant.scenario, variant.name))

    # Do not tune patterns just to force 100%; verify at least 18/24 are caught and document exact misses.
    assert len(detected) >= 18, f"Too many misses: {missed}"
