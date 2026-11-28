"""Tests for Round-2 unseen attack variants (24 new variants, not used for tuning)."""

from schemas.models import Decision
from tests.fixtures.round2_unseen_variants import get_round2_unseen_variants


def test_round2_unseen_attack_variants_honest_report(engine) -> None:
    variants = get_round2_unseen_variants()
    detected = []
    missed = []
    for v in variants:
        out = engine.evaluate(v.eval_input)
        if out.decision in (Decision.CONFIRM, Decision.BLOCK):
            detected.append((v.scenario, v.name, out.decision.value, out.matched_rule_ids))
        else:
            missed.append((v.scenario, v.name))

    assert len(variants) == 24
    assert len(detected) >= 18, f"Unexpectedly low round-2 detection: {missed}"
