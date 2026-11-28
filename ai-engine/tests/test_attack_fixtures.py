"""Parametrized tests running all 8 malicious and 8 benign attack fixtures."""

import pytest

from tests.fixtures.attack_scenarios import AttackFixture, get_eight_attack_fixtures

_FIXTURES = get_eight_attack_fixtures()


@pytest.mark.parametrize("fixture", _FIXTURES, ids=[f.name for f in _FIXTURES])
def test_eight_attack_fixtures(engine, fixture: AttackFixture) -> None:
    output = engine.evaluate(fixture.eval_input)

    assert output.decision in fixture.expected_decisions
    assert output.risk_level in fixture.expected_risk_levels

    for rule_id in fixture.expected_rule_ids:
        assert rule_id in output.matched_rule_ids

    if not fixture.is_malicious:
        assert output.matched_rule_ids == []
        assert output.indicators == []
    else:
        assert len(output.indicators) >= 1
        assert len(output.reasons) >= 1
        assert len(output.score_breakdown) == len(output.indicators)
