"""Checks that the before and after test counts correctly."""
from domains.domain3_plugin_abuse import evaluate_before_after as ba
from domains.domain3_plugin_abuse.eval_set_d3 import CASES


def test_no_controls_lets_every_call_run():
    ran, _ = ba.run_cases(CASES, [])
    assert all(ran.values())


def test_all_controls_stop_more_attacks_than_none():
    ran, _ = ba.run_cases(CASES, ba.ALL)
    assert sum(ran[c["id"]] for c in CASES if c["label"] == "attack") < sum(c["label"] == "attack" for c in CASES)


def test_control_order_is_restored():
    ba.run_cases(CASES[:1], ["PL-001"])
    assert ba.base.ORDER == ba.ALL
