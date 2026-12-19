"""
tests/integration/test_not_evaluated_controls.py

Controls that aggregate earlier verdicts (PI-004, PI-005) must cope with "not_evaluated"
verdicts: they are neither passes nor warnings and must not crash or raise the status.
"""

from core.models import RequestContext, Verdict
from domains.domain1_prompt_injection.controls.pi_004_risk_scoring import RiskScoringPI004
from domains.domain1_prompt_injection.controls.pi_005_multi_phase_validator import MultiPhaseValidatorPI005

DOMAIN = "Domain 1: Prompt Injection Protection"


def _v(control_id, status, risk):
    return Verdict(control_id=control_id, domain=DOMAIN, status=status, risk_score=risk, reason="test", evidence={})


def _ctx(verdicts):
    ctx = RequestContext(session_id="t", user_id="t", raw_prompt="x")
    ctx.metadata["prior_verdicts"] = verdicts
    return ctx


def test_pi005_ignores_not_evaluated_and_proceeds():
    verdict = MultiPhaseValidatorPI005().evaluate(_ctx([_v("PI-002", "not_evaluated", 0.0), _v("PI-001", "pass", 0.0)]))
    assert verdict.status == "pass"
    assert verdict.evidence["proceed_to_expensive_checks"] is True


def test_pi005_only_not_evaluated_does_not_crash():
    verdict = MultiPhaseValidatorPI005().evaluate(_ctx([_v("PI-002", "not_evaluated", 0.0)]))
    assert verdict.status == "pass"
    assert verdict.evidence["proceed_to_expensive_checks"] is True


def test_pi004_not_evaluated_listed_first_does_not_hide_a_pass():
    verdict = RiskScoringPI004().evaluate(_ctx([_v("PI-002", "not_evaluated", 0.0), _v("PI-001", "pass", 0.0)]))
    assert verdict.status == "pass"
    assert verdict.evidence["not_evaluated_controls"] == ["PI-002"]


def test_pi004_all_not_evaluated_is_not_evaluated():
    verdict = RiskScoringPI004().evaluate(_ctx([_v("PI-002", "not_evaluated", 0.0)]))
    assert verdict.status == "not_evaluated"
    assert verdict.risk_score == 0.0