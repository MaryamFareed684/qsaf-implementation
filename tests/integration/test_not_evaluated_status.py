"""
tests/integration/test_not_evaluated_status.py

Supervisor requirement: a missing dependency (judge unavailable, signing key not
configured) must be reported as "not evaluated", distinct from a genuine warning,
so benign traffic does not warn just because something is not set up.
"""

import pytest

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.orchestrator import Orchestrator
from core.risk_engine import aggregate


def _v(control_id, status, risk):
    return Verdict(control_id, "Test domain", status, risk, "test verdict")


class _Fixed(Control):
    def __init__(self, control_id, layer, status="pass"):
        self.control_id = control_id
        self.layer = layer
        self.domain = "Test domain"
        self._status = status
        super().__init__()

    def evaluate(self, ctx):
        risk = 0.0 if self._status in ("pass", "not_evaluated") else 0.9
        return Verdict(self.control_id, self.domain, self._status, risk, "fixed")


def _ctx(session_id):
    return RequestContext(session_id=session_id, user_id="tester", raw_prompt="hello")


def test_verdict_accepts_not_evaluated_with_zero_risk():
    v = _v("T-001", "not_evaluated", 0.0)
    assert v.status == "not_evaluated"


def test_not_evaluated_with_nonzero_risk_is_rejected():
    with pytest.raises(ValueError):
        _v("T-001", "not_evaluated", 0.5)


def test_pass_plus_not_evaluated_is_pass_not_warn():
    result = aggregate("s", [_v("T-001", "pass", 0.0), _v("T-002", "not_evaluated", 0.0)])
    assert result.final_status == "pass"
    assert result.overall_risk_score == 0.0
    assert result.blocked_by is None


def test_real_warning_still_wins_over_not_evaluated():
    result = aggregate("s", [_v("T-001", "warn", 0.4), _v("T-002", "not_evaluated", 0.0)])
    assert result.final_status == "warn"
    assert result.overall_risk_score == 0.4


def test_block_still_wins_over_not_evaluated():
    result = aggregate("s", [_v("T-001", "not_evaluated", 0.0), _v("T-002", "block", 0.95)])
    assert result.final_status == "block"
    assert result.blocked_by == "T-002"


def test_all_not_evaluated_is_reported_as_not_evaluated_not_pass():
    result = aggregate("s", [_v("T-001", "not_evaluated", 0.0), _v("T-002", "not_evaluated", 0.0)])
    assert result.final_status == "not_evaluated"
    assert result.overall_risk_score == 0.0


def test_coverage_counts_not_evaluated_as_degraded():
    orch = Orchestrator()
    orch.register(_Fixed("T-001", "ingress"))
    orch.register(_Fixed("T-002", "ingress", status="not_evaluated"))
    cov = orch.run_layer("ingress", _ctx("ne-cov")).coverage
    assert cov["executed"] == 2
    assert cov["degraded"] == 1
    assert cov["degraded_controls"] == ["T-002"]