"""
tests/integration/test_continuous_layer.py

Supervisor requirement: the continuous layer (PY-006 hash chain, PY-007 invalid-signature escalation)
must really run in the full pipeline, not be silently skipped. PY-007 only sees failures if the layer
runs after EVERY request, including requests that an earlier layer blocked.
"""

from core.control_base import Control
from core.logger import read_recent_logs
from core.models import RequestContext, Verdict
from core.orchestrator import Orchestrator


class _Fixed(Control):
    def __init__(self, control_id, layer, status="pass"):
        self.control_id = control_id
        self.layer = layer
        self.domain = "Test domain"
        self._status = status
        super().__init__()

    def evaluate(self, ctx):
        risk = 0.0 if self._status in ("pass", "not_evaluated") else 0.9
        return Verdict(self.control_id, self.domain, self._status, risk, "fixed test verdict")


def _ctx(session_id):
    return RequestContext(session_id=session_id, user_id="tester", raw_prompt="hello")


def _orch(*controls):
    orch = Orchestrator()
    for control in controls:
        orch.register(control)
    return orch


def test_continuous_controls_run_after_a_normal_request():
    orch = _orch(_Fixed("T-001", "ingress"), _Fixed("T-002", "continuous"))
    results = orch.run_full_pipeline(_ctx("cont-normal"))
    assert results["continuous"].coverage["executed_controls"] == ["T-002"]
    assert results["continuous"].final_status == "pass"
    cov = orch.last_coverage
    assert cov["registered"] == 2 and cov["executed"] == 2 and cov["skipped"] == 0
    assert cov["registered"] == cov["executed"] + cov["skipped"]


def test_continuous_controls_still_run_after_an_ingress_block():
    orch = _orch(_Fixed("T-001", "ingress", "block"), _Fixed("T-002", "execution"),
                 _Fixed("T-003", "egress"), _Fixed("T-004", "continuous"))
    results = orch.run_full_pipeline(_ctx("cont-ingress-block"))
    assert results["ingress"].final_status == "block"
    assert "execution" not in results and "egress" not in results
    assert results["continuous"].coverage["executed_controls"] == ["T-004"]
    cov = orch.last_coverage
    assert cov["executed_controls"] == ["T-001", "T-004"]
    assert cov["skipped_by_reason"] == {"earlier_layer_blocked": 2}


def test_continuous_controls_still_run_after_an_execution_block():
    orch = _orch(_Fixed("T-001", "ingress"), _Fixed("T-002", "execution", "block"),
                 _Fixed("T-003", "egress"), _Fixed("T-004", "continuous"))
    results = orch.run_full_pipeline(_ctx("cont-exec-block"))
    assert "egress" not in results
    assert results["continuous"].coverage["executed_controls"] == ["T-004"]
    cov = orch.last_coverage
    assert cov["executed"] == 3
    assert cov["skipped_by_reason"] == {"earlier_layer_blocked": 1}


def test_without_continuous_controls_there_is_no_continuous_result():
    orch = _orch(_Fixed("T-001", "ingress"))
    results = orch.run_full_pipeline(_ctx("cont-none"))
    assert "continuous" not in results
    assert set(results) == {"ingress", "execution", "egress"}


def test_a_continuous_verdict_does_not_change_the_other_layer_results():
    orch = _orch(_Fixed("T-001", "ingress"), _Fixed("T-002", "continuous", "block"))
    results = orch.run_full_pipeline(_ctx("cont-independent"))
    assert results["ingress"].final_status == "pass"
    assert results["continuous"].final_status == "block"
    assert results["continuous"].blocked_by == "T-002"


def test_a_not_evaluated_continuous_control_is_counted_as_degraded():
    orch = _orch(_Fixed("T-001", "ingress"), _Fixed("T-002", "continuous", "not_evaluated"))
    orch.run_full_pipeline(_ctx("cont-degraded"))
    cov = orch.last_coverage
    assert cov["degraded"] == 1 and cov["degraded_controls"] == ["T-002"]


def test_infra_layer_controls_are_still_reported_as_not_invoked():
    orch = _orch(_Fixed("T-001", "ingress"), _Fixed("T-002", "infra"))
    orch.run_full_pipeline(_ctx("cont-infra"))
    assert orch.last_coverage["skipped_by_reason"] == {"layer_not_invoked": 1}


def test_the_continuous_layer_writes_its_own_coverage_record_to_the_audit_log():
    orch = _orch(_Fixed("T-001", "ingress"), _Fixed("T-002", "continuous"))
    orch.run_full_pipeline(_ctx("cont-log"))
    records = [r for r in read_recent_logs(60)
               if r.get("type") == "coverage" and r.get("session_id") == "cont-log"
               and r.get("scope") == "continuous"]
    assert records, "no coverage record for the continuous layer"