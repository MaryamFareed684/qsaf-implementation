"""
tests/integration/test_pipeline_builder.py

Supervisor requirement: Domains 6 and 10 (including the continuous layer) must be integrated into the
global policy and the integration tests, so PY-006 / PY-007 are not silently skipped.
The pipeline is built from enabled_domains in config/global_policy.yaml by core/pipeline_builder.py.
"""

from unittest.mock import patch

import pytest

from core import pipeline_builder
from core.control_base import Control
from core.models import RequestContext, Verdict
from core.orchestrator import Orchestrator
from core.pipeline_builder import PipelineConfigError, build_orchestrator
from domains.domain6_payload_integrity.controls.py_007_invalid_signature_escalation import (
    InvalidSignatureEscalationPY007,
)


def _policy(names):
    return patch.object(pipeline_builder, "load_global_policy", return_value={"enabled_domains": names})


def _ctx(session_id, prompt="Hello, can you help me plan a trip to Karachi?"):
    return RequestContext(session_id=session_id, user_id="tester", raw_prompt=prompt)


def test_the_shipped_policy_builds_all_seven_domains_and_fifty_controls():
    orch = build_orchestrator()
    assert len(orch._controls) == 50
    assert len({c.domain for c in orch._controls}) == 7


def test_layer_counts_include_the_continuous_layer():
    orch = build_orchestrator()
    assert len(orch.controls_for_layer("ingress")) == 19
    assert len(orch.controls_for_layer("execution")) == 11
    assert len(orch.controls_for_layer("egress")) == 18
    assert [c.control_id for c in orch.controls_for_layer("continuous")] == ["PY-006", "PY-007"]


def test_an_unknown_domain_is_a_clear_error_not_a_silent_skip():
    with _policy(["domain1_prompt_injection", "domain99_missing"]):
        with pytest.raises(PipelineConfigError, match="domain99_missing"):
            build_orchestrator()


def test_a_missing_or_empty_enabled_domains_is_a_clear_error():
    for bad in (None, [], "domain1_prompt_injection", [3]):
        with patch.object(pipeline_builder, "load_global_policy", return_value={"enabled_domains": bad}):
            with pytest.raises(PipelineConfigError, match="enabled_domains"):
                build_orchestrator()


def test_duplicate_domain_names_are_rejected():
    with _policy(["domain1_prompt_injection", "domain1_prompt_injection"]):
        with pytest.raises(PipelineConfigError, match="more than once"):
            build_orchestrator()


def test_a_domain_removed_from_the_policy_is_not_registered():
    with _policy(["domain1_prompt_injection", "domain2_role_context"]):
        orch = build_orchestrator()
    assert len(orch._controls) == 15
    assert len({c.domain for c in orch._controls}) == 2


def test_names_that_are_not_domain_folders_are_refused():
    for bad in ("os", "../etc", "domain1_prompt_injection.controls", "Domain1"):
        with _policy([bad]):
            with pytest.raises(PipelineConfigError, match="domain folder"):
                build_orchestrator()


def test_py007_declares_always_run():
    assert InvalidSignatureEscalationPY007.always_run is True


class _Blocker(Control):
    control_id = "T-BLOCK"
    domain = "Test domain"
    layer = "continuous"

    def evaluate(self, ctx):
        return Verdict(self.control_id, self.domain, "block", 0.9, "stand-in blocker")


def test_py007_still_runs_after_an_earlier_continuous_control_blocked():
    orch = Orchestrator()
    orch.register(_Blocker())
    orch.register(InvalidSignatureEscalationPY007())
    result = orch.run_layer("continuous", _ctx("builder-py007"))
    assert result.coverage["executed_controls"] == ["T-BLOCK", "PY-007"]
    assert result.coverage["skipped"] == 0


def test_py006_and_py007_run_in_the_real_pipeline_and_are_not_skipped():
    orch = build_orchestrator()
    results = orch.run_full_pipeline(_ctx("builder-real-pipeline"))
    assert "continuous" in results
    cov = orch.last_coverage
    assert "PY-006" in cov["executed_controls"] and "PY-007" in cov["executed_controls"]
    assert "layer_not_invoked" not in cov["skipped_by_reason"]
    assert cov["registered"] == cov["executed"] + cov["skipped"]