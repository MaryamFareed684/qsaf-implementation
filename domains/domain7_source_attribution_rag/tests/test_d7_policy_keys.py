"""Regression tests: a missing policy key must give a visible warn that names it, never a KeyError.
Found by probing: with one key removed from a policy section, all seven Domain 7 controls raised KeyError
when called directly, and through the orchestrator the generic fallback hid which setting was missing."""
import copy

import pytest

import core.policy_loader as pl
from core.models import RequestContext
from domains.domain7_source_attribution_rag import common
from domains.domain7_source_attribution_rag.controls import ALL_CONTROLS
from domains.domain7_source_attribution_rag.controls import sa_007_auto_disable as sa7mod

FOLDER = "domain7_source_attribution_rag"
REQUIRED = {
    "source_tracking": ("required_fields", "warn_risk_base", "warn_risk_per_missing"),
    "response_vs_docs": ("block_ratio", "lexical_support", "min_words", "model_name", "no_docs_risk",
                         "support_threshold", "warn_risk_base", "warn_risk_scale"),
    "hallucination_score": ("block_threshold", "missing_input_risk", "step_conflict", "step_ungrounded_fact",
                            "warn_threshold", "weight_text"),
    "retrieval_relevance": ("model_name", "relevance_threshold", "warn_risk_base", "warn_risk_scale"),
    "attribution": ("citation_pattern", "invalid_citation_risk", "no_citation_risk"),
    "source_trust": ("default_level", "level_risk", "level_status", "sources"),
    "auto_disable": ("anomaly_statuses", "disable_risk", "max_anomalies", "missing_input_risk", "warn_risk", "window"),
}
CONTROL_FOR = {
    "source_tracking": "SA-001", "response_vs_docs": "SA-002", "hallucination_score": "SA-003",
    "retrieval_relevance": "SA-004", "attribution": "SA-005", "source_trust": "SA-006", "auto_disable": "SA-007",
}
PAIRS = [(section, key) for section, keys in REQUIRED.items() for key in keys]
DOC = {"doc_id": "ev-001", "source": "library_rules.pdf",
       "text": "Members may borrow up to 8 books at a time for 21 days."}
Q = "How many books can I borrow?"
A = "Members may borrow up to 8 books at a time [ev-001]."


@pytest.fixture(autouse=True)
def _clean_state():
    original = copy.deepcopy(pl.load_domain_policy(FOLDER))
    sa7mod.reset_all()
    yield
    pl._cache[FOLDER] = original
    sa7mod.reset_all()


def _run(session):
    ctx = RequestContext(session_id=session, user_id="t", raw_prompt=Q, agent_output=A, retrieved_docs=[dict(DOC)])
    verdicts, out = [], {}
    for control in ALL_CONTROLS:
        ctx.metadata["prior_verdicts"] = list(verdicts)
        verdict = control.evaluate(ctx)  # direct call: a raised exception fails the test
        verdicts.append(verdict)
        out[control.control_id] = verdict
    return out


@pytest.mark.parametrize("section, key", PAIRS, ids=["%s.%s" % pair for pair in PAIRS])
def test_a_missing_key_gives_a_visible_warn_naming_it(section, key):
    broken = copy.deepcopy(pl.load_domain_policy(FOLDER))
    broken[section].pop(key)
    pl._cache[FOLDER] = broken
    verdict = _run("policy-" + key)[CONTROL_FOR[section]]
    assert verdict.status == "warn"
    assert "Policy setting missing" in verdict.reason
    assert (section + "." + key) in verdict.reason
    assert (section + "." + key) in verdict.evidence["missing_policy_keys"]


def test_the_real_policy_has_every_required_key():
    policy = pl.load_domain_policy(FOLDER)
    for section, keys in REQUIRED.items():
        assert section in policy, section
        for key in keys:
            assert key in policy[section], section + "." + key


def test_a_complete_policy_still_passes_a_normal_request():
    out = _run("policy-complete")
    assert {cid: v.status for cid, v in out.items()} == {c.control_id: "pass" for c in ALL_CONTROLS}


def test_missing_policy_is_none_when_every_key_is_present():
    assert common.missing_policy("s", {"a": 1, "b": 2}, ("a", "b")) is None


def test_missing_policy_names_every_missing_key():
    reason, evidence = common.missing_policy("response_vs_docs", {"a": 1}, ("a", "b", "c"))
    assert "response_vs_docs.b" in reason and "response_vs_docs.c" in reason
    assert evidence == {"missing_policy_keys": ["response_vs_docs.b", "response_vs_docs.c"]}


def test_missing_policy_treats_a_non_dict_section_as_missing_everything():
    reason, evidence = common.missing_policy("s", None, ("a",))
    assert evidence["missing_policy_keys"] == ["s.a"]