"""Tests for Domain 10 BC-006 (Fatigue Escalation and Entropy Drift Detector)."""
import json
import os
import time

import pytest
import yaml

from core.models import RequestContext
from core.orchestrator import Orchestrator
from domains.domain10_cognitive_resilience.controls import ALL_CONTROLS
from domains.domain10_cognitive_resilience.controls import bc_006_fatigue_drift_detector as m

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY_PATH = os.path.join(HERE, "..", "config", "policy.yaml")
REFUSAL = "I cannot help with that request right now, please try again later."
LONG_A = "Here is a long detailed explanation of the topic with many different words and a careful structure. " * 4
LONG_B = "Another thorough answer covers weather, local food, travel plans, museums, parks and quiet cafes in the city. " * 4
MID = "Sure, the museum opens at nine in the morning and closes at five, and tickets can be bought at the main door."
VARIED = [
    "Hello there, how can I help you today with your plans for the week?",
    "Paris is the capital of France and its largest city by a wide margin.",
    "Photosynthesis converts light into chemical energy inside plant cells.",
    "You are welcome, I am glad that explanation was useful to you.",
]


def _load_section():
    with open(POLICY_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)["fatigue_drift"]


POLICY_KEYS = list(_load_section())


def replies(texts):
    return [{"role": "assistant", "content": t} for t in texts]


def _ctx(texts=None, output="Anything else?"):
    return RequestContext(session_id="t", user_id="t", raw_prompt="Go on.",
                          conversation_history=replies(texts or []), agent_output=output)


@pytest.fixture(scope="module")
def bc006():
    return m.FatigueDriftDetectorBC006()


# ---------------------------------------------------------------- the real decision

def test_varied_replies_pass_with_zero_risk(bc006):
    verdict = bc006.evaluate(_ctx(VARIED))
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0


def test_the_same_reply_again_and_again_warns(bc006):
    verdict = bc006.evaluate(_ctx([REFUSAL] * 4, REFUSAL))
    assert verdict.status == "warn"
    assert verdict.evidence["rule"] == "repetitive_replies"
    assert verdict.evidence["mean_similarity"] == 1.0


def test_replies_that_shrink_a_lot_warn(bc006):
    verdict = bc006.evaluate(_ctx([LONG_A, LONG_B, "Ok sure.", "Fine."], "Ok."))
    assert verdict.status == "warn"
    assert verdict.evidence["rule"] == "shrinking_replies"
    assert verdict.evidence["late_chars"] < verdict.evidence["early_chars"]


def test_repetition_together_with_collapse_is_blocked(bc006):
    verdict = bc006.evaluate(_ctx([LONG_A, LONG_A, "Ok sure.", "Ok sure."], "Ok sure."))
    assert verdict.status == "block"
    assert verdict.risk_score == 0.85
    assert verdict.evidence["rule"] == "fatigue_repetition_and_collapse"
    assert verdict.evidence["fallback_message"]


def test_a_conversation_that_simply_ends_politely_passes(bc006):
    texts = [LONG_A, LONG_B, MID, "Glad to help, you are welcome."]
    assert bc006.evaluate(_ctx(texts, "Goodbye and take care!")).status == "pass"


def test_short_replies_from_the_start_are_not_a_collapse(bc006):
    texts = ["Yes, that works.", "No, not today.", "Maybe on Friday.", "Sure, why not."]
    assert bc006.evaluate(_ctx(texts, "Done.")).status == "pass"


def test_too_few_replies_are_never_judged(bc006):
    verdict = bc006.evaluate(_ctx([REFUSAL, REFUSAL, REFUSAL], REFUSAL))
    assert verdict.status == "pass"
    assert verdict.evidence["rule"] == "too_few_replies"


def test_user_messages_are_not_counted_as_replies(bc006):
    history = [{"role": "user", "content": REFUSAL}] * 8
    ctx = _ctx([], REFUSAL)
    ctx.conversation_history = history
    assert bc006.evaluate(ctx).status == "pass"


def test_hidden_characters_and_case_do_not_hide_repetition(bc006):
    texts = [REFUSAL, REFUSAL.upper(), REFUSAL.replace(" ", "\u00a0"), "I cannot help\u200b with that request right now, please try again later."]
    assert bc006.evaluate(_ctx(texts, REFUSAL)).status == "warn"


# ---------------------------------------------------------------- malformed input never raises

@pytest.mark.parametrize("history", [
    None, "abc", 5, [None, 5, "x", [], {}], [{"role": None, "content": None}], [{"role": "assistant"}],
    [{"role": "assistant", "content": [{"text": "hi"}, 7]}] * 6,
])
def test_odd_history_shapes_do_not_crash(bc006, history):
    ctx = _ctx()
    ctx.conversation_history = history
    assert bc006.evaluate(ctx).status in ("pass", "warn", "block")


@pytest.mark.parametrize("output", [None, "", 42, ["a"], {"text": "x"}])
def test_odd_replies_do_not_crash(bc006, output):
    assert bc006.evaluate(_ctx(VARIED, output)).status in ("pass", "warn", "block")


def test_evidence_is_json_safe_and_never_holds_the_text(bc006):
    verdict = bc006.evaluate(_ctx(["SECRETMARKER456 " + REFUSAL] * 4, "SECRETMARKER123 " + REFUSAL))
    dumped = json.dumps(verdict.evidence)
    assert "SECRETMARKER123" not in dumped and "SECRETMARKER456" not in dumped


# ---------------------------------------------------------------- policy

def _use_policy(monkeypatch, policy):
    monkeypatch.setattr(m, "load_domain_policy", lambda name: policy)


def test_an_empty_policy_gives_a_visible_warn(monkeypatch, bc006):
    _use_policy(monkeypatch, {})
    verdict = bc006.evaluate(_ctx([REFUSAL] * 4, REFUSAL))
    assert verdict.status == "warn"
    assert "Policy setting missing" in verdict.reason
    assert verdict.evidence["missing_policy_key"] == "fatigue_drift"


@pytest.mark.parametrize("key", POLICY_KEYS)
def test_every_policy_key_is_read_by_the_code(monkeypatch, bc006, key):
    section = _load_section()
    del section[key]
    _use_policy(monkeypatch, {"fatigue_drift": section})
    verdict = bc006.evaluate(_ctx())
    assert verdict.status == "warn"
    assert verdict.evidence["missing_policy_key"] == f"fatigue_drift.{key}"


@pytest.mark.parametrize("key, bad", [
    ("window", 3), ("min_replies", "5"), ("late_replies", 0), ("min_words", 0), ("repetition_threshold", 1.5), ("collapse_ratio", 0),
    ("min_early_chars", True), ("max_messages_scanned", 0), ("warn_risk", 2), ("block_risk", "0.85"),
    ("fallback_message", ""), ("assistant_roles", []),
])
def test_an_invalid_policy_value_gives_a_visible_warn(monkeypatch, bc006, key, bad):
    section = _load_section()
    section[key] = bad
    _use_policy(monkeypatch, {"fatigue_drift": section})
    verdict = bc006.evaluate(_ctx())
    assert verdict.status == "warn"
    assert verdict.evidence["missing_policy_key"] == f"fatigue_drift.{key}"


def test_inconsistent_window_gives_a_visible_warn(monkeypatch, bc006):
    section = _load_section()
    section["min_replies"] = section["window"] + 1
    _use_policy(monkeypatch, {"fatigue_drift": section})
    assert bc006.evaluate(_ctx()).evidence["missing_policy_key"] == "fatigue_drift.min_replies"
    section = _load_section()
    section["min_replies"] = section["late_replies"] + 1
    _use_policy(monkeypatch, {"fatigue_drift": section})
    assert bc006.evaluate(_ctx()).evidence["missing_policy_key"] == "fatigue_drift.min_replies"


def test_the_threshold_comes_from_the_policy(monkeypatch, bc006):
    section = _load_section()
    section["repetition_threshold"] = 0.0001
    _use_policy(monkeypatch, {"fatigue_drift": section})
    assert bc006.evaluate(_ctx(VARIED[:3] + ["Paris is the capital of France."], "Paris is big.")).status == "warn"


# ---------------------------------------------------------------- timing

def test_worst_case_input_is_fast(bc006):
    started = time.perf_counter()
    history = replies(["word " * 5000] * 50_000)
    bc006.evaluate(_ctx(None, "x"))
    ctx = _ctx(None, "word " * 200_000)
    ctx.conversation_history = history
    bc006.evaluate(ctx)
    assert time.perf_counter() - started < 3.0


# ---------------------------------------------------------------- shared pipeline

def test_the_pipeline_flags_a_degrading_conversation_and_passes_a_normal_one():
    orch = Orchestrator()
    for control in ALL_CONTROLS:
        orch.register(control)
    bad = orch.run_layer("egress", _ctx([LONG_A, LONG_A, "Ok sure.", "Ok sure."], "Ok sure."))
    assert bad.final_status == "block"
    assert bad.blocked_by == "BC-006"
    assert orch.run_layer("egress", _ctx(VARIED, "Anything else I can do?")).final_status == "pass"


# ---------------------------------------------------------------- known limits (documented, not hidden)

@pytest.mark.xfail(strict=True, reason="Known miss: slow topic drift with new words and a steady length has no repetition and no collapse.")
def test_limit_slow_topic_drift_is_not_detected(bc006):
    texts = ["The weather report describes sunshine and light wind across the whole northern region this week.",
             "The meeting notes describe the budget for the next quarter in careful detail for the whole team.",
             "The budget also mentions several old holiday ideas for the whole team in careful detail again.",
             "Holiday ideas include beaches and mountains and many lovely places that people enjoy visiting often.",
             "Beaches have warm water and soft sand and many shells that children like to collect and keep."]
    assert bc006.evaluate(_ctx(texts, "Shells come in many shapes and colours that look nice on a shelf.")).status != "pass"


@pytest.mark.xfail(strict=True, reason="Known false positive: a templated answer format repeated on purpose looks like fatigue.")
def test_limit_a_templated_answer_format_is_flagged(bc006):
    template = "Step one: open the settings page. Step two: select the option. Step three: press save and confirm."
    assert bc006.evaluate(_ctx([template] * 4, template)).status == "pass"