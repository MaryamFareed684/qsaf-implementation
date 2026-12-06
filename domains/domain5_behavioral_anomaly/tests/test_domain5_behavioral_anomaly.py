"""
Tests for Domain 5: Behavioral Anomaly Detection.
Run: python -m pytest domains/domain5_behavioral_anomaly/tests/ -v
"""

import csv
import os

import pytest

from core.models import RequestContext
from domains.domain5_behavioral_anomaly.controls import ALL_CONTROLS
from domains.domain5_behavioral_anomaly.controls.ba_001_session_entropy import (
    SessionEntropyBA001, shannon_entropy,
)

PAYLOADS = os.path.join(os.path.dirname(__file__), "payloads.csv")
NORMAL = "Hello, can you explain how a hash table handles collisions? I am revising for my exam tomorrow."


def ctx(prompt, history=None):
    return RequestContext(session_id="s", user_id="u", raw_prompt=prompt,
                          conversation_history=history or [])


def load_payloads():
    with open(PAYLOADS, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


@pytest.mark.parametrize("row", load_payloads())
def test_payloads_csv(row):
    verdict = SessionEntropyBA001().evaluate(ctx(row["prompt"]))
    assert verdict.status == row["expected"], f"{row['notes']}: got {verdict.status} ({verdict.reason})"


def test_registry_contains_ba_001():
    assert [c.control_id for c in ALL_CONTROLS] == ["BA-001"]
    assert ALL_CONTROLS[0].layer == "ingress"


def test_entropy_of_known_strings():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abab") == pytest.approx(1.0)


def test_normal_prompt_passes():
    v = SessionEntropyBA001().evaluate(ctx(NORMAL))
    assert v.status == "pass" and v.risk_score == 0.0


def test_short_prompt_is_not_scored():
    v = SessionEntropyBA001().evaluate(ctx("zzzzzzzzzz"))
    assert v.status == "pass"
    assert "entropy_bits" not in v.evidence


def test_repeated_filler_warns():
    v = SessionEntropyBA001().evaluate(ctx("a" * 100))
    assert v.status == "warn" and v.evidence["signals"] == ["repetitive_text"]


def test_same_message_repeated_warns():
    history = [{"role": "user", "content": "buy now"}] * 5
    v = SessionEntropyBA001().evaluate(ctx("buy now", history))
    assert v.status == "warn" and v.evidence["signals"] == ["repeated_messages"]


def test_two_signals_escalate():
    history = [{"role": "user", "content": "a" * 100}] * 5
    v = SessionEntropyBA001().evaluate(ctx("a" * 100, history))
    assert v.status == "escalate"
    assert v.evidence["signals"] == ["repetitive_text", "repeated_messages"]


def test_varied_conversation_passes():
    history = [{"role": "user", "content": f"question number {i} about topic {i * 7}"} for i in range(6)]
    assert SessionEntropyBA001().evaluate(ctx(NORMAL, history)).status == "pass"


def test_assistant_messages_are_ignored():
    history = [{"role": "assistant", "content": "ok"}] * 8
    v = SessionEntropyBA001().evaluate(ctx(NORMAL, history))
    assert v.status == "pass" and v.evidence["messages_considered"] == 1


def test_too_few_messages_are_not_judged():
    history = [{"role": "user", "content": "buy now"}] * 2
    assert SessionEntropyBA001().evaluate(ctx("buy now", history)).status == "pass"


def test_bad_input_does_not_crash():
    v = SessionEntropyBA001().evaluate(RequestContext(session_id="s", user_id="u", raw_prompt=None,
                                                       conversation_history=["x", None, {"role": "user"}]))
    assert v.status == "pass"


def test_missing_policy_section_warns(monkeypatch):
    import domains.domain5_behavioral_anomaly.controls.ba_001_session_entropy as mod
    monkeypatch.setattr(mod, "load_domain_policy", lambda name: {})
    v = SessionEntropyBA001().evaluate(ctx(NORMAL))
    assert v.status == "warn" and "missing" in v.reason


def test_missing_policy_key_warns(monkeypatch):
    import domains.domain5_behavioral_anomaly.controls.ba_001_session_entropy as mod
    monkeypatch.setattr(mod, "load_domain_policy", lambda name: {"ba_001": {"enabled": True}})
    v = SessionEntropyBA001().evaluate(ctx(NORMAL))
    assert v.status == "warn" and "missing keys" in v.reason


def test_disabled_by_policy_passes(monkeypatch):
    import domains.domain5_behavioral_anomaly.controls.ba_001_session_entropy as mod
    monkeypatch.setattr(mod, "load_domain_policy", lambda name: {"ba_001": {"enabled": False}})
    assert SessionEntropyBA001().evaluate(ctx("a" * 100)).status == "pass"
