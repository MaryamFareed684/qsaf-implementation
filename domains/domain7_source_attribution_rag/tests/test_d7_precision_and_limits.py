"""Regression tests for three Domain 7 fixes found by probing:
SA-003 called formatting differences ungrounded facts ("1,000" vs "1000", "$5.00" vs "5", an accented name),
SA-004 cut off long documents (the same fact scored 0.764 in a short and -0.022 in a long document),
and SA-007 kept every session forever (20000 sessions stayed in memory)."""
import copy
from collections import deque

import pytest

import core.policy_loader as pl
from core.models import RequestContext, Verdict
from domains.domain7_source_attribution_rag import common
from domains.domain7_source_attribution_rag.controls import ALL_CONTROLS
from domains.domain7_source_attribution_rag.controls import sa_007_auto_disable as sa7mod

FOLDER = "domain7_source_attribution_rag"
SA4 = ALL_CONTROLS[3]
SA7 = ALL_CONTROLS[6]
MARKER = Verdict(control_id="SA-002", domain="d", status="pass", risk_score=0.0, reason="x", evidence={})


@pytest.fixture(autouse=True)
def _clean_state():
    original = copy.deepcopy(pl.load_domain_policy(FOLDER))
    sa7mod.reset_all()
    yield
    pl._cache[FOLDER] = original
    sa7mod.reset_all()


def _pipeline(question, answer, docs, session):
    ctx = RequestContext(session_id=session, user_id="t", raw_prompt=question,
                         agent_output=answer, retrieved_docs=docs)
    verdicts, out = [], {}
    for control in ALL_CONTROLS:
        ctx.metadata["prior_verdicts"] = list(verdicts)
        verdict = control.evaluate(ctx)
        verdicts.append(verdict)
        out[control.control_id] = verdict
    return out


# ------------------------------------------------------------------ SA-003 formatting

@pytest.mark.parametrize("raw, expected", [
    ("1,000", "1000"), ("1,000,000", "1000000"), ("5.00", "5"), ("2.50", "2.5"), ("2,5", "2.5"),
    ("10", "10"), ("100", "100"), ("0.50", "0.5"), ("3.14", "3.14"),
])
def test_numbers_are_compared_by_value(raw, expected):
    from domains.domain7_source_attribution_rag.controls.sa_003_hallucination_score import normalize_number
    assert normalize_number(raw) == expected


def test_the_number_pattern_keeps_grouped_numbers_together():
    from domains.domain7_source_attribution_rag.controls.sa_003_hallucination_score import _NUMBER
    assert _NUMBER.findall("1,000,000 and 2,5 and 40") == ["1,000,000", "2,5", "40"]


GROUNDED = [
    ("control: same numbers", "Open from 9:00 to 17:00.", "It is open from 9:00 to 17:00. [d1]"),
    ("1,000 against 1000", "The late fee is 1000 rupees per day.", "The late fee is 1,000 rupees per day. [d1]"),
    ("$5.00 against 5", "A day pass costs 5 dollars.", "A day pass costs $5.00. [d1]"),
    ("accented name", "Our main branch is in Z\u00fcrich.", "Our main branch is in Z\u00fcrich. [d1]"),
]


@pytest.mark.parametrize("name, doc_text, answer", GROUNDED, ids=[g[0] for g in GROUNDED])
def test_formatting_differences_are_not_ungrounded_facts(name, doc_text, answer):
    docs = [{"doc_id": "d1", "source": "library_rules.pdf", "text": doc_text}]
    sa3 = _pipeline("What is it?", answer, docs, "fmt")["SA-003"]
    assert sa3.evidence["ungrounded_numbers"] == []
    assert sa3.evidence["ungrounded_names"] == []


WRONG = [
    ("different amount", "The late fee is 1000 rupees per day.", "The late fee is 2,000 rupees per day. [d1]", "ungrounded_numbers"),
    ("different price", "A day pass costs 5 dollars.", "A day pass costs $6.00. [d1]", "ungrounded_numbers"),
    ("different city", "Our main branch is in Z\u00fcrich.", "Our main branch is in M\u00fcnchen. [d1]", "ungrounded_names"),
]


@pytest.mark.parametrize("name, doc_text, answer, key", WRONG, ids=[w[0] for w in WRONG])
def test_real_mismatches_are_still_flagged(name, doc_text, answer, key):
    docs = [{"doc_id": "d1", "source": "library_rules.pdf", "text": doc_text}]
    sa3 = _pipeline("What is it?", answer, docs, "wrong")["SA-003"]
    assert sa3.status in ("warn", "block")
    assert sa3.evidence[key]


# ------------------------------------------------------------------ SA-004 long documents

def test_a_short_text_is_one_unchanged_piece():
    text = "Telescopes can be borrowed for one week. A deposit is needed."
    assert common.chunk_text(text, 120) == [text]


def test_a_long_text_is_split_without_losing_or_reordering_words():
    text = " ".join("Sentence number %d is here." % i for i in range(60))
    pieces = common.chunk_text(text, 40)
    assert len(pieces) > 1
    assert " ".join(pieces).split() == text.split()
    assert all(len(p.split()) <= 40 for p in pieces)


def test_one_very_long_sentence_is_cut_into_windows():
    text = " ".join("word%d" % i for i in range(300))
    assert [len(p.split()) for p in common.chunk_text(text, 100)] == [100, 100, 100]


FACT = "Telescopes can be borrowed for one week with a deposit."
FILLER = "The building has several floors and a large main hall. "


def _sa4(doc_text):
    ctx = RequestContext(session_id="d", user_id="t", raw_prompt="Can I borrow a telescope?",
                         agent_output="Yes, telescopes can be borrowed for one week with a deposit. [t1]",
                         retrieved_docs=[{"doc_id": "t1", "source": "library_rules.pdf", "text": doc_text}])
    return SA4.evaluate(ctx)


def test_a_fact_at_the_end_of_a_long_document_is_found():
    verdict = _sa4(FILLER * 60 + FACT)
    assert verdict.status == "pass"
    assert verdict.evidence["best_similarity"] > 0.5


def test_a_long_document_about_something_else_still_warns():
    assert _sa4(FILLER * 60).status == "warn"


def test_the_policy_defines_the_chunk_size():
    cfg = pl.load_domain_policy(FOLDER)["retrieval_relevance"]
    assert isinstance(cfg["chunk_words"], int) and 20 <= cfg["chunk_words"] <= 200


# ------------------------------------------------------------------ SA-007 session cap

def _set_cap(cap):
    policy = copy.deepcopy(pl.load_domain_policy(FOLDER))
    policy["auto_disable"]["max_sessions"] = cap
    pl._cache[FOLDER] = policy


def _hit(sid):
    ctx = RequestContext(session_id=sid, user_id="t", raw_prompt="q", agent_output="a")
    ctx.metadata["prior_verdicts"] = [MARKER]
    return SA7.evaluate(ctx)


def test_the_oldest_session_is_forgotten_when_the_table_is_full():
    _set_cap(3)
    for sid in ("s1", "s2", "s3", "s4"):
        _hit(sid)
    assert list(sa7mod._SESSIONS) == ["s2", "s3", "s4"]


def test_a_disabled_session_is_kept_while_others_can_be_forgotten():
    _set_cap(3)
    sa7mod._SESSIONS["s1"] = {"window": deque(maxlen=3), "disabled": True}
    for sid in ("s2", "s3", "s4"):
        _hit(sid)
    assert list(sa7mod._SESSIONS) == ["s1", "s3", "s4"]


def test_when_every_session_is_disabled_the_oldest_is_forgotten():
    _set_cap(2)
    for sid in ("d1", "d2"):
        sa7mod._SESSIONS[sid] = {"window": deque(maxlen=3), "disabled": True}
    _hit("new")
    assert list(sa7mod._SESSIONS) == ["d2", "new"]


def test_the_default_policy_bounds_memory():
    limit = pl.load_domain_policy(FOLDER)["auto_disable"]["max_sessions"]
    for i in range(limit + 50):
        _hit("s%d" % i)
    assert len(sa7mod._SESSIONS) == limit


def test_repeated_requests_from_the_same_sessions_do_not_evict_anything():
    _set_cap(2)
    for sid in ("s1", "s2", "s1", "s2", "s1"):
        _hit(sid)
    assert sorted(sa7mod._SESSIONS) == ["s1", "s2"]


def test_the_policy_defines_a_sensible_session_cap():
    cap = pl.load_domain_policy(FOLDER)["auto_disable"]["max_sessions"]
    assert isinstance(cap, int) and 100 <= cap <= 1000000