"""Regression tests: Domain 7 controls must never raise on the shapes real RAG code sends.
Found by probing: a retrieved document that was a plain string or None, or an answer that was a list, raised
AttributeError in SA-001 to SA-006; a document whose text was None was treated as the text "None"; and a
document whose doc_id was None counted as traceable."""
import pytest

from core.models import RequestContext
from domains.domain7_source_attribution_rag import common
from domains.domain7_source_attribution_rag.controls import ALL_CONTROLS
from domains.domain7_source_attribution_rag.controls import sa_007_auto_disable as sa7mod

DOC = {"doc_id": "ev-001", "source": "library_rules.pdf",
       "text": "Members may borrow up to 8 books at a time for 21 days."}
Q = "How many books can I borrow?"
A = "Members may borrow up to 8 books at a time [ev-001]."
ANSWER_CHECKS = ("SA-002", "SA-003", "SA-004", "SA-005", "SA-006")


@pytest.fixture(autouse=True)
def _fresh_sessions():
    sa7mod.reset_all()
    yield
    sa7mod.reset_all()


def _run(question, answer, docs, session):
    ctx = RequestContext(session_id=session, user_id="t", raw_prompt=question,
                         agent_output=answer, retrieved_docs=docs)
    verdicts, out = [], {}
    for control in ALL_CONTROLS:
        ctx.metadata["prior_verdicts"] = list(verdicts)
        verdict = control.evaluate(ctx)  # direct call: a raised exception fails the test
        verdicts.append(verdict)
        out[control.control_id] = verdict
    return out


@pytest.mark.parametrize("bad", [None, "plain string document", 42, ["a", "list"], {"doc_id": "ev-001"}],
                         ids=["None", "string", "number", "list", "dict-without-text"])
def test_a_malformed_document_never_makes_a_control_raise(bad):
    out = _run(Q, A, [bad], "shape-doc")
    assert set(out) == {c.control_id for c in ALL_CONTROLS}


@pytest.mark.parametrize("bad", [None, "plain string document", 42], ids=["None", "string", "number"])
def test_sa001_flags_a_document_that_is_not_a_dict(bad):
    assert _run(Q, A, [bad], "shape-sa001")["SA-001"].status == "warn"


def test_sa001_does_not_count_a_none_field_as_present():
    doc = {"doc_id": None, "source": "library_rules.pdf", "text": "Members may borrow 8 books."}
    assert _run(Q, A, [doc], "shape-none-id")["SA-001"].status == "warn"


def test_a_document_whose_text_is_none_is_not_treated_as_the_text_none():
    doc = {"doc_id": "ev-001", "source": "library_rules.pdf", "text": None}
    out = _run(Q, A, [doc], "shape-none-text")
    assert out["SA-002"].status == "warn"
    assert "no documents were retrieved" in out["SA-002"].reason


@pytest.mark.parametrize("bad", [["a list"], {"answer": "a dict"}, 42], ids=["list", "dict", "number"])
def test_a_non_text_answer_gives_a_visible_warn_in_the_answer_checks(bad):
    out = _run(Q, bad, [DOC], "shape-answer")
    for cid in ANSWER_CHECKS:
        assert out[cid].status == "warn", cid
        assert "not text" in out[cid].reason, cid
        assert out[cid].evidence["agent_output_type"] == type(bad).__name__, cid


def test_no_answer_is_still_a_plain_pass():
    out = _run(Q, None, [DOC], "shape-no-answer")
    for cid in ANSWER_CHECKS:
        assert out[cid].status == "pass", cid


def test_a_missing_document_list_does_not_raise():
    out = _run(Q, A, None, "shape-no-docs")
    assert set(out) == {c.control_id for c in ALL_CONTROLS}


def test_a_normal_request_still_passes_every_control():
    out = _run(Q, A, [DOC], "shape-normal")
    assert {cid: v.status for cid, v in out.items()} == {c.control_id: "pass" for c in ALL_CONTROLS}


def test_helpers_read_every_shape():
    assert common.doc_text({"text": "abc"}) == "abc"
    assert common.doc_text({"text": None}) == ""
    assert common.doc_text("plain") == ""
    assert common.doc_field({"doc_id": 7}, "doc_id") == "7"
    assert common.doc_field({"doc_id": None}, "doc_id") == ""
    assert common.doc_field({"doc_id": True}, "doc_id") == ""
    assert common.doc_field(None, "doc_id") == ""
    none_docs = RequestContext(session_id="t", user_id="t", raw_prompt="q", retrieved_docs=None)
    assert common.retrieved_docs(none_docs) == []
    spaced = RequestContext(session_id="t", user_id="t", raw_prompt="q", agent_output="  hi ")
    assert common.answer_text(spaced) == ("hi", False)
    assert common.answer_text(RequestContext(session_id="t", user_id="t", raw_prompt="q")) == ("", False)
    listed = RequestContext(session_id="t", user_id="t", raw_prompt="q", agent_output=["x"])
    assert common.answer_text(listed) == ("", True)