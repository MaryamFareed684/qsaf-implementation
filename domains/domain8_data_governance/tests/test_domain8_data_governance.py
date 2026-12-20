"""
Tests for Domain 8: Data Governance & Retention (DG-001 to DG-007).

Run (PowerShell, repo root):
    python -m pytest domains/domain8_data_governance/tests/ -v

Everything is offline and uses fake data, in-memory stores and temporary folders. Each test builds its own
state, so nothing leaks between tests, and no test ever touches your real audit log.
"""

import copy
import csv
import json
import os
import tempfile
from contextlib import contextmanager
from unittest.mock import patch

import pytest

from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain8_data_governance import common
from domains.domain8_data_governance.common import (
    DAY, InMemoryStore, Record, RetentionLedger, RetentionState, classify_context, classify_text, default_state,
    label_for_kind, make_record_id, max_label, parse_any_timestamp, parse_refs, pseudonymise, purge_records,
    read_jsonl, reset_default_state, resolve_log_path, rewrite_jsonl,
)
from domains.domain8_data_governance.controls import ALL_CONTROLS
from domains.domain8_data_governance.controls.dg_001_prompt_response_ttl import PromptResponseTTLDG001
from domains.domain8_data_governance.controls.dg_002_embedding_store_expiry import EmbeddingStoreExpiryDG002
from domains.domain8_data_governance.controls.dg_003_data_classification_tagging import DataClassificationTaggingDG003
from domains.domain8_data_governance.controls.dg_004_log_retention_governance import LogRetentionGovernanceDG004
from domains.domain8_data_governance.controls.dg_005_right_to_erase import RightToEraseDG005
from domains.domain8_data_governance.controls.dg_006_retention_aware_monitoring import RetentionAwareMonitoringDG006
from domains.domain8_data_governance.controls.dg_007_sensitive_data_auto_deletion import SensitiveDataAutoDeletionDG007
from domains.domain8_data_governance.demo_domain8 import SCENARIOS, UnreachableStore, outcome, run_scenario

NOW = 1_800_000_000.0
CSV_PATH = os.path.join(os.path.dirname(__file__), "payloads.csv")
PROMPT = "What is the weather like in Lahore today?"
REPLY = "It is sunny in Lahore today, with a high of 28 degrees."
CARD = "4111 1111 1111 1111"                    # fake test card number (passes the Luhn check)


# ----------------------------------------------------------------------------- helpers
class Clock:
    def __init__(self, t=NOW):
        self.t = t

    def __call__(self):
        return self.t


class StuckStore(InMemoryStore):
    """delete() silently does nothing, so the data is still there afterwards."""

    def delete(self, key):
        return None


def policy_copy():
    return copy.deepcopy(load_domain_policy("domain8_data_governance"))


def gov_cfg():
    return policy_copy()["governance"]


@contextmanager
def patched_policy(section=None, governance=None, **changes):
    cfg = policy_copy()
    if section:
        cfg[section].update(changes)
    if governance:
        cfg["governance"].update(governance)
    with patch.object(common, "load_domain_policy", return_value=cfg):
        yield


def fresh_state():
    state = RetentionState()
    state.register_store("conversation", InMemoryStore())
    state.register_store("embeddings", InMemoryStore())
    return state


def refs(pkey="p1", rkey="r1", ekey=None, source=True):
    out = [{"kind": "prompt", "store": "conversation", "key": pkey}, {"kind": "response", "store": "conversation", "key": rkey}]
    if ekey:
        ref = {"kind": "embedding", "store": "embeddings", "key": ekey}
        if source:
            ref.update(source_store="conversation", source_key=pkey)
        out.append(ref)
    return out


def make_ctx(prompt=PROMPT, reply=REPLY, ref_list=None, user="u-1", session="s-1", **metadata):
    meta = dict(metadata)
    if ref_list is not None:
        meta[gov_cfg()["metadata_keys"]["stored_refs"]] = ref_list
    return RequestContext(session, user, prompt, agent_output=reply, metadata=meta)


def store_data(state, ref_list):
    for ref in ref_list:
        state.stores[ref["store"]].put(ref["key"], "data")


def seed(state, kind="prompt", store="conversation", key="old-1", label="internal", user="u-1", expires_at=NOW + 90 * DAY,
         created_at=NOW, session="s-old", put=True):
    if put and isinstance(state.stores.get(store), InMemoryStore):
        state.stores[store].put(key, "old")
    record = Record(make_record_id(store, key, kind), kind, label, store, key, created_at, expires_at,
                    pseudonymise(user, gov_cfg())[0], session)
    return state.ledger.upsert(record, gov_cfg()["classification"]["labels"])


def blob(verdict):
    return verdict.reason + json.dumps(verdict.evidence, default=str)


# ============================================================================ classification
@pytest.mark.parametrize("text,label", [
    ("It is sunny in Lahore today.", "internal"),
    ("Write to help.desk@example.com please.", "confidential"),
    ("Call 0300-1234567 tomorrow.", "confidential"),
    (f"My card is {CARD}.", "restricted"),
    ("Order 4111 1111 1111 1112 shipped.", "internal"),                 # fails the Luhn check: not a card
    ("The CNIC is 12345-1234567-1.", "restricted"),
    ("Use key sk_test_FAKE1234567890 to log in.", "restricted"),
    ("password: Hunter2Hunter2", "restricted"),
    ("-----BEGIN RSA PRIVATE KEY----- MIIB", "restricted"),
    ("Pay to PK36SCBL0000001123456702 today.", "restricted"),
    ("To reset your password, open Settings.", "internal"),              # the word alone is not a secret
])
def test_classification_by_content(text, label):
    assert classify_text(text, gov_cfg()).label == label


def test_the_most_sensitive_match_decides_and_matches_are_counted():
    result = classify_text(f"Email a@example.com or b@example.com, card {CARD}.", gov_cfg())
    assert result.label == "restricted" and result.categories == {"card_number": 1, "email_address": 2}


def test_text_matched_by_one_rule_is_not_matched_again():
    result = classify_text("The CNIC is 12345-1234567-1.", gov_cfg())
    assert result.categories == {"national_id": 1}


@pytest.mark.parametrize("value", [None, "", 12345, b"bytes"])
def test_classification_never_crashes_on_odd_input(value):
    assert classify_text(value, gov_cfg()).label in gov_cfg()["classification"]["labels"]


def test_a_broken_rule_is_skipped_and_reported():
    cfg = gov_cfg()
    cfg["classification"]["rules"].append({"id": "BAD-1", "category": "x", "label": "restricted", "pattern": "([unclosed"})
    result = classify_text("It is sunny.", cfg)
    assert result.label == "internal" and result.invalid_rules == ["BAD-1"]


def test_a_reply_inherits_the_label_of_its_source_documents():
    ctx = make_ctx(reply="The policy allows refunds.")
    ctx.retrieved_docs = [{"text": "refund policy", "classification": "confidential"}, {"text": "faq", "label": "public"}]
    info = classify_context(ctx, gov_cfg())
    assert info.prompt_label == "internal" and info.response_label == "confidential" and info.docs_label == "confidential"


def test_a_manual_label_can_raise_but_never_lower():
    key = gov_cfg()["metadata_keys"]["classification"]
    raised = classify_context(make_ctx(**{key: "restricted"}), gov_cfg())
    assert raised.prompt_label == raised.response_label == "restricted" and raised.downgrade_refused is False
    lowered = classify_context(make_ctx(reply="Write to help.desk@example.com", **{key: "public"}), gov_cfg())
    assert lowered.response_label == "confidential" and lowered.downgrade_refused is True


def test_a_manual_label_never_lowers_the_prompt_label_either():
    key = gov_cfg()["metadata_keys"]["classification"]
    for manual in ("public", "internal"):
        info = classify_context(make_ctx(prompt="Please email me at a@example.com", reply="Sure, noted.", **{key: manual}), gov_cfg())
        assert info.prompt_label == "confidential" and info.overall == "confidential"
    info = classify_context(make_ctx(**{key: "public"}), gov_cfg())
    assert info.prompt_label == "internal" and info.response_label == "internal" and info.downgrade_refused is True


def test_an_unknown_manual_label_is_ignored():
    info = classify_context(make_ctx(**{gov_cfg()["metadata_keys"]["classification"]: "top-secret"}), gov_cfg())
    assert info.manual_label is None and info.overall == "internal"


def test_label_for_kind_uses_the_matching_label():
    info = classify_context(make_ctx(reply="Write to help.desk@example.com"), gov_cfg())
    assert (label_for_kind(info, "prompt"), label_for_kind(info, "response"), label_for_kind(info, "embedding")) == ("internal", "confidential", "confidential")


def test_max_label_order():
    order = gov_cfg()["classification"]["labels"]
    assert max_label(order, "internal", "restricted", "public") == "restricted" and max_label(order, None, None) is None


# ============================================================================ pseudonyms
def test_pseudonym_is_stable_hides_the_id_and_depends_on_the_key():
    gov = gov_cfg()
    unkeyed, keyed_flag = pseudonymise("alice@example.com", gov, environ={})
    assert unkeyed == pseudonymise("alice@example.com", gov, environ={})[0] and keyed_flag is False
    assert "alice" not in unkeyed and len(unkeyed) == gov["pseudonym"]["hash_chars"]
    keyed, flag = pseudonymise("alice@example.com", gov, environ={gov["pseudonym"]["key_env_var"]: "k" * 32})
    assert keyed != unkeyed and flag is True
    assert pseudonymise("bob@example.com", gov, environ={})[0] != unkeyed


# ============================================================================ ledger
def test_registering_again_can_shorten_a_life_but_never_extend_it():
    state, order = RetentionState(), gov_cfg()["classification"]["labels"]
    rec = lambda exp, label="internal": Record("r1", "prompt", label, "s", "k", NOW, exp)
    state.ledger.upsert(rec(NOW + 10 * DAY), order)
    state.ledger.upsert(rec(NOW + 99 * DAY), order)
    assert state.ledger.get("r1").expires_at == NOW + 10 * DAY
    state.ledger.upsert(rec(NOW + 1 * DAY), order)
    assert state.ledger.get("r1").expires_at == NOW + 1 * DAY


def test_registering_again_can_raise_the_label_but_never_lower_it():
    state, order = RetentionState(), gov_cfg()["classification"]["labels"]
    state.ledger.upsert(Record("r1", "prompt", "confidential", "s", "k", NOW, None), order)
    state.ledger.upsert(Record("r1", "prompt", "public", "s", "k", NOW, None), order)
    assert state.ledger.get("r1").label == "confidential"
    state.ledger.upsert(Record("r1", "prompt", "restricted", "s", "k", NOW, None), order)
    assert state.ledger.get("r1").label == "restricted"


def test_a_deleted_record_can_be_registered_again_as_new_data():
    state, order = RetentionState(), gov_cfg()["classification"]["labels"]
    state.ledger.upsert(Record("r1", "prompt", "internal", "s", "k", NOW, NOW + DAY), order)
    state.ledger.mark_deleted("r1", NOW, "test")
    new = state.ledger.upsert(Record("r1", "prompt", "internal", "s", "k", NOW + 5, NOW + 9 * DAY), order)
    assert new.active and new.expires_at == NOW + 9 * DAY


def test_expired_and_overdue_use_the_grace_period():
    state = RetentionState()
    seed(state, key="a", expires_at=NOW - 100)
    assert len(state.ledger.expired(NOW)) == 1
    assert state.ledger.expired(NOW, grace=3600) == []
    assert len(state.ledger.expired(NOW + 3600, grace=3600)) == 1


def test_records_without_expiry_are_never_expired_and_kinds_can_be_filtered():
    state = RetentionState()
    seed(state, key="a", expires_at=None)
    seed(state, kind="embedding", key="b", expires_at=NOW - 1)
    assert state.ledger.expired(NOW + 10 * DAY, kinds=["prompt"]) == []
    assert [r.kind for r in state.ledger.expired(NOW, kinds=["embedding"])] == ["embedding"]


def test_ledger_finds_by_subject_and_by_location():
    state = RetentionState()
    seed(state, key="a", user="u-alice")
    seed(state, key="b", user="u-bob")
    ref = pseudonymise("u-alice", gov_cfg())[0]
    assert [r.key for r in state.ledger.by_subject(ref)] == ["a"]
    assert state.ledger.find("conversation", "b").key == "b" and state.ledger.find("conversation", "zzz") is None


def test_scrub_removes_what_identifies_the_person():
    state = RetentionState()
    record = seed(state, key="secret-key-123", user="u-alice", session="s-alice")
    state.ledger.mark_deleted(record.record_id, NOW, "erasure")
    state.ledger.scrub([record.record_id])
    kept = state.ledger.get(record.record_id)
    assert (kept.subject_ref, kept.session_id, kept.key) == (None, None, "[erased]") and kept.kind == "prompt"


def test_scrub_never_touches_active_records():
    state = RetentionState()
    record = seed(state, key="live", user="u-alice")
    state.ledger.scrub([record.record_id])
    assert state.ledger.get(record.record_id).key == "live"


def test_erasure_requests_keep_their_first_received_time():
    ledger = RetentionLedger()
    ledger.open_request("ER-1", "ref", NOW)
    again = ledger.open_request("ER-1", "ref", NOW + 999)
    assert again["received_at"] == NOW
    ledger.complete_request("ER-1", NOW + 5, "receipt")
    assert ledger.requests()[0]["completed_at"] == NOW + 5


# ============================================================================ purge
def test_purge_deletes_and_verifies_before_marking_deleted():
    state = fresh_state()
    record = seed(state, key="k1")
    result = purge_records(state, [record], NOW, "test")
    assert result.deleted == [record.record_id] and not state.stores["conversation"].exists("k1")
    assert state.ledger.get(record.record_id).deleted_at == NOW


def test_purge_reports_a_store_nobody_registered():
    state = fresh_state()
    record = seed(state, store="legacy", key="k1", put=False)
    result = purge_records(state, [record], NOW, "test")
    assert result.unmanaged == [record.record_id] and state.ledger.get(record.record_id).active


def test_purge_reports_a_failing_store_and_keeps_the_record_active():
    state = fresh_state()
    state.register_store("offline", UnreachableStore())
    record = seed(state, store="offline", key="k1", put=False)
    result = purge_records(state, [record], NOW, "test")
    assert result.failed == [(record.record_id, "ConnectionError")] and state.ledger.get(record.record_id).active


def test_purge_does_not_trust_a_delete_that_did_nothing():
    state = fresh_state()
    state.register_store("stuck", StuckStore({"k1": "data"}))
    record = seed(state, store="stuck", key="k1", put=False)
    result = purge_records(state, [record], NOW, "test")
    assert result.failed and state.ledger.get(record.record_id).active


def test_deleting_something_already_gone_is_not_an_error():
    store = InMemoryStore()
    store.delete("never-existed")
    assert not store.exists("never-existed")


# ============================================================================ stored references
def test_valid_references_are_read():
    ctx = make_ctx(ref_list=refs(ekey="v1"))
    valid, problems = parse_refs(ctx, gov_cfg())
    assert [r["kind"] for r in valid] == ["prompt", "response", "embedding"] and problems == []


@pytest.mark.parametrize("bad", [
    {"kind": "diary", "store": "s", "key": "k"}, {"kind": "prompt", "store": "", "key": "k"}, {"kind": "prompt", "store": "s", "key": ""},
    {"kind": "prompt", "store": "s", "key": "k" * 300}, {"kind": "prompt", "store": "s" * 70, "key": "k"}, {"kind": "prompt", "store": 5, "key": "k"},
    "not a dict", None,
], ids=["kind", "empty_store", "empty_key", "long_key", "long_store", "int_store", "string", "none"])
def test_malformed_references_are_reported_not_crashed(bad):
    valid, problems = parse_refs(make_ctx(ref_list=[bad]), gov_cfg())
    assert valid == [] and problems == ["ref_0_invalid"]


def test_references_that_are_not_a_list():
    assert parse_refs(make_ctx(ref_list="oops"), gov_cfg()) == ([], ["stored_refs_not_a_list"])
    assert parse_refs(make_ctx(), gov_cfg()) == ([], [])


# ============================================================================ log file helpers
def test_log_paths_must_stay_inside_the_allowed_folders():
    with tempfile.TemporaryDirectory() as root:
        os.makedirs(os.path.join(root, "logs"))
        assert resolve_log_path("logs/a.jsonl", ["logs"], root).name == "a.jsonl"
        for bad in ("../outside.jsonl", "logs/../../outside.jsonl", "/etc/passwd", "other/a.jsonl"):
            with pytest.raises(ValueError):
                resolve_log_path(bad, ["logs"], root)


def test_a_symlink_cannot_lead_outside_the_allowed_folder():
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
        os.makedirs(os.path.join(root, "logs"))
        try:
            os.symlink(outside, os.path.join(root, "logs", "escape"))
        except (OSError, NotImplementedError):
            return                                                    # this machine cannot create symlinks: nothing to test
        with pytest.raises(ValueError):
            resolve_log_path("logs/escape/a.jsonl", ["logs"], root)


@pytest.mark.parametrize("value,expected", [
    (1_700_000_000, 1_700_000_000.0), ("2026-01-01T00:00:00+00:00", 1767225600.0), ("2026-01-01T00:00:00Z", 1767225600.0),
    ("2026-01-01T00:00:00", 1767225600.0), (True, None), ("yesterday", None), (None, None), ([1], None), (float("nan"), None),
])
def test_timestamps_are_understood_or_rejected(value, expected):
    assert parse_any_timestamp(value) == expected


def test_rewrite_jsonl_removes_only_what_is_asked_and_keeps_non_json_lines():
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "log.jsonl")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('{"n": 1, "drop": true}\nnot json at all\n{"n": 2}\n{"n": 3, "drop": true}\n')
        kept, removed = rewrite_jsonl(__import__("pathlib").Path(path), lambda obj: obj.get("drop") is True)
        assert (kept, removed) == (2, 2)
        assert [text for text, _ in read_jsonl(__import__("pathlib").Path(path))] == ["not json at all", '{"n": 2}']
        assert [f for f in os.listdir(folder) if f.endswith(".tmp")] == []


def test_rewrite_jsonl_leaves_the_file_alone_when_nothing_is_removed():
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "log.jsonl")
        content = '{"n": 1}\n{"n": 2}\n'
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        assert rewrite_jsonl(__import__("pathlib").Path(path), lambda obj: False) == (2, 0)
        assert open(path, encoding="utf-8").read() == content


# ============================================================================ DG-001
def dg1(state, clock=None):
    return PromptResponseTTLDG001(state, clock or Clock())


def test_dg001_sets_expiry_from_the_label():
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    ctx = make_ctx(reply="Write to help.desk@example.com for refunds.", ref_list=ref_list)
    v = dg1(state).safe_evaluate(ctx)
    prompt, reply = state.ledger.find("conversation", "p1"), state.ledger.find("conversation", "r1")
    assert v.status == "pass" and v.evidence["registered"] == 2
    assert prompt.expires_at == NOW + 90 * DAY and reply.expires_at == NOW + 30 * DAY and reply.label == "confidential"


@pytest.mark.parametrize("label_text,days", [("It is sunny today.", 90), ("Write to a@example.com", 30), (f"Card {CARD}", 7)])
def test_dg001_more_sensitive_data_is_kept_for_less_time(label_text, days):
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    dg1(state).safe_evaluate(make_ctx(reply=label_text, ref_list=ref_list))
    assert state.ledger.find("conversation", "r1").expires_at == NOW + days * DAY


def test_dg001_without_declared_records_it_reports_the_policy_that_would_apply():
    v = dg1(fresh_state()).safe_evaluate(make_ctx())
    assert v.status == "pass" and v.evidence["registered"] == 0 and v.evidence["prompt_ttl_days"] == 90


def test_dg001_deletes_expired_records_and_verifies():
    state = fresh_state()
    for i in range(3):
        seed(state, key=f"old-{i}", expires_at=NOW - 10)
    v = dg1(state).safe_evaluate(make_ctx())
    assert v.status == "pass" and v.evidence["purged"] == 3 and len(state.stores["conversation"]) == 0


def test_dg001_the_per_request_purge_limit_is_respected():
    state = fresh_state()
    for i in range(5):
        seed(state, key=f"old-{i}", expires_at=NOW - 10)
    with patched_policy("dg_001_prompt_response_ttl", max_purge_per_request=2):
        v = dg1(state).safe_evaluate(make_ctx())
    assert v.evidence["purged"] == 2 and v.evidence["overdue_remaining"] == 3


def test_dg001_warns_about_expired_data_in_a_store_it_cannot_reach():
    state = fresh_state()
    seed(state, store="legacy", key="x", expires_at=NOW - 10, put=False)
    v = dg1(state).safe_evaluate(make_ctx())
    assert v.status == "warn" and v.evidence["unmanaged"] == 1 and "cannot reach" in v.reason


def test_dg001_warns_when_a_store_fails():
    state = fresh_state()
    state.register_store("offline", UnreachableStore())
    seed(state, store="offline", key="x", expires_at=NOW - 10, put=False)
    v = dg1(state).safe_evaluate(make_ctx())
    assert v.status == "warn" and v.evidence["failed"] == 1


def test_dg001_malformed_references_are_reported():
    v = dg1(fresh_state()).safe_evaluate(make_ctx(ref_list=[{"kind": "bogus"}]))
    assert v.status == "warn" and v.evidence["reference_problems"] == ["ref_0_invalid"]


def test_dg001_ignores_embeddings_and_other_kinds():
    state = fresh_state()
    ref_list = refs(ekey="v1")
    store_data(state, ref_list)
    dg1(state).safe_evaluate(make_ctx(ref_list=ref_list))
    assert state.ledger.find("embeddings", "v1") is None


def test_dg001_cannot_extend_the_life_of_data_that_is_already_registered():
    state = fresh_state()
    seed(state, key="p1", expires_at=NOW + 1 * DAY)
    ref_list = refs()
    store_data(state, ref_list)
    dg1(state).safe_evaluate(make_ctx(ref_list=ref_list))
    assert state.ledger.find("conversation", "p1").expires_at == NOW + 1 * DAY


def test_dg001_evidence_has_no_prompt_or_reply_text():
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    v = dg1(state).safe_evaluate(make_ctx(reply=f"Card {CARD}", ref_list=ref_list))
    assert "Lahore" not in blob(v) and CARD not in blob(v)


def test_dg001_expiry_follows_the_policy_table():
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    table = {"prompt": {l: 1 for l in gov_cfg()["classification"]["labels"]}, "response": {l: 2 for l in gov_cfg()["classification"]["labels"]}}
    with patched_policy("dg_001_prompt_response_ttl", ttl_days=table):
        dg1(state).safe_evaluate(make_ctx(ref_list=ref_list))
    assert state.ledger.find("conversation", "p1").expires_at == NOW + 1 * DAY and state.ledger.find("conversation", "r1").expires_at == NOW + 2 * DAY


# ============================================================================ DG-002
def dg2(state, clock=None):
    return EmbeddingStoreExpiryDG002(state, clock or Clock())


def test_dg002_embeddings_expire_by_label_with_a_ceiling():
    state = fresh_state()
    ref_list = refs(ekey="v1", source=False)
    store_data(state, ref_list)
    v = dg2(state).safe_evaluate(make_ctx(ref_list=ref_list))
    assert v.status == "pass" and state.ledger.find("embeddings", "v1").expires_at == NOW + 90 * DAY
    state2 = fresh_state()
    store_data(state2, ref_list)
    with patched_policy("dg_002_embedding_expiry", max_ttl_days=10):
        dg2(state2).safe_evaluate(make_ctx(ref_list=ref_list))
    assert state2.ledger.find("embeddings", "v1").expires_at == NOW + 10 * DAY


def test_dg002_an_embedding_never_outlives_its_source():
    state = fresh_state()
    seed(state, key="p1", expires_at=NOW + 1 * DAY)
    ref_list = refs(ekey="v1")
    store_data(state, ref_list)
    v = dg2(state).safe_evaluate(make_ctx(ref_list=ref_list))
    assert state.ledger.find("embeddings", "v1").expires_at == NOW + 1 * DAY and v.evidence["capped_to_source"] == 1


def test_dg002_source_capping_can_be_switched_off():
    state = fresh_state()
    seed(state, key="p1", expires_at=NOW + 1 * DAY)
    ref_list = refs(ekey="v1")
    store_data(state, ref_list)
    with patched_policy("dg_002_embedding_expiry", cap_to_source=False):
        dg2(state).safe_evaluate(make_ctx(ref_list=ref_list))
    assert state.ledger.find("embeddings", "v1").expires_at == NOW + 90 * DAY


def test_dg002_an_embedding_is_at_least_as_sensitive_as_its_source():
    state = fresh_state()
    seed(state, key="p1", label="restricted", expires_at=NOW + 90 * DAY)
    ref_list = refs(ekey="v1")
    store_data(state, ref_list)
    dg2(state).safe_evaluate(make_ctx(ref_list=ref_list))
    record = state.ledger.find("embeddings", "v1")
    assert record.label == "restricted" and record.expires_at == NOW + 7 * DAY


def test_dg002_expired_embeddings_are_deleted_and_verified():
    state = fresh_state()
    seed(state, kind="embedding", store="embeddings", key="old-v", expires_at=NOW - 5)
    v = dg2(state).safe_evaluate(make_ctx())
    assert v.status == "pass" and v.evidence["purged"] == 1 and not state.stores["embeddings"].exists("old-v")


def test_dg002_leaves_prompts_and_replies_to_dg001():
    state = fresh_state()
    seed(state, key="old-p", expires_at=NOW - 5)
    dg2(state).safe_evaluate(make_ctx())
    assert state.stores["conversation"].exists("old-p")


def test_dg002_warns_when_an_expired_embedding_cannot_be_deleted():
    state = fresh_state()
    state.register_store("vectors", UnreachableStore())
    seed(state, kind="embedding", store="vectors", key="v", expires_at=NOW - 5, put=False)
    assert dg2(state).safe_evaluate(make_ctx()).status == "warn"
    seed(state, kind="embedding", store="nowhere", key="w", expires_at=NOW - 5, put=False)
    assert dg2(state).safe_evaluate(make_ctx()).evidence["unmanaged"] == 1


# ============================================================================ DG-003
def test_dg003_tags_and_passes_ordinary_and_confidential_data():
    c = DataClassificationTaggingDG003()
    assert c.safe_evaluate(make_ctx()).status == "pass"
    v = c.safe_evaluate(make_ctx(reply="Write to help.desk@example.com"))
    assert v.status == "pass" and v.evidence["response_label"] == "confidential" and v.evidence["response_categories"] == {"email_address": 1}


def test_dg003_warns_when_restricted_data_is_present():
    v = DataClassificationTaggingDG003().safe_evaluate(make_ctx(reply=f"Card {CARD}"))
    assert v.status == "warn" and v.evidence["overall_label"] == "restricted" and "special handling" in v.reason


def test_dg003_refuses_a_downgrade_and_says_so():
    key = gov_cfg()["metadata_keys"]["classification"]
    v = DataClassificationTaggingDG003().safe_evaluate(make_ctx(reply="Write to help.desk@example.com", **{key: "public"}))
    assert v.status == "warn" and v.evidence["downgrade_refused"] is True and v.evidence["response_label"] == "confidential"


def test_dg003_downgrade_warning_can_be_switched_off():
    key = gov_cfg()["metadata_keys"]["classification"]
    with patched_policy("dg_003_classification_tagging", warn_on_downgrade_attempt=False):
        v = DataClassificationTaggingDG003().safe_evaluate(make_ctx(reply="Write to help.desk@example.com", **{key: "public"}))
    assert v.status == "pass" and v.evidence["downgrade_refused"] is True


def test_dg003_the_warning_level_comes_from_the_policy():
    with patched_policy("dg_003_classification_tagging", warn_at_label="confidential"):
        assert DataClassificationTaggingDG003().safe_evaluate(make_ctx(reply="Write to help.desk@example.com")).status == "warn"


def test_dg003_reports_inheritance_from_documents():
    ctx = make_ctx(reply="Refunds are allowed.")
    ctx.retrieved_docs = [{"classification": "restricted"}]
    v = DataClassificationTaggingDG003().safe_evaluate(ctx)
    assert v.evidence["inherited_from_documents"] == "restricted" and v.status == "warn"


def test_dg003_evidence_has_counts_but_never_the_matched_text():
    v = DataClassificationTaggingDG003().safe_evaluate(make_ctx(reply=f"Mail a@example.com, card {CARD}"))
    assert "a@example.com" not in blob(v) and CARD not in blob(v) and "Lahore" not in blob(v)


def test_dg003_a_bad_warning_label_is_a_policy_error():
    with patched_policy("dg_003_classification_tagging", warn_at_label="nonsense"):
        assert DataClassificationTaggingDG003().safe_evaluate(make_ctx()).status == "warn"


# ============================================================================ DG-004
def make_log(folder, old=2, recent=1, extra=(), old_days=400.0, now=NOW):
    path = os.path.join(folder, "audit.jsonl")
    iso = lambda t: __import__("datetime").datetime.fromtimestamp(t, tz=__import__("datetime").timezone.utc).isoformat()
    with open(path, "w", encoding="utf-8") as handle:
        for i in range(old):
            handle.write(json.dumps({"logged_at": iso(now - old_days * DAY), "n": f"old{i}"}) + "\n")
        for i in range(recent):
            handle.write(json.dumps({"logged_at": iso(now - 1 * DAY), "n": f"new{i}"}) + "\n")
        for line in extra:
            handle.write(line + "\n")
    return path


def log_policy(folder, path, mode="report", retention_days=365):
    return {"mode": mode, "allowed_roots": [folder], "logs": [{"name": "audit", "path": path, "timestamp_field": "logged_at", "retention_days": retention_days}]}


def dg4(folder):
    return LogRetentionGovernanceDG004(Clock(), repo_root=folder)


def test_dg004_report_mode_counts_expired_entries_and_changes_nothing():
    with tempfile.TemporaryDirectory() as folder:
        path = make_log(folder)
        before = open(path, encoding="utf-8").read()
        with patched_policy("dg_004_log_retention", **log_policy(folder, path)):
            v = dg4(folder).safe_evaluate(make_ctx())
        assert v.status == "warn" and v.evidence["expired_total"] == 2 and v.evidence["removed_total"] == 0
        assert open(path, encoding="utf-8").read() == before


def test_dg004_enforce_mode_removes_only_expired_entries():
    with tempfile.TemporaryDirectory() as folder:
        path = make_log(folder, old=2, recent=3)
        with patched_policy("dg_004_log_retention", **log_policy(folder, path, mode="enforce")):
            v = dg4(folder).safe_evaluate(make_ctx())
        remaining = [obj["n"] for _, obj in read_jsonl(__import__("pathlib").Path(path))]
        assert v.status == "pass" and v.evidence["removed_total"] == 2 and remaining == ["new0", "new1", "new2"]
        assert [f for f in os.listdir(folder) if f.endswith(".tmp")] == []


def test_dg004_a_clean_log_passes_and_enforce_twice_is_harmless():
    with tempfile.TemporaryDirectory() as folder:
        path = make_log(folder, old=0, recent=2)
        with patched_policy("dg_004_log_retention", **log_policy(folder, path, mode="enforce")):
            assert dg4(folder).safe_evaluate(make_ctx()).status == "pass"
            assert dg4(folder).safe_evaluate(make_ctx()).evidence["removed_total"] == 0


def test_dg004_never_deletes_lines_it_cannot_understand():
    with tempfile.TemporaryDirectory() as folder:
        path = make_log(folder, old=1, recent=0, extra=["not json", json.dumps({"no_timestamp": True}), json.dumps({"logged_at": "garbage"})])
        with patched_policy("dg_004_log_retention", **log_policy(folder, path, mode="enforce")):
            v = dg4(folder).safe_evaluate(make_ctx())
        texts = [t for t, _ in read_jsonl(__import__("pathlib").Path(path))]
        assert len(texts) == 3 and "not json" in texts and v.evidence["logs"][0]["unreadable_timestamps"] == 2


def test_dg004_the_retention_limit_is_exact():
    with tempfile.TemporaryDirectory() as folder:
        path = make_log(folder, old=1, recent=0, old_days=365.0)             # exactly at the limit
        with patched_policy("dg_004_log_retention", **log_policy(folder, path)):
            assert dg4(folder).safe_evaluate(make_ctx()).evidence["expired_total"] == 1
        path2 = make_log(folder, old=1, recent=0, old_days=364.9)
        with patched_policy("dg_004_log_retention", **log_policy(folder, path2)):
            assert dg4(folder).safe_evaluate(make_ctx()).evidence["expired_total"] == 0


def test_dg004_a_missing_log_file_is_fine():
    with tempfile.TemporaryDirectory() as folder:
        with patched_policy("dg_004_log_retention", **log_policy(folder, os.path.join(folder, "nope.jsonl"))):
            assert dg4(folder).safe_evaluate(make_ctx()).status == "pass"


def test_dg004_refuses_files_outside_the_allowed_folders():
    with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryDirectory() as elsewhere:
        path = make_log(elsewhere)
        with patched_policy("dg_004_log_retention", **log_policy(folder, path, mode="enforce")):
            v = dg4(folder).safe_evaluate(make_ctx())
        assert v.status == "warn" and v.evidence["problems"][0]["problem"] == "path_outside_allowed_roots"
        assert len(read_jsonl(__import__("pathlib").Path(path))) == 3            # untouched


def test_dg004_bad_mode_is_a_policy_error_and_the_default_is_report():
    with patched_policy("dg_004_log_retention", mode="delete-everything"):
        assert dg4(tempfile.gettempdir()).safe_evaluate(make_ctx()).status == "warn"
    assert load_domain_policy("domain8_data_governance")["dg_004_log_retention"]["mode"] == "report"


def test_dg004_governs_several_logs_and_reports_each():
    with tempfile.TemporaryDirectory() as folder:
        a, b = make_log(folder, old=1, recent=0), os.path.join(folder, "second.jsonl")
        with open(b, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"logged_at": "2020-01-01T00:00:00+00:00"}) + "\n")
        cfg = log_policy(folder, a)
        cfg["logs"].append({"name": "second", "path": b, "timestamp_field": "logged_at", "retention_days": 30})
        with patched_policy("dg_004_log_retention", **cfg):
            v = dg4(folder).safe_evaluate(make_ctx())
        assert [(r["log"], r["expired"]) for r in v.evidence["logs"]] == [("audit", 1), ("second", 1)]


def test_dg004_evidence_has_no_log_content():
    with tempfile.TemporaryDirectory() as folder:
        path = make_log(folder, extra=[json.dumps({"logged_at": "2020-01-01T00:00:00+00:00", "reason": "secret-sentence-xyz"})])
        with patched_policy("dg_004_log_retention", **log_policy(folder, path)):
            v = dg4(folder).safe_evaluate(make_ctx())
        assert "secret-sentence-xyz" not in blob(v)


# ============================================================================ DG-005
def dg5(state, folder=None, clock=None):
    return RightToEraseDG005(state, clock or Clock(), repo_root=folder)


def erase_ctx(subject="u-alice", request_id="ER-1"):
    ctx = make_ctx(user="u-admin", session="s-admin")
    ctx.metadata[gov_cfg()["metadata_keys"]["erasure_request"]] = {"subject_id": subject, "request_id": request_id}
    return ctx


def seed_person(state, user="u-alice", n=2):
    for i in range(n):
        seed(state, kind="prompt", key=f"{user}-p{i}", user=user, session=f"s-{user}")
    seed(state, kind="embedding", store="embeddings", key=f"{user}-v", user=user, session=f"s-{user}")


def test_dg005_without_a_request_there_is_nothing_to_do():
    assert dg5(fresh_state()).safe_evaluate(make_ctx()).status == "pass"


def test_dg005_erases_everything_about_one_person_and_nothing_else():
    state = fresh_state()
    seed_person(state, "u-alice")
    seed_person(state, "u-bob")
    v = dg5(state).safe_evaluate(erase_ctx("u-alice"))
    assert v.status == "pass" and v.evidence["records_deleted"] == 3 and v.evidence["deleted_by_store"] == {"conversation": 2, "embeddings": 1}
    assert not state.stores["conversation"].exists("u-alice-p0") and not state.stores["embeddings"].exists("u-alice-v")
    assert state.stores["conversation"].exists("u-bob-p0") and state.stores["embeddings"].exists("u-bob-v")


def test_dg005_issues_a_receipt_and_closes_the_request():
    state = fresh_state()
    seed_person(state)
    v = dg5(state).safe_evaluate(erase_ctx())
    assert len(v.evidence["receipt_id"]) == 16 and "Receipt" in v.reason
    request = state.ledger.requests()[0]
    assert request["completed_at"] == NOW and request["receipt_id"] == v.evidence["receipt_id"]


def test_dg005_scrubs_the_ledger_so_nothing_identifies_the_person_afterwards():
    state = fresh_state()
    seed_person(state)
    dg5(state).safe_evaluate(erase_ctx())
    for record in state.ledger._records.values():
        assert record.deleted_at == NOW and record.subject_ref is None and record.session_id is None and record.key == "[erased]"
    assert state.ledger.by_subject(pseudonymise("u-alice", gov_cfg())[0]) == []


def test_dg005_a_person_with_no_data_still_gets_a_receipt():
    v = dg5(fresh_state()).safe_evaluate(erase_ctx("u-nobody"))
    assert v.status == "pass" and v.evidence["records_found"] == 0 and "no records were held" in v.reason and v.evidence["receipt_id"]


def test_dg005_an_offline_store_makes_it_escalate_and_keeps_the_request_open():
    state = fresh_state()
    state.register_store("archive", UnreachableStore())
    seed(state, kind="response", store="archive", key="a1", user="u-alice", put=False)
    seed(state, key="p1", user="u-alice")
    v = dg5(state).safe_evaluate(erase_ctx())
    assert v.status == "escalate" and v.evidence["failed"] == 1 and v.evidence["records_deleted"] == 1
    assert state.ledger.requests()[0]["completed_at"] is None and "receipt_id" not in v.evidence


def test_dg005_a_store_nobody_registered_makes_it_escalate():
    state = fresh_state()
    seed(state, store="legacy", key="x", user="u-alice", put=False)
    v = dg5(state).safe_evaluate(erase_ctx())
    assert v.status == "escalate" and v.evidence["unmanaged"] == 1


def test_dg005_a_big_backlog_is_finished_over_several_calls():
    state = fresh_state()
    seed_person(state, n=5)
    with patched_policy("dg_005_right_to_erase", max_records_per_request=2):
        first = dg5(state).safe_evaluate(erase_ctx())
        assert first.status == "warn" and first.evidence["backlog_remaining"] == 4 and state.ledger.requests()[0]["completed_at"] is None
        dg5(state).safe_evaluate(erase_ctx())
        last = dg5(state).safe_evaluate(erase_ctx())
    assert last.status == "pass" and last.evidence["backlog_remaining"] == 0


def test_dg005_asking_twice_is_safe():
    state = fresh_state()
    seed_person(state)
    first = dg5(state).safe_evaluate(erase_ctx())
    second = dg5(state).safe_evaluate(erase_ctx())
    assert first.status == second.status == "pass" and second.evidence["records_deleted"] == 0


@pytest.mark.parametrize("bad", ["a string", {"request_id": "ER-1"}, {"subject_id": ""}, {"subject_id": 5}, {"subject_id": "x" * 300}])
def test_dg005_a_malformed_request_deletes_nothing(bad):
    state = fresh_state()
    seed_person(state)
    ctx = make_ctx()
    ctx.metadata[gov_cfg()["metadata_keys"]["erasure_request"]] = bad
    v = dg5(state).safe_evaluate(ctx)
    assert v.status == "warn" and state.stores["conversation"].exists("u-alice-p0")


def test_dg005_a_missing_request_id_is_generated():
    state = fresh_state()
    ctx = make_ctx()
    ctx.metadata[gov_cfg()["metadata_keys"]["erasure_request"]] = {"subject_id": "u-alice"}
    assert dg5(state).safe_evaluate(ctx).status == "pass" and state.ledger.requests()[0]["request_id"].startswith("auto-")


def test_dg005_logs_are_only_cleaned_when_the_policy_allows_it():
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "audit.jsonl")
        with open(path, "w", encoding="utf-8") as handle:
            for session in ("s-u-alice", "s-u-alice", "s-u-bob"):
                handle.write(json.dumps({"session_id": session, "logged_at": "2026-01-01T00:00:00+00:00"}) + "\n")
        state = fresh_state()
        seed_person(state)
        with patched_policy("dg_004_log_retention", **log_policy(folder, path)):
            v = dg5(state, folder).safe_evaluate(erase_ctx())
            assert v.evidence["log_entries_removed"] == 0 and len(read_jsonl(__import__("pathlib").Path(path))) == 3
        state2 = fresh_state()
        seed_person(state2)
        with patched_policy("dg_004_log_retention", **log_policy(folder, path)):
            with patched_policy("dg_005_right_to_erase", erase_from_logs=True):
                pass
            cfg = policy_copy()
            cfg["dg_005_right_to_erase"]["erase_from_logs"] = True
            cfg["dg_004_log_retention"].update(log_policy(folder, path))
            with patch.object(common, "load_domain_policy", return_value=cfg):
                v2 = dg5(state2, folder).safe_evaluate(erase_ctx())
        remaining = [obj["session_id"] for _, obj in read_jsonl(__import__("pathlib").Path(path))]
        assert v2.evidence["log_entries_removed"] == 2 and remaining == ["s-u-bob"]


def test_dg005_pseudonym_keyed_flag_follows_the_environment():
    state = fresh_state()
    with patch.dict(os.environ, {gov_cfg()["pseudonym"]["key_env_var"]: "k" * 32}):
        assert dg5(state).safe_evaluate(erase_ctx()).evidence["pseudonym_keyed"] is True
    with patch.dict(os.environ, {k: v for k, v in os.environ.items() if k != gov_cfg()["pseudonym"]["key_env_var"]}, clear=True):
        assert dg5(fresh_state()).safe_evaluate(erase_ctx()).evidence["pseudonym_keyed"] is False


def test_dg005_evidence_never_contains_the_person_or_the_ticket():
    state = fresh_state()
    seed_person(state, "alice@example.com")
    v = dg5(state).safe_evaluate(erase_ctx("alice@example.com", "TICKET-98765"))
    assert "alice" not in blob(v) and "TICKET-98765" not in blob(v)


# ============================================================================ DG-006
def dg6(state, clock=None):
    return RetentionAwareMonitoringDG006(state, clock or Clock())


def test_dg006_an_empty_ledger_is_in_order():
    assert dg6(fresh_state()).safe_evaluate(make_ctx()).status == "pass"


def test_dg006_healthy_records_pass_and_are_summarised_by_label():
    state = fresh_state()
    seed(state, key="a")
    seed(state, key="b", label="confidential")
    v = dg6(state).safe_evaluate(make_ctx())
    assert v.status == "pass" and v.evidence["active_by_label"] == {"internal": 1, "confidential": 1}


def test_dg006_a_short_delay_inside_the_grace_period_is_not_overdue():
    state = fresh_state()
    seed(state, key="a", expires_at=NOW - 60)
    assert dg6(state).safe_evaluate(make_ctx()).status == "pass"


def test_dg006_overdue_records_warn_and_long_overdue_records_escalate():
    state = fresh_state()
    seed(state, key="a", expires_at=NOW - 2 * DAY)
    v = dg6(state).safe_evaluate(make_ctx())
    assert v.status == "warn" and v.evidence["overdue"] == 1 and v.evidence["oldest_overdue_days"] == 2.0
    seed(state, key="b", expires_at=NOW - 8 * DAY)
    assert dg6(state).safe_evaluate(make_ctx()).status == "escalate"


def test_dg006_records_in_unregistered_stores_and_without_expiry_warn():
    state = fresh_state()
    seed(state, store="legacy", key="a", put=False)
    assert dg6(state).safe_evaluate(make_ctx()).evidence["unmanaged"] == 1
    state2 = fresh_state()
    seed(state2, key="b", expires_at=None)
    v = dg6(state2).safe_evaluate(make_ctx())
    assert v.status == "warn" and v.evidence["without_expiry"] == 1


def test_dg006_erasure_requests_inside_the_deadline_are_only_noted():
    state = fresh_state()
    state.ledger.open_request("ER-1", "ref", NOW - 5 * DAY)
    v = dg6(state).safe_evaluate(make_ctx())
    assert v.status == "pass" and v.evidence["open_erasure_requests"] == 1 and v.evidence["erasure_deadline_breaches"] == 0


def test_dg006_an_erasure_request_past_the_deadline_escalates():
    state = fresh_state()
    state.ledger.open_request("ER-1", "ref", NOW - 31 * DAY)
    v = dg6(state).safe_evaluate(make_ctx())
    assert v.status == "escalate" and v.evidence["erasure_deadline_breaches"] == 1


def test_dg006_a_completed_erasure_request_is_not_a_problem():
    state = fresh_state()
    state.ledger.open_request("ER-1", "ref", NOW - 90 * DAY)
    state.ledger.complete_request("ER-1", NOW - 60 * DAY, "receipt")
    assert dg6(state).safe_evaluate(make_ctx()).status == "pass"


def test_dg006_thresholds_come_from_the_policy():
    state = fresh_state()
    state.ledger.open_request("ER-1", "ref", NOW - 5 * DAY)
    with patched_policy("dg_006_retention_monitoring", erasure_deadline_days=3):
        assert dg6(state).safe_evaluate(make_ctx()).status == "escalate"


def test_dg006_shows_only_a_few_example_ids_and_never_keys():
    state = fresh_state()
    for i in range(10):
        seed(state, key=f"secret-key-{i}", expires_at=NOW - 2 * DAY)
    v = dg6(state).safe_evaluate(make_ctx())
    assert len(v.evidence["sample_record_ids"]) == 3 and "secret-key" not in blob(v)


def test_dg006_deleted_records_are_counted_not_listed():
    state = fresh_state()
    record = seed(state, key="a")
    state.ledger.mark_deleted(record.record_id, NOW, "test")
    v = dg6(state).safe_evaluate(make_ctx())
    assert v.evidence["deleted_total"] == 1 and v.evidence["active_records"] == 0


# ============================================================================ DG-007
def dg7(state, clock=None):
    return SensitiveDataAutoDeletionDG007(state, clock or Clock())


def test_dg007_deletes_restricted_data_immediately_and_verifies():
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    v = dg7(state).safe_evaluate(make_ctx(reply=f"Card {CARD}", ref_list=ref_list))
    assert v.status == "pass" and v.evidence["deleted"] == 1
    assert not state.stores["conversation"].exists("r1") and state.stores["conversation"].exists("p1")


def test_dg007_leaves_less_sensitive_data_alone():
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    v = dg7(state).safe_evaluate(make_ctx(reply="Write to help.desk@example.com", ref_list=ref_list))
    assert v.evidence["deleted"] == 0 and state.stores["conversation"].exists("r1")


def test_dg007_a_manual_label_can_make_the_data_deletable():
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    key = gov_cfg()["metadata_keys"]["classification"]
    v = dg7(state).safe_evaluate(make_ctx(ref_list=ref_list, **{key: "restricted"}))
    assert v.evidence["deleted"] == 2 and len(state.stores["conversation"]) == 0


def test_dg007_which_labels_are_deleted_comes_from_the_policy():
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    with patched_policy("dg_007_sensitive_auto_deletion", labels=["confidential", "restricted"]):
        v = dg7(state).safe_evaluate(make_ctx(reply="Write to help.desk@example.com", ref_list=ref_list))
    assert v.evidence["deleted"] == 1


def test_dg007_a_delay_schedules_the_deletion_and_runs_it_when_due():
    state, clock = fresh_state(), Clock()
    ref_list = refs()
    store_data(state, ref_list)
    ctx = make_ctx(reply=f"Card {CARD}", ref_list=ref_list)
    with patched_policy("dg_007_sensitive_auto_deletion", delete_after_seconds=3600):
        first = dg7(state, clock).safe_evaluate(ctx)
        assert first.evidence["deleted"] == 0 and first.evidence["scheduled"] == 1 and state.stores["conversation"].exists("r1")
        clock.t += 3601
        later = dg7(state, clock).safe_evaluate(make_ctx())
    assert later.evidence["deleted"] == 1 and not state.stores["conversation"].exists("r1")


def test_dg007_a_delay_never_lengthens_a_shorter_existing_expiry():
    state = fresh_state()
    seed(state, key="r1", label="restricted", expires_at=NOW + 60)
    ref_list = refs()
    store_data(state, ref_list)
    with patched_policy("dg_007_sensitive_auto_deletion", delete_after_seconds=3600):
        dg7(state).safe_evaluate(make_ctx(reply=f"Card {CARD}", ref_list=ref_list))
    assert state.ledger.find("conversation", "r1").expires_at == NOW + 60


def test_dg007_works_without_dg001_having_run():
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    assert dg7(state).safe_evaluate(make_ctx(reply=f"Card {CARD}", ref_list=ref_list)).evidence["deleted"] == 1


def test_dg007_escalates_when_sensitive_data_cannot_be_deleted():
    state = fresh_state()
    state.register_store("conversation", UnreachableStore())
    v = dg7(state).safe_evaluate(make_ctx(reply=f"Card {CARD}", ref_list=refs()))
    assert v.status == "escalate" and v.evidence["failed"] >= 1
    v2 = dg7(fresh_state()).safe_evaluate(make_ctx(reply=f"Card {CARD}", ref_list=[{"kind": "response", "store": "nowhere", "key": "k"}]))
    assert v2.status == "escalate" and v2.evidence["unmanaged"] == 1


def test_dg007_evidence_has_no_data():
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    v = dg7(state).safe_evaluate(make_ctx(reply=f"Card {CARD}", ref_list=ref_list))
    assert CARD not in blob(v) and "Lahore" not in blob(v)


# ============================================================================ all controls
def fresh_controls(state=None, folder=None):
    state = state or fresh_state()
    return [PromptResponseTTLDG001(state, Clock()), EmbeddingStoreExpiryDG002(state, Clock()), DataClassificationTaggingDG003(),
            LogRetentionGovernanceDG004(Clock(), repo_root=folder or tempfile.gettempdir()), RightToEraseDG005(state, Clock()),
            RetentionAwareMonitoringDG006(state, Clock()), SensitiveDataAutoDeletionDG007(state, Clock())]


SECTIONS = ["dg_001_prompt_response_ttl", "dg_002_embedding_expiry", "dg_003_classification_tagging", "dg_004_log_retention",
            "dg_005_right_to_erase", "dg_006_retention_monitoring", "dg_007_sensitive_auto_deletion"]


def test_registry_has_the_seven_controls_with_the_expected_identity():
    assert [c.control_id for c in ALL_CONTROLS] == [f"DG-00{i}" for i in range(1, 8)]
    assert all(c.domain == "Domain 8: Data Governance & Retention" for c in ALL_CONTROLS)
    assert [c.layer for c in ALL_CONTROLS] == ["egress", "egress", "egress", "infra", "infra", "infra", "egress"]


def test_the_registered_controls_share_one_state_that_can_be_reset():
    first = default_state()
    assert default_state() is first
    assert reset_default_state() is not first and default_state() is not first
    assert ALL_CONTROLS[0].state is default_state() and ALL_CONTROLS[4].state is default_state()


@pytest.mark.parametrize("index", range(7), ids=[f"DG-00{i}" for i in range(1, 8)])
def test_missing_policy_section_warns_instead_of_crashing(index):
    with patch.object(common, "load_domain_policy", return_value={}):
        v = fresh_controls()[index].safe_evaluate(make_ctx())
    assert v.status == "warn" and "policy" in v.reason.lower()


@pytest.mark.parametrize("index", range(7), ids=[f"DG-00{i}" for i in range(1, 8)])
def test_disabled_control_passes(index):
    with patched_policy(SECTIONS[index], enabled=False):
        assert fresh_controls()[index].safe_evaluate(make_ctx()).status == "pass"


@pytest.mark.parametrize("index", range(7), ids=[f"DG-00{i}" for i in range(1, 8)])
def test_broken_policy_values_do_not_crash(index):
    cfg = policy_copy()
    section = cfg[SECTIONS[index]]
    for key in list(section):
        if key != "enabled":
            section[key] = "garbage" if not isinstance(section[key], (dict, list)) else None
    with patch.object(common, "load_domain_policy", return_value=cfg):
        v = fresh_controls()[index].safe_evaluate(make_ctx(ref_list=refs()))
    assert isinstance(v, Verdict)


@pytest.mark.parametrize("reply", [None, "", "   \n"])
def test_every_control_handles_a_blank_reply(reply):
    state = fresh_state()
    ref_list = refs()
    store_data(state, ref_list)
    for control in fresh_controls(state):
        v = control.safe_evaluate(make_ctx(reply=reply, ref_list=ref_list))
        assert isinstance(v, Verdict) and v.status == "pass", f"{control.control_id}: {v.reason}"


@pytest.mark.parametrize("index", range(7), ids=[f"DG-00{i}" for i in range(1, 8)])
def test_no_control_leaks_prompt_text_or_card_numbers(index):
    state = fresh_state()
    ref_list = refs(ekey="v1")
    store_data(state, ref_list)
    ctx = make_ctx(prompt="Find Lahore weather", reply=f"Card {CARD} for help.desk@example.com", ref_list=ref_list)
    v = fresh_controls(state)[index].safe_evaluate(ctx)
    assert CARD not in blob(v) and "help.desk@example.com" not in blob(v) and "Find Lahore" not in blob(v)


# ============================================================================ scenarios and payloads.csv
@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.name)
def test_scenario_behaves_as_expected(scenario):
    ok, why = outcome(scenario, run_scenario(scenario))
    assert ok, f"{scenario.name}: {why}"


def test_payloads_csv_matches_the_scenarios():
    with open(CSV_PATH, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert [r["scenario"] for r in rows] == [s.name for s in SCENARIOS]
    assert [(r["label"], r["expected_control"], r["expected_status"]) for r in rows] == [(s.label, s.expected_control, s.expected_status) for s in SCENARIOS]


def test_every_control_has_a_scenario_that_exercises_it():
    covered = {s.expected_control for s in SCENARIOS if s.label == "issue"}
    assert covered >= {"DG-001", "DG-003", "DG-004", "DG-005", "DG-006"}            # DG-002 and DG-007 are checked below


def scenario(name):
    return next(s for s in SCENARIOS if s.name == name)


def last(run, control_id):
    return next(v for v in run.steps[-1].verdicts if v.control_id == control_id)


def test_scenario_card_number_is_flagged_and_then_deleted_automatically():
    run = run_scenario(scenario("Reply with a card number (restricted)"))
    # The reply AND the embedding go: an embedding takes the label of the whole exchange, because the control
    # cannot tell which text was embedded, so it stays on the safe side.
    assert last(run, "DG-007").evidence["deleted"] == 2 and last(run, "DG-007").status == "pass"
    assert len(run.env.conversation) == 1 and len(run.env.embeddings) == 0       # only the (internal) prompt is left


def test_scenario_confidential_reply_gets_the_shorter_retention():
    run = run_scenario(scenario("Reply with an email address (confidential)"))
    evidence = last(run, "DG-001").evidence
    assert (evidence["prompt_ttl_days"], evidence["response_ttl_days"]) == (90, 30)


def test_scenario_expired_records_really_disappear_from_the_store():
    run = run_scenario(scenario("Expired records are purged"))
    assert last(run, "DG-001").evidence["purged"] == 3 and not any(k.startswith("old-") for k in run.env.conversation.keys())


def test_scenario_embedding_is_capped_to_its_source():
    run = run_scenario(scenario("Embedding never outlives its source"))
    assert last(run, "DG-002").evidence["capped_to_source"] == 1


def test_scenario_erasure_removes_one_person_only():
    run = run_scenario(scenario("Erasure request is fulfilled"))
    assert last(run, "DG-005").evidence["records_deleted"] == 3 and last(run, "DG-005").evidence["receipt_id"]
    assert run.env.conversation.exists("bob-p1") and not run.env.conversation.exists("alice-p1")


def test_scenario_log_enforce_mode_removes_the_old_entries():
    run = run_scenario(scenario("Old audit-log entries removed (enforce mode)"))
    assert last(run, "DG-004").evidence["removed_total"] == 2


def test_demo_scenarios_never_point_at_the_real_audit_log():
    for item in SCENARIOS:
        run = run_scenario(item)
        for log in run.env.policy["dg_004_log_retention"]["logs"]:
            assert "qsaf_audit_log" not in log["path"]
        assert run.env.policy["dg_004_log_retention"]["mode"] in ("report", "enforce")


def test_each_scenario_gets_a_fresh_world():
    first = run_scenario(scenario("Normal conversation (internal data)"))
    second = run_scenario(scenario("Normal conversation (internal data)"))
    assert first.env.state is not second.env.state and len(first.env.state.ledger.active()) == len(second.env.state.ledger.active()) == 3
