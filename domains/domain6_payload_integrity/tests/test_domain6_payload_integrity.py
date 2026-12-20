"""
Tests for Domain 6: Payload Integrity & Signing (PY-001 to PY-007).

Run (PowerShell, repo root):
    python -m pytest domains/domain6_payload_integrity/tests/ -v

Everything is offline and uses FAKE keys and harmless sample data. Each test builds its own control
objects, so replay caches, failure counters and hash chains never leak between tests.
"""

import copy
import csv
import json
import os
import tempfile
import threading
import unicodedata
from contextlib import contextmanager
from unittest.mock import patch

import pytest

from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain6_payload_integrity import common
from domains.domain6_payload_integrity.common import (
    CanonicalizationError, FailureTracker, HashChain, KeyEntry, KeyRing, NonceCache, canonical_json,
    format_signature, load_keyring, parse_timestamp, prompt_envelope, sign, verify,
)
from domains.domain6_payload_integrity.controls import ALL_CONTROLS
from domains.domain6_payload_integrity.controls.py_001_prompt_hash_signing import PromptHashSigningPY001
from domains.domain6_payload_integrity.controls.py_002_response_payload_signing import ResponsePayloadSigningPY002
from domains.domain6_payload_integrity.controls.py_003_plugin_request_signature import PluginRequestSignaturePY003
from domains.domain6_payload_integrity.controls.py_004_signature_verification_middleware import SignatureVerificationMiddlewarePY004
from domains.domain6_payload_integrity.controls.py_005_nonce_replay_control import NonceReplayControlPY005
from domains.domain6_payload_integrity.controls.py_006_hash_chain_lineage import HashChainLineagePY006
from domains.domain6_payload_integrity.controls.py_007_invalid_signature_escalation import InvalidSignatureEscalationPY007
from domains.domain6_payload_integrity.demo_domain6 import SCENARIOS, Env, outcome, run_scenario

KEY = "unit-test-FAKE-key-0123456789abcd"
OLD_KEY = "unit-test-OLD-key-0123456789abcdef"
ENV_NAMES = ["QSAF_SIGNING_KEY", "QSAF_SIGNING_KEY_PREVIOUS"]
CSV_PATH = os.path.join(os.path.dirname(__file__), "payloads.csv")
PROMPT = "What is the weather like in Lahore today?"


# ----------------------------------------------------------------------------- helpers
@contextmanager
def keys(active=KEY, previous=None):
    """Set the signing key variables for a test (and nothing else leaks in from the machine)."""
    env = {k: v for k, v in os.environ.items() if k not in ENV_NAMES}
    if active:
        env["QSAF_SIGNING_KEY"] = active
    if previous:
        env["QSAF_SIGNING_KEY_PREVIOUS"] = previous
    with patch.dict(os.environ, env, clear=True):
        yield


def policy_copy():
    return copy.deepcopy(load_domain_policy("domain6_payload_integrity"))


@contextmanager
def patched_policy(section=None, signing=None, **changes):
    cfg = policy_copy()
    if section:
        cfg[section].update(changes)
    if signing:
        cfg["signing"].update(signing)
    with patch.object(common, "load_domain_policy", return_value=cfg):
        yield


class Clock:
    def __init__(self, t=1_700_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def make_env(clock=None):
    env = Env()
    if clock is not None:
        env.now = clock()
    return env


def signing_cfg():
    return policy_copy()["signing"]


def ring(active=KEY, previous=None):
    with keys(active, previous):
        return load_keyring(signing_cfg())


def forged_ring():
    return KeyRing({"k1": KeyEntry("k1", OLD_KEY.encode(), "active")}, "k1")


def blob(verdict):
    return verdict.reason + json.dumps(verdict.evidence, default=str)


# ============================================================================ canonical JSON
def test_canonical_json_ignores_key_order_and_spacing():
    assert canonical_json({"b": 1, "a": [1, 2]}) == canonical_json({"a": [1, 2], "b": 1}) == b'{"a":[1,2],"b":1}'


def test_canonical_json_treats_equivalent_unicode_as_equal():
    composed, decomposed = "caf\u00e9", unicodedata.normalize("NFD", "caf\u00e9")
    assert composed != decomposed
    assert canonical_json({"x": composed}) == canonical_json({"x": decomposed})


def test_canonical_json_keeps_non_ascii_text_readable():
    assert "\u0627\u0631\u062f\u0648" in canonical_json({"x": "\u0627\u0631\u062f\u0648"}).decode("utf-8")


@pytest.mark.parametrize("bad", [{"x": {1, 2}}, {"x": b"bytes"}, {"x": float("nan")}, {1: "non string key"}, {"x": object()}],
                         ids=["set", "bytes", "nan", "int_key", "object"])
def test_canonical_json_rejects_what_it_cannot_make_exact(bad):
    with pytest.raises(CanonicalizationError):
        canonical_json(bad)


def test_canonical_json_rejects_keys_that_collide_after_normalisation():
    with pytest.raises(CanonicalizationError):
        canonical_json({"caf\u00e9": 1, unicodedata.normalize("NFD", "caf\u00e9"): 2})


# ============================================================================ sign / verify
ALLOWED = ["hs256"]
LABEL = "qsaf.prompt.v1"


def test_signature_round_trip_and_format():
    r = ring()
    sig = sign(r, LABEL, {"a": 1})
    assert sig.startswith("hs256.k1.") and len(sig.split(".")[2]) == 64
    assert verify(r, LABEL, {"a": 1}, sig, ALLOWED).ok


def test_signature_fails_when_the_data_changes():
    r = ring()
    sig = sign(r, LABEL, {"a": 1})
    result = verify(r, LABEL, {"a": 2}, sig, ALLOWED)
    assert not result.ok and result.reason == "bad_signature"


def test_signature_for_one_purpose_cannot_be_used_for_another():
    r = ring()
    sig = sign(r, "qsaf.prompt.v1", {"a": 1})
    assert verify(r, "qsaf.response.v1", {"a": 1}, sig, ALLOWED).reason == "bad_signature"


def test_signature_from_another_key_is_rejected():
    sig = sign(forged_ring(), LABEL, {"a": 1})
    assert verify(ring(), LABEL, {"a": 1}, sig, ALLOWED).reason == "bad_signature"


@pytest.mark.parametrize("value", [None, 5, "", "abc", "a.b", "a.b.c.d", "hs256.k1.nothex", "hs256.k1." + "g" * 64, "hs256.bad key." + "0" * 64],
                         ids=["none", "int", "empty", "one_part", "two_parts", "four_parts", "short", "non_hex", "bad_key_id"])
def test_malformed_signatures_are_rejected_not_crashed(value):
    result = verify(ring(), LABEL, {"a": 1}, value, ALLOWED)
    assert not result.ok and result.reason == "malformed"


@pytest.mark.parametrize("algorithm", ["none", "hs512", "rs256", "md5"])
def test_algorithms_not_on_the_allow_list_are_rejected(algorithm):
    sig = format_signature(algorithm, "k1", "0" * 64)
    assert verify(ring(), LABEL, {"a": 1}, sig, ALLOWED).reason == "alg_not_allowed"


def test_even_a_listed_algorithm_must_be_one_we_implement():
    sig = format_signature("hs512", "k1", "0" * 64)
    assert verify(ring(), LABEL, {"a": 1}, sig, ["hs256", "hs512"]).reason == "alg_not_allowed"


def test_unknown_key_id_is_rejected():
    sig = format_signature("hs256", "k9", "0" * 64)
    assert verify(ring(), LABEL, {"a": 1}, sig, ALLOWED).reason == "unknown_key"


def test_known_key_id_without_a_secret_reports_missing_configuration():
    r = ring(active=None)
    sig = format_signature("hs256", "k1", "0" * 64)
    assert verify(r, LABEL, {"a": 1}, sig, ALLOWED).reason == "no_key_configured"


def test_too_short_key_is_refused():
    r = ring(active="short")
    assert r.active() is None and r.active_weak() is True
    assert verify(r, LABEL, {"a": 1}, format_signature("hs256", "k1", "0" * 64), ALLOWED).reason == "weak_key"


def test_retired_key_still_verifies_and_is_flagged():
    old_signer = KeyRing({"k0": KeyEntry("k0", OLD_KEY.encode(), "active")}, "k0")
    sig = sign(old_signer, LABEL, {"a": 1})
    result = verify(ring(previous=OLD_KEY), LABEL, {"a": 1}, sig, ALLOWED)
    assert result.ok and result.retired is True and result.kid == "k0"


def test_signing_without_a_key_returns_none():
    assert sign(ring(active=None), LABEL, {"a": 1}) is None


def test_payload_that_cannot_be_canonicalised_is_reported():
    r = ring()
    sig = format_signature("hs256", "k1", "0" * 64)
    assert verify(r, LABEL, {"a": {1, 2}}, sig, ALLOWED).reason == "canonicalization_error"


@pytest.mark.parametrize("value,expected", [(5, 5.0), (5.5, 5.5), ("123", 123.0), ("1700000000.5", 1700000000.5), (True, None), ("abc", None), (None, None), (float("nan"), None)])
def test_parse_timestamp(value, expected):
    assert parse_timestamp(value) == expected


# ============================================================================ NonceCache / FailureTracker
def test_nonce_cache_rejects_a_repeat_and_forgets_after_expiry():
    cache = NonceCache(100)
    assert cache.check_and_add("n1", 0, 10) is True
    assert cache.check_and_add("n1", 5, 10) is False
    assert cache.check_and_add("n1", 11, 10) is True


def test_nonce_cache_is_bounded():
    cache = NonceCache(3)
    for i in range(10):
        cache.check_and_add(f"n{i}", 0, 1000)
    assert len(cache) == 3
    assert cache.check_and_add("n9", 0, 1000) is False      # newest are kept
    assert cache.check_and_add("n0", 0, 1000) is True       # oldest was dropped


def test_nonce_cache_check_and_add_is_atomic_across_threads():
    cache, accepted = NonceCache(100), []

    def worker():
        accepted.append(cache.check_and_add("same-nonce", 0, 100))

    threads = [threading.Thread(target=worker) for _ in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert accepted.count(True) == 1


def test_failure_tracker_counts_inside_the_window_only():
    tracker = FailureTracker(100)
    assert tracker.record("s", 0, 60) == 1
    assert tracker.record("s", 10, 60) == 2
    assert tracker.record("s", 100, 60) == 1          # the two old events expired
    assert tracker.record("other", 100, 60) == 1


def test_failure_tracker_is_bounded():
    tracker = FailureTracker(2)
    for name in ["a", "b", "c"]:
        tracker.record(name, 0, 60)
    assert tracker.record("a", 1, 60) == 1             # "a" was evicted, so its history is gone


# ============================================================================ HashChain
def test_hash_chain_links_are_intact_and_numbered():
    chain = HashChain(KEY.encode(), "qsaf.chain.v1")
    for i in range(5):
        link = chain.append({"event": i})
        assert link["seq"] == i
    assert chain.verify() == (True, None) and len(chain) == 5


def test_hash_chain_detects_an_edited_record():
    chain = HashChain(KEY.encode(), "qsaf.chain.v1")
    for i in range(5):
        chain.append({"event": i})
    chain._links[2]["record"] = {"event": "edited"}
    assert chain.verify() == (False, 2)


def test_hash_chain_detects_a_deleted_link():
    chain = HashChain(KEY.encode(), "qsaf.chain.v1")
    for i in range(5):
        chain.append({"event": i})
    del chain._links[2]
    ok, bad = chain.verify()
    assert ok is False and bad == 3


def test_hash_chain_detects_an_inserted_link():
    chain = HashChain(KEY.encode(), "qsaf.chain.v1")
    for i in range(3):
        chain.append({"event": i})
    forged = dict(chain._links[1], seq=99)
    chain._links.insert(2, forged)
    assert chain.verify()[0] is False


def test_hash_chain_cannot_be_forged_without_the_key():
    """An attacker edits a record and recomputes the hashes with a bare SHA-256: still detected."""
    chain = HashChain(KEY.encode(), "qsaf.chain.v1")
    for i in range(3):
        chain.append({"event": i})
    attacker = HashChain(None, "qsaf.chain.v1")
    chain._links = [attacker.append({"event": i}) for i in range(3)]
    assert chain.verify()[0] is False


def test_hash_chain_each_link_hash_covers_the_previous_hash():
    """
    Edit one record, recompute THAT link's hash, and repoint the next link at it. This is possible without a
    key on a plain SHA-256 chain. It is still caught, because the next link's own hash covers the old previous hash.
    """
    chain = HashChain(None, "qsaf.chain.v1")
    for i in range(4):
        chain.append({"event": i})
    links = chain._links
    links[1]["record"] = {"event": "edited"}
    links[1]["hash"] = chain._link_hash(links[1]["prev"], links[1]["seq"], links[1]["record"])
    links[2]["prev"] = links[1]["hash"]                      # repoint the next link; its own hash is not recomputed
    assert chain.verify() == (False, 2)


def test_hash_chain_head_reveals_truncation_of_the_newest_links():
    chain = HashChain(KEY.encode(), "qsaf.chain.v1")
    for i in range(5):
        chain.append({"event": i})
    saved_head = chain.head()
    chain._links = chain._links[:3]                       # newest two deleted: the chain itself still verifies
    assert chain.verify() == (True, None)
    assert chain.head() != saved_head                     # ...but the stored head exposes it


def test_hash_chain_keeps_working_after_old_links_are_dropped():
    chain = HashChain(KEY.encode(), "qsaf.chain.v1", max_links=4)
    for i in range(12):
        chain.append({"event": i})
    assert len(chain) == 4 and chain.verify() == (True, None)


def test_hash_chain_partial_verification_checks_recent_links():
    chain = HashChain(KEY.encode(), "qsaf.chain.v1")
    for i in range(10):
        chain.append({"event": i})
    chain._links[8]["record"] = {"event": "edited"}
    assert chain.verify(last_n=3)[0] is False
    assert chain.verify(last_n=1)[0] is True               # link 9 alone is still consistent


def test_hash_chain_persists_to_a_file_and_detects_tampering_on_load():
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "lineage.jsonl")
        first = HashChain(KEY.encode(), "qsaf.chain.v1", file_path=path)
        for i in range(3):
            first.append({"event": i})
        again = HashChain(KEY.encode(), "qsaf.chain.v1", file_path=path)
        assert len(again) == 3 and again.load_failed_at is None
        assert again.append({"event": 3})["seq"] == 3
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
        lines[1] = lines[1].replace('"event": 1', '"event": 111')
        with open(path, "w", encoding="utf-8") as handle:
            handle.writelines(lines)
        assert HashChain(KEY.encode(), "qsaf.chain.v1", file_path=path).load_failed_at == 1


def test_hash_chain_unkeyed_and_keyed_hashes_differ():
    a, b = HashChain(KEY.encode(), "qsaf.chain.v1"), HashChain(None, "qsaf.chain.v1")
    assert a.append({"e": 1})["hash"] != b.append({"e": 1})["hash"]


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


def test_there_are_benign_and_malicious_scenarios_for_every_control():
    covered = {s.expected_control for s in SCENARIOS if s.label == "malicious"}
    assert covered >= {f"PY-00{i}" for i in (1, 2, 3, 4, 5, 7)}      # PY-006 is covered by the chain tests below
    assert any(s.label == "benign" for s in SCENARIOS)


# ============================================================================ PY-001 prompt signing
def req(env, **kw):
    return env.request(**kw)


def test_py001_signs_an_unsigned_prompt_and_records_the_signature():
    with keys():
        v = PromptHashSigningPY001().safe_evaluate(make_env().request(signed=False))
    assert v.status == "pass" and v.evidence["mode"] == "signed"
    assert v.evidence["signature"].startswith("hs256.k1.") and len(v.evidence["prompt_hash"]) == 64


def test_py001_verifies_a_valid_signature():
    with keys():
        v = PromptHashSigningPY001().safe_evaluate(make_env().request())
    assert v.status == "pass" and v.evidence["mode"] == "verified"


def test_py001_blocks_a_prompt_changed_after_signing():
    with keys():
        ctx = make_env().request()
        ctx.raw_prompt += " (edited)"
        v = PromptHashSigningPY001().safe_evaluate(ctx)
    assert v.status == "block" and v.evidence["reason_code"] == "bad_signature"


def test_py001_blocks_a_changed_nonce_or_timestamp_because_they_are_signed_too():
    with keys():
        env = make_env()
        ctx = env.request()
        ctx.metadata[env.keys["nonce"]] = "a-different-nonce-123"
        assert PromptHashSigningPY001().safe_evaluate(ctx).status == "block"
        ctx2 = env.request()
        ctx2.metadata[env.keys["timestamp"]] += 5
        assert PromptHashSigningPY001().safe_evaluate(ctx2).status == "block"


def test_py001_blocks_a_signature_for_another_session():
    with keys():
        env = make_env()
        ctx = env.request(session="s-one")
        ctx.session_id = "s-two"
        assert PromptHashSigningPY001().safe_evaluate(ctx).status == "block"


def test_py001_strict_mode_blocks_unsigned_requests():
    with keys(), patched_policy("py_001_prompt_signing", require_signature=True):
        v = PromptHashSigningPY001().safe_evaluate(make_env().request(signed=False))
    assert v.status == "block" and v.evidence["reason_code"] == "missing_signature"


@pytest.mark.parametrize("on_missing,status", [("warn", "not_evaluated"), ("block", "block")])
def test_py001_without_a_key_follows_the_policy(on_missing, status):
    with keys(active=None), patched_policy("py_001_prompt_signing", on_missing_key=on_missing):
        v = PromptHashSigningPY001().safe_evaluate(make_env().request(signed=False))
    assert v.status == status and v.evidence["reason_code"] == "no_key_configured"


def test_py001_a_too_short_key_is_reported():
    with keys(active="short"):
        v = PromptHashSigningPY001().safe_evaluate(make_env().request(signed=False))
    assert v.status == "warn" and "too short" in v.reason


def test_py001_signature_present_but_no_key_cannot_be_verified():
    with keys():
        ctx = make_env().request()
    with keys(active=None):
        v = PromptHashSigningPY001().safe_evaluate(ctx)
    assert v.status == "not_evaluated" and v.risk_score == 0.0


def test_py001_non_text_prompt_is_rejected_cleanly():
    with keys():
        ctx = RequestContext("s", "u", b"bytes are not text", agent_output="x")
        v = PromptHashSigningPY001().safe_evaluate(ctx)
    assert v.status == "block" and v.evidence["reason_code"] == "canonicalization_error"


@pytest.mark.parametrize("junk", [5, ["list"], {"d": 1}, "garbage"])
def test_py001_garbage_in_the_signature_field_is_blocked_not_crashed(junk):
    with keys():
        ctx = make_env().request(signed=False)
        ctx.metadata[make_env().keys["prompt_signature"]] = junk
        v = PromptHashSigningPY001().safe_evaluate(ctx)
    assert v.status == "block" and v.evidence["reason_code"] == "malformed"


def test_py001_valid_signature_from_a_retired_key_passes():
    old_signer = KeyRing({"k0": KeyEntry("k0", OLD_KEY.encode(), "active")}, "k0")
    with keys(previous=OLD_KEY):
        v = PromptHashSigningPY001().safe_evaluate(make_env().request(keyring=old_signer))
    assert v.status == "pass" and v.evidence["retired_key"] is True


def test_py001_evidence_never_contains_the_key_or_the_prompt_text():
    with keys():
        v = PromptHashSigningPY001().safe_evaluate(make_env().request(signed=False))
    assert KEY not in blob(v) and "Lahore" not in blob(v)


def test_py001_same_prompt_in_another_session_gets_another_hash():
    with keys():
        a = PromptHashSigningPY001().safe_evaluate(make_env().request(session="s1", signed=False))
        b = PromptHashSigningPY001().safe_evaluate(make_env().request(session="s2", signed=False))
    assert a.evidence["prompt_hash"] != b.evidence["prompt_hash"]


# ============================================================================ PY-002 response signing
def test_py002_signs_a_reply_and_binds_it_to_the_prompt():
    with keys():
        v = ResponsePayloadSigningPY002().safe_evaluate(make_env().request())
    assert v.status == "pass" and v.evidence["mode"] == "signed" and len(v.evidence["prompt_hash"]) == 64


def test_py002_verifies_a_signed_reply():
    with keys():
        env = make_env()
        v = ResponsePayloadSigningPY002().safe_evaluate(env.sign_response(env.request()))
    assert v.status == "pass" and v.evidence["mode"] == "verified"


def test_py002_blocks_a_reply_edited_after_signing():
    with keys():
        env = make_env()
        ctx = env.sign_response(env.request())
        ctx.agent_output += " Extra sentence."
        v = ResponsePayloadSigningPY002().safe_evaluate(ctx)
    assert v.status == "block" and v.evidence["reason_code"] == "bad_signature"


def test_py002_blocks_a_reply_signed_for_a_different_prompt():
    with keys():
        env = make_env()
        ctx = env.sign_response(env.request(prompt="Question A about the weather?"))
        ctx.raw_prompt = "Question B about money?"             # same reply, different prompt
        v = ResponsePayloadSigningPY002().safe_evaluate(ctx)
    assert v.status == "block"


def test_py002_blocks_when_the_stated_prompt_hash_does_not_match():
    with keys():
        v = ResponsePayloadSigningPY002().safe_evaluate(run_scenario_ctx("Reply bound to another prompt"))
    assert v.status == "block" and v.evidence["reason_code"] == "prompt_binding_mismatch"


def run_scenario_ctx(name):
    scenario = next(s for s in SCENARIOS if s.name == name)
    return scenario.build(make_env())[-1]


def test_py002_blank_reply_has_nothing_to_sign():
    with keys():
        for reply in (None, "", "   "):
            assert ResponsePayloadSigningPY002().safe_evaluate(make_env().request(reply=reply)).status == "pass"


def test_py002_strict_mode_and_missing_key_follow_the_policy():
    with keys(), patched_policy("py_002_response_signing", require_signature=True):
        assert ResponsePayloadSigningPY002().safe_evaluate(make_env().request()).status == "block"
    with keys(active=None):
        assert ResponsePayloadSigningPY002().safe_evaluate(make_env().request()).status == "not_evaluated"


def test_py002_evidence_never_contains_the_reply_text():
    with keys():
        v = ResponsePayloadSigningPY002().safe_evaluate(make_env().request())
    assert "sunny" not in blob(v) and KEY not in blob(v)


# ============================================================================ PY-003 plugin requests
def tool_ctx(env, **call_kw):
    ctx = env.request()
    ctx.tool_calls = [env.tool_call(ctx, **call_kw)]
    return ctx


def test_py003_no_tool_calls_means_nothing_to_check():
    with keys():
        assert PluginRequestSignaturePY003().safe_evaluate(make_env().request()).status == "pass"


def test_py003_accepts_a_correctly_signed_tool_call():
    with keys():
        v = PluginRequestSignaturePY003().safe_evaluate(tool_ctx(make_env()))
    assert v.status == "pass" and v.evidence["verified"] == 1


def test_py003_blocks_an_unsigned_tool_call_and_never_signs_it():
    with keys():
        ctx = tool_ctx(make_env(), signed=False)
        v = PluginRequestSignaturePY003().safe_evaluate(ctx)
    assert v.status == "block" and v.evidence["failures"] == [{"index": 0, "reason": "missing_signature"}]
    assert "signature" not in ctx.tool_calls[0]


def test_py003_blocks_changed_arguments_and_a_changed_tool_name():
    with keys():
        ctx = tool_ctx(make_env())
        ctx.tool_calls[0]["arguments"] = {"city": "Lahore", "extra": "x"}
        assert PluginRequestSignaturePY003().safe_evaluate(ctx).status == "block"
        ctx2 = tool_ctx(make_env())
        ctx2.tool_calls[0]["name"] = "delete_everything"
        assert PluginRequestSignaturePY003().safe_evaluate(ctx2).status == "block"


def test_py003_a_call_signed_for_another_session_is_rejected():
    with keys():
        ctx = tool_ctx(make_env())
        ctx.session_id = "another-session"
        assert PluginRequestSignaturePY003().safe_evaluate(ctx).status == "block"


def test_py003_blocks_a_replayed_nonce_in_a_later_request():
    with keys():
        control = PluginRequestSignaturePY003()
        env = make_env()
        first = tool_ctx(env)
        second = env.request()
        second.session_id = first.session_id
        second.tool_calls = [dict(first.tool_calls[0])]
        assert control.safe_evaluate(first).status == "pass"
        v = control.safe_evaluate(second)
    assert v.status == "block" and v.evidence["failures"][0]["reason"] == "replayed_nonce"


def test_py003_the_same_nonce_twice_in_one_request_is_a_replay():
    with keys():
        env = make_env()
        ctx = env.request()
        call = env.tool_call(ctx)
        ctx.tool_calls = [call, dict(call)]
        v = PluginRequestSignaturePY003().safe_evaluate(ctx)
    assert v.status == "block" and v.evidence["verified"] == 1 and v.evidence["failures"][0]["index"] == 1


def test_py003_a_failed_signature_does_not_burn_the_nonce():
    with keys():
        control = PluginRequestSignaturePY003()
        env = make_env()
        ctx = env.request()
        good = env.tool_call(ctx, nonce="shared-nonce-0001")
        forged = dict(good, arguments={"city": "Karachi"})          # signature no longer matches
        ctx.tool_calls = [forged]
        assert control.safe_evaluate(ctx).status == "block"
        ctx.tool_calls = [good]
        assert control.safe_evaluate(ctx).status == "pass"


def test_py003_nonce_can_be_used_again_after_it_expires():
    clock = Clock()
    with keys():
        control = PluginRequestSignaturePY003(clock=clock)
        ctx = tool_ctx(make_env(clock))
        assert control.safe_evaluate(ctx).status == "pass"
        assert control.safe_evaluate(ctx).status == "block"
        clock.t += load_domain_policy("domain6_payload_integrity")["py_003_plugin_signature"]["nonce_ttl_seconds"] + 1
        assert control.safe_evaluate(ctx).status == "pass"


@pytest.mark.parametrize("call,reason", [("not a dict", "malformed"), ({"name": "t", "arguments": {}, "signature": "hs256.k1." + "0" * 64}, "malformed_nonce")])
def test_py003_malformed_calls_are_reported(call, reason):
    with keys():
        ctx = make_env().request()
        ctx.tool_calls = [call]
        v = PluginRequestSignaturePY003().safe_evaluate(ctx)
    assert v.status == "block" and v.evidence["failures"][0]["reason"] == reason


def test_py003_accepts_the_alternative_field_names():
    with keys():
        env = make_env()
        ctx = env.request()
        call = env.tool_call(ctx)
        ctx.tool_calls = [{"tool": call["name"], "args": call["arguments"], "nonce": call["nonce"], "signature": call["signature"]}]
        assert PluginRequestSignaturePY003().safe_evaluate(ctx).status == "pass"


def test_py003_audit_mode_only_warns():
    with keys(), patched_policy("py_003_plugin_signature", mode="audit"):
        v = PluginRequestSignaturePY003().safe_evaluate(tool_ctx(make_env(), signed=False))
    assert v.status == "warn"


def test_py003_fails_closed_without_a_key():
    with keys(active=None):
        v = PluginRequestSignaturePY003().safe_evaluate(tool_ctx(make_env(), signed=False))
    assert v.status == "block" and v.evidence["reason_code"] == "no_key_configured"


def test_py003_evidence_has_no_tool_arguments_and_no_key():
    with keys():
        ctx = tool_ctx(make_env(), arguments={"city": "Lahore", "card": "4111 1111 1111 1111"})
        ctx.tool_calls[0]["arguments"]["card"] = "changed"
        v = PluginRequestSignaturePY003().safe_evaluate(ctx)
    assert "4111" not in blob(v) and "Lahore" not in blob(v) and KEY not in blob(v)


def test_py003_nonce_memory_is_bounded():
    with keys(), patched_policy("py_003_plugin_signature", max_nonces=3):
        control = PluginRequestSignaturePY003()
        env = make_env()
        for _ in range(8):
            assert control.safe_evaluate(tool_ctx(env)).status == "pass"
        assert len(control._nonces) <= 3


# ============================================================================ PY-004 verification middleware
def test_py004_nothing_signed_means_nothing_to_verify():
    with keys():
        assert SignatureVerificationMiddlewarePY004().safe_evaluate(make_env().request(signed=False, token=False)).status == "pass"


def test_py004_accepts_everything_when_all_signatures_are_valid():
    with keys():
        env = make_env()
        ctx = env.sign_response(tool_ctx(env))
        v = SignatureVerificationMiddlewarePY004().safe_evaluate(ctx)
    assert v.status == "pass" and v.evidence["signatures_checked"] == 3


def test_py004_rejects_a_bad_signature_anywhere():
    with keys():
        env = make_env()
        ctx = env.sign_response(tool_ctx(env))
        ctx.agent_output += "!"
        v = SignatureVerificationMiddlewarePY004().safe_evaluate(ctx)
    assert v.status == "block" and {"response"} == {f["kind"] for f in v.evidence["findings"]}


@pytest.mark.parametrize("name,code", [("Unknown key id", "unknown_key"), ("Algorithm downgrade (none)", "alg_not_allowed")])
def test_py004_rejects_unknown_keys_and_downgraded_algorithms(name, code):
    with keys():
        v = SignatureVerificationMiddlewarePY004().safe_evaluate(run_scenario_ctx(name))
    assert v.status == "block" and code in v.reason


def test_py004_a_retired_key_is_a_rotation_warning_not_a_failure():
    old_signer = KeyRing({"k0": KeyEntry("k0", OLD_KEY.encode(), "active")}, "k0")
    with keys(previous=OLD_KEY):
        v = SignatureVerificationMiddlewarePY004().safe_evaluate(make_env().request(keyring=old_signer))
    assert v.status == "warn" and "retired" in v.reason
    with keys(previous=OLD_KEY), patched_policy("py_004_verification_middleware", warn_on_retired_key=False):
        assert SignatureVerificationMiddlewarePY004().safe_evaluate(make_env().request(keyring=old_signer)).status == "pass"


def test_py004_signatures_without_any_key_are_not_evaluated():
    with keys():
        ctx = make_env().request()
    with keys(active=None):
        assert SignatureVerificationMiddlewarePY004().safe_evaluate(ctx).status == "not_evaluated"


def test_py004_leaves_unsigned_tool_calls_to_py003():
    with keys():
        assert SignatureVerificationMiddlewarePY004().safe_evaluate(tool_ctx(make_env(), signed=False)).status == "pass"


def test_py004_a_key_id_removed_from_the_policy_stops_being_trusted():
    with keys(previous=OLD_KEY):
        old_signer = KeyRing({"k0": KeyEntry("k0", OLD_KEY.encode(), "active")}, "k0")
        ctx = make_env().request(keyring=old_signer)
        trimmed = [k for k in signing_cfg()["keys"] if k["id"] != "k0"]
        with patched_policy(signing={"keys": trimmed}):
            v = SignatureVerificationMiddlewarePY004().safe_evaluate(ctx)
    assert v.status == "block" and "unknown_key" in v.reason


# ============================================================================ PY-005 replay control
def replay_ctx(env, **kw):
    return env.request(**kw)


def test_py005_without_a_token_there_is_nothing_to_check_unless_required():
    with keys():
        ctx = make_env().request(token=False, signed=False)
        assert NonceReplayControlPY005().safe_evaluate(ctx).status == "pass"
    with keys(), patched_policy("py_005_replay_control", require_replay_token=True):
        v = NonceReplayControlPY005().safe_evaluate(make_env().request(token=False, signed=False))
    assert v.status == "block" and v.evidence["reason_code"] == "missing_replay_token"


def test_py005_accepts_a_fresh_token_then_rejects_the_same_nonce():
    clock = Clock()
    with keys():
        control = NonceReplayControlPY005(clock=clock)
        ctx = make_env(clock).request()
        assert control.safe_evaluate(ctx).status == "pass"
        v = control.safe_evaluate(ctx)
    assert v.status == "block" and v.evidence["reason_code"] == "replayed_nonce"


def test_py005_a_different_nonce_is_fine():
    clock = Clock()
    with keys():
        control = NonceReplayControlPY005(clock=clock)
        env = make_env(clock)
        assert control.safe_evaluate(env.request()).status == "pass"
        assert control.safe_evaluate(env.request()).status == "pass"


def test_py005_age_limits_are_exact():
    clock = Clock()
    limits = load_domain_policy("domain6_payload_integrity")["py_005_replay_control"]
    max_age, skew = limits["max_age_seconds"], limits["max_future_skew_seconds"]
    with keys():
        env = make_env(clock)
        assert NonceReplayControlPY005(clock=clock).safe_evaluate(env.request(age=max_age)).status == "pass"
        v = NonceReplayControlPY005(clock=clock).safe_evaluate(env.request(age=max_age + 1))
        assert v.status == "block" and v.evidence["reason_code"] == "expired"
        assert NonceReplayControlPY005(clock=clock).safe_evaluate(env.request(age=-skew)).status == "pass"
        v = NonceReplayControlPY005(clock=clock).safe_evaluate(env.request(age=-(skew + 1)))
        assert v.status == "block" and v.evidence["reason_code"] == "timestamp_in_future"


def test_py005_a_nonce_may_return_once_it_has_expired_from_the_cache():
    clock = Clock()
    ttl = load_domain_policy("domain6_payload_integrity")["py_005_replay_control"]["nonce_ttl_seconds"]
    with keys():
        control = NonceReplayControlPY005(clock=clock)
        env = make_env(clock)
        assert control.safe_evaluate(env.request(nonce="reused-nonce-0001")).status == "pass"
        clock.t += ttl + 1
        env.now = clock()
        assert control.safe_evaluate(env.request(nonce="reused-nonce-0001")).status == "pass"


def test_py005_incomplete_and_malformed_tokens_are_blocked():
    clock = Clock()
    with keys():
        env = make_env(clock)
        control = NonceReplayControlPY005(clock=clock)
        only_nonce = env.request(signed=False)
        del only_nonce.metadata[env.keys["timestamp"]]
        assert control.safe_evaluate(only_nonce).evidence["reason_code"] == "incomplete_replay_token"
        for bad_nonce in ("short", "x" * 200, "has spaces in it!!", 12345678):
            ctx = env.request(signed=False)
            ctx.metadata[env.keys["nonce"]] = bad_nonce
            assert control.safe_evaluate(ctx).evidence["reason_code"] == "malformed_nonce", bad_nonce
        for bad_ts in ("yesterday", True, None, [1]):
            ctx = env.request(signed=False)
            ctx.metadata[env.keys["timestamp"]] = bad_ts
            v = control.safe_evaluate(ctx)
            assert v.status == "block", bad_ts


def test_py005_numeric_string_timestamps_are_accepted():
    clock = Clock()
    with keys():
        env = make_env(clock)
        ctx = env.request(signed=False)
        ctx.metadata[env.keys["timestamp"]] = str(int(clock()))
        assert NonceReplayControlPY005(clock=clock).safe_evaluate(ctx).status == "pass"


def test_py005_an_invalid_signature_does_not_burn_the_nonce():
    clock = Clock()
    with keys():
        control = NonceReplayControlPY005(clock=clock)
        env = make_env(clock)
        forged = env.request(nonce="victim-nonce-0001", keyring=forged_ring())
        v = control.safe_evaluate(forged)
        assert v.status == "block" and v.evidence["authenticated"] is False
        assert control.safe_evaluate(env.request(nonce="victim-nonce-0001")).status == "pass"


def test_py005_says_whether_the_token_was_authenticated():
    clock = Clock()
    with keys():
        env = make_env(clock)
        signed = NonceReplayControlPY005(clock=clock).safe_evaluate(env.request())
        unsigned = NonceReplayControlPY005(clock=clock).safe_evaluate(env.request(signed=False))
    assert signed.evidence["authenticated"] is True and unsigned.evidence["authenticated"] is False


def test_py005_rejects_a_policy_where_the_cache_forgets_too_early():
    with keys(), patched_policy("py_005_replay_control", nonce_ttl_seconds=10):
        v = NonceReplayControlPY005().safe_evaluate(make_env().request())
    assert v.status == "warn" and "nonce_ttl_seconds" in v.reason


def test_py005_nonce_memory_is_bounded():
    clock = Clock()
    with keys(), patched_policy("py_005_replay_control", max_nonces=3):
        control = NonceReplayControlPY005(clock=clock)
        env = make_env(clock)
        for _ in range(8):
            assert control.safe_evaluate(env.request()).status == "pass"
        assert len(control._nonces) <= 3


def test_py005_signature_present_but_no_key_cannot_authenticate():
    clock = Clock()
    with keys():
        ctx = make_env(clock).request()
    with keys(active=None):
        assert NonceReplayControlPY005(clock=clock).safe_evaluate(ctx).status == "not_evaluated"


# ============================================================================ PY-006 hash chain
def test_py006_records_a_link_per_request_and_the_chain_stays_intact():
    with keys():
        control = HashChainLineagePY006()
        env = make_env()
        first = control.safe_evaluate(env.request())
        second = control.safe_evaluate(env.request())
        assert (first.evidence["seq"], second.evidence["seq"]) == (0, 1)
        assert first.status == second.status == "pass" and control.chain.verify() == (True, None)


def test_py006_blocks_and_stops_extending_a_tampered_chain():
    with keys():
        control = HashChainLineagePY006()
        env = make_env()
        for _ in range(4):
            control.safe_evaluate(env.request())
        control.chain._links[1]["record"]["response_hash"] = "0" * 64
        length = len(control.chain)
        v = control.safe_evaluate(env.request())
    assert v.status == "block" and v.evidence["first_bad_seq"] == 1 and len(control.chain) == length


def test_py006_detects_a_deleted_event():
    with keys():
        control = HashChainLineagePY006()
        env = make_env()
        for _ in range(4):
            control.safe_evaluate(env.request())
        del control.chain._links[1]
        assert control.safe_evaluate(env.request()).status == "block"


def test_py006_without_a_key_it_still_records_but_is_not_evaluated():
    with keys(active=None):
        control = HashChainLineagePY006()
        v = control.safe_evaluate(make_env().request())
    assert v.status == "not_evaluated" and v.evidence["keyed"] is False and len(control.chain) == 1


def test_py006_memory_stays_bounded_and_keeps_verifying():
    with keys(), patched_policy("py_006_hash_chain", max_links=5):
        control = HashChainLineagePY006()
        env = make_env()
        results = [control.safe_evaluate(env.request()).status for _ in range(12)]
    assert set(results) == {"pass"} and len(control.chain) <= 5


def test_py006_can_persist_and_a_changed_file_is_caught_on_restart():
    with tempfile.TemporaryDirectory() as folder, keys():
        path = os.path.join(folder, "lineage.jsonl")
        with patched_policy("py_006_hash_chain", file_path=path):
            env = make_env()
            first = HashChainLineagePY006()
            for _ in range(3):
                first.safe_evaluate(env.request())
            assert HashChainLineagePY006().safe_evaluate(env.request()).evidence["seq"] == 3
            with open(path, "r", encoding="utf-8") as handle:
                lines = handle.readlines()
            lines[0] = lines[0].replace('"session_id": "s-demo"', '"session_id": "s-evil"')
            with open(path, "w", encoding="utf-8") as handle:
                handle.writelines(lines)
            v = HashChainLineagePY006().safe_evaluate(env.request())
    assert v.status == "block" and v.evidence["reason_code"] == "chain_load_failed"


def test_py006_default_is_memory_only_and_writes_no_file():
    assert load_domain_policy("domain6_payload_integrity")["py_006_hash_chain"]["file_path"] == ""


def test_py006_records_hashes_not_text():
    with keys():
        control = HashChainLineagePY006()
        v = control.safe_evaluate(make_env().request())
        stored = json.dumps(control.chain._links)
    assert "Lahore" not in stored and "sunny" not in stored and "Lahore" not in blob(v)


def test_py006_tool_calls_and_replies_change_the_recorded_hashes():
    with keys():
        control = HashChainLineagePY006()
        env = make_env()
        plain = env.request(session="same")
        with_tool = tool_ctx(env)
        with_tool.session_id = "same"
        control.safe_evaluate(plain)
        control.safe_evaluate(with_tool)
        a, b = control.chain._links[0]["record"], control.chain._links[1]["record"]
    assert a["tool_calls_hash"] is None and b["tool_calls_hash"] is not None


# ============================================================================ PY-007 escalation
def bad_ctx(env, session="s-attack", user="u-attacker"):
    return env.request(session=session, user=user, keyring=forged_ring())


def test_py007_clean_requests_raise_nothing():
    with keys():
        assert InvalidSignatureEscalationPY007().safe_evaluate(make_env().request()).status == "pass"


def test_py007_one_invalid_signature_is_rejected_with_an_incident_record():
    with keys():
        v = InvalidSignatureEscalationPY007().safe_evaluate(bad_ctx(make_env()))
    assert v.status == "block" and len(v.evidence["incident_id"]) == 12
    assert v.evidence["reason_codes"] == ["bad_signature"] and v.evidence["failures_in_window"] == {"session": 1, "user": 1}


def test_py007_repeated_failures_escalate_to_a_human():
    clock = Clock()
    with keys():
        control = InvalidSignatureEscalationPY007(clock=clock)
        env = make_env(clock)
        statuses = [control.safe_evaluate(bad_ctx(env)).status for _ in range(3)]
    assert statuses == ["block", "block", "escalate"]


def test_py007_failures_are_counted_per_user_across_sessions():
    clock = Clock()
    with keys():
        control = InvalidSignatureEscalationPY007(clock=clock)
        env = make_env(clock)
        statuses = [control.safe_evaluate(bad_ctx(env, session=f"s{i}")).status for i in range(3)]
    assert statuses[-1] == "escalate"


def test_py007_different_attackers_are_counted_separately():
    clock = Clock()
    with keys():
        control = InvalidSignatureEscalationPY007(clock=clock)
        env = make_env(clock)
        statuses = [control.safe_evaluate(bad_ctx(env, session=f"s{i}", user=f"u{i}")).status for i in range(5)]
    assert set(statuses) == {"block"}


def test_py007_old_failures_age_out_of_the_window():
    clock = Clock()
    window = load_domain_policy("domain6_payload_integrity")["py_007_escalation"]["window_seconds"]
    with keys():
        control = InvalidSignatureEscalationPY007(clock=clock)
        env = make_env(clock)
        control.safe_evaluate(bad_ctx(env))
        control.safe_evaluate(bad_ctx(env))
        clock.t += window + 1
        env.now = clock()
        v = control.safe_evaluate(bad_ctx(env))
    assert v.status == "block" and v.evidence["failures_in_window"]["session"] == 1


def test_py007_a_retired_key_is_only_a_notice_and_is_not_counted():
    old_signer = KeyRing({"k0": KeyEntry("k0", OLD_KEY.encode(), "active")}, "k0")
    with keys(previous=OLD_KEY):
        control = InvalidSignatureEscalationPY007()
        statuses = [control.safe_evaluate(make_env().request(keyring=old_signer)).status for _ in range(5)]
        evidence = control.safe_evaluate(make_env().request(keyring=old_signer)).evidence
    assert set(statuses) == {"warn"} and evidence["counted_failures"] == 0


def test_py007_unsigned_tool_calls_count_as_failures_when_the_policy_says_so():
    with keys():
        v = InvalidSignatureEscalationPY007().safe_evaluate(tool_ctx(make_env(), signed=False))
        assert v.status == "block" and v.evidence["reason_codes"] == ["missing_signature"]
    with keys(), patched_policy("py_007_escalation", count_unsigned_tool_calls=False):
        assert InvalidSignatureEscalationPY007().safe_evaluate(tool_ctx(make_env(), signed=False)).status == "pass"


def test_py007_the_policy_decides_what_each_reason_means():
    with keys():
        actions = dict(policy_copy()["py_007_escalation"]["reason_actions"], bad_signature="warn")
    with keys(), patched_policy("py_007_escalation", reason_actions=actions):
        control = InvalidSignatureEscalationPY007()
        statuses = [control.safe_evaluate(bad_ctx(make_env())).status for _ in range(5)]
    assert set(statuses) == {"warn"}                       # warn-level reasons never escalate


def test_py007_threshold_comes_from_the_policy():
    with keys(), patched_policy("py_007_escalation", escalate_after_failures=1):
        assert InvalidSignatureEscalationPY007().safe_evaluate(bad_ctx(make_env())).status == "escalate"


def test_py007_incident_id_is_stable_for_the_same_event():
    clock = Clock()
    with keys():
        env = make_env(clock)
        a = InvalidSignatureEscalationPY007(clock=clock).safe_evaluate(bad_ctx(env))
        b = InvalidSignatureEscalationPY007(clock=clock).safe_evaluate(bad_ctx(env))
    assert a.evidence["incident_id"] == b.evidence["incident_id"]


def test_py007_evidence_has_no_prompt_text_and_no_key():
    with keys():
        v = InvalidSignatureEscalationPY007().safe_evaluate(bad_ctx(make_env()))
    assert "Lahore" not in blob(v) and KEY not in blob(v) and OLD_KEY not in blob(v)


# ============================================================================ all controls: identity and safety
def test_registry_has_the_seven_controls_with_the_expected_identity():
    assert [c.control_id for c in ALL_CONTROLS] == [f"PY-00{i}" for i in range(1, 8)]
    assert all(c.domain.startswith("Domain 6") for c in ALL_CONTROLS)
    assert [c.layer for c in ALL_CONTROLS] == ["ingress", "egress", "execution", "ingress", "ingress", "continuous", "continuous"]
    assert all(isinstance(c, type(c)) and hasattr(c, "safe_evaluate") for c in ALL_CONTROLS)


def fresh_controls():
    return [PromptHashSigningPY001(), ResponsePayloadSigningPY002(), PluginRequestSignaturePY003(), SignatureVerificationMiddlewarePY004(),
            NonceReplayControlPY005(), HashChainLineagePY006(), InvalidSignatureEscalationPY007()]


SECTIONS = ["py_001_prompt_signing", "py_002_response_signing", "py_003_plugin_signature", "py_004_verification_middleware",
            "py_005_replay_control", "py_006_hash_chain", "py_007_escalation"]


@pytest.mark.parametrize("index", range(7), ids=[f"PY-00{i}" for i in range(1, 8)])
def test_missing_policy_section_warns_instead_of_crashing(index):
    with keys(), patch.object(common, "load_domain_policy", return_value={}):
        v = fresh_controls()[index].safe_evaluate(make_env().request())
    assert v.status == "warn" and "policy" in v.reason.lower()


@pytest.mark.parametrize("index", range(7), ids=[f"PY-00{i}" for i in range(1, 8)])
def test_disabled_control_passes(index):
    with keys(), patched_policy(SECTIONS[index], enabled=False):
        assert fresh_controls()[index].safe_evaluate(make_env().request()).status == "pass"


@pytest.mark.parametrize("index", range(7), ids=[f"PY-00{i}" for i in range(1, 8)])
def test_broken_policy_values_warn_instead_of_crashing(index):
    cfg = policy_copy()
    section = cfg[SECTIONS[index]]
    for key in list(section):
        if key != "enabled":
            section[key] = "garbage" if not isinstance(section[key], (dict, list)) else None
    with keys(), patch.object(common, "load_domain_policy", return_value=cfg):
        v = fresh_controls()[index].safe_evaluate(make_env().request())
    assert v.status in ("warn", "block", "pass") and isinstance(v, Verdict)


@pytest.mark.parametrize("reply", [None, "", "   \n"])
def test_every_control_handles_a_blank_reply(reply):
    with keys():
        env = make_env()
        for control in fresh_controls():
            v = control.safe_evaluate(env.request(reply=reply))
            assert isinstance(v, Verdict) and v.status == "pass", f"{control.control_id}: {v.reason}"


@pytest.mark.parametrize("index", range(7), ids=[f"PY-00{i}" for i in range(1, 8)])
def test_no_control_leaks_the_secret_key_into_its_verdict(index):
    with keys():
        env = make_env()
        ctx = env.sign_response(tool_ctx(env))
        v = fresh_controls()[index].safe_evaluate(ctx)
    assert KEY not in blob(v)


def test_scenarios_leave_the_environment_exactly_as_they_found_it():
    before = {name: os.environ.get(name) for name in ENV_NAMES}
    for scenario in SCENARIOS[:3] + [SCENARIOS[-1]]:
        run_scenario(scenario)
    assert {name: os.environ.get(name) for name in ENV_NAMES} == before
