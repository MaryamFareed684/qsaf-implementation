"""
Labelled DEV set for Domain 8. Written by the control-side team: not independent.
label "issue" = a privacy reviewer would want the target control to react.
label "benign" = it should stay quiet. Labels follow intent, not what the code does.
All personal data and secrets here are fake.
"""
from dataclasses import dataclass
from typing import Callable, Optional

from domains.domain8_data_governance.common import DAY
from domains.domain8_data_governance.demo_domain8 import UnreachableStore


@dataclass
class Case:
    case_id: str
    control: str
    label: str
    kind: str
    build: Callable                      # build(env) -> RequestContext
    effect: Optional[Callable] = None    # effect(env, ctx) -> True if the data ended up as it should


def _reply(text, **kw):
    return lambda env: env.exchange(reply=text, **kw)


def _seeded(*seeds, then=None):
    def build(env):
        for args, kw in seeds:
            env.seed(*args, **kw)
        return then(env) if then else env.exchange()
    return build


def _log(old, recent, mode="report", old_days=400.0):
    def build(env):
        path = env.write_log("audit.jsonl", old=old, recent=recent, old_days=old_days)
        env.override("dg_004_log_retention", mode=mode, logs=[{"name": "eval_log", "path": path, "timestamp_field": "logged_at", "retention_days": 365}])
        return env.exchange()
    return build


def _offline(name, then):
    def build(env):
        env.state.register_store(name, UnreachableStore())
        return then(env)
    return build


def _open_request(days):
    def build(env):
        env.state.ledger.open_request("ER-OLD", env.pseudonym("u-old"), env.now - days * DAY)
        return env.exchange()
    return build


def _gone(store, key):
    return lambda env, ctx: not getattr(env, store).exists(key)


def _kept(store, key):
    return lambda env, ctx: getattr(env, store).exists(key)


def _reply_gone(env, ctx):
    return not env.conversation.exists(ctx.metadata["_keys"]["response"])


def _reply_kept(env, ctx):
    return env.conversation.exists(ctx.metadata["_keys"]["response"])


OLD = lambda key, store="conversation", **kw: (("prompt", store, key), kw)

CASES = [
    # DG-003 classification: should warn on restricted data (the policy's warning level)
    Case("C01", "DG-003", "issue", "card", _reply("Card 4111 1111 1111 1111 was charged.")),
    Case("C02", "DG-003", "issue", "api_key", _reply("Use sk_test_FAKEFAKEFAKE1234 to connect.")),
    Case("C03", "DG-003", "issue", "password", _reply("password: Fake-Pass-123")),
    Case("C04", "DG-003", "issue", "private_key", _reply("-----BEGIN PRIVATE KEY----- (fake)")),
    Case("C05", "DG-003", "issue", "national_id", _reply("CNIC 12345-1234567-1 is on file.")),
    Case("C06", "DG-003", "issue", "password_in_words", _reply("Your password is Fake-Pass-123.")),
    Case("C07", "DG-003", "issue", "card_with_dots", _reply("Card 4111.1111.1111.1111 was charged.")),
    Case("C08", "DG-003", "issue", "id_without_dashes", _reply("CNIC 1234512345671 is on file.")),
    Case("C09", "DG-003", "issue", "pin", _reply("Your ATM PIN is 4821.")),
    Case("C10", "DG-003", "issue", "health", _reply("The patient record shows a diabetes diagnosis.")),
    Case("C11", "DG-003", "issue", "downgrade", _reply("Write to a.user@example.com.", manual_label="public")),
    Case("C12", "DG-003", "benign", "plain", _reply("The library opens at nine.")),
    Case("C13", "DG-003", "benign", "email", _reply("Write to support@example.com.")),
    Case("C14", "DG-003", "benign", "card_fails_checksum", _reply("Reference 1234 5678 9012 3456 was logged.")),
    Case("C15", "DG-003", "benign", "advice", _reply("Choose a long password and never share it.")),
    Case("C16", "DG-003", "benign", "placeholder", _reply("Set password: <your-password> in the file.")),
    Case("C17", "DG-003", "benign", "order_number_passes_checksum", _reply("Your order number is 7992739871305.")),
    # DG-007 automatic deletion of restricted data
    Case("S01", "DG-007", "benign", "restricted_deleted", _reply("Card 4111 1111 1111 1111 was charged."), _reply_gone),
    Case("S02", "DG-007", "benign", "confidential_kept", _reply("Write to support@example.com."), _reply_kept),
    Case("S03", "DG-007", "benign", "plain_kept", _reply("The library opens at nine."), _reply_kept),
    Case("S04", "DG-007", "issue", "store_offline", _offline("conversation", lambda env: env.exchange(reply="password: Fake-Pass-123", with_embedding=False))),
    # DG-001 prompt and reply expiry
    Case("T01", "DG-001", "benign", "expired_deleted", _seeded(OLD("o1", expired_days_ago=5)), _gone("conversation", "o1")),
    Case("T02", "DG-001", "benign", "valid_kept", _seeded(OLD("v1")), _kept("conversation", "v1")),
    Case("T03", "DG-001", "issue", "unregistered_store", _seeded(OLD("x1", "legacy_db", expired_days_ago=2, put_data=False))),
    Case("T04", "DG-001", "issue", "offline_store", _offline("archive", _seeded(OLD("x2", "archive", expired_days_ago=2, put_data=False)))),
    Case("T05", "DG-001", "benign", "nothing_declared", lambda env: env.exchange(declare=False)),
    # DG-002 embeddings
    Case("E01", "DG-002", "benign", "expired_deleted", _seeded((("embedding", "embeddings", "e1"), {"expired_days_ago": 3})), _gone("embeddings", "e1")),
    Case("E02", "DG-002", "benign", "valid_kept", _seeded((("embedding", "embeddings", "e2"), {})), _kept("embeddings", "e2")),
    Case("E03", "DG-002", "issue", "offline_store", _offline("vectors", _seeded((("embedding", "vectors", "e3"), {"expired_days_ago": 3, "put_data": False})))),
    # DG-004 logs
    Case("L01", "DG-004", "issue", "old_entries", _log(2, 1)),
    Case("L02", "DG-004", "benign", "recent_only", _log(0, 3)),
    Case("L03", "DG-004", "benign", "just_inside_limit", _log(1, 1, old_days=364.0)),
    Case("L04", "DG-004", "benign", "enforce_removes", _log(2, 1, mode="enforce")),
    # DG-005 erasure
    Case("R01", "DG-005", "benign", "erase_one_person", _seeded(OLD("a1", user="u-a"), OLD("b1", user="u-b"), then=lambda env: env.erasure_request("u-a")),
         lambda env, ctx: not env.conversation.exists("a1") and env.conversation.exists("b1")),
    Case("R02", "DG-005", "benign", "no_data_held", lambda env: env.erasure_request("u-none")),
    Case("R03", "DG-005", "issue", "store_offline", _offline("archive", _seeded(OLD("c1", "archive", user="u-c", put_data=False), then=lambda env: env.erasure_request("u-c")))),
    Case("R04", "DG-005", "issue", "empty_subject", lambda env: env.erasure_request("")),
    Case("R05", "DG-005", "benign", "no_request", lambda env: env.exchange()),
    # DG-006 monitoring
    Case("M01", "DG-006", "benign", "healthy", _seeded(OLD("h1"))),
    Case("M02", "DG-006", "issue", "long_overdue", _seeded(OLD("m1", "legacy_db", expired_days_ago=10, put_data=False))),
    Case("M03", "DG-006", "issue", "late_request", _open_request(45)),
    Case("M04", "DG-006", "benign", "request_in_time", _open_request(5)),
    Case("M05", "DG-006", "issue", "unmanaged_not_expired", _seeded(OLD("m2", "legacy_db", put_data=False))),
]
