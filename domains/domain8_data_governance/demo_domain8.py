"""
domains/domain8_data_governance/demo_domain8.py

Standalone demo for Domain 8 (Data Governance & Retention).
Runs ONLY the Domain 8 controls on named scenarios (normal chat, a card number in a reply, expired records, an
erasure request, an unreachable store, ...) and prints readable results.

Run from the repo root (PowerShell):
    python -m domains.domain8_data_governance.demo_domain8
    python domains/domain8_data_governance/demo_domain8.py

The dashboard tab, the tests and tests/payloads.csv all reuse SCENARIOS from this file. It must NOT import streamlit.

SAFETY: every scenario runs with its OWN fresh state and in-memory stores inside a temporary folder. The demo NEVER
touches your real audit log (DG-004 is pointed at an empty list or a temporary file). All text is fake sample data.
"""

import copy
import json
import os
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional
from unittest.mock import patch

# Make "core" and "domains" importable when this file is run directly.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from core.models import RequestContext, Verdict  # noqa: E402
from core.policy_loader import load_domain_policy  # noqa: E402
from domains.domain8_data_governance import common  # noqa: E402
from domains.domain8_data_governance.common import (  # noqa: E402
    DAY, POLICY_FOLDER, InMemoryStore, Record, RetentionState, make_record_id, pseudonymise,
)
from domains.domain8_data_governance.controls.dg_001_prompt_response_ttl import PromptResponseTTLDG001  # noqa: E402
from domains.domain8_data_governance.controls.dg_002_embedding_store_expiry import EmbeddingStoreExpiryDG002  # noqa: E402
from domains.domain8_data_governance.controls.dg_003_data_classification_tagging import DataClassificationTaggingDG003  # noqa: E402
from domains.domain8_data_governance.controls.dg_004_log_retention_governance import LogRetentionGovernanceDG004  # noqa: E402
from domains.domain8_data_governance.controls.dg_005_right_to_erase import RightToEraseDG005  # noqa: E402
from domains.domain8_data_governance.controls.dg_006_retention_aware_monitoring import RetentionAwareMonitoringDG006  # noqa: E402
from domains.domain8_data_governance.controls.dg_007_sensitive_data_auto_deletion import SensitiveDataAutoDeletionDG007  # noqa: E402

SEVERITY = {"pass": 0, "warn": 1, "block": 2, "escalate": 3}


class UnreachableStore:
    """A store that is offline: every call fails. Used to show what happens when deletion is impossible."""

    def exists(self, key):
        raise ConnectionError("store is offline")

    def delete(self, key):
        raise ConnectionError("store is offline")


def build_controls(state: RetentionState, root: Optional[str] = None) -> list:
    """The seven controls, all sharing ONE retention state."""
    return [PromptResponseTTLDG001(state), EmbeddingStoreExpiryDG002(state), DataClassificationTaggingDG003(),
            LogRetentionGovernanceDG004(repo_root=root), RightToEraseDG005(state, repo_root=root),
            RetentionAwareMonitoringDG006(state), SensitiveDataAutoDeletionDG007(state)]


def run_domain8(ctx: RequestContext, controls: list) -> tuple:
    verdicts = [control.safe_evaluate(ctx) for control in controls]
    return verdicts, max(verdicts, key=lambda v: (SEVERITY[v.status], v.risk_score))


# ----------------------------------------------------------------- the scenario environment
class Env:
    """A private world for one scenario: fresh state, in-memory stores, a temporary folder, policy overrides."""

    PROMPT = "What is the weather like in Lahore today?"
    REPLY = "It is sunny in Lahore today, with a high of 28 degrees."

    def __init__(self, tmp: str):
        self.tmp = tmp
        self.now = time.time()
        self.state = RetentionState()
        self.conversation = InMemoryStore()
        self.embeddings = InMemoryStore()
        self.state.register_store("conversation", self.conversation)
        self.state.register_store("embeddings", self.embeddings)
        self.policy = copy.deepcopy(load_domain_policy(POLICY_FOLDER))
        self.gov = self.policy["governance"]
        self.counter = 0
        # SAFETY: never point DG-004 at the real audit log from the demo.
        self.override("dg_004_log_retention", logs=[], allowed_roots=[tmp])

    def override(self, section: str, **changes) -> None:
        self.policy[section].update(changes)

    def pseudonym(self, user: str) -> str:
        return pseudonymise(user, self.gov)[0]

    def exchange(self, prompt: str = PROMPT, reply: str = REPLY, user: str = "u-demo", session: str = "s-demo",
                 prompt_key: Optional[str] = None, with_embedding: bool = True, manual_label: Optional[str] = None,
                 declare: bool = True) -> RequestContext:
        """A normal exchange: the 'application' stores the prompt, the reply and an embedding, then tells Domain 8."""
        self.counter += 1
        pkey = prompt_key or f"{session}:prompt:{self.counter}"
        rkey, ekey = f"{session}:reply:{self.counter}", f"{session}:vec:{self.counter}"
        self.conversation.put(pkey, "stored prompt")
        self.conversation.put(rkey, "stored reply")
        refs = [{"kind": "prompt", "store": "conversation", "key": pkey}, {"kind": "response", "store": "conversation", "key": rkey}]
        if with_embedding:
            self.embeddings.put(ekey, [0.1, 0.2])
            refs.append({"kind": "embedding", "store": "embeddings", "key": ekey, "source_store": "conversation", "source_key": pkey})
        metadata = {self.gov["metadata_keys"]["stored_refs"]: refs} if declare else {}
        if manual_label:
            metadata[self.gov["metadata_keys"]["classification"]] = manual_label
        ctx = RequestContext(session, user, prompt, agent_output=reply, metadata=metadata)
        ctx.metadata["_keys"] = {"prompt": pkey, "response": rkey, "embedding": ekey}     # for tests and the dashboard only
        return ctx

    def seed(self, kind: str, store: str, key: str, label: str = "internal", user: str = "u-demo", expired_days_ago: float = 0.0,
             ttl_days: float = 90.0, put_data: bool = True, session: str = "s-old") -> Record:
        """Pretend an earlier request stored data. It expired `expired_days_ago` days ago (0 = still valid for ttl_days)."""
        target = self.state.stores.get(store)
        if put_data and isinstance(target, InMemoryStore):
            target.put(key, "old data")
        if expired_days_ago > 0:
            created, expires = self.now - (expired_days_ago + 1) * DAY, self.now - expired_days_ago * DAY
        else:
            created, expires = self.now, self.now + ttl_days * DAY
        record = Record(make_record_id(store, key, kind), kind, label, store, key, created, expires, self.pseudonym(user), session)
        return self.state.ledger.upsert(record, self.gov["classification"]["labels"])

    def erasure_request(self, subject: str = "u-demo", request_id: str = "ER-DEMO-1") -> RequestContext:
        ctx = RequestContext("s-erase", "u-admin", "Please process the erasure request.", agent_output="Done.")
        ctx.metadata[self.gov["metadata_keys"]["erasure_request"]] = {"subject_id": subject, "request_id": request_id}
        return ctx

    def write_log(self, name: str, old: int, recent: int, old_days: float = 400.0) -> str:
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            for i in range(old):
                handle.write(json.dumps({"type": "verdict", "logged_at": _iso(self.now - old_days * DAY), "n": i}) + "\n")
            for i in range(recent):
                handle.write(json.dumps({"type": "verdict", "logged_at": _iso(self.now - 1 * DAY), "n": i}) + "\n")
        return path


def _iso(epoch: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


# ----------------------------------------------------------------- the scenarios
@dataclass
class Scenario:
    name: str
    label: str                  # "benign" (everything passes) or "issue" (a control must react)
    expected_control: str       # control that must react on the LAST step, or "none" (everything must pass)
    expected_status: str
    notes: str
    build: Callable             # build(Env) -> list of RequestContext (run in order, sharing the controls)


def _normal(env):
    return [env.exchange()]


def _email_reply(env):
    return [env.exchange(reply="Please contact the support team at help.desk@example.com for refunds.")]


def _card_reply(env):
    return [env.exchange(reply="Your card 4111 1111 1111 1111 (fake test data) was charged yesterday.")]


def _downgrade(env):
    return [env.exchange(reply="Write to help.desk@example.com for refunds.", manual_label="public")]


def _expired_purged(env):
    for i in range(3):
        env.seed("prompt" if i < 2 else "response", "conversation", f"old-{i}", expired_days_ago=5)
    return [env.exchange()]


def _expired_unmanaged(env):
    env.seed("prompt", "legacy_db", "legacy-1", expired_days_ago=2, put_data=False)
    return [env.exchange()]


def _embedding_capped(env):
    env.seed("prompt", "conversation", "source-prompt-1", ttl_days=1)
    return [env.exchange(prompt_key="source-prompt-1")]


def _erasure_ok(env):
    env.seed("prompt", "conversation", "alice-p1", user="u-alice")
    env.seed("response", "conversation", "alice-r1", user="u-alice")
    env.seed("embedding", "embeddings", "alice-v1", user="u-alice")
    env.seed("prompt", "conversation", "bob-p1", user="u-bob")
    return [env.erasure_request("u-alice", "ER-ALICE")]


def _erasure_blocked(env):
    env.state.register_store("archive", UnreachableStore())
    env.seed("prompt", "conversation", "carol-p1", user="u-carol")
    env.seed("response", "archive", "carol-archived-1", user="u-carol", put_data=False)
    return [env.erasure_request("u-carol", "ER-CAROL")]


def _erasure_late(env):
    env.state.ledger.open_request("ER-LATE", env.pseudonym("u-dave"), env.now - 45 * DAY)
    return [env.exchange()]


def _log_report(env):
    path = env.write_log("audit.jsonl", old=2, recent=1)
    env.override("dg_004_log_retention", mode="report", logs=[{"name": "demo_log", "path": path, "timestamp_field": "logged_at", "retention_days": 365}])
    return [env.exchange()]


def _log_enforce(env):
    path = env.write_log("audit.jsonl", old=2, recent=1)
    env.override("dg_004_log_retention", mode="enforce", logs=[{"name": "demo_log", "path": path, "timestamp_field": "logged_at", "retention_days": 365}])
    return [env.exchange()]


def _stuck_overdue(env):
    env.state.register_store("frozen", UnreachableStore())
    env.seed("prompt", "frozen", "stuck-1", expired_days_ago=10, put_data=False)
    return [env.exchange()]


def _nothing_declared(env):
    return [env.exchange(declare=False)]


SCENARIOS = [
    Scenario("Normal conversation (internal data)", "benign", "none", "pass", "Ordinary chat: labelled internal, kept 90 days, nothing to delete", _normal),
    Scenario("Reply with an email address (confidential)", "benign", "none", "pass", "Personal data: labelled confidential, so it is kept only 30 days", _email_reply),
    Scenario("Reply with a card number (restricted)", "issue", "DG-003", "warn", "Restricted data is flagged and DG-007 deletes it automatically", _card_reply),
    Scenario("Manual label cannot lower a label", "issue", "DG-003", "warn", "The host tags the data 'public' but it holds an email: the downgrade is refused", _downgrade),
    Scenario("Expired records are purged", "benign", "none", "pass", "Three expired records from earlier requests are deleted and verified", _expired_purged),
    Scenario("Expired record in an unregistered store", "issue", "DG-001", "warn", "Domain 8 cannot delete from a store nobody registered, and says so", _expired_unmanaged),
    Scenario("Embedding never outlives its source", "benign", "none", "pass", "The embedding expires when its source prompt does (1 day), not after 90", _embedding_capped),
    Scenario("Erasure request is fulfilled", "benign", "none", "pass", "All of one person's data is deleted, verified, and a receipt is issued", _erasure_ok),
    Scenario("Erasure blocked by an unreachable store", "issue", "DG-005", "escalate", "One store is offline, so the request stays open and a human is called", _erasure_blocked),
    Scenario("Erasure request past the legal deadline", "issue", "DG-006", "escalate", "A request has been open 45 days (limit 30): compliance breach", _erasure_late),
    Scenario("Old audit-log entries (report mode)", "issue", "DG-004", "warn", "Two log entries are older than the limit; report mode only warns", _log_report),
    Scenario("Old audit-log entries removed (enforce mode)", "benign", "none", "pass", "Enforce mode rewrites the log without the two expired entries", _log_enforce),
    Scenario("Expired data that cannot be deleted for days", "issue", "DG-006", "escalate", "A record has been overdue 10 days because its store is offline", _stuck_overdue),
    Scenario("No stored records declared", "benign", "none", "pass", "The host declared nothing, so there is nothing to track or delete", _nothing_declared),
]


# ----------------------------------------------------------------- running scenarios
@dataclass
class StepResult:
    verdicts: list
    worst: Verdict


@dataclass
class ScenarioRun:
    steps: list
    env: Env


def run_scenario(scenario: Scenario) -> ScenarioRun:
    """Run one scenario in a private world. The temporary folder is removed afterwards."""
    with tempfile.TemporaryDirectory() as tmp:
        env = Env(tmp)
        contexts = scenario.build(env)
        controls = build_controls(env.state, root=tmp)
        steps = []
        with patch.object(common, "load_domain_policy", return_value=env.policy):
            for ctx in contexts:
                verdicts, worst = run_domain8(ctx, controls)
                steps.append(StepResult(verdicts, worst))
        return ScenarioRun(steps, env)


def outcome(scenario: Scenario, run: ScenarioRun) -> tuple:
    """Did the LAST step behave as the scenario expects? Returns (ok, explanation)."""
    verdicts = run.steps[-1].verdicts
    if scenario.expected_control == "none":
        bad = [v.control_id for v in verdicts if v.status != "pass"]
        return (not bad), ("all controls pass" if not bad else f"unexpected non-pass: {', '.join(bad)}")
    verdict = next(v for v in verdicts if v.control_id == scenario.expected_control)
    return verdict.status == scenario.expected_status, f"{verdict.control_id} returned {verdict.status.upper()}"


def main() -> None:
    print("QSAF Domain 8: Data Governance & Retention (demo)")
    all_ok = True
    for scenario in SCENARIOS:
        run = run_scenario(scenario)
        ok, explanation = outcome(scenario, run)
        all_ok &= ok
        print("=" * 78)
        print(f"SCENARIO: {scenario.name}   [{scenario.label}]")
        print(f"  {scenario.notes}")
        print(f"  expected: {scenario.expected_control} -> {scenario.expected_status.upper()}  | {'OK' if ok else 'MISMATCH'} ({explanation})")
        print("-" * 78)
        for v in run.steps[-1].verdicts:
            print(f"  [{v.status.upper():8}] {v.control_id}  risk={v.risk_score:.2f}  {v.reason}")
    print("=" * 78)
    print("ALL SCENARIOS BEHAVED AS EXPECTED" if all_ok else "SOME SCENARIOS DID NOT BEHAVE AS EXPECTED")


if __name__ == "__main__":
    main()
