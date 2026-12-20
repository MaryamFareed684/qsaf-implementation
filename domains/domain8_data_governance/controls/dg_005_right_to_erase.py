"""
domains/domain8_data_governance/controls/dg_005_right_to_erase.py

QSAF-DG-005: Right-to-erase (GDPR) compliance (auditable, infra).
Technique: pseudonymised subject index + deletion through store adapters + verification + an erasure receipt.

What it does, in plain words:
  When the host passes an erasure request (metadata "domain8_erasure_request" = subject id + request id):
    1. The subject id is turned into a pseudonym; the ledger never held the raw id, only this pseudonym.
    2. EVERY active record linked to that person (prompts, replies, embeddings, ...) is found in the ledger.
    3. Each one is deleted through its registered store adapter and the deletion is VERIFIED.
    4. Optionally (erase_from_logs) the person's sessions are removed from the governed log files.
    5. The ledger entries of the deleted records are scrubbed (no key, no session, no person left).
    6. An ERASURE RECEIPT is produced in the evidence (ids, counts, times, never content) as proof for the audit.
  If any store failed, is not registered, or a log could not be cleaned, the request stays OPEN and the control
  ESCALATES to a human: the legal deadline keeps running (DG-006 watches it).

Limits: it cannot reach copies the host never declared (backups, caches, exports). It does not check WHO is asking:
the host must authenticate the requester before passing the request. Erasing records that Domain 6's hash chain
covers is safe because the chain holds hashes only. Receipts prove what QSAF did, not what the host stores elsewhere.
Evidence holds pseudonym prefixes, counts and store names only.
"""

import hashlib
import time
from pathlib import Path

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain8_data_governance.common import (
    DAY, DOMAIN_NAME, REPO_ROOT, default_state, load_policy, load_section, pseudonymise, purge_records,
    resolve_log_path, rewrite_jsonl,
)

POLICY_KEY = "dg_005_right_to_erase"


def _short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


class RightToEraseDG005(Control):
    control_id = "DG-005"
    domain = DOMAIN_NAME
    layer = "infra"

    def __init__(self, state=None, clock=None, repo_root=None):
        super().__init__()
        self._state_override = state
        self._clock = clock or time.time
        self._repo_root = Path(repo_root) if repo_root else REPO_ROOT

    @property
    def state(self):
        return self._state_override or default_state()

    def evaluate(self, ctx: RequestContext) -> Verdict:
        gov, cfg = load_policy(POLICY_KEY)
        if not gov or not cfg:
            return self._verdict("warn", 0.5, f"DG-005 policy section '{POLICY_KEY}' (or 'governance') is missing from policy.yaml; erasure requests are not handled.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "DG-005 is disabled in policy.yaml.", {})
        try:
            max_records = int(cfg["max_records_per_request"])
            erase_logs = bool(cfg["erase_from_logs"])
            session_field = str(cfg["session_field"])
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"DG-005 policy values are invalid ({type(exc).__name__}); erasure requests are not handled.", {})

        request = ctx.metadata.get(gov["metadata_keys"]["erasure_request"])
        if request is None:
            return self._verdict("pass", 0.0, "No erasure request in this exchange.", {})
        subject = request.get("subject_id") if isinstance(request, dict) else None
        if not (isinstance(subject, str) and 0 < len(subject.strip()) <= 200):
            return self._verdict("warn", 0.5, "Erasure request is malformed: it needs a subject_id. Nothing was deleted.", {"reason_code": "invalid_erasure_request"})
        now = self._clock()
        subject_ref, keyed = pseudonymise(subject.strip(), gov)
        request_id = request.get("request_id")
        if not (isinstance(request_id, str) and 0 < len(request_id.strip()) <= 100):
            request_id = f"auto-{_short(subject_ref + str(int(now // DAY)))}"
        request_id = request_id.strip()

        state = self.state
        state.ledger.open_request(request_id, subject_ref, now)
        found = state.ledger.by_subject(subject_ref)
        batch = found[:max_records]
        sessions = {r.session_id for r in found if r.session_id}
        result = purge_records(state, batch, now, "erasure_request")

        by_store = {}
        for record in batch:
            if record.record_id in result.deleted:
                by_store[record.store] = by_store.get(record.store, 0) + 1

        log_removed, log_problems = 0, []
        if erase_logs and sessions:
            log_cfg = load_section("dg_004_log_retention") or {}
            try:
                for entry in log_cfg.get("logs", []):
                    path = resolve_log_path(str(entry["path"]), [str(r) for r in log_cfg["allowed_roots"]], self._repo_root)
                    if path.exists():
                        log_removed += rewrite_jsonl(path, lambda obj: obj.get(session_field) in sessions)[1]
            except (KeyError, TypeError, ValueError, OSError) as exc:
                log_problems.append(type(exc).__name__)

        state.ledger.scrub(result.deleted)
        backlog = len(state.ledger.by_subject(subject_ref))
        evidence = {
            "request_ref": _short(request_id), "subject_ref": subject_ref[:12], "pseudonym_keyed": keyed,
            "records_found": len(found), "records_deleted": len(result.deleted), "deleted_by_store": by_store,
            "failed": len(result.failed), "unmanaged": len(result.unmanaged), "log_entries_removed": log_removed,
            "backlog_remaining": backlog,
        }
        if log_problems:
            evidence["log_problems"] = log_problems

        if result.failed or result.unmanaged or log_problems:
            parts = []
            if result.failed:
                parts.append(f"{len(result.failed)} record(s) could not be deleted")
            if result.unmanaged:
                parts.append(f"{len(result.unmanaged)} record(s) are in a store Domain 8 cannot reach")
            if log_problems:
                parts.append("a log file could not be cleaned")
            return self._verdict("escalate", 0.9, f"Erasure request {_short(request_id)} is NOT complete: {'; '.join(parts)}. A human must finish it before the legal deadline.", evidence)
        if backlog:
            return self._verdict("warn", 0.4, f"Erasure request {_short(request_id)} is partly done: {len(result.deleted)} record(s) deleted, {backlog} more wait for the next call.", evidence)

        receipt_id = hashlib.sha256(f"{request_id}|{subject_ref}|{len(result.deleted)}|{int(now)}".encode("utf-8")).hexdigest()[:16]
        state.ledger.complete_request(request_id, now, receipt_id)
        evidence.update({"receipt_id": receipt_id, "completed_at": now})
        held = "no records were held for this person" if not found else f"{len(result.deleted)} record(s) deleted and verified"
        return self._verdict("pass", 0.0, f"Erasure request {_short(request_id)} complete: {held}. Receipt {receipt_id}.", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
