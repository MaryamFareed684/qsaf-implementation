"""
domains/domain8_data_governance/controls/dg_007_sensitive_data_auto_deletion.py

QSAF-DG-007: Sensitive data auto-deletion (auditable, egress).
Technique: automatic deletion by classification label, with verification.

What it does, in plain words:
  Some data should not be kept at all once it has served its purpose. Records whose label is on the policy list
  (default: "restricted", for example a card number or a secret) are deleted AUTOMATICALLY, with no human step:
     - delete_after_seconds = 0  (default): deleted as soon as the request has been processed,
     - a later time: the record's expiry is shortened to that time (it can never be lengthened) and deleted when due.
  Deletion goes through the host's registered store adapter and is VERIFIED. This works independently of DG-001, so
  it does not matter which control runs first.
  If sensitive data could not be deleted (store failed, or not registered) the control ESCALATES: leaving restricted data
  behind is exactly what this control exists to prevent.

Evidence holds labels and counts only, never the data.
"""

import time

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain8_data_governance.common import (
    DOMAIN_NAME, build_record, classify_context, default_state, label_for_kind, load_policy, parse_refs, pseudonymise,
    purge_records,
)

POLICY_KEY = "dg_007_sensitive_auto_deletion"


class SensitiveDataAutoDeletionDG007(Control):
    control_id = "DG-007"
    domain = DOMAIN_NAME
    layer = "egress"

    def __init__(self, state=None, clock=None):
        super().__init__()
        self._state_override = state
        self._clock = clock or time.time

    @property
    def state(self):
        return self._state_override or default_state()

    def evaluate(self, ctx: RequestContext) -> Verdict:
        gov, cfg = load_policy(POLICY_KEY)
        if not gov or not cfg:
            return self._verdict("warn", 0.5, f"DG-007 policy section '{POLICY_KEY}' (or 'governance') is missing from policy.yaml; sensitive data was not auto-deleted.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "DG-007 is disabled in policy.yaml.", {})
        try:
            labels = gov["classification"]["labels"]
            delete_labels = [str(label) for label in cfg["labels"]]
            delay = float(cfg["delete_after_seconds"])
            max_per_request = int(cfg["max_per_request"])
            if delay < 0 or any(label not in labels for label in delete_labels):
                raise ValueError("bad label list or negative delay")
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"DG-007 policy values are invalid ({type(exc).__name__}); sensitive data was not auto-deleted.", {})

        now = self._clock()
        state = self.state
        info = classify_context(ctx, gov)
        refs, problems = parse_refs(ctx, gov)
        subject_ref, _ = pseudonymise(ctx.user_id, gov)

        sensitive = 0
        for ref in refs:
            label = label_for_kind(info, ref["kind"])
            if label in delete_labels:
                state.ledger.upsert(build_record(ref, label, now, now + delay, ctx, subject_ref), labels)   # shortens, never lengthens
                sensitive += 1

        due = [r for r in state.ledger.expired(now) if r.label in delete_labels][:max_per_request]
        result = purge_records(state, due, now, "sensitive_auto_delete")
        scheduled = len([r for r in state.ledger.active() if r.label in delete_labels])

        evidence = {"labels_watched": delete_labels, "sensitive_references": sensitive, "deleted": len(result.deleted),
                    "failed": len(result.failed), "unmanaged": len(result.unmanaged), "scheduled": scheduled,
                    "highest_label": info.overall}
        if problems:
            evidence["reference_problems"] = problems

        if result.failed or result.unmanaged:
            parts = []
            if result.failed:
                parts.append(f"{len(result.failed)} could not be deleted")
            if result.unmanaged:
                parts.append(f"{len(result.unmanaged)} are in a store Domain 8 cannot reach")
            return self._verdict("escalate", 0.9, f"Sensitive data was NOT fully deleted: {'; '.join(parts)}. A human must remove it.", evidence)
        if result.deleted:
            return self._verdict("pass", 0.0, f"{len(result.deleted)} sensitive record(s) ({'/'.join(delete_labels)}) deleted automatically and verified.", evidence)
        if scheduled:
            return self._verdict("pass", 0.0, f"{scheduled} sensitive record(s) are scheduled for deletion.", evidence)
        return self._verdict("pass", 0.0, "No data at the auto-delete level in this exchange.", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
