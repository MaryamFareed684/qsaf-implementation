"""
domains/domain8_data_governance/controls/dg_006_retention_aware_monitoring.py

QSAF-DG-006: Retention-aware monitoring (auditable, infra).
Technique: a compliance scan of the retention ledger against the policy.

What it does, in plain words:
  It does not delete anything. It WATCHES whether the other controls are doing their job, and reports:
     - overdue records: past their expiry (plus a short grace period) and still not deleted,
     - unmanaged records: kept in a store that was never registered, so Domain 8 cannot delete from it,
     - records with no expiry date at all,
     - open erasure requests, and any that passed the legal deadline (default 30 days).
  Records overdue for a long time (default 7 days) or an erasure request past its deadline are serious: ESCALATE.
  Smaller problems are a WARN. Otherwise PASS, with a short summary (totals by label).

Evidence holds counts, ages, labels and a few example record ids (hashes), never data or keys.
"""

import time

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain8_data_governance.common import DAY, DOMAIN_NAME, default_state, load_policy

POLICY_KEY = "dg_006_retention_monitoring"


class RetentionAwareMonitoringDG006(Control):
    control_id = "DG-006"
    domain = DOMAIN_NAME
    layer = "infra"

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
            return self._verdict("warn", 0.5, f"DG-006 policy section '{POLICY_KEY}' (or 'governance') is missing from policy.yaml; retention was not monitored.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "DG-006 is disabled in policy.yaml.", {})
        try:
            grace = float(cfg["overdue_grace_seconds"])
            critical = float(cfg["critical_overdue_days"]) * DAY
            deadline = float(cfg["erasure_deadline_days"]) * DAY
            sample = int(cfg["sample_size"])
            if grace < 0 or critical < 0 or deadline < 0:
                raise ValueError("limits must not be negative")
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"DG-006 policy values are invalid ({type(exc).__name__}); retention was not monitored.", {})

        now = self._clock()
        state = self.state
        active = state.ledger.active()
        overdue = state.ledger.expired(now, grace=grace)
        critical_overdue = [r for r in overdue if now - r.expires_at >= critical]
        unmanaged = [r for r in active if r.store not in state.stores]
        no_expiry = [r for r in active if r.expires_at is None]
        open_requests = [q for q in state.ledger.requests() if q["completed_at"] is None]
        breached = [q for q in open_requests if now - q["received_at"] >= deadline]

        by_label = {}
        for record in active:
            by_label[record.label] = by_label.get(record.label, 0) + 1
        problem_ids = [r.record_id for r in overdue + unmanaged + no_expiry]
        evidence = {
            "active_records": len(active), "active_by_label": by_label, "deleted_total": state.ledger.deleted_count(),
            "overdue": len(overdue), "critically_overdue": len(critical_overdue), "unmanaged": len(unmanaged),
            "without_expiry": len(no_expiry), "open_erasure_requests": len(open_requests), "erasure_deadline_breaches": len(breached),
            "oldest_overdue_days": round(max((now - r.expires_at) for r in overdue) / DAY, 1) if overdue else None,
            "sample_record_ids": sorted(set(problem_ids))[:sample],
        }

        serious = []
        if critical_overdue:
            serious.append(f"{len(critical_overdue)} record(s) overdue for more than {critical / DAY:g} days")
        if breached:
            serious.append(f"{len(breached)} erasure request(s) past the {deadline / DAY:g}-day deadline")
        if serious:
            return self._verdict("escalate", 0.95, "Retention compliance breach: " + "; ".join(serious) + ".", evidence)

        minor = []
        if overdue:
            minor.append(f"{len(overdue)} record(s) overdue")
        if unmanaged:
            minor.append(f"{len(unmanaged)} record(s) in unregistered stores")
        if no_expiry:
            minor.append(f"{len(no_expiry)} record(s) without an expiry date")
        if minor:
            return self._verdict("warn", 0.5, "Retention issues: " + "; ".join(minor) + ".", evidence)
        return self._verdict("pass", 0.0, f"Retention is in order: {len(active)} active record(s), {len(open_requests)} open erasure request(s), nothing overdue.", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
