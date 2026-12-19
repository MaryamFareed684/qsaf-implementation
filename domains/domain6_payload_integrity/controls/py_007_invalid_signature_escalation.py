"""
domains/domain6_payload_integrity/controls/py_007_invalid_signature_escalation.py

QSAF-PY-007: Invalid signature escalation (hybrid, continuous).
Technique: a policy-driven escalation engine.

What it does, in plain words:
  Real-time part: it runs the shared verification middleware over the request. Each failure has a REASON
  CODE (bad_signature, unknown_key, alg_not_allowed, malformed, ...), and policy.yaml says what each code
  means: block (reject the request) or warn (a notice, such as a retired key).
  Auditable part: every blocking failure is counted per session and per user inside a time window. One
  failure rejects the request and produces an INCIDENT record in the evidence (so it lands in the shared
  audit log). Repeated failures (policy: escalate_after_failures inside window_seconds) ESCALATE to a human
  reviewer, because repeated bad signatures look like probing or an active attack.

Limits: the counters are in memory (lost on restart). This control sits on the "continuous" layer, so the
calling application must run that layer after EVERY request, including blocked ones; otherwise failures that
were blocked earlier are never counted. Evidence holds reason codes, counts and an incident id only.
"""

import time

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain6_payload_integrity.common import (
    DOMAIN_NAME, FailureTracker, load_keyring, load_policy, sha256_hex, verify_all,
)

POLICY_KEY = "py_007_escalation"


class InvalidSignatureEscalationPY007(Control):
    control_id = "PY-007"
    domain = DOMAIN_NAME
    layer = "continuous"
    always_run = True   # must see every request, also after an earlier continuous control (PY-006) blocked

    def __init__(self, clock=None):
        """clock: optional callable returning seconds. Tests pass a fake one."""
        super().__init__()
        self._clock = clock or time.time
        self._tracker = None

    def evaluate(self, ctx: RequestContext) -> Verdict:
        signing, cfg = load_policy(POLICY_KEY)
        if not signing or not cfg:
            return self._verdict("warn", 0.5, f"PY-007 policy section '{POLICY_KEY}' (or 'signing') is missing from policy.yaml; signatures were not checked.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "PY-007 is disabled in policy.yaml.", {})
        try:
            window = float(cfg["window_seconds"])
            threshold = int(cfg["escalate_after_failures"])
            max_subjects = int(cfg["max_tracked_subjects"])
            count_unsigned = bool(cfg["count_unsigned_tool_calls"])
            default_action = str(cfg["default_action"])
            actions = {str(k): str(v) for k, v in cfg["reason_actions"].items()}
            keyring = load_keyring(signing)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            return self._verdict("warn", 0.5, f"PY-007 policy values are invalid ({type(exc).__name__}); signatures were not checked.", {})

        findings = verify_all(ctx, signing, keyring, include_unsigned_tool_calls=count_unsigned)
        failures = [f for f in findings if not f.ok]
        notices = [f for f in findings if f.ok and f.retired]
        if not failures and not notices:
            return self._verdict("pass", 0.0, "No invalid signatures.", {"signatures_checked": len(findings)})

        blocking = [f for f in failures if actions.get(f.reason, default_action) == "block"]
        warnings = [f for f in failures if actions.get(f.reason, default_action) != "block"]
        codes = sorted({f.reason for f in failures} | ({"retired_key"} if notices else set()))
        now = self._clock()

        if not blocking:
            return self._verdict("warn", 0.4, f"Signature notice(s) only: {', '.join(codes)}.",
                                 {"reason_codes": codes, "signatures_checked": len(findings), "counted_failures": 0})

        if self._tracker is None:
            self._tracker = FailureTracker(max_subjects)
        session_count = self._tracker.record(f"session:{ctx.session_id}", now, window)
        user_count = self._tracker.record(f"user:{ctx.user_id}", now, window)
        worst = max(session_count, user_count)
        incident_id = sha256_hex(f"{ctx.session_id}|{ctx.user_id}|{','.join(codes)}|{int(now // window)}".encode("utf-8"))[:12]
        evidence = {
            "incident_id": incident_id,
            "reason_codes": codes,
            "failures_this_request": len(blocking),
            "failures_in_window": {"session": session_count, "user": user_count},
            "escalate_threshold": threshold,
            "window_seconds": window,
            "signatures_checked": len(findings),
        }
        if worst >= threshold:
            return self._verdict("escalate", 0.98, f"Escalated for human review: {worst} invalid-signature events within {window:.0f}s (incident {incident_id}): {', '.join(codes)}.", evidence)
        return self._verdict("block", 0.9, f"Request rejected and incident {incident_id} recorded: {', '.join(codes)} ({worst} of {threshold} failures before escalation).", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
