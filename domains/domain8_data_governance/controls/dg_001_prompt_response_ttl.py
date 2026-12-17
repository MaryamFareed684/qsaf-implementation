"""
domains/domain8_data_governance/controls/dg_001_prompt_response_ttl.py

QSAF-DG-001: Prompt & response TTL policies (auditable, egress).
Technique: classification-driven time-to-live + a retention ledger + verified deletion.

What it does, in plain words:
  1. It labels the prompt and the reply (public / internal / confidential / restricted).
  2. For every stored prompt or reply the host declared (metadata "domain8_stored_refs"), it sets an EXPIRY date
     from the label: more sensitive data is kept for a shorter time (policy.yaml: ttl_days).
     The record goes into the retention ledger (metadata only, never the text).
  3. It deletes records whose time has run out, through the store adapters the host registered, and checks the
     data is really gone before marking it deleted.
  Registering a record again can only shorten its life, never extend it.

Statuses: pass when everything is in order; warn when something expired could not be deleted (store failed, or the
store is not registered so Domain 8 cannot reach it) or when the declared references are malformed.
Evidence holds labels, day counts and numbers only, never prompt or reply text.
"""

import time

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain8_data_governance.common import (
    DAY, DOMAIN_NAME, build_record, classify_context, default_state, label_for_kind, load_policy, parse_refs,
    pseudonymise, purge_records,
)

POLICY_KEY = "dg_001_prompt_response_ttl"
KINDS = ["prompt", "response"]


class PromptResponseTTLDG001(Control):
    control_id = "DG-001"
    domain = DOMAIN_NAME
    layer = "egress"

    def __init__(self, state=None, clock=None):
        """state: a RetentionState (tests pass their own). clock: callable returning seconds (tests pass a fake)."""
        super().__init__()
        self._state_override = state
        self._clock = clock or time.time

    @property
    def state(self):
        return self._state_override or default_state()

    def evaluate(self, ctx: RequestContext) -> Verdict:
        gov, cfg = load_policy(POLICY_KEY)
        if not gov or not cfg:
            return self._verdict("warn", 0.5, f"DG-001 policy section '{POLICY_KEY}' (or 'governance') is missing from policy.yaml; retention was not applied.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "DG-001 is disabled in policy.yaml.", {})
        try:
            labels = gov["classification"]["labels"]
            ttl_days = {kind: {label: float(cfg["ttl_days"][kind][label]) for label in labels} for kind in KINDS}
            if any(days < 0 for table in ttl_days.values() for days in table.values()):
                raise ValueError("ttl_days must not be negative")
            max_purge = int(cfg["max_purge_per_request"])
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"DG-001 policy values are invalid ({type(exc).__name__}); retention was not applied.", {})

        now = self._clock()
        state = self.state
        info = classify_context(ctx, gov)
        refs, problems = parse_refs(ctx, gov)
        subject_ref, _ = pseudonymise(ctx.user_id, gov)

        prompt_days = ttl_days["prompt"][info.prompt_label]
        response_days = ttl_days["response"][info.response_label] if info.response_label else None

        registered = 0
        for ref in refs:
            if ref["kind"] not in KINDS:
                continue
            label = label_for_kind(info, ref["kind"])
            expires = now + ttl_days[ref["kind"]][label] * DAY
            state.ledger.upsert(build_record(ref, label, now, expires, ctx, subject_ref), labels)
            registered += 1

        result = purge_records(state, state.ledger.expired(now, KINDS)[:max_purge], now, "ttl_expired")
        overdue_remaining = len(state.ledger.expired(now, KINDS))

        evidence = {
            "prompt_label": info.prompt_label, "response_label": info.response_label,
            "prompt_ttl_days": prompt_days, "response_ttl_days": response_days,
            "registered": registered, "purged": len(result.deleted), "failed": len(result.failed),
            "unmanaged": len(result.unmanaged), "overdue_remaining": overdue_remaining,
        }
        if problems:
            evidence["reference_problems"] = problems

        issues = []
        if result.failed:
            issues.append(f"{len(result.failed)} expired record(s) could not be deleted")
        if result.unmanaged:
            issues.append(f"{len(result.unmanaged)} expired record(s) are in a store Domain 8 cannot reach")
        if problems:
            issues.append(f"{len(problems)} malformed stored reference(s)")
        if issues:
            return self._verdict("warn", 0.5, "Retention problem: " + "; ".join(issues) + ".", evidence)

        keep = f"prompt kept {prompt_days:g} days ({info.prompt_label})"
        if response_days is not None:
            keep += f", reply kept {response_days:g} days ({info.response_label})"
        if registered == 0:
            return self._verdict("pass", 0.0, f"No stored records were declared. Policy would apply: {keep}. Expired records purged: {len(result.deleted)}.", evidence)
        return self._verdict("pass", 0.0, f"{registered} stored record(s) now have an expiry date: {keep}. Expired records purged: {len(result.deleted)}.", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
