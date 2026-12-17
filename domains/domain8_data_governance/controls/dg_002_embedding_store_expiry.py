"""
domains/domain8_data_governance/controls/dg_002_embedding_store_expiry.py

QSAF-DG-002: Embedding store expiry rules (auditable, egress).
Technique: label-based expiry with a hard ceiling, capped to the lifetime of the source text.

What it does, in plain words:
  An embedding (the number vector kept for similarity search, such as Domain 1's PI-003 index) can leak or
  be traced back to the text it came from. So embeddings expire as well:
     - expiry comes from the classification label (more sensitive = shorter),
     - never longer than max_ttl_days,
     - never later than the source text expires (when the host names the source with source_store/source_key,
       the embedding cannot outlive it).
  Expired embeddings are deleted through the registered store adapter and the deletion is verified.
  Note for the team: a FAISS flat index cannot always delete one vector. The adapter for it should rebuild the
  index without the expired ids (or use an index type that supports removal).

Statuses: pass, or warn when an expired embedding could not be deleted or the references are malformed.
Evidence holds labels, day counts and numbers only.
"""

import time

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain8_data_governance.common import (
    DAY, DOMAIN_NAME, build_record, classify_context, default_state, label_for_kind, load_policy, max_label,
    parse_refs, pseudonymise, purge_records,
)

POLICY_KEY = "dg_002_embedding_expiry"


class EmbeddingStoreExpiryDG002(Control):
    control_id = "DG-002"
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
            return self._verdict("warn", 0.5, f"DG-002 policy section '{POLICY_KEY}' (or 'governance') is missing from policy.yaml; embedding expiry was not applied.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "DG-002 is disabled in policy.yaml.", {})
        try:
            labels = gov["classification"]["labels"]
            ttl_days = {label: float(cfg["ttl_days"][label]) for label in labels}
            max_ttl = float(cfg["max_ttl_days"])
            cap_to_source = bool(cfg["cap_to_source"])
            max_purge = int(cfg["max_purge_per_request"])
            if max_ttl < 0 or any(days < 0 for days in ttl_days.values()):
                raise ValueError("ttl must not be negative")
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"DG-002 policy values are invalid ({type(exc).__name__}); embedding expiry was not applied.", {})

        now = self._clock()
        state = self.state
        info = classify_context(ctx, gov)
        refs, problems = parse_refs(ctx, gov)
        subject_ref, _ = pseudonymise(ctx.user_id, gov)

        registered = capped = 0
        for ref in refs:
            if ref["kind"] != "embedding":
                continue
            label = label_for_kind(info, "embedding")
            source = None
            if cap_to_source and isinstance(ref.get("source_store"), str) and isinstance(ref.get("source_key"), str):
                source = state.ledger.find(ref["source_store"], ref["source_key"])
                if source is not None:
                    label = max_label(labels, label, source.label)       # derived data is at least as sensitive as its source
            expires = now + min(ttl_days[label], max_ttl) * DAY
            if source is not None and source.expires_at is not None and source.expires_at < expires:
                expires, capped = source.expires_at, capped + 1
            state.ledger.upsert(build_record(ref, label, now, expires, ctx, subject_ref), labels)
            registered += 1

        result = purge_records(state, state.ledger.expired(now, ["embedding"])[:max_purge], now, "embedding_expired")
        evidence = {
            "label": info.overall, "embeddings_registered": registered, "capped_to_source": capped,
            "purged": len(result.deleted), "failed": len(result.failed), "unmanaged": len(result.unmanaged),
            "overdue_remaining": len(state.ledger.expired(now, ["embedding"])),
        }
        if problems:
            evidence["reference_problems"] = problems

        issues = []
        if result.failed:
            issues.append(f"{len(result.failed)} expired embedding(s) could not be deleted")
        if result.unmanaged:
            issues.append(f"{len(result.unmanaged)} expired embedding(s) are in a store Domain 8 cannot reach")
        if problems:
            issues.append(f"{len(problems)} malformed stored reference(s)")
        if issues:
            return self._verdict("warn", 0.5, "Embedding retention problem: " + "; ".join(issues) + ".", evidence)
        if registered == 0:
            return self._verdict("pass", 0.0, f"No embeddings were declared. Expired embeddings purged: {len(result.deleted)}.", evidence)
        note = f" ({capped} limited to the lifetime of their source text)" if capped else ""
        return self._verdict("pass", 0.0, f"{registered} embedding(s) now have an expiry date{note}. Expired embeddings purged: {len(result.deleted)}.", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
