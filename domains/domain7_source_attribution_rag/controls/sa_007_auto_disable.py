"""
SA-007: Auto-disable RAG pipeline upon anomaly (Real-Time)
Domain: Domain 7: Source Attribution & RAG Monitoring

Session-level control. A request is "anomalous" when any other Domain 7 verdict
(SA-001..SA-006) in ctx.metadata["prior_verdicts"] has a blocking status, per the policy list of
statuses. SA-007 keeps a sliding window per session; when enough recent
requests are anomalous it returns block with evidence["rag_disabled"] = True.
The state is latched until reset_session() is called by an operator.

A control may not mutate ctx, so "disabling" means: this verdict plus the
helper is_rag_disabled(session_id) that the calling pipeline reads.

Known limits: state is in memory only (lost on restart) and not thread-safe;
the shared orchestrator stops a layer at the first block and never fills
prior_verdicts, so the caller must run all Domain 7 controls and supply their
verdicts (demo_domain7.py does).
"""

from collections import deque

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain7_source_attribution_rag import common
from core.policy_loader import load_domain_policy

DOMAIN_FOLDER = "domain7_source_attribution_rag"

_SESSIONS: dict[str, dict] = {}   # session_id -> {"window": deque[bool], "disabled": bool}


def reset_session(session_id: str) -> None:
    _SESSIONS.pop(session_id, None)


def reset_all() -> None:
    _SESSIONS.clear()


def _evict_one() -> None:
    """Make room for a new session: forget the oldest session that is not disabled. When every tracked
    session is disabled, forget the oldest one (memory stays bounded; that session's RAG is enabled again)."""
    for key, state in _SESSIONS.items():
        if not state["disabled"]:
            _SESSIONS.pop(key)
            return
    _SESSIONS.pop(next(iter(_SESSIONS)))


def is_rag_disabled(session_id: str) -> bool:
    return bool(_SESSIONS.get(session_id, {}).get("disabled", False))


class AutoDisableSA007(Control):
    control_id = "SA-007"
    domain = "Domain 7: Source Attribution & RAG Monitoring"
    layer = "egress"
    always_run = True  # monitor: must still see requests that other Domain 7 controls blocked

    def _verdict(self, status, risk, reason, evidence=None):
        return Verdict(
            control_id=self.control_id,
            domain=self.domain,
            status=status,
            risk_score=risk,
            reason=reason,
            evidence=evidence or {},
        )

    def evaluate(self, ctx: RequestContext) -> Verdict:
        if common.rag_not_used(ctx):
            return self._verdict("pass", 0.0, "RAG not used for this request; Domain 7 does not apply.", {"rag_used": False})
        policy = load_domain_policy(DOMAIN_FOLDER).get("auto_disable")
        if not policy:
            return self._verdict("warn", 0.5, "Missing 'auto_disable' section in policy.yaml.")
        if not policy.get("enabled", True):
            return self._verdict("pass", 0.0, "Auto-disable disabled in policy.")

        missing = common.missing_policy("auto_disable", policy, ("anomaly_statuses", "disable_risk", "max_anomalies", "warn_risk", "window"))
        if missing:
            return self._verdict("warn", 0.5, missing[0], missing[1])

        sid = ctx.session_id
        max_sessions = max(1, int(policy.get("max_sessions", 10000)))
        if sid not in _SESSIONS and len(_SESSIONS) >= max_sessions:
            _evict_one()
        state = _SESSIONS.setdefault(
            sid, {"window": deque(maxlen=int(policy["window"])), "disabled": False}
        )

        if state["disabled"]:
            return self._verdict(
                "block", float(policy["disable_risk"]),
                "RAG pipeline is disabled for this session after repeated anomalies.",
                {"session_id": sid, "rag_disabled": True},
            )

        sa_verdicts = [
            v for v in ctx.metadata.get("prior_verdicts", [])
            if str(v.control_id).startswith("SA-") and v.control_id != self.control_id
        ]
        if not sa_verdicts:
            # Nothing to judge (another domain blocked first, or the Domain 7 controls did not run): a missing
            # input is "not evaluated", not a warning about the request. It is not counted towards disabling RAG.
            return self._verdict(
                "not_evaluated", 0.0,
                "No Domain 7 verdicts in ctx.metadata['prior_verdicts']; cannot assess this request.",
                {"session_id": sid, "rag_disabled": False},
            )

        triggering = [v.control_id for v in sa_verdicts
                      if v.status in policy["anomaly_statuses"]]
        anomalous = bool(triggering)
        state["window"].append(anomalous)
        count = sum(state["window"])

        evidence = {
            "session_id": sid,
            "anomalous_this_request": anomalous,
            "triggering_controls": triggering,
            "anomalies_in_window": int(count),
            "window": int(policy["window"]),
            "max_anomalies": int(policy["max_anomalies"]),
            "rag_disabled": False,
        }

        if count >= policy["max_anomalies"]:
            state["disabled"] = True
            evidence["rag_disabled"] = True
            return self._verdict(
                "block", float(policy["disable_risk"]),
                f"{count} of the last {len(state['window'])} requests were anomalous: RAG pipeline disabled for this session.",
                evidence,
            )
        if anomalous:
            return self._verdict(
                "warn", float(policy["warn_risk"]),
                f"Anomalous request ({count}/{policy['max_anomalies']} before RAG is disabled): {', '.join(triggering)}.",
                evidence,
            )
        return self._verdict("pass", 0.0, "No anomaly in this request.", evidence)