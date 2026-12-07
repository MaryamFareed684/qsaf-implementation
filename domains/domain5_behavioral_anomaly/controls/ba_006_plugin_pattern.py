"""
BA-006: Plugin Execution Pattern Deviance
Domain: Domain 5: Behavioral Anomaly Detection
Owner: Pakeeza (Domain 5)

Learns which tools a session normally uses and flags a sudden change. It looks for:
  1. new_tool  - this request uses a tool the session has never used before
  2. tool_sweep - the session has now introduced several different new tools
                  (a pattern of trying tool after tool)
  3. burst     - this request makes far more tool calls than the session usually does
A session is only judged after min_baseline_calls tool calls (the warm-up).
One signal gives a warning, two or more give an escalation. It never blocks.
The session history is kept in memory only, so it is forgotten when the program restarts.
"""

from collections import Counter, OrderedDict

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy

REQUIRED_KEYS = (
    "min_baseline_calls", "sweep_new_tools", "burst_min_calls", "burst_factor",
    "max_sessions", "warn_risk_score", "escalate_risk_score",
)


def tool_names(tool_calls) -> list[str]:
    """Names of the valid tool calls in a request. Malformed entries are ignored."""
    names = []
    for call in tool_calls or []:
        if isinstance(call, dict) and isinstance(call.get("name"), str) and call["name"].strip():
            names.append(call["name"].strip())
    return names


class PluginPatternBA006(Control):
    control_id = "BA-006"
    domain = "Domain 5: Behavioral Anomaly Detection"
    layer = "execution"

    def __init__(self):
        # session_id -> {"counts": Counter, "requests": int, "calls": int, "novel": set}
        self._sessions: OrderedDict = OrderedDict()

    def reset_history(self):
        """Forget every session (used by tests and the dashboard reset button)."""
        self._sessions.clear()

    def _verdict(self, status, risk, reason, evidence=None):
        return Verdict(control_id=self.control_id, domain=self.domain, status=status,
                       risk_score=risk, reason=reason, evidence=evidence or {})

    def _profile(self, session_id, max_sessions):
        if session_id not in self._sessions:
            self._sessions[session_id] = {"counts": Counter(), "requests": 0, "calls": 0, "novel": set()}
        self._sessions.move_to_end(session_id)
        while len(self._sessions) > max_sessions:
            self._sessions.popitem(last=False)
        return self._sessions[session_id]

    def evaluate(self, ctx: RequestContext) -> Verdict:
        config = load_domain_policy("domain5_behavioral_anomaly").get("ba_006")
        if not isinstance(config, dict):
            return self._verdict("warn", 0.3, "BA-006 policy section is missing from policy.yaml.")
        if not config.get("enabled", True):
            return self._verdict("pass", 0.0, "BA-006 disabled by policy.")
        missing = [k for k in REQUIRED_KEYS if k not in config]
        if missing:
            return self._verdict("warn", 0.3, f"BA-006 policy is missing keys: {', '.join(missing)}.")

        names = tool_names(ctx.tool_calls)
        if not names:
            return self._verdict("pass", 0.0, "No tool calls to compare.")

        profile = self._profile(ctx.session_id, max(1, int(config["max_sessions"])))
        baseline_ready = profile["calls"] >= int(config["min_baseline_calls"])
        signals = []
        novel_now = sorted({n for n in names if n not in profile["counts"]})

        if baseline_ready:
            if novel_now:
                signals.append("new_tool")
                if len(profile["novel"] | set(novel_now)) >= int(config["sweep_new_tools"]):
                    signals.append("tool_sweep")
            usual = profile["calls"] / max(1, profile["requests"])
            if len(names) >= int(config["burst_min_calls"]) and len(names) >= float(config["burst_factor"]) * usual:
                signals.append("burst")
            profile["novel"].update(novel_now)

        evidence = {"baseline_ready": baseline_ready, "calls_in_request": len(names),
                    "known_tools": sorted(profile["counts"]), "new_tools": novel_now if baseline_ready else [],
                    "signals": signals}

        # learn from this request after judging it
        profile["counts"].update(names)
        profile["requests"] += 1
        profile["calls"] += len(names)

        if not signals:
            return self._verdict("pass", 0.0, "Tool usage matches the session's pattern.", evidence)
        if len(signals) == 1:
            return self._verdict("warn", float(config["warn_risk_score"]),
                                 f"Tool usage changed: {signals[0]}.", evidence)
        return self._verdict("escalate", float(config["escalate_risk_score"]),
                             f"Tool usage changed sharply: {' + '.join(signals)}.", evidence)
