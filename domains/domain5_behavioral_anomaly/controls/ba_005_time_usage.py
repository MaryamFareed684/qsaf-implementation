"""
BA-005: Time-Based Usage Anomalies
Domain: Domain 5: Behavioral Anomaly Detection
Owner: Pakeeza (Domain 5)

Looks at WHEN and how fast a session sends requests. Two signals:
  1. request_burst   - too many requests inside a short window (faster than a person types)
  2. night_activity  - sustained activity during the quiet hours of the day
One signal gives a warning, both give an escalation. It never blocks.
The hour is worked out from the server clock (UTC) plus utc_offset_hours, because
the request carries no time zone. A timestamp can be supplied in
ctx.metadata["domain5_timestamp"] (seconds since 1970); otherwise the clock is used.
Request times are kept in memory only and are forgotten when the program restarts.
"""

import time
from collections import OrderedDict, deque

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy

REQUIRED_KEYS = (
    "window_seconds", "burst_requests", "long_window_seconds", "night_min_requests",
    "quiet_hours_start", "quiet_hours_end", "utc_offset_hours", "max_sessions",
    "warn_risk_score", "escalate_risk_score",
)


def local_hour(timestamp: float, utc_offset_hours: float) -> int:
    """Hour of the day (0 to 23) for a timestamp, at UTC plus the given offset."""
    return int(((timestamp + utc_offset_hours * 3600) % 86400) // 3600)


def in_quiet_hours(hour: int, start: int, end: int) -> bool:
    """True when hour is in [start, end). The range may wrap past midnight (for example 23 to 5)."""
    if start == end:
        return False
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end


class TimeUsageBA005(Control):
    control_id = "BA-005"
    domain = "Domain 5: Behavioral Anomaly Detection"
    layer = "ingress"

    def __init__(self):
        self.clock = time.time          # replaceable in tests
        self._sessions: OrderedDict = OrderedDict()   # session_id -> deque of request times

    def reset_history(self):
        """Forget every session (used by tests and the dashboard reset button)."""
        self._sessions.clear()

    def _verdict(self, status, risk, reason, evidence=None):
        return Verdict(control_id=self.control_id, domain=self.domain, status=status,
                       risk_score=risk, reason=reason, evidence=evidence or {})

    def _now(self, ctx: RequestContext) -> float:
        supplied = ctx.metadata.get("domain5_timestamp") if isinstance(ctx.metadata, dict) else None
        if isinstance(supplied, (int, float)) and not isinstance(supplied, bool) and supplied >= 0:
            return float(supplied)
        return float(self.clock())

    def evaluate(self, ctx: RequestContext) -> Verdict:
        config = load_domain_policy("domain5_behavioral_anomaly").get("ba_005")
        if not isinstance(config, dict):
            return self._verdict("warn", 0.3, "BA-005 policy section is missing from policy.yaml.")
        if not config.get("enabled", True):
            return self._verdict("pass", 0.0, "BA-005 disabled by policy.")
        missing = [k for k in REQUIRED_KEYS if k not in config]
        if missing:
            return self._verdict("warn", 0.3, f"BA-005 policy is missing keys: {', '.join(missing)}.")

        now = self._now(ctx)
        short_window = float(config["window_seconds"])
        long_window = max(float(config["long_window_seconds"]), short_window)

        if ctx.session_id not in self._sessions:
            self._sessions[ctx.session_id] = deque()
        self._sessions.move_to_end(ctx.session_id)
        while len(self._sessions) > max(1, int(config["max_sessions"])):
            self._sessions.popitem(last=False)
        times = self._sessions[ctx.session_id]

        times.append(now)
        while times and times[0] < now - long_window:
            times.popleft()

        in_long = len(times)
        in_short = sum(1 for t in times if t >= now - short_window)
        hour = local_hour(now, float(config["utc_offset_hours"]))

        signals = []
        if in_short >= int(config["burst_requests"]):
            signals.append("request_burst")
        if (in_long >= int(config["night_min_requests"])
                and in_quiet_hours(hour, int(config["quiet_hours_start"]), int(config["quiet_hours_end"]))):
            signals.append("night_activity")

        evidence = {"requests_in_short_window": in_short, "requests_in_long_window": in_long,
                    "local_hour": hour, "signals": signals}
        if not signals:
            return self._verdict("pass", 0.0, "Request timing looks normal.", evidence)
        if len(signals) == 1:
            return self._verdict("warn", float(config["warn_risk_score"]),
                                 f"Unusual usage timing: {signals[0]}.", evidence)
        return self._verdict("escalate", float(config["escalate_risk_score"]),
                             f"Unusual usage timing: {' + '.join(signals)}.", evidence)
