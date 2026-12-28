"""
PL-006: Tool Call Rate Limiter
Domain: Domain 3: Plugin / Tool Abuse Monitoring
Owner: Pakeeza (Member 2, Domain 3 owner)

Enforces sliding-window rate limits across a session to prevent denial-of-service,
tool-call flooding, and automated resource exhaustion attacks. Limits are tracked
both in total calls per window and per specific tool.

Time comes from this server's monotonic clock; timestamps sent with a call are
ignored. A missing or invalid policy blocks (fail closed).

Known limits: the counts live in the memory of one process, so they are lost on
restart and not shared between workers (that needs a shared store such as Redis).
There is no user-wide or system-wide limit.
"""

import threading
import time
from collections import Counter
from typing import Optional
from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy


class RateLimiterPL006(Control):
    control_id = "PL-006"
    domain = "Domain 3: Plugin / Tool Abuse Monitoring"
    layer = "execution"

    def __init__(self):
        super().__init__()
        # In-memory sliding window: session_id -> list of (timestamp, tool_name)
        self._history: dict[str, list[tuple[float, str]]] = {}
        self._lock = threading.Lock()  # one update at a time

    def reset_history(self):
        """Helper for test isolation."""
        with self._lock:
            self._history.clear()

    def _block(self, reason: str) -> Verdict:
        return Verdict(
            control_id=self.control_id,
            domain=self.domain,
            status="block",
            risk_score=0.9,
            reason=reason,
            evidence={},
        )

    @staticmethod
    def _settings(config):
        """Read and check the policy values. Raises ValueError for a bad one."""
        def number(key, default, low, high, whole=False):
            value = config.get(key, default)
            allowed = (int,) if whole else (int, float)
            if type(value) not in allowed or not low <= value <= high:
                raise ValueError(f"'{key}' is invalid")
            return value

        return (
            number("window_seconds", 60, 1, 86400),
            number("max_calls_per_window", 20, 1, 100000, whole=True),
            number("max_calls_per_tool", 10, 1, 100000, whole=True),
            number("warn_ratio", 0.8, 0.01, 1),
            number("block_risk_score", 0.9, 0, 1),
            number("warn_risk_score", 0.5, 0, 1),
        )

    def evaluate(self, ctx: RequestContext) -> Verdict:
        policy = load_domain_policy("domain3_plugin_abuse")
        config = policy.get("rate_limiter")
        if not isinstance(config, dict) or not isinstance(config.get("enabled", True), bool):
            return self._block("Policy section 'rate_limiter' is missing or invalid.")

        if not config.get("enabled", True):
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="pass",
                risk_score=0.0,
                reason="Rate limiter disabled by policy.",
                evidence={},
            )

        tool_calls = ctx.tool_calls or []
        if not tool_calls:
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="pass",
                risk_score=0.0,
                reason="No tool calls requested in execution context.",
                evidence={},
            )

        if not isinstance(tool_calls, list):
            return self._block("tool_calls is malformed (not a list).")
        try:
            window_seconds, max_calls_total, max_calls_tool, warn_ratio, block_risk, warn_risk = (
                self._settings(config)
            )
        except ValueError as exc:
            return self._block(f"Rate limiter policy error: {exc}.")

        # without a session id, count per user so different users do not share a limit
        session_id = ctx.session_id or f"no-session:{ctx.user_id or 'anonymous'}"
        names = [
            str(call.get("name", "unknown")) if isinstance(call, dict) else "unknown"
            for call in tool_calls
        ]

        with self._lock:
            now = time.monotonic()  # server time, never a time sent with the call
            cutoff = now - window_seconds

            # 1. Forget sessions with no call inside the window (stops memory growth)
            for key in [k for k, entries in self._history.items() if entries[-1][0] < cutoff]:
                del self._history[key]

            # 2. Prune old entries, then add all tool calls from this request
            current_history = [
                (ts, name) for (ts, name) in self._history.get(session_id, [])
                if ts >= cutoff
            ]
            current_history += [(now, name) for name in names]
            self._history[session_id] = current_history

        total_calls = len(current_history)
        tool_counts = Counter(name for _, name in current_history)

        # 3. Check hard limits (Block)
        if total_calls > max_calls_total:
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="block",
                risk_score=block_risk,
                reason=(
                    f"Session rate limit exceeded: {total_calls} tool calls in {window_seconds:.0f}s "
                    f"window (maximum allowed: {max_calls_total})."
                ),
                evidence={
                    "session_id": session_id,
                    "total_calls_in_window": total_calls,
                    "max_calls_per_window": max_calls_total,
                    "window_seconds": window_seconds,
                    "tool_distribution": dict(tool_counts),
                },
            )

        for tool_name, count in tool_counts.items():
            if count > max_calls_tool:
                return Verdict(
                    control_id=self.control_id,
                    domain=self.domain,
                    status="block",
                    risk_score=block_risk,
                    reason=(
                        f"Per-tool rate limit exceeded for tool '{tool_name}': {count} calls in "
                        f"{window_seconds:.0f}s window (maximum allowed: {max_calls_tool})."
                    ),
                    evidence={
                        "session_id": session_id,
                        "tool": tool_name,
                        "tool_calls_in_window": count,
                        "max_calls_per_tool": max_calls_tool,
                        "window_seconds": window_seconds,
                    },
                )

        # 4. Check warning thresholds (Warn)
        warn_total_threshold = max_calls_total * warn_ratio
        if total_calls >= warn_total_threshold:
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="warn",
                risk_score=warn_risk,
                reason=(
                    f"Tool call volume approaching rate limit: {total_calls}/{max_calls_total} "
                    f"calls used ({int(total_calls / max_calls_total * 100)}%) in {window_seconds:.0f}s window."
                ),
                evidence={
                    "session_id": session_id,
                    "total_calls": total_calls,
                    "limit": max_calls_total,
                },
            )

        warn_tool_threshold = max_calls_tool * warn_ratio
        for tool_name, count in tool_counts.items():
            if count >= warn_tool_threshold:
                return Verdict(
                    control_id=self.control_id,
                    domain=self.domain,
                    status="warn",
                    risk_score=warn_risk,
                    reason=(
                        f"Tool '{tool_name}' volume approaching per-tool rate limit: "
                        f"{count}/{max_calls_tool} calls used in {window_seconds:.0f}s window."
                    ),
                    evidence={
                        "session_id": session_id,
                        "tool": tool_name,
                        "count": count,
                        "limit": max_calls_tool,
                    },
                )

        return Verdict(
            control_id=self.control_id,
            domain=self.domain,
            status="pass",
            risk_score=0.0,
            reason=f"Rate limit check passed ({total_calls}/{max_calls_total} calls in window).",
            evidence={
                "session_id": session_id,
                "calls_in_window": total_calls,
                "window_seconds": window_seconds,
            },
        )


if __name__ == "__main__":
    control = RateLimiterPL006()

    # Test 1: Single normal call -> PASS
    ctx1 = RequestContext(
        session_id="s1",
        user_id="u1",
        raw_prompt="calc",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "2+2"}}],
    )
    v1 = control.evaluate(ctx1)
    print(f"Test 1 (Normal call): {v1.status.upper()} (risk: {v1.risk_score}) - {v1.reason}")

    # Test 2: Burst of 30 calls in one request -> BLOCK (Reviewer's specific test!)
    ctx2 = RequestContext(
        session_id="s2",
        user_id="u2",
        raw_prompt="run burst",
        tool_calls=[{"name": "calculator", "arguments": {"expression": f"{i}+{i}"}} for i in range(30)],
    )
    v2 = control.evaluate(ctx2)
    print(f"Test 2 (30 calls burst): {v2.status.upper()} (risk: {v2.risk_score}) - {v2.reason}")

    # Test 3: Different session is unaffected -> PASS
    ctx3 = RequestContext(
        session_id="s3",
        user_id="u3",
        raw_prompt="calc",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "10*10"}}],
    )
    v3 = control.evaluate(ctx3)
    print(f"Test 3 (Separate session): {v3.status.upper()} (risk: {v3.risk_score}) - {v3.reason}")

