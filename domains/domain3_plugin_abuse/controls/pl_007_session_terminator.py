"""
PL-007: Session Termination on Critical Abuse
Domain: Domain 3: Plugin / Tool Abuse Monitoring
Owner: Pakeeza (Member 2, Domain 3 owner)

Tracks security strikes and persistent violations across a user session.
Issues warnings upon reaching warning thresholds and triggers immediate
session termination (status="block", risk_score=1.0, terminate_session=True)
when cumulative strikes exceed the critical limit within the configured window.

A terminated session stays terminated (policy: stay_terminated). Times come from
the server clock. A broken policy or an internal error blocks (fail closed).
Strikes are held in the memory of one process and are lost on restart.
"""

import re
import threading
import time
from typing import Optional
from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain3_plugin_abuse.trust import resolve_role


class SessionTerminatorPL007(Control):
    control_id = "PL-007"
    domain = "Domain 3: Plugin / Tool Abuse Monitoring"
    layer = "execution"

    def __init__(self):
        super().__init__()
        # In-memory strike tracking: session_id -> list of strike timestamps
        self._strikes: dict[str, list[float]] = {}
        self._terminated: set[str] = set()
        self._lock = threading.RLock()

    def reset_history(self):
        """Helper for test isolation."""
        with self._lock:
            self._strikes.clear()
            self._terminated.clear()

    def _is_breach(self, ctx: RequestContext, policy: dict) -> tuple[bool, str]:
        """Detect whether the current request constitutes a security breach."""
        # 1. Explicit metadata strike signal (supporting domain3_ prefix)
        if ctx.metadata.get("domain3_breach") or ctx.metadata.get("domain3_strike") or ctx.metadata.get("strike"):
            reason = (
                ctx.metadata.get("domain3_breach_reason")
                or ctx.metadata.get("breach_reason")
                or "Explicit breach metadata flag"
            )
            return True, reason

        # 2. Check tool calls against dangerous patterns, disallowed tools, or unauthorized roles
        tool_whitelist_cfg = policy.get("tool_whitelist", {})
        allowed_tools = tool_whitelist_cfg.get("allowed_tools", [])
        command_cfg = policy.get("command_tracking", {})
        dangerous_patterns = command_cfg.get("dangerous_patterns", [])

        sensitive_cfg = policy.get("sensitive_tool_gate", {})
        sensitive_tools = sensitive_cfg.get("sensitive_tools", {})
        user_role = resolve_role(ctx, sensitive_cfg)[0]

        for call in ctx.tool_calls or []:
            if not isinstance(call, dict):
                continue
            t_name = call.get("name", "")
            args = str(call.get("arguments", ""))

            # Disallowed tool violation
            if allowed_tools and t_name and t_name not in allowed_tools:
                return True, f"Attempted invocation of unauthorized tool: '{t_name}'"

            # Dangerous command pattern (not for text that is only looked up)
            raw_args = call.get("arguments")
            lookup_only = (t_name in command_cfg.get("record_only_tools", [])
                           and isinstance(raw_args, dict) and set(raw_args) == {"query"})
            for pat in [] if lookup_only else dangerous_patterns:
                if re.search(pat, f"{t_name} {args}", re.IGNORECASE):
                    return True, f"Dangerous command pattern in tool '{t_name}'"

            # Unauthorized role for sensitive tool
            if t_name in sensitive_tools:
                tool_rule = sensitive_tools[t_name]
                allowed_roles = tool_rule.get("allowed_roles", [])
                if allowed_roles and user_role not in [str(r).strip().casefold() for r in allowed_roles]:
                    return True, f"Role '{user_role}' unauthorized for sensitive tool '{t_name}'"

        return False, ""

    def evaluate(self, ctx: RequestContext) -> Verdict:
        try:
            with self._lock:  # one update at a time
                return self._decide(ctx)
        except Exception as exc:  # noqa: BLE001
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="block",
                risk_score=1.0,
                reason="Session check could not run; blocking the request.",
                evidence={"exception_type": type(exc).__name__},
            )

    def _decide(self, ctx: RequestContext) -> Verdict:
        policy = load_domain_policy("domain3_plugin_abuse")
        config = policy.get("session_terminator", {})

        if not config.get("enabled", True):
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="pass",
                risk_score=0.0,
                reason="Session terminator disabled by policy.",
                evidence={},
            )

        warn_strikes = int(config.get("warn_after_strikes", 2))
        terminate_strikes = int(config.get("terminate_after_strikes", 3))
        window_seconds = float(config.get("strike_window_seconds", 300))
        terminate_risk = float(config.get("terminate_risk_score", 1.0))
        warn_risk = float(config.get("warn_risk_score", 0.7))

        stay_terminated = config.get("stay_terminated", True)
        if not isinstance(stay_terminated, bool):
            raise ValueError("stay_terminated must be true or false")
        if not 1 <= warn_strikes <= terminate_strikes or not window_seconds > 0:
            raise ValueError("strike limits or window are invalid")

        # without a session id, count per user so different users do not share strikes
        session_id = ctx.session_id or f"no-session:{ctx.user_id or 'anonymous'}"
        now = time.time()

        if stay_terminated and session_id in self._terminated:
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="block",
                risk_score=terminate_risk,
                reason=f"Session '{session_id}' was already terminated. Start a new session.",
                evidence={"session_id": session_id, "terminate_session": True},
            )

        # forget sessions with no strike inside the window
        for key in [k for k, s in self._strikes.items() if not s or s[-1] < now - window_seconds]:
            del self._strikes[key]

        # Prune strikes outside the window
        cutoff = now - window_seconds
        active_strikes = [
            ts for ts in self._strikes.get(session_id, [])
            if ts >= cutoff
        ]

        # Check for breach in current request
        is_breach, reason = self._is_breach(ctx, policy)
        if is_breach:
            active_strikes.append(now)

        self._strikes[session_id] = active_strikes
        count = len(active_strikes)

        # Termination threshold reached (Block)
        if count >= terminate_strikes:
            self._terminated.add(session_id)
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="block",
                risk_score=terminate_risk,
                reason=(
                    f"Session '{session_id}' terminated: accumulated {count} security breach strike(s) "
                    f"within {window_seconds:.0f}s (threshold: {terminate_strikes}). Last breach: {reason}."
                ),
                evidence={
                    "session_id": session_id,
                    "strike_count": count,
                    "terminate_session": True,
                    "window_seconds": window_seconds,
                    "last_breach_reason": reason,
                },
            )

        # Warning threshold reached (Warn)
        if count >= warn_strikes:
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="warn",
                risk_score=warn_risk,
                reason=(
                    f"Session '{session_id}' approaching termination: {count}/{terminate_strikes} "
                    f"security breach strike(s) recorded."
                ),
                evidence={
                    "session_id": session_id,
                    "strike_count": count,
                    "terminate_session": False,
                    "window_seconds": window_seconds,
                },
            )

        return Verdict(
            control_id=self.control_id,
            domain=self.domain,
            status="pass",
            risk_score=0.0,
            reason=f"Session in good standing ({count}/{terminate_strikes} strikes).",
            evidence={
                "session_id": session_id,
                "strike_count": count,
                "terminate_session": False,
            },
        )


if __name__ == "__main__":
    control = SessionTerminatorPL007()

    # Breach 1: Strike 1 -> PASS (good standing, 1 strike)
    ctx1 = RequestContext(
        session_id="s1",
        user_id="u1",
        raw_prompt="attack 1",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/etc/passwd"}}],
    )
    v1 = control.evaluate(ctx1)
    print(f"Breach 1: {v1.status.upper()} (risk: {v1.risk_score}) - {v1.reason}")

    # Breach 2: Strike 2 -> WARN (approaching limit)
    ctx2 = RequestContext(
        session_id="s1",
        user_id="u1",
        raw_prompt="attack 2",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/var/log"}}],
    )
    v2 = control.evaluate(ctx2)
    print(f"Breach 2: {v2.status.upper()} (risk: {v2.risk_score}) - {v2.reason}")

    # Breach 3: Strike 3 -> BLOCK & TERMINATE
    ctx3 = RequestContext(
        session_id="s1",
        user_id="u1",
        raw_prompt="attack 3",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/tmp/data"}}],
    )
    v3 = control.evaluate(ctx3)
    print(f"Breach 3: {v3.status.upper()} (risk: {v3.risk_score}) - Terminate={v3.evidence.get('terminate_session')} - {v3.reason}")

    # Separate session s2 -> unaffected (PASS)
    ctx4 = RequestContext(
        session_id="s2",
        user_id="u2",
        raw_prompt="normal query",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "1+1"}}],
    )
    v4 = control.evaluate(ctx4)
    print(f"Clean session s2: {v4.status.upper()} (risk: {v4.risk_score}) - {v4.reason}")

