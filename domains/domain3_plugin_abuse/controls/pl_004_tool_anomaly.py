"""
PL-004: Tool Execution Anomaly Detector
Domain: Domain 3: Plugin / Tool Abuse Monitoring
Owner: Pakeeza (Member 2, Domain 3 owner)

Monitors the execution duration (duration_ms) of tool calls. Flags tool runs
that take unusually long based on historical z-score anomaly analysis or
configured maximum expected latency, and blocks execution if hard safety
limits are exceeded.
"""

import math
import threading
from typing import Any, Optional
from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy


class ToolAnomalyPL004(Control):
    control_id = "PL-004"
    domain = "Domain 3: Plugin / Tool Abuse Monitoring"
    layer = "execution"

    def __init__(self):
        super().__init__()
        # In-memory history per tool: recent NORMAL durations (ms) only
        self._history: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def reset_history(self):
        """Helper for test isolation."""
        with self._lock:
            self._history.clear()

    def evaluate(self, ctx: RequestContext) -> Verdict:
        # If the check itself cannot run (bad policy, internal error), block.
        try:
            return self._decide(ctx)
        except Exception as exc:  # noqa: BLE001
            return self._verdict(
                "block", 0.95,
                "Tool timing check could not run; blocking the request.",
                {"exception_type": type(exc).__name__},
            )

    def _verdict(self, status: str, risk: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(
            control_id=self.control_id,
            domain=self.domain,
            status=status,
            risk_score=risk,
            reason=reason,
            evidence=evidence,
        )

    @staticmethod
    def _number(value: Any, name: str, low: float = 0.0, high: float = float("inf")) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} must be a number")
        if not (math.isfinite(value) and low <= value <= high):
            raise ValueError(f"{name} is out of range")
        return float(value)

    @staticmethod
    def _duration(value: Any) -> Optional[float]:
        """The duration in ms, or None if it is not a usable number."""
        if isinstance(value, bool):
            return None
        try:
            duration = float(value)
        except (ValueError, TypeError, OverflowError):
            return None
        return duration if math.isfinite(duration) and duration >= 0 else None

    def _decide(self, ctx: RequestContext) -> Verdict:
        config = load_domain_policy("domain3_plugin_abuse").get("tool_anomaly", {})

        enabled = config.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be true or false")
        if not enabled:
            return self._verdict("pass", 0.0, "Tool execution anomaly detection disabled by policy.", {})

        tool_calls = ctx.tool_calls or []
        if not tool_calls:
            return self._verdict("pass", 0.0, "No tool calls requested in execution context.", {})

        num = self._number
        limits = {
            name.strip().casefold(): num(ms, "max_expected_ms")
            for name, ms in config.get("max_expected_ms", {}).items()
        }
        z_threshold = num(config.get("z_score_threshold", 3.0), "z_score_threshold", 0.1)
        min_samples = int(num(config.get("min_samples", 10), "min_samples", 1))
        window = int(num(config.get("history_window", 100), "history_window", min_samples))
        min_std = num(config.get("min_std_ms", 100), "min_std_ms", 0.001)
        hard_limit = num(config.get("hard_limit_ms", 10000), "hard_limit_ms", 1)
        hard_risk = num(config.get("hard_limit_risk_score", 0.95), "hard_limit_risk_score", 0, 1)
        z_risk = num(config.get("z_score_risk_score", 0.65), "z_score_risk_score", 0, 1)
        max_risk = num(config.get("expected_max_risk_score", 0.5), "expected_max_risk_score", 0, 1)

        checked, findings = [], []  # finding: (status, risk, reason, evidence)
        # Every call is checked; the most severe finding is returned at the end.
        for idx, call in enumerate(tool_calls):
            name = call.get("name") if isinstance(call, dict) else None
            if not isinstance(name, str) or not name.strip():
                findings.append(("warn", z_risk, "Malformed tool call: timing cannot be checked.",
                                 {"call_index": idx}))
                continue
            name = name.strip()
            raw = call.get("duration_ms")
            if raw is None:  # not measured yet, for example the tool has not run
                checked.append({"tool": name, "status": "no_duration"})
                continue
            duration = self._duration(raw)
            if duration is None:
                findings.append(("warn", z_risk, f"Tool '{name}' reported an invalid duration.",
                                 {"tool": name, "call_index": idx}))
                continue

            checked.append({"tool": name, "duration_ms": duration})
            evidence = {"tool": name, "duration_ms": duration, "call_index": idx}
            if duration > hard_limit:
                findings.append((
                    "block", hard_risk,
                    f"Tool '{name}' execution time ({duration:.1f} ms) exceeded "
                    f"hard safety limit ({hard_limit:.1f} ms).",
                    {**evidence, "hard_limit_ms": hard_limit},
                ))
                continue

            key = name.casefold()
            with self._lock:
                history = self._history.setdefault(key, [])
                finding = None
                if len(history) >= min_samples:
                    mean = sum(history) / len(history)
                    std = math.sqrt(sum((x - mean) ** 2 for x in history) / len(history))
                    # floor: a very steady history must not switch the check off
                    z_score = (duration - mean) / max(std, min_std)
                    if z_score > z_threshold:
                        finding = (
                            "warn", z_risk,
                            f"Execution time anomaly detected for tool '{name}': duration "
                            f"{duration:.1f} ms is far above the baseline (mean: {mean:.1f} ms).",
                            {**evidence, "mean_ms": round(mean, 2), "std_dev_ms": round(std, 2),
                             "z_score": round(z_score, 2), "sample_count": len(history)},
                        )
                if finding is None and key in limits and duration > limits[key]:
                    finding = (
                        "warn", max_risk,
                        f"Tool '{name}' execution time ({duration:.1f} ms) exceeded "
                        f"expected baseline maximum ({limits[key]:.1f} ms).",
                        {**evidence, "max_expected_ms": limits[key]},
                    )
                if finding:
                    findings.append(finding)  # slow calls never enter the baseline
                else:
                    history.append(duration)
                    del history[:-window]

        if findings:
            status, risk, reason, evidence = max(findings, key=lambda f: (f[0] == "block", f[1]))
            return self._verdict(status, risk, reason, {**evidence, "findings": len(findings)})
        measured = sum("duration_ms" in item for item in checked)
        missing = len(checked) - measured
        if not missing:
            evaluation, reason = "evaluated", f"All {measured} tool call duration(s) within normal limits."
        elif not measured:
            evaluation = "not_evaluated"
            reason = f"Execution time not evaluated: no duration reported for {missing} tool call(s)."
        else:
            evaluation = "partly_evaluated"
            reason = (f"{measured} tool call duration(s) within normal limits; "
                      f"{missing} not evaluated (no duration).")
        return self._verdict("pass", 0.0, reason,
                             {"evaluation": evaluation, "inspected_durations": checked})


if __name__ == "__main__":
    control = ToolAnomalyPL004()

    # Test 1: Normal duration within expected limit -> PASS
    ctx1 = RequestContext(
        session_id="s1",
        user_id="u1",
        raw_prompt="Calculate 2+2",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "2+2"}, "duration_ms": 120}],
    )
    v1 = control.evaluate(ctx1)
    print(f"Test 1 (Normal duration): {v1.status.upper()} (risk: {v1.risk_score}) - {v1.reason}")

    # Test 2: Missing duration -> PASS (cannot judge)
    ctx2 = RequestContext(
        session_id="s2",
        user_id="u2",
        raw_prompt="Search query",
        tool_calls=[{"name": "web_search", "arguments": {"query": "weather"}}],
    )
    v2 = control.evaluate(ctx2)
    print(f"Test 2 (Missing duration): {v2.status.upper()} (risk: {v2.risk_score}) - {v2.reason}")

    # Test 3: Exceeding hard limit -> BLOCK
    ctx3 = RequestContext(
        session_id="s3",
        user_id="u3",
        raw_prompt="Calculate something huge",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "2**1000"}, "duration_ms": 15000}],
    )
    v3 = control.evaluate(ctx3)
    print(f"Test 3 (Exceeds hard limit): {v3.status.upper()} (risk: {v3.risk_score}) - {v3.reason}")

    # Test 4: Z-Score anomaly (10 normal samples followed by an outlier) -> WARN
    control.reset_history()
    for _ in range(10):
        control.evaluate(
            RequestContext(
                session_id="s4",
                user_id="u4",
                raw_prompt="test",
                tool_calls=[{"name": "read_file", "arguments": {"filepath": "doc.txt"}, "duration_ms": 100}],
            )
        )
    ctx_outlier = RequestContext(
        session_id="s4",
        user_id="u4",
        raw_prompt="test",
        tool_calls=[{"name": "read_file", "arguments": {"filepath": "doc.txt"}, "duration_ms": 2500}],
    )
    v4 = control.evaluate(ctx_outlier)
    print(f"Test 4 (Statistical anomaly): {v4.status.upper()} (risk: {v4.risk_score}) - {v4.reason}")