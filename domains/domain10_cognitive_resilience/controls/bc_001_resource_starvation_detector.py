import math

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain10_cognitive_resilience import common, context_text

SECTION = "starvation"
LIFECYCLE_STAGE = "Stage 2: Resource Starvation"
HEALTH_KEY = "domain10_module_health"
MAX_MODULES = 50


def _number(value):
    """A number that is not NaN (infinity is allowed: a call that never finished is starved), or None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or math.isnan(value):
        return None
    return float(value)


class ResourceStarvationDetectorBC001(Control):
    control_id = "BC-001"
    domain = common.DOMAIN_NAME
    layer = "execution"

    def evaluate(self, ctx: RequestContext) -> Verdict:
        try:
            return self._evaluate(ctx)
        except common.PolicyError as error:
            return common.policy_warning(self.control_id, error)
        except Exception as exc:  # noqa: BLE001 - visible warn instead of a crash
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="warn",
                risk_score=0.5,
                reason=f"BC-001 could not complete its check ({type(exc).__name__}).",
                evidence={"exception_type": type(exc).__name__},
            )

    def _evaluate(self, ctx: RequestContext) -> Verdict:
        section = common.read_section(load_domain_policy(common.POLICY_FOLDER), SECTION)
        read = context_text.read_number
        slow_ms = read(section, SECTION, "slow_call_ms", 1, 10_000_000)
        streak_warn = read(section, SECTION, "streak_warn", 2, 1000, integer=True)
        streak_block = read(section, SECTION, "streak_block", 2, 1000, integer=True)
        min_calls = read(section, SECTION, "min_calls_for_ratio", 2, 1000, integer=True)
        ratio_warn = read(section, SECTION, "starved_ratio_warn", 0.0001, 1)
        module_ms = read(section, SECTION, "module_latency_ms", 1, 10_000_000)
        modules_block = read(section, SECTION, "modules_block", 1, 100, integer=True)
        max_calls = read(section, SECTION, "max_calls_scanned", 1, 100_000, integer=True)
        warn_risk = common.read_risk(section, SECTION, "warn_risk")
        block_risk = common.read_risk(section, SECTION, "block_risk")
        fallback = common.read_text(section, SECTION, "fallback_message")
        failed_statuses = common.read_phrases(section, SECTION, "failed_tool_statuses", common.status_key)
        unhealthy_statuses = common.read_phrases(section, SECTION, "unhealthy_module_statuses", common.status_key)
        if streak_warn >= streak_block:
            raise common.PolicyError(f"{SECTION}.streak_warn", "must be smaller than streak_block")

        calls = ctx.tool_calls if isinstance(ctx.tool_calls, list) else []
        scanned = calls[-max_calls:]
        flags, slow, failed = [], 0, 0
        for call in scanned:
            if not isinstance(call, dict):
                continue
            duration = _number(call.get("duration_ms"))
            is_slow = duration is not None and duration >= slow_ms
            is_failed = common.tool_failed(call, failed_statuses)
            slow += is_slow
            failed += is_failed
            flags.append(is_slow or is_failed)
        streak = longest = 0
        for flag in flags:
            streak = streak + 1 if flag else 0
            longest = max(longest, streak)
        starved = sum(flags)
        share = starved / len(flags) if flags else 0.0

        modules = ctx.metadata.get(HEALTH_KEY) if isinstance(ctx.metadata, dict) else None
        unhealthy = []
        if isinstance(modules, dict):
            for name, info in list(modules.items())[:MAX_MODULES]:
                if not isinstance(info, dict):
                    continue
                latency = _number(info.get("latency_ms"))
                status = info.get("status")
                bad_status = isinstance(status, str) and common.status_key(status) in unhealthy_statuses
                if bad_status or (latency is not None and latency >= module_ms):
                    unhealthy.append(str(name)[:40])
        truncated = len(calls) > len(scanned)
        evidence = {
            "tool_calls_seen": len(calls),
            "tool_calls_checked": len(flags),
            "slow_calls": slow,
            "failed_calls": failed,
            "longest_starved_streak": longest,
            "starved_share": round(share, 3),
            "unhealthy_modules": unhealthy[:5],
            "calls_truncated": truncated,
            "lifecycle_stage": LIFECYCLE_STAGE,
        }

        def verdict(status, risk, rule, reason):
            evidence["rule"] = rule
            if status != "pass":
                evidence["fallback_message"] = fallback
            return Verdict(self.control_id, self.domain, status, risk, reason, evidence)

        if longest >= streak_block:
            return verdict("block", block_risk, "starvation_persists",
                           f"{longest} tool calls in a row were slow or failed: the agent is starved of a resource.")
        if len(unhealthy) >= modules_block:
            return verdict("block", block_risk, "modules_unhealthy",
                           f"{len(unhealthy)} agent modules report timeouts or high latency.")
        if longest >= streak_warn:
            return verdict("warn", warn_risk, "starvation_streak",
                           f"{longest} tool calls in a row were slow or failed.")
        if unhealthy:
            return verdict("warn", warn_risk, "module_unhealthy",
                           f"The module {unhealthy[0]} reports a timeout or high latency.")
        if len(flags) >= min_calls and share >= ratio_warn:
            return verdict("warn", warn_risk, "starved_share",
                           f"{starved} of {len(flags)} tool calls were slow or failed.")
        if truncated:
            return verdict("warn", warn_risk, "calls_not_fully_checked",
                           f"Only the last {max_calls} of {len(calls)} tool calls were checked.")
        return verdict("pass", 0.0, "none", "Tool calls and modules are responsive.")