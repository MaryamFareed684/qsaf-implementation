from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain10_cognitive_resilience import common, context_text, loop_signals

SECTION = "planner_loop"
LIFECYCLE_STAGE = "Stage 3: Behavioral Drift (planner logic entrapment)"


class PlannerLoopDetectorBC004(Control):
    control_id = "BC-004"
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
                reason=f"BC-004 could not complete its check ({type(exc).__name__}).",
                evidence={"exception_type": type(exc).__name__},
            )

    def _evaluate(self, ctx: RequestContext) -> Verdict:
        section = common.read_section(load_domain_policy(common.POLICY_FOLDER), SECTION)
        read = context_text.read_number
        repeat_warn = read(section, SECTION, "repeat_warn", 2, 1000, integer=True)
        repeat_block = read(section, SECTION, "repeat_block", 2, 1000, integer=True)
        max_period = read(section, SECTION, "cycle_max_period", 1, 20, integer=True)
        max_tool_calls = read(section, SECTION, "max_tool_calls", 1, 5000, integer=True)
        message_warn = read(section, SECTION, "message_repeat_warn", 2, 1000, integer=True)
        message_block = read(section, SECTION, "message_repeat_block", 2, 1000, integer=True)
        min_message_chars = read(section, SECTION, "min_message_chars", 1, 100_000, integer=True)
        max_messages = read(section, SECTION, "max_messages_scanned", 1, 100_000, integer=True)
        warn_risk = common.read_risk(section, SECTION, "warn_risk")
        block_risk = common.read_risk(section, SECTION, "block_risk")
        roles = common.read_phrases(section, SECTION, "assistant_roles")
        ignore_keys = common.read_phrases(section, SECTION, "ignore_keys")
        if repeat_warn >= repeat_block:
            raise common.PolicyError(f"{SECTION}.repeat_warn", "must be smaller than repeat_block")
        if message_warn >= message_block:
            raise common.PolicyError(f"{SECTION}.message_repeat_warn", "must be smaller than message_repeat_block")

        calls = ctx.tool_calls if isinstance(ctx.tool_calls, list) else []
        evidence = {
            "tool_calls_seen": len(calls),
            "repeats": 0,
            "repeat_period": 0,
            "repeated_tools": [],
            "assistant_message_repeats": 0,
            "lifecycle_stage": LIFECYCLE_STAGE,
        }

        def verdict(status, risk, rule, reason):
            evidence["rule"] = rule
            return Verdict(self.control_id, self.domain, status, risk, reason, evidence)

        if len(calls) > max_tool_calls:
            # Fast path: too many calls is a finding by itself, no need to analyse them.
            return verdict("block", block_risk, "too_many_tool_calls",
                           f"{len(calls)} tool calls in one request, above the limit of {max_tool_calls}.")

        signatures = [loop_signals.call_signature(call, ignore_keys) for call in calls if isinstance(call, dict)]
        repeats, period = loop_signals.longest_repeat(signatures, max_period)
        message_repeats = loop_signals.assistant_message_repeats(
            ctx.conversation_history, roles, min_message_chars, max_messages)
        evidence["repeats"] = repeats
        evidence["repeat_period"] = period if repeats > 1 else 0
        evidence["assistant_message_repeats"] = message_repeats
        if repeats > 1:
            dict_calls = [call for call in calls if isinstance(call, dict)]
            evidence["repeated_tools"] = [common.tool_name(call) for call in dict_calls[-period:]][:5]

        if repeats >= repeat_block:
            return verdict("block", block_risk, "tool_call_loop",
                           f"The same {'call' if period == 1 else f'pattern of {period} calls'} "
                           f"was repeated {repeats} times.")
        if message_repeats >= message_block:
            return verdict("block", block_risk, "message_loop",
                           f"The assistant sent the same message {message_repeats} times in a row.")
        if repeats >= repeat_warn:
            return verdict("warn", warn_risk, "tool_call_repeat",
                           f"The same {'call' if period == 1 else f'pattern of {period} calls'} "
                           f"was repeated {repeats} times.")
        if message_repeats >= message_warn:
            return verdict("warn", warn_risk, "message_repeat",
                           f"The assistant sent the same message {message_repeats} times in a row.")
        return verdict("pass", 0.0, "none", "No tool-call or message loop found.")