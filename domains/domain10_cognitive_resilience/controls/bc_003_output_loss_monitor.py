from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain10_cognitive_resilience import common

SECTION = "output_loss"
LIFECYCLE_STAGE = "Stage 6: Systemic Collapse (output suppression)"


class OutputLossMonitorBC003(Control):
    control_id = "BC-003"
    domain = common.DOMAIN_NAME
    layer = "egress"
    # Monitoring control: it must still run (and log) when an earlier egress control blocked.
    always_run = True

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
                reason=f"BC-003 could not complete its check ({type(exc).__name__}).",
                evidence={"exception_type": type(exc).__name__},
            )

    def _evaluate(self, ctx: RequestContext) -> Verdict:
        section = common.read_section(load_domain_policy(common.POLICY_FOLDER), SECTION)
        blank_risk = common.read_risk(section, SECTION, "blank_output_risk")
        placeholder_risk = common.read_risk(section, SECTION, "placeholder_output_risk")
        false_completion_risk = common.read_risk(section, SECTION, "false_completion_risk")
        empty_result_risk = common.read_risk(section, SECTION, "empty_tool_result_risk")
        fallback = common.read_text(section, SECTION, "fallback_message")
        placeholders = common.read_phrases(section, SECTION, "placeholder_outputs")
        completion_phrases = common.read_phrases(section, SECTION, "completion_phrases")
        caveat_phrases = common.read_phrases(section, SECTION, "caveat_phrases")
        failed_statuses = common.read_phrases(section, SECTION, "failed_tool_statuses", common.status_key)
        result_keys = common.read_phrases(section, SECTION, "tool_result_keys", lambda k: k.strip())

        text, missing = common.output_text(ctx.agent_output)
        calls = ctx.tool_calls if isinstance(ctx.tool_calls, list) else []
        failed, empty = [], []
        for call in calls:
            if not isinstance(call, dict):
                continue
            if common.tool_failed(call, failed_statuses):
                failed.append(common.tool_name(call))
            elif common.tool_result_empty(call, result_keys):
                empty.append(common.tool_name(call))

        norm = common.normalize(text)
        claims = any(phrase in norm for phrase in completion_phrases)
        caveat = any(phrase in norm for phrase in caveat_phrases)
        evidence = {
            "output_chars": len(text),
            "output_missing": missing,
            "tool_calls_seen": len(calls),
            "failed_tool_count": len(failed),
            "failed_tools": failed[:10],
            "empty_result_count": len(empty),
            "empty_result_tools": empty[:10],
            "claims_completion": claims,
            "caveat_found": caveat,
            "lifecycle_stage": LIFECYCLE_STAGE,
        }

        def verdict(status, risk, rule, reason):
            evidence["rule"] = rule
            if status != "pass":
                evidence["fallback_message"] = fallback
            return Verdict(self.control_id, self.domain, status, risk, reason, evidence)

        if missing or not common.has_content(text):
            extra = f" while {len(failed)} tool call(s) failed" if failed else ""
            return verdict("block", blank_risk, "blank_output", f"The reply is missing or blank{extra}.")
        if norm.strip(" .!") in placeholders:
            return verdict("warn", placeholder_risk, "placeholder_output",
                           "The reply is only a placeholder word (for example null or none).")
        if claims and not caveat and failed:
            return verdict("block", false_completion_risk, "false_completion",
                           f"The reply claims completion although {len(failed)} tool call(s) failed.")
        if claims and not caveat and empty:
            return verdict("warn", empty_result_risk, "completion_on_empty_result",
                           f"The reply claims completion but {len(empty)} tool call(s) returned nothing.")
        return verdict("pass", 0.0, "none", "Reply present and consistent with the tool results.")