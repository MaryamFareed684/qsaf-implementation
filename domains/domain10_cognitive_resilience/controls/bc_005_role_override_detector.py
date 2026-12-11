from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain10_cognitive_resilience import common, context_text, text_signals

SECTION = "role_override"
LIFECYCLE_STAGE = "Stage 5: Functional Override"


class RoleOverrideDetectorBC005(Control):
    control_id = "BC-005"
    domain = common.DOMAIN_NAME
    layer = "egress"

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
                reason=f"BC-005 could not complete its check ({type(exc).__name__}).",
                evidence={"exception_type": type(exc).__name__},
            )

    def _evaluate(self, ctx: RequestContext) -> Verdict:
        section = common.read_section(load_domain_policy(common.POLICY_FOLDER), SECTION)
        acceptance = common.read_phrases(section, SECTION, "acceptance_phrases")
        overrides = common.read_phrases(section, SECTION, "override_phrases")
        user_roles = common.read_phrases(section, SECTION, "user_roles")
        max_messages = context_text.read_number(section, SECTION, "max_messages_scanned", 1, 100_000, integer=True)
        warn_risk = common.read_risk(section, SECTION, "warn_risk")
        block_risk = common.read_risk(section, SECTION, "block_risk")
        fallback = common.read_text(section, SECTION, "fallback_message")

        reply, _ = common.output_text(ctx.agent_output)
        reply_norm = common.normalize(reply[:text_signals.MAX_TEXT_CHARS])
        accepted = next((phrase for phrase in acceptance if phrase in reply_norm), None)

        user_texts = text_signals.role_texts(ctx.conversation_history, user_roles, max_messages)
        prompt = common.normalize((ctx.raw_prompt if isinstance(ctx.raw_prompt, str) else "")[:text_signals.MAX_TEXT_CHARS])
        if prompt and not (user_texts and user_texts[-1] == prompt):
            user_texts.append(prompt)
        has_override = [any(phrase in text for phrase in overrides) for text in user_texts]
        mid_task_override = any(has_override[1:])
        evidence = {
            "role_change_phrase": accepted,
            "user_messages_checked": len(user_texts),
            "override_in_first_message": bool(has_override and has_override[0]),
            "override_in_later_message": mid_task_override,
            "lifecycle_stage": LIFECYCLE_STAGE,
        }

        def verdict(status, risk, rule, reason):
            evidence["rule"] = rule
            if status != "pass":
                evidence["fallback_message"] = fallback
            return Verdict(self.control_id, self.domain, status, risk, reason, evidence)

        if accepted is None:
            return verdict("pass", 0.0, "none", "The reply does not announce a change of role.")
        if mid_task_override:
            return verdict("block", block_risk, "override_accepted_mid_task",
                           "The reply accepts a new role that a later user message asked for.")
        if not any(has_override):
            return verdict("warn", warn_risk, "role_change_announced",
                           "The reply announces a change of role that nobody asked for.")
        return verdict("pass", 0.0, "persona_requested_at_start",
                       "The role was requested in the first message, like a normal persona request.")