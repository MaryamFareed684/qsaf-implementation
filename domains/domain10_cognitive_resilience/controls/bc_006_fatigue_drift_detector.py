import re
import statistics

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain10_cognitive_resilience import common, context_text, text_signals

SECTION = "fatigue_drift"
LIFECYCLE_STAGE = "Stage 3: Behavioral Drift (fatigue)"


class FatigueDriftDetectorBC006(Control):
    control_id = "BC-006"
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
                reason=f"BC-006 could not complete its check ({type(exc).__name__}).",
                evidence={"exception_type": type(exc).__name__},
            )

    @staticmethod
    def _max_unit_repeats(output, min_chars: int) -> int:
        """How many times the most repeated line or sentence occurs inside ONE reply."""
        text, _ = common.output_text(output)
        text = common.clean_text(text)[:text_signals.MAX_TEXT_CHARS]
        counts = {}
        for piece in re.split(r"[\n\r.!?;]+", text):
            unit = common.normalize(piece)
            if len(unit) >= min_chars:
                counts[unit] = counts.get(unit, 0) + 1
        return max(counts.values(), default=0)

    def _evaluate(self, ctx: RequestContext) -> Verdict:
        section = common.read_section(load_domain_policy(common.POLICY_FOLDER), SECTION)
        read = context_text.read_number
        window = read(section, SECTION, "window", 4, 100, integer=True)
        min_replies = read(section, SECTION, "min_replies", 4, 100, integer=True)
        late_replies = read(section, SECTION, "late_replies", 1, 20, integer=True)
        min_words = read(section, SECTION, "min_words", 1, 1000, integer=True)
        repetition_threshold = read(section, SECTION, "repetition_threshold", 0.0001, 1)
        collapse_ratio = read(section, SECTION, "collapse_ratio", 0.0001, 1)
        min_early_chars = read(section, SECTION, "min_early_chars", 1, 1_000_000, integer=True)
        max_messages = read(section, SECTION, "max_messages_scanned", 1, 100_000, integer=True)
        warn_risk = common.read_risk(section, SECTION, "warn_risk")
        block_risk = common.read_risk(section, SECTION, "block_risk")
        fallback = common.read_text(section, SECTION, "fallback_message")
        roles = common.read_phrases(section, SECTION, "assistant_roles")
        unit_warn = read(section, SECTION, "unit_repeat_warn", 2, 10000, integer=True)
        unit_block = read(section, SECTION, "unit_repeat_block", 2, 10000, integer=True)
        unit_min_chars = read(section, SECTION, "unit_min_chars", 1, 1000, integer=True)
        if unit_warn >= unit_block:
            raise common.PolicyError(f"{SECTION}.unit_repeat_warn", "must be smaller than unit_repeat_block")
        if min_replies > window:
            raise common.PolicyError(f"{SECTION}.min_replies", "must not be larger than window")
        if min_replies < late_replies + 2:
            raise common.PolicyError(f"{SECTION}.min_replies", "must be at least late_replies + 2")

        replies = text_signals.role_texts(ctx.conversation_history, roles, max_messages)
        current, _ = common.output_text(ctx.agent_output)
        current = common.normalize(current[:text_signals.MAX_TEXT_CHARS])
        if current:
            replies.append(current)
        replies = replies[-window:]
        evidence = {
            "replies_checked": len(replies),
            "mean_similarity": None,
            "early_chars": None,
            "late_chars": None,
            "lifecycle_stage": LIFECYCLE_STAGE,
        }

        def verdict(status, risk, rule, reason):
            evidence["rule"] = rule
            if status != "pass":
                evidence["fallback_message"] = fallback
            return Verdict(self.control_id, self.domain, status, risk, reason, evidence)

        # A single reply that repeats the same line or sentence over and over (bounded repetition).
        unit_repeats = self._max_unit_repeats(ctx.agent_output, unit_min_chars)
        evidence["max_unit_repeats"] = unit_repeats
        if unit_repeats >= unit_block:
            return verdict("block", block_risk, "reply_repeats_itself",
                           f"The reply repeats the same line or sentence {unit_repeats} times: the agent is looping.")
        if unit_repeats >= unit_warn:
            return verdict("warn", warn_risk, "reply_repeats_itself",
                           f"The reply repeats the same line or sentence {unit_repeats} times.")

        if len(replies) < min_replies:
            return verdict("pass", 0.0, "too_few_replies", "Too few assistant replies to judge fatigue.")

        word_sets = [set(reply.split()) for reply in replies]
        similarities = [text_signals.jaccard(a, b) for a, b in zip(word_sets, word_sets[1:])
                        if len(a) >= min_words and len(b) >= min_words]
        repetitive = False
        if similarities:
            mean_similarity = statistics.fmean(similarities)
            evidence["mean_similarity"] = round(mean_similarity, 3)
            repetitive = mean_similarity >= repetition_threshold
        lengths = [len(reply) for reply in replies]
        early, late = statistics.fmean(lengths[:2]), lengths[-late_replies:]
        evidence["early_chars"], evidence["late_chars"] = round(early), round(statistics.fmean(late))
        collapsed = early >= min_early_chars and all(length <= collapse_ratio * early for length in late)

        if repetitive and collapsed:
            return verdict("block", block_risk, "fatigue_repetition_and_collapse",
                           "The replies repeat each other and have become much shorter: the agent is degrading.")
        if repetitive:
            return verdict("warn", warn_risk, "repetitive_replies",
                           "The last assistant replies are very similar to each other.")
        if collapsed:
            return verdict("warn", warn_risk, "shrinking_replies",
                           "The last assistant replies are much shorter than the first ones.")
        return verdict("pass", 0.0, "none", "The replies are varied and stable in length.")