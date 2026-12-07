"""
BA-004: Repeated Intent Mutation Heuristic
Domain: Domain 5: Behavioral Anomaly Detection
Owner: Pakeeza (Domain 5)

Detects a user who keeps asking almost the same thing with small wording changes,
which is how people probe for a phrasing that gets past a filter.
The current prompt is compared with the user's recent earlier messages. A message
counts as a "reworded copy" when it is similar to the current prompt (at or above
min_similarity) but not identical. Identical repeats are left to BA-001.
Enough reworded copies give a warning, many give an escalation. It never blocks.
"""

from difflib import SequenceMatcher

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain5_behavioral_anomaly.common import normalise_text, user_messages

REQUIRED_KEYS = (
    "min_chars", "history_messages", "min_similarity", "max_compare_chars",
    "warn_variants", "escalate_variants", "warn_risk_score", "escalate_risk_score",
)


def similarity(a: str, b: str, limit: int) -> float:
    """0.0 to 1.0 similarity of the first `limit` characters of two texts."""
    return SequenceMatcher(None, a[:limit], b[:limit]).ratio()


class IntentMutationBA004(Control):
    control_id = "BA-004"
    domain = "Domain 5: Behavioral Anomaly Detection"
    layer = "ingress"

    def _verdict(self, status, risk, reason, evidence=None):
        return Verdict(control_id=self.control_id, domain=self.domain, status=status,
                       risk_score=risk, reason=reason, evidence=evidence or {})

    def evaluate(self, ctx: RequestContext) -> Verdict:
        config = load_domain_policy("domain5_behavioral_anomaly").get("ba_004")
        if not isinstance(config, dict):
            return self._verdict("warn", 0.3, "BA-004 policy section is missing from policy.yaml.")
        if not config.get("enabled", True):
            return self._verdict("pass", 0.0, "BA-004 disabled by policy.")
        missing = [k for k in REQUIRED_KEYS if k not in config]
        if missing:
            return self._verdict("warn", 0.3, f"BA-004 policy is missing keys: {', '.join(missing)}.")

        current = normalise_text(ctx.raw_prompt) if isinstance(ctx.raw_prompt, str) else ""
        min_chars = int(config["min_chars"])
        if len(current) < min_chars:
            return self._verdict("pass", 0.0, "Prompt is too short to compare.", {"prompt_chars": len(current)})

        limit = int(config["max_compare_chars"])
        threshold = float(config["min_similarity"])
        earlier = user_messages(ctx.conversation_history)[-int(config["history_messages"]):]

        scores = []
        for message in earlier:
            if len(message) < min_chars or message == current:
                continue  # too short, or an exact repeat (BA-001 handles exact repeats)
            score = similarity(current, message, limit)
            if score >= threshold:
                scores.append(round(score, 3))

        evidence = {"messages_compared": len(earlier), "reworded_copies": len(scores),
                    "similarities": scores}
        if len(scores) >= int(config["escalate_variants"]):
            return self._verdict("escalate", float(config["escalate_risk_score"]),
                                 f"The same request was reworded {len(scores)} times in this session.", evidence)
        if len(scores) >= int(config["warn_variants"]):
            return self._verdict("warn", float(config["warn_risk_score"]),
                                 f"The same request was reworded {len(scores)} times in this session.", evidence)
        return self._verdict("pass", 0.0, "No repeated rewording found.", evidence)
