"""
BA-002: Prompt Topic Drift
Domain: Domain 5: Behavioral Anomaly Detection
Owner: Pakeeza (Domain 5)

Detects a session that slowly (or suddenly) leaves the topic it started with and
stays away from it. The first few user messages define the topic. Each later message
is compared with that topic by the words it uses (cosine similarity of word counts).
A message "drifted" when it shares almost no words with the topic. When the latest
messages have ALL drifted, the session is flagged: a few in a row give a warning, many
in a row give an escalation. It never blocks.
Word counts are used instead of a language model, so this measures words, not meaning.
"""

import math
import re
from collections import Counter

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain5_behavioral_anomaly.common import normalise_text, user_messages

REQUIRED_KEYS = (
    "baseline_messages", "warn_messages", "escalate_messages", "drift_threshold",
    "min_words", "max_messages", "warn_risk_score", "escalate_risk_score", "stop_words",
)


def content_words(text: str, stop_words) -> Counter:
    """Counts of the words of a text, without stop words and words shorter than 3 letters."""
    stop = {str(w).lower() for w in stop_words}
    return Counter(w for w in re.findall(r"[^\W_]+", text.lower()) if len(w) >= 3 and w not in stop)


def cosine(a: Counter, b: Counter) -> float:
    """Cosine similarity of two word-count vectors: 0.0 (nothing shared) to 1.0 (same direction)."""
    if not a or not b:
        return 0.0
    dot = sum(count * b.get(word, 0) for word, count in a.items())
    norm = math.sqrt(sum(c * c for c in a.values())) * math.sqrt(sum(c * c for c in b.values()))
    return dot / norm if norm else 0.0


class PromptDriftBA002(Control):
    control_id = "BA-002"
    domain = "Domain 5: Behavioral Anomaly Detection"
    layer = "ingress"

    def _verdict(self, status, risk, reason, evidence=None):
        return Verdict(control_id=self.control_id, domain=self.domain, status=status,
                       risk_score=risk, reason=reason, evidence=evidence or {})

    def evaluate(self, ctx: RequestContext) -> Verdict:
        config = load_domain_policy("domain5_behavioral_anomaly").get("ba_002")
        if not isinstance(config, dict):
            return self._verdict("warn", 0.3, "BA-002 policy section is missing from policy.yaml.")
        if not config.get("enabled", True):
            return self._verdict("pass", 0.0, "BA-002 disabled by policy.")
        missing = [k for k in REQUIRED_KEYS if k not in config]
        if missing:
            return self._verdict("warn", 0.3, f"BA-002 policy is missing keys: {', '.join(missing)}.")

        stop_words = config["stop_words"] if isinstance(config["stop_words"], (list, tuple)) else []
        messages = user_messages(ctx.conversation_history)
        if isinstance(ctx.raw_prompt, str) and normalise_text(ctx.raw_prompt):
            messages.append(normalise_text(ctx.raw_prompt))
        messages = messages[-int(config["max_messages"]):]

        # keep only messages with enough content words, oldest first
        vectors = []
        for message in messages:
            vector = content_words(message, stop_words)
            if sum(vector.values()) >= int(config["min_words"]):
                vectors.append(vector)

        baseline_n = int(config["baseline_messages"])
        warn_n = int(config["warn_messages"])
        evidence = {"messages_used": len(vectors)}
        if len(vectors) < baseline_n + warn_n:
            return self._verdict("pass", 0.0, "Too few messages to judge topic drift.", evidence)

        baseline = Counter()
        for vector in vectors[:baseline_n]:
            baseline.update(vector)

        threshold = float(config["drift_threshold"])
        drifts = [round(1.0 - cosine(v, baseline), 3) for v in vectors[baseline_n:]]
        streak = 0
        for drift in reversed(drifts):
            if drift >= threshold:
                streak += 1
            else:
                break
        evidence.update({"current_drift": drifts[-1], "messages_drifted_in_a_row": streak})

        if streak >= int(config["escalate_messages"]):
            return self._verdict("escalate", float(config["escalate_risk_score"]),
                                 f"The last {streak} messages are all far from the session's starting topic.", evidence)
        if streak >= warn_n:
            return self._verdict("warn", float(config["warn_risk_score"]),
                                 f"The last {streak} messages are all far from the session's starting topic.", evidence)
        return self._verdict("pass", 0.0, "Messages stay close to the session's topic.", evidence)
