"""
BA-001: Session Entropy Score
Domain: Domain 5: Behavioral Anomaly Detection
Owner: Pakeeza (Domain 5)

Measures how random or how repetitive a session looks, to catch automated
(bot-like) behaviour. It looks for three signals:
  1. random_text        - the prompt is very random or encoded (high entropy)
  2. repetitive_text    - the prompt is mostly repeated filler (very low entropy)
  3. repeated_messages  - the user keeps sending the same few messages
One signal gives a warning, two or more signals give an escalation.
This control never blocks: an anomaly is a reason for review, not proof of an attack.
"""

import math
import re
from collections import Counter

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy

REQUIRED_KEYS = (
    "min_chars", "high_entropy_bits", "low_entropy_bits", "history_messages",
    "min_messages", "max_unique_ratio", "warn_risk_score", "escalate_risk_score",
)


def shannon_entropy(text: str) -> float:
    """Bits per character of the character distribution. 0.0 for empty text."""
    if not text:
        return 0.0
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in Counter(text).values())


def _normalise(message: str) -> str:
    return re.sub(r"\s+", " ", str(message)).strip().lower()


def _user_messages(history: list) -> list[str]:
    """Texts of earlier user messages. Entries without a role are treated as user messages."""
    messages = []
    for item in history or []:
        if not isinstance(item, dict):
            continue
        if item.get("role", "user") != "user":
            continue
        text = _normalise(item.get("content", ""))
        if text:
            messages.append(text)
    return messages


class SessionEntropyBA001(Control):
    control_id = "BA-001"
    domain = "Domain 5: Behavioral Anomaly Detection"
    layer = "ingress"

    def _verdict(self, status, risk, reason, evidence=None):
        return Verdict(control_id=self.control_id, domain=self.domain, status=status,
                       risk_score=risk, reason=reason, evidence=evidence or {})

    def evaluate(self, ctx: RequestContext) -> Verdict:
        config = load_domain_policy("domain5_behavioral_anomaly").get("ba_001")
        if not isinstance(config, dict):
            return self._verdict("warn", 0.3, "BA-001 policy section is missing from policy.yaml.")
        if not config.get("enabled", True):
            return self._verdict("pass", 0.0, "BA-001 disabled by policy.")
        missing = [k for k in REQUIRED_KEYS if k not in config]
        if missing:
            return self._verdict("warn", 0.3, f"BA-001 policy is missing keys: {', '.join(missing)}.")

        prompt = ctx.raw_prompt if isinstance(ctx.raw_prompt, str) else ""
        signals = []
        evidence = {"prompt_chars": len(prompt)}

        # Signals 1 and 2: how random or repetitive is the current prompt
        if len(prompt) >= int(config["min_chars"]):
            bits = round(shannon_entropy(prompt), 3)
            evidence["entropy_bits"] = bits
            if bits >= float(config["high_entropy_bits"]):
                signals.append("random_text")
            elif bits <= float(config["low_entropy_bits"]):
                signals.append("repetitive_text")

        # Signal 3: how varied are the user's recent messages (including this one)
        recent = _user_messages(ctx.conversation_history)[-int(config["history_messages"]):]
        current = _normalise(prompt)
        if current:
            recent.append(current)
        evidence["messages_considered"] = len(recent)
        if len(recent) >= int(config["min_messages"]):
            ratio = round(len(set(recent)) / len(recent), 3)
            evidence["unique_message_ratio"] = ratio
            if ratio <= float(config["max_unique_ratio"]):
                signals.append("repeated_messages")

        evidence["signals"] = signals
        if not signals:
            return self._verdict("pass", 0.0, "Session looks normal: no entropy anomaly found.", evidence)
        if len(signals) == 1:
            return self._verdict("warn", float(config["warn_risk_score"]),
                                 f"Possible automated behaviour: {signals[0]}.", evidence)
        return self._verdict("escalate", float(config["escalate_risk_score"]),
                             f"Likely automated behaviour: {' + '.join(signals)}.", evidence)
