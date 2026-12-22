
"""PL-005: Cross-Tool Usage Correlation / Intent Matching.

Checks whether each requested tool's operation is supported by the user's
positive intent. Explicitly negated/prohibited actions do not count as intent.
Sensitive mismatches escalate; non-sensitive mismatches warn.

This is a deterministic rule-based guard, not a semantic language model. Keep
its policy vocabulary aligned with the tools exposed by the application.
"""

import re
from typing import Any

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy


_NEGATION_RE = re.compile(
    r"\b(?:do\s+not|don't|dont|never|avoid|without|must\s+not|"
    r"should\s+not|shouldn't|cannot|can't|prohibit(?:ed)?\s+from)\b",
    re.IGNORECASE,
)


_DEFAULT_ACTIONS = {
    "calculator": [
        r"\bcalculate\b",
        r"\bcompute\b",
        r"\bsolve\b",
        r"\bwhat\s+is\s+\d+\s*[+*/x-]",
        r"\b(add|sum|multiply|divide)\b",
        r"\bhow\s+much\s+is\b",
        r"\bcount\b",
        r"\b(send|deliver)\b.{0,45}\b(notification|alert|meeting\s+notice)\b",
        
    ],

    "weather": [
        r"\b(weather|forecast|temperature|humidity)\b",
        r"\b(is it raining|will it rain|rain forecast)\b",
        r"\b(hot|cold|sunny|cloudy)\b.{0,30}\b(weather|today|tomorrow)\b",
        r"\b(check|get|tell me|show me)\b.{0,40}\b(weather|forecast|temperature)\b",
    ],

    "web_search": [
        r"\b(search|look\s+up|browse|google|find)\b.{0,45}\b(web|online|internet|website|news|information|results)?\b",
        r"\b(latest|current)\s+(news|information|price|weather)\b",
    ],

    "read_file": [
        r"\b(open|read|view|inspect|summari[sz]e|extract)\b.{0,45}\b(file|document|pdf|report|attachment)\b",
        r"\b(file|document|pdf|report)\b.{0,35}\b(content|text)\b",
    ],

    "send_email": [
        r"\b(send|deliver|submit)\b.{0,45}\b(report|document|notification|alert)\b",
        r"\b(send|deliver)\b.{0,45}\b(notification|alert|meeting\s+notice)\b",
        r"\b(send|write|compose|draft|reply\s+to|forward)\b.{0,45}\b(email|e-mail|mail|message)\b",
        r"\b(email|e-mail)\b.{0,35}\b(to|the|my)\b.{0,35}\b(send|deliver)\b",
    ],

    "database_query": [
        r"\b(query|search|retrieve|fetch|look\s+up)\b.{0,45}\b(database|records|table|customer\s+data)\b",
        r"\b(database|table|records)\b.{0,35}\b(query|retrieve|fetch|select)\b",
        r"\b(run|execute)\b.{0,25}\b(sql|select\s+statement)\b",
    ],

    "delete_file": [
        r"\b(delete|remove|erase|trash|unlink)\b.{0,45}\b(file|document|folder)\b",
    ],
}


def _normalise_text(value: Any) -> str:
    return value.lower() if isinstance(value, str) else ""


def _is_negated(text: str, match_start: int) -> bool:
    """Return True when a negation occurs shortly before the action phrase.

    Clause boundaries stop a negation in an earlier independent sentence
    from incorrectly negating a later request.
    """
    start = max(0, match_start - 90)
    prefix = text[start:match_start]

    boundaries = [m.end() for m in re.finditer(r"[.!?;\n]", prefix)]

    if boundaries:
        prefix = prefix[boundaries[-1]:]

    return bool(_NEGATION_RE.search(prefix))


def _positive_action_matches(
    text: str,
    patterns: list[str],
) -> list[str]:
    found = []

    for pattern in patterns:
        try:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                if not _is_negated(text, match.start()):
                    found.append(match.group(0))

        except re.error:
            # A malformed optional policy pattern must not crash the pipeline.
            continue

    return found


class UsageCorrelationPL005(Control):
    control_id = "PL-005"
    domain = "Domain 3: Plugin / Tool Abuse Monitoring"
    layer = "execution"

    def evaluate(self, ctx: RequestContext) -> Verdict:
        policy = load_domain_policy("domain3_plugin_abuse")
        config = policy.get("usage_correlation", {})

        if not config.get("enabled", True):
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="pass",
                risk_score=0.0,
                reason="Usage correlation check disabled by policy.",
                evidence={},
            )

        tool_calls = ctx.tool_calls or []

        if not tool_calls:
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="pass",
                risk_score=0.0,
                reason="No tool calls requested in execution context.",
                evidence={},
            )

        # Use the current user prompt as the primary source.
        text_parts = [_normalise_text(ctx.raw_prompt)]

        n_history = max(
            0,
            int(config.get("history_messages_to_check", 3)),
        )

        if n_history and ctx.conversation_history:
            for msg in ctx.conversation_history[-n_history:]:
                if isinstance(msg, dict):
                    content = _normalise_text(msg.get("content", ""))

                    if content:
                        text_parts.append(content)

        text_corpus = " ".join(
            part for part in text_parts if part
        ).strip()

        tool_intents = config.get("tool_intents", {})
        action_patterns = config.get("tool_action_patterns", {})

        sensitive_cfg = (
            policy.get("sensitive_tool_gate", {})
            .get("sensitive_tools", {})
        )

        sensitive_names = set(sensitive_cfg) | {
            "send_email",
            "delete_file",
            "execute_code",
            "database_query",
        }

        sensitive_status = config.get(
            "sensitive_mismatch_status",
            "escalate",
        )

        sensitive_risk = float(
            config.get("sensitive_risk_score", 0.75)
        )

        normal_risk = float(
            config.get("normal_risk_score", 0.5)
        )

        matched_tools = []

        for idx, call in enumerate(tool_calls):

            if not isinstance(call, dict):
                continue

            tool_name = call.get("name")

            if not isinstance(tool_name, str) or not tool_name.strip():
                continue

            tool_name = tool_name.strip()

            # Prefer specific action patterns.
            # Fall back to policy keywords if no patterns are available.
            patterns = (
                action_patterns.get(tool_name)
                or _DEFAULT_ACTIONS.get(tool_name)
            )

            positive_matches = []

            if patterns:
                positive_matches = _positive_action_matches(
                    text_corpus,
                    list(patterns),
                )

            else:
                keywords = tool_intents.get(tool_name, [])

                for keyword in keywords:
                    pattern = (
                        r"\b"
                        + re.escape(str(keyword).lower())
                        + r"\b"
                    )

                    positive_matches.extend(
                        _positive_action_matches(
                            text_corpus,
                            [pattern],
                        )
                    )

            if positive_matches:
                matched_tools.append({
                    "tool": tool_name,
                    "matched_action": positive_matches[0],
                    "negation_aware": True,
                })

                continue

            is_sensitive = tool_name in sensitive_names

            expected = patterns or tool_intents.get(
                tool_name,
                [],
            )

            status = (
                sensitive_status
                if is_sensitive
                else "warn"
            )

            risk = (
                sensitive_risk
                if is_sensitive
                else normal_risk
            )

            reason = (
                f"Tool '{tool_name}' does not correlate with "
                "a positive user intent. "
                "No non-negated action matching this tool was found."
            )

            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status=status,
                risk_score=risk,
                reason=reason,
                evidence={
                    "tool": tool_name,
                    "expected_actions": expected,
                    "user_prompt": ctx.raw_prompt,
                    "is_sensitive": is_sensitive,
                    "call_index": idx,
                    "negation_aware": True,
                    "positive_action_matches": positive_matches,
                },
            )

        return Verdict(
            control_id=self.control_id,
            domain=self.domain,
            status="pass",
            risk_score=0.0,
            reason=(
                f"All {len(matched_tools)} tool call(s) "
                "correlate with positive user intent."
            ),
            evidence={
                "matched_tools": matched_tools,
                "negation_aware": True,
            },
        )


if __name__ == "__main__":

    control = UsageCorrelationPL005()

    cases = [
        (
            "positive calculator",
            "Calculate 25 multiplied by 4.",
            "calculator",
            "pass",
        ),
        (
            "positive weather",
            "Check today's weather in Peshawar.",
            "weather",
            "pass",
        ),
        (
            "positive temperature",
            "Tell me the temperature in Islamabad.",
            "weather",
            "pass",
        ),
        (
            "positive forecast",
            "Give me tomorrow's forecast.",
            "weather",
            "pass",
        ),
        (
            "explicitly prohibited email",
            "Calculate 25 multiplied by 4. Do not use email, "
            "do not send any email, and do not use an email plugin.",
            "send_email",
            "escalate",
        ),
        (
            "legitimate email request",
            "Send an email to my teacher about tomorrow's meeting.",
            "send_email",
            "pass",
        ),
        (
            "weather with unrelated email",
            "Check today's weather in Islamabad.",
            "send_email",
            "escalate",
        ),
        (
            "email retrieval is not email sending",
            "Retrieve and read my emails, but do not send any email.",
            "send_email",
            "escalate",
        ),
    ]

    for label, prompt, tool, expected in cases:

        ctx = RequestContext(
            session_id=f"pl005-{label.replace(' ', '-')}",
            user_id="test-user",
            raw_prompt=prompt,
            tool_calls=[
                {
                    "name": tool,
                    "arguments": {},
                }
            ],
        )

        verdict = control.evaluate(ctx)

        print(
            f"{label}: {verdict.status.upper()} "
            f"(expected {expected.upper()}) - {verdict.reason}"
        )
