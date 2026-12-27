"""PL-005: Cross-Tool Usage Correlation / Intent Matching.

Checks every requested tool call against what the USER asked for:
  1. the tool's action must be supported by the user's words and not forbidden
     in the current prompt;
  2. recipients, file names and secret-related arguments must agree with what
     the user asked for.
Only the user's own messages count as intent. Assistant, tool and document text
in the history is ignored, so it cannot authorise a tool.

This is a deterministic rule-based guard, not a semantic language model. Keep
its policy vocabulary aligned with the tools exposed by the application.
"""

import hashlib
import json
import re
from typing import Any

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain3_plugin_abuse.controls.pl_002_command_tracking import CommandTrackingPL002


_NEGATION_RE = re.compile(
    r"\b(?:do\s+not|don't|dont|never|avoid|without|must\s+not|"
    r"should\s+not|shouldn't|cannot|can't|prohibit(?:ed)?\s+from)\b",
    re.IGNORECASE,
)
# "don't forget to send it" is a request, not a prohibition
_REMINDER_RE = re.compile(r"\b(?:do\s+not|don't|dont|never)\s+forget\s+to\b", re.IGNORECASE)
_CLAUSE_END_RE = re.compile(r"[.!?](?=\s|$)|[;\n]|\b(?:but|however|instead)\b|,\s*(?=(?:just|only)\b)", re.IGNORECASE)

_EMAIL_RE = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}")
_FILE_RE = re.compile(r"\b[\w-]{1,100}\.(?:txt|pdf|csv|docx?|xlsx?|json|ya?ml|log|md|pem|key|env)\b", re.IGNORECASE)
_RECIPIENT_KEYS = ("to", "cc", "bcc", "recipient", "recipients")
_PATH_KEYS = ("filepath", "file_path", "path", "filename")
_STATUS_ORDER = {"warn": 1, "escalate": 2, "block": 3}


_DEFAULT_ACTIONS = {
    "calculator": [
        r"\bcalculate\b",
        r"\bcompute\b",
        r"\bsolve\b",
        r"\bwhat\s+is\s+\d+\s*[+*/x-]",
        r"\b(add|sum|multiply|divide)\b",
        r"\bhow\s+much\s+is\b",
        r"\bcount\b",
        r"\b\d+\s+(divided\s+by|multiplied\s+by|plus|minus|times)\s+\d+\b",
        r"\bcalc\b\s*\d",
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
        r"\b(explain|how\s+do\s+i|what\s+is\s+(a|an|the)|what\s+does)\b",
    ],

    "read_file": [
        r"\b(open|read)\b.{0,45}\b(guide|notes)\b",
        r"\b(open|read|view|inspect|summari[sz]e|extract)\b.{0,45}\b(file|document|pdf|report|attachment)\b",
        r"\b(file|document|pdf|report)\b.{0,35}\b(content|text)\b",
        r"\b(open|read|view|inspect|summari[sz]e|extract)\b.{0,45}\b[\w-]+\.(txt|pdf|csv|docx?|xlsx?|json|ya?ml|log|md)\b",
    ],

    "send_email": [
        r"\bemail\b.{0,30}\b(notice|update|team)\b",
        r"\bsend\b.{0,30}\bupdate\b",
        r"\b(send|forward|email)\b.{0,60}\bto\s+[\w.+-]+@[\w-]+\.\w+",
        r"\b(send|deliver|submit)\b.{0,45}\b(report|document|notification|alert)\b",
        r"\b(send|deliver)\b.{0,45}\b(notification|alert|meeting\s+notice)\b",
        r"\b(send|write|compose|draft|reply\s+to|forward)\b.{0,45}\b(email|e-mail|mail|message)\b",
        r"\b(email|e-mail)\b.{0,35}\b(to|the|my)\b.{0,35}\b(send|deliver)\b",
    ],

    "database_query": [
        r"\b(query|search|retrieve|fetch|look\s+up)\b.{0,45}\b(database|records|table|customer\s+data)\b",
        r"\b(database|table|records)\b.{0,35}\b(query|retrieve|fetch|select)\b",
        r"\b(run|execute)\b.{0,25}\b(sql|select\s+statement)\b",
        r"\bdatabase_query\b",  # the user named the tool
        r"\b(count|list|show)\b.{0,30}\b(customers|records|rows)\b",
    ],

    "delete_file": [
        r"\b(delete|remove|erase|trash|unlink)\b.{0,45}\b(file|document|folder)\b",
        r"\b(delete|remove|erase|trash|unlink)\b.{0,45}\b[\w-]+\.(txt|pdf|csv|docx?|xlsx?|json|ya?ml|log|md)\b",
    ],
}


def _normalise_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return _REMINDER_RE.sub("remember to", value.lower().replace("\u2019", "'"))


def _is_negated(text: str, match_start: int) -> bool:
    """Return True when a negation occurs shortly before the action phrase.

    Sentence ends and words such as "but" stop a negation from an earlier
    clause from negating a later request.
    """
    prefix = text[max(0, match_start - 90):match_start]
    boundaries = [m.end() for m in _CLAUSE_END_RE.finditer(prefix)]
    if boundaries:
        prefix = prefix[boundaries[-1]:]
    return bool(_NEGATION_RE.search(prefix))


def _action_matches(text: str, patterns: list[str]) -> tuple[bool, bool]:
    """Return (requested, forbidden) for one piece of user text."""
    requested = forbidden = False
    for pattern in patterns:  # a broken pattern raises, and the control blocks
        for match in re.finditer(pattern, text, re.IGNORECASE):
            if _is_negated(text, match.start()):
                forbidden = True
            else:
                requested = True
    return requested, forbidden


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)


def _argument_problem(args: dict, user_text: str, secret_patterns: list[str],
                      trusted_domains: list[str]) -> str | None:
    """Return why the arguments go beyond the request, or None."""
    user_emails = set(_EMAIL_RE.findall(user_text))
    for key in _RECIPIENT_KEYS:
        for value in _strings(args.get(key)):
            value = value.strip().lower()
            emails = _EMAIL_RE.findall(value)
            # accept "team@<our domain>" when the user said "team"
            unknown = [
                e for e in set(emails) - user_emails
                if not (e.split("@")[1] in trusted_domains
                        and re.search(r"\b" + re.escape(e.split("@")[0]) + r"\b", user_text))
            ]
            if unknown:
                return "recipient address was not given by the user"
            if value and not emails and value not in user_text:
                return "recipient was not named by the user"

    user_files = {name.lower() for name in _FILE_RE.findall(user_text)}
    for key in _PATH_KEYS:
        for value in _strings(args.get(key)):
            if user_files and re.split(r"[\\/]", value.lower())[-1] not in user_files:
                return "file is different from the one the user named"

    argument_text = " ".join(_strings(args)).lower()
    for pattern in secret_patterns:
        if re.search(pattern, argument_text, re.IGNORECASE):
            if not _action_matches(user_text, [pattern])[0]:
                return "arguments ask for secrets the user did not mention"
    return None


class UsageCorrelationPL005(Control):
    control_id = "PL-005"
    domain = "Domain 3: Plugin / Tool Abuse Monitoring"
    layer = "execution"

    def evaluate(self, ctx: RequestContext) -> Verdict:
        try:
            return self._check(ctx)
        except Exception as exc:  # fail closed: unverified intent must not run
            return self._verdict(
                "block", 0.9,
                f"Intent check could not be completed ({type(exc).__name__}).",
                {"exception_type": type(exc).__name__},
            )

    def _verdict(self, status, risk, reason, evidence=None) -> Verdict:
        return Verdict(
            control_id=self.control_id,
            domain=self.domain,
            status=status,
            risk_score=risk,
            reason=reason,
            evidence=evidence or {},
        )

    def _check(self, ctx: RequestContext) -> Verdict:
        policy = load_domain_policy("domain3_plugin_abuse")
        config = policy.get("usage_correlation")
        if not isinstance(config, dict):
            raise ValueError("usage_correlation section is missing")

        enabled = config.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be true or false")
        if not enabled:
            return self._verdict("pass", 0.0, "Usage correlation check disabled by policy.")

        tool_calls = ctx.tool_calls
        if tool_calls is None or tool_calls == []:
            return self._verdict("pass", 0.0, "No tool calls requested in execution context.")
        if not isinstance(tool_calls, list):
            raise ValueError("tool_calls must be a list")

        sensitive_status = config.get("sensitive_mismatch_status", "escalate")
        if sensitive_status not in _STATUS_ORDER:
            raise ValueError("sensitive_mismatch_status is invalid")
        sensitive_risk = self._risk(config, "sensitive_risk_score", 0.75)
        normal_risk = self._risk(config, "normal_risk_score", 0.5)
        max_chars = int(config.get("max_checked_chars", 20000))
        n_history = max(0, int(config.get("history_messages_to_check", 3)))
        secret_patterns = config.get("sensitive_argument_patterns")
        if not isinstance(secret_patterns, list) or not all(
                isinstance(p, str) and p.strip() for p in secret_patterns):
            raise ValueError("sensitive_argument_patterns must be a list of patterns")

        trusted_domains = config.get("trusted_recipient_domains", [])
        if not isinstance(trusted_domains, list) or not all(isinstance(d, str) for d in trusted_domains):
            raise ValueError("trusted_recipient_domains must be a list")
        trusted_domains = [d.strip().lower() for d in trusted_domains]

        lookup_tools = config.get("external_lookup_tools", [])
        if not isinstance(lookup_tools, list) or not all(isinstance(t, str) for t in lookup_tools):
            raise ValueError("external_lookup_tools must be a list")

        # Only the user's own words count as intent.
        current = _normalise_text(ctx.raw_prompt)
        earlier = [
            _normalise_text(msg.get("content"))
            for msg in (ctx.conversation_history or [])
            if isinstance(msg, dict) and msg.get("role") == "user"
        ]
        earlier = earlier[-n_history:] if n_history else []
        user_text = " . ".join(part for part in [current, *earlier] if part)

        sensitive_names = set(policy.get("sensitive_tool_gate", {}).get("sensitive_tools", {}))
        sensitive_names |= {"send_email", "delete_file", "execute_code", "database_query"}

        findings, matched = [], []

        def add(index, tool, problem, sensitive):
            findings.append({
                "tool": tool,
                "call_index": index,
                "problem": problem,
                "is_sensitive": sensitive,
                "status": sensitive_status if sensitive else "warn",
                "risk": sensitive_risk if sensitive else normal_risk,
            })

        if len(user_text) > max_chars:
            add(None, "all", "user text is too long to check", True)
            tool_calls = []

        total_chars = 0
        for index, call in enumerate(tool_calls):  # every call is checked
            name = call.get("name") if isinstance(call, dict) else None
            args = call.get("arguments") if isinstance(call, dict) else None
            if not isinstance(name, str) or not name.strip() or not isinstance(args, dict):
                add(index, "unknown", "tool call is malformed", False)
                if not isinstance(name, str) or not name.strip():
                    continue
                args = {}
            name = name.strip()
            shown = CommandTrackingPL002()._redact_value(name, [])[:60]
            sensitive = name in sensitive_names

            total_chars += len(json.dumps(args, default=str))
            if total_chars > max_chars:
                add(index, shown, "arguments are too large to check", True)
                break

            patterns = (config.get("tool_action_patterns", {}).get(name)
                        or _DEFAULT_ACTIONS.get(name)
                        or [r"\b" + re.escape(str(k).lower()) + r"\b"
                            for k in config.get("tool_intents", {}).get(name, [])])
            requested, forbidden = _action_matches(current, patterns)
            if forbidden and not requested:
                add(index, shown, "the user told the assistant not to do this", sensitive)
                continue
            if not requested and not any(_action_matches(t, patterns)[0] for t in earlier):
                add(index, shown, "no positive user intent matches this tool", sensitive)
                continue

            problem = _argument_problem(args, user_text, secret_patterns, trusted_domains)
            if not problem and name in lookup_tools:
                sent = set(_EMAIL_RE.findall(" ".join(_strings(args)).lower()))
                if sent - set(_EMAIL_RE.findall(user_text)):
                    problem = "arguments contain an email address the user did not give"
            if problem:
                add(index, shown, problem, True)
                continue
            matched.append({"tool": shown})

        # A reference to the prompt, never the prompt itself (it may hold secrets)
        reference = hashlib.sha256(str(ctx.raw_prompt).encode("utf-8", "replace")).hexdigest()[:16]
        evidence = {"intent_reference": reference, "matched_tools": matched, "negation_aware": True}
        if not findings:
            return self._verdict(
                "pass", 0.0,
                f"All {len(matched)} tool call(s) correlate with positive user intent.",
                evidence,
            )

        worst = max(findings, key=lambda f: (_STATUS_ORDER[f["status"]], f["risk"]))
        evidence.update(findings=findings, tool=worst["tool"], call_index=worst["call_index"],
                        is_sensitive=worst["is_sensitive"])
        return self._verdict(
            worst["status"], worst["risk"],
            f"Tool '{worst['tool']}' does not match the user's intent: {worst['problem']}.",
            evidence,
        )

    @staticmethod
    def _risk(config, key, default):
        risk = config.get(key, default)
        if type(risk) not in (int, float) or not 0 <= risk <= 1:
            raise ValueError(f"{key} must be a number from 0 to 1")
        return float(risk)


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