"""Loop signals for Domain 10 controls that watch tool calls and assistant messages."""
import json

from domains.domain10_cognitive_resilience import common


def call_signature(call: dict, ignore_keys) -> str:
    """A stable text for one tool call, without the keys that change on every call (time, id, duration).
    The result is part of the signature, so polling a status tool that returns new results is not a loop."""
    try:
        stable = {str(key): value for key, value in call.items() if str(key).lower() not in ignore_keys}
        return json.dumps(stable, sort_keys=True, default=str)[:2000]
    except Exception:  # noqa: BLE001 - an odd value must not crash the control
        return "<unreadable>"


def longest_repeat(signatures: list, max_period: int):
    """Longest repeat of a pattern of 1..max_period calls: returns (repeats, period).
    A pattern of period 1 is the same call again and again; period 2 or more is A,B,A,B...
    A pattern made of one single call repeated is counted only as period 1."""
    best = (1, 1) if signatures else (0, 1)
    count = len(signatures)
    for period in range(1, max_period + 1):
        run = 0
        for index in range(period, count):
            if signatures[index] == signatures[index - period]:
                run += 1
                repeats = run // period + 1
                window = set(signatures[index - period + 1: index + 1])
                if (period == 1 or len(window) > 1) and repeats > best[0]:
                    best = (repeats, period)
            else:
                run = 0
    return best


def assistant_message_repeats(history, roles, min_chars: int, max_messages: int) -> int:
    """Longest run of identical consecutive assistant messages (ignoring short ones) in the last messages."""
    if not isinstance(history, list):
        return 0
    from domains.domain10_cognitive_resilience import context_text
    texts = []
    for message in history[-max_messages:]:
        if isinstance(message, dict) and isinstance(message.get("role"), str) \
                and common.normalize(message["role"]) in roles:
            texts.append(common.normalize(context_text.message_text(message)))
    best, run, previous = 0, 0, None
    for text in texts:
        if len(text) < min_chars:
            run, previous = 0, None
            continue
        run = run + 1 if text == previous else 1
        previous = text
        best = max(best, run)
    return best