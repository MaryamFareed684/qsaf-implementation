"""
Small helpers shared by the Domain 5 controls (BA-001, BA-004, BA-006).
No logic that belongs to a single control lives here.
"""

import re


def normalise_text(message) -> str:
    """Lower-case the text and collapse all whitespace into single spaces."""
    return re.sub(r"\s+", " ", str(message)).strip().lower()


def user_messages(history) -> list[str]:
    """
    Normalised texts of earlier USER messages, oldest first.
    Entries that are not dicts, have another role, or have empty text are ignored.
    An entry without a "role" key is treated as a user message.
    """
    messages = []
    for item in history or []:
        if not isinstance(item, dict):
            continue
        if item.get("role", "user") != "user":
            continue
        text = normalise_text(item.get("content", ""))
        if text:
            messages.append(text)
    return messages
