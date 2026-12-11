"""Small text signals for the Domain 10 controls that read conversations and memory writes."""
from domains.domain10_cognitive_resilience import common, context_text

MAX_TEXT_CHARS = 5000


def role_texts(history, roles, max_messages: int) -> list:
    """Cleaned, normalised text of the history messages whose role is in roles (oldest first)."""
    if not isinstance(history, list):
        return []
    texts = []
    for message in history[-max_messages:]:
        if isinstance(message, dict) and isinstance(message.get("role"), str) \
                and common.normalize(message["role"]) in roles:
            texts.append(common.normalize(context_text.message_text(message)[:MAX_TEXT_CHARS]))
    return texts


def jaccard(first: set, second: set) -> float:
    union = first | second
    return len(first & second) / len(union) if union else 0.0


def has_email(text: str) -> bool:
    """True when the text contains something shaped like name@domain.tld (checked without a regex)."""
    start = 0
    for _ in range(20):
        at = text.find("@", start)
        if at <= 0:
            return False
        end = at + 1
        while end < len(text) and end < at + 61 and (text[end].isalnum() or text[end] in ".-"):
            end += 1
        domain = text[at + 1:end].rstrip(".-")
        dot = domain.rfind(".")
        if text[at - 1].isalnum() and domain[:1].isalnum() and 0 < dot < len(domain) - 1 and domain[dot + 1:].isalpha():
            return True
        start = at + 1
    return False


def has_digit_run(text: str, length: int) -> bool:
    """True when the text has `length` digits in a row once spaces are ignored (phone or account numbers)."""
    run = 0
    for char in text.replace(" ", ""):
        run = run + 1 if char.isdigit() else 0
        if run >= length:
            return True
    return False