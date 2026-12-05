"""Text of the whole context for Domain 10 controls that look beyond the current prompt."""
from domains.domain10_cognitive_resilience import common


def message_text(message) -> str:
    """Raw text of a history message (string, dict with string or list content). Never raises."""
    if isinstance(message, str):
        return message
    if not isinstance(message, dict):
        return ""
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict) and isinstance(part.get("text"), str):
                parts.append(part["text"])
        return " ".join(parts)
    return ""


def doc_text(doc) -> str:
    """Raw text of a retrieved document. The key names are this project's assumption."""
    if isinstance(doc, str):
        return doc
    if isinstance(doc, dict):
        for key in ("text", "content", "page_content", "body"):
            if isinstance(doc.get(key), str):
                return doc[key]
    return ""


def context_segments(ctx) -> list:
    """Raw texts of everything the model would read: history, current prompt, retrieved documents.
    The current prompt is not counted twice when the history already ends with it."""
    history = ctx.conversation_history if isinstance(ctx.conversation_history, list) else []
    docs = ctx.retrieved_docs if isinstance(ctx.retrieved_docs, list) else []
    prompt = ctx.raw_prompt if isinstance(ctx.raw_prompt, str) else ""
    segments = [message_text(message) for message in history]
    segments = [text for text in segments if text]
    if prompt and not (segments and segments[-1] == prompt):
        segments.append(prompt)
    segments.extend(text for text in (doc_text(doc) for doc in docs) if text)
    return segments


def read_number(section: dict, name: str, key: str, low, high, integer=False):
    """A number from low to high (both included). integer=True also requires a whole number."""
    value = section.get(key)
    bad = isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high
    if integer and not bad and isinstance(value, float) and not value.is_integer():
        bad = True
    if bad:
        kind = "a whole number" if integer else "a number"
        raise common.PolicyError(f"{name}.{key}", f"must be {kind} between {low} and {high}")
    return int(value) if integer else float(value)