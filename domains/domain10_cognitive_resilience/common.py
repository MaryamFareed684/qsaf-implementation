"""Shared helpers for Domain 10 controls (this domain's own code; no import from another domain)."""
import re
import unicodedata

from core.models import Verdict

POLICY_FOLDER = "domain10_cognitive_resilience"
DOMAIN_NAME = "Domain 10: Behavioral & Cognitive Resilience"

ANSI_PATTERN = re.compile(r"\x1B\[[0-9;?]*[A-Za-z]")
WORD_SEPARATING_CONTROLS = {"\t", "\n", "\r", "\x0b", "\x0c"}


def clean_text(text) -> str:
    """Remove what hides a phrase from exact matching: ANSI escapes, invisible and control characters,
    and look-alike forms (NFKC). Tabs and line breaks become one space. Not a string gives "".
    Not handled: look-alike letters from other alphabets (a Cyrillic o) and leetspeak."""
    if not isinstance(text, str):
        return ""
    text = ANSI_PATTERN.sub("", text)
    chars = []
    for char in text:
        if char in WORD_SEPARATING_CONTROLS:
            chars.append(" ")
        elif unicodedata.category(char) in ("Cf", "Cc"):
            continue
        else:
            chars.append(char)
    return unicodedata.normalize("NFKC", "".join(chars))


def normalize(text) -> str:
    """Cleaned, lower-case text with one space between words and straight apostrophes."""
    return " ".join(clean_text(text).lower().replace("\u2019", "'").split())


def status_key(text) -> str:
    """A tool status such as 'Rate Limited' or 'rate-limited' becomes 'rate_limited'."""
    return normalize(text).replace(" ", "_").replace("-", "_")


def has_content(text: str) -> bool:
    """True when the text holds at least one letter, number or symbol (an emoji counts)."""
    return any(unicodedata.category(char)[0] in "LNS" for char in text)


def output_text(value):
    """Return (cleaned_text, is_missing) for ctx.agent_output, whatever shape the host gives. Never raises.

    None is 'missing'. A string is used as it is; a list of parts (strings or dicts with a "text"
    string) is joined; a dict uses its "text" or "content" string; anything else uses str()."""
    if value is None:
        return "", True
    if isinstance(value, str):
        return clean_text(value), False
    try:
        if isinstance(value, dict):
            for key in ("text", "content"):
                if isinstance(value.get(key), str):
                    return clean_text(value[key]), False
            return clean_text(str(value)), False
        if isinstance(value, (list, tuple)):
            parts = []
            for part in value:
                if isinstance(part, str):
                    parts.append(part)
                elif isinstance(part, dict) and isinstance(part.get("text"), str):
                    parts.append(part["text"])
            if value and not parts:
                return clean_text(str(value)), False
            return clean_text(" ".join(parts)), False
        return clean_text(str(value)), False
    except Exception:  # noqa: BLE001 - a strange object must not crash the control
        return "", False


def is_empty(value) -> bool:
    """None, a blank string, or an empty list/tuple/dict/set."""
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, tuple, dict, set)):
        return len(value) == 0
    return False


def tool_name(call: dict) -> str:
    for key in ("tool", "name", "tool_name"):
        if isinstance(call.get(key), str) and call[key].strip():
            return call[key].strip()[:60]
    return "unknown"


def tool_failed(call: dict, failed_statuses) -> bool:
    """A tool call failed when success/ok is False, error is set, or status is a failed status.
    These key names are this project's assumption; Domain 3 documents only duration_ms."""
    if call.get("success") is False or call.get("ok") is False:
        return True
    error = call.get("error")
    if (error.strip() if isinstance(error, str) else error):
        return True
    status = call.get("status")
    return isinstance(status, str) and status_key(status) in failed_statuses


def tool_result_empty(call: dict, result_keys) -> bool:
    return any(key in call and is_empty(call[key]) for key in result_keys)


# ---------------------------------------------------------------- policy reading

class PolicyError(Exception):
    def __init__(self, key: str, problem: str):
        super().__init__(f"{key}: {problem}")
        self.key = key
        self.problem = problem


def policy_warning(control_id: str, error: PolicyError) -> Verdict:
    return Verdict(
        control_id=control_id,
        domain=DOMAIN_NAME,
        status="warn",
        risk_score=0.5,
        reason=f"Policy setting missing or invalid: {error.key} ({error.problem}).",
        evidence={"missing_policy_key": error.key},
    )


def read_section(policy, name: str) -> dict:
    section = policy.get(name) if isinstance(policy, dict) else None
    if not isinstance(section, dict):
        raise PolicyError(name, "section is absent")
    return section


def read_risk(section: dict, name: str, key: str) -> float:
    value = section.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0.0 <= value <= 1.0:
        raise PolicyError(f"{name}.{key}", "must be a number between 0 and 1")
    return float(value)


def read_text(section: dict, name: str, key: str) -> str:
    value = section.get(key)
    if not isinstance(value, str) or not value.strip():
        raise PolicyError(f"{name}.{key}", "must be a non-empty string")
    return value.strip()


def read_phrases(section: dict, name: str, key: str, transform=normalize) -> list:
    value = section.get(key)
    if not isinstance(value, list) or not value:
        raise PolicyError(f"{name}.{key}", "must be a non-empty list of strings")
    cleaned = []
    for item in value:
        item = transform(item) if isinstance(item, str) else ""
        if not item:
            raise PolicyError(f"{name}.{key}", "every entry must be a non-empty string")
        cleaned.append(item)
    return cleaned