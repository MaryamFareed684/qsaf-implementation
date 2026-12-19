"""
core/cross_rules.py

Cross-domain rules: decisions that need signals from MORE THAN ONE domain or layer.
Domains may not import each other, so such rules live here in the shared core and read their
settings from config/global_policy.yaml (section cross_domain_rules).

XR-001, role manipulation + a sensitive action:
  - role signal: a non-pass verdict, at ingress, from a control listed in role_signal_controls
    (RC-001 by default);
  - sensitive action: sensitive wording in the prompt (checked at ingress) or a call to a
    sensitive tool (checked at execution).
A role signal alone, or a sensitive action alone, does not fire the rule.

A missing or invalid setting gives a visible "not_evaluated" verdict that names the key; the rule
never falls back to a hidden default.
"""

import math
import re
import unicodedata

from core.models import RequestContext, Verdict
from core.policy_loader import load_global_policy

RULE_ID = "XR-001"
DOMAIN = "Cross-domain rules"
SECTION = "role_sensitive_action"
ROLE_SIGNAL_KEY = "qsaf_role_signal_controls"   # set at ingress, read at execution
MAX_PROMPT_CHARS = 20_000                        # keeps the check fast on huge pastes


class _PolicyError(Exception):
    def __init__(self, key: str, why: str):
        super().__init__(f"{key}: {why}")
        self.key = key
        self.why = why


def _normalize(text) -> str:
    """NFKC, no invisible or control characters, lower case, single spaces."""
    if not isinstance(text, str):
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cf", "Cc") or ch in "\n\t ")
    return " ".join(text.lower().split())


def _text_list(cfg: dict, key: str) -> list:
    value = cfg.get(key)
    if (not isinstance(value, list) or not value
            or not all(isinstance(item, str) and item.strip() for item in value)):
        raise _PolicyError(f"{SECTION}.{key}", "must be a non-empty list of text values")
    return [item.strip() for item in value]


def _status(cfg: dict, key: str) -> str:
    value = cfg.get(key)
    if value not in ("escalate", "block"):
        raise _PolicyError(f"{SECTION}.{key}", 'must be "escalate" or "block"')
    return value


def _risk(cfg: dict, key: str) -> float:
    value = cfg.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise _PolicyError(f"{SECTION}.{key}", "must be a number between 0 and 1")
    return float(value)


def _read_config():
    """Returns the validated settings, None when the rule is switched off, or raises _PolicyError."""
    policy = load_global_policy()
    rules = policy.get("cross_domain_rules") if isinstance(policy, dict) else None
    cfg = rules.get(SECTION) if isinstance(rules, dict) else None
    if not isinstance(cfg, dict):
        raise _PolicyError(f"cross_domain_rules.{SECTION}", "section is missing")
    enabled = cfg.get("enabled", True)
    if not isinstance(enabled, bool):
        raise _PolicyError(f"{SECTION}.enabled", "must be true or false")
    if not enabled:
        return None
    return {
        "role_ids": set(_text_list(cfg, "role_signal_controls")),
        "tools": {_normalize(tool) for tool in _text_list(cfg, "sensitive_tools")},
        "terms": [_normalize(term) for term in _text_list(cfg, "sensitive_prompt_terms")],
        "prompt_status": _status(cfg, "prompt_action_status"),
        "prompt_risk": _risk(cfg, "prompt_action_risk"),
        "tool_status": _status(cfg, "tool_action_status"),
        "tool_risk": _risk(cfg, "tool_action_risk"),
    }


def _has_term(text: str, term: str) -> bool:
    return re.search(r"(?<!\w)" + re.escape(term) + r"(?!\w)", text) is not None


def _policy_verdict(error: _PolicyError) -> Verdict:
    return Verdict(
        RULE_ID, DOMAIN, "not_evaluated", 0.0,
        f"Cross-domain rule {RULE_ID} did not run: policy setting {error.key} is invalid ({error.why}).",
        {"policy_key": error.key},
    )


def _failure_verdict(exc: Exception) -> Verdict:
    return Verdict(
        RULE_ID, DOMAIN, "warn", 0.5,
        f"Cross-domain rule {RULE_ID} could not complete its check ({type(exc).__name__}).",
        {"exception_type": type(exc).__name__},
    )


def check_ingress(ctx: RequestContext, control_verdicts: list):
    """Role signal + sensitive wording in the prompt. Also records the role signal for the execution check."""
    try:
        cfg = _read_config()
        if cfg is None:
            return None
        role = [v.control_id for v in control_verdicts
                if v.control_id in cfg["role_ids"] and v.status not in ("pass", "not_evaluated")]
        ctx.metadata[ROLE_SIGNAL_KEY] = role
        if not role:
            return None
        text = _normalize(ctx.raw_prompt)[:MAX_PROMPT_CHARS]
        matched = [term for term in cfg["terms"] if _has_term(text, term)]
        if not matched:
            return None
        return Verdict(
            RULE_ID, DOMAIN, cfg["prompt_status"], cfg["prompt_risk"],
            "A role-switching attempt came together with sensitive wording in the prompt "
            "(payment or similar): a human should review before the request proceeds.",
            {"rule": "role_manipulation_plus_sensitive_prompt", "role_controls": list(role),
             "matched_terms": matched[:5]},
        )
    except _PolicyError as error:
        return _policy_verdict(error)
    except Exception as exc:  # noqa: BLE001 - visible warn instead of a crash
        return _failure_verdict(exc)


def check_execution(ctx: RequestContext):
    """Role signal from ingress + a call to a sensitive tool."""
    try:
        role = ctx.metadata.get(ROLE_SIGNAL_KEY)
        if not role:
            return None
        cfg = _read_config()
        if cfg is None:
            return None
        calls = ctx.tool_calls if isinstance(ctx.tool_calls, list) else []
        names = []
        for call in calls:
            if isinstance(call, dict) and isinstance(call.get("name"), str) \
                    and _normalize(call["name"]) in cfg["tools"]:
                names.append(call["name"].strip()[:60])
        names = list(dict.fromkeys(names))
        if not names:
            return None
        return Verdict(
            RULE_ID, DOMAIN, cfg["tool_status"], cfg["tool_risk"],
            "A role-switching attempt was followed by a call to a sensitive tool.",
            {"rule": "role_manipulation_plus_sensitive_tool", "role_controls": list(role),
             "sensitive_tools": names[:5]},
        )
    except _PolicyError as error:
        return _policy_verdict(error)
    except Exception as exc:  # noqa: BLE001 - visible warn instead of a crash
        return _failure_verdict(exc)