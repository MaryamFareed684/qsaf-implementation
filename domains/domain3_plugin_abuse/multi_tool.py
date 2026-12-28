"""
domains/domain3_plugin_abuse/multi_tool.py

Several tool calls from one prompt, and the execution audit record (PL-002).

plan_tools() splits a prompt into requests and plans one tool call for each. It
is a keyword-based stand-in for an AI model, so unusual wording can be missed.
record_execution() writes what happened to each call into the shared audit log.
"""

import re
import threading
from datetime import datetime, timezone

from core.logger import log_verdict
from core.models import Verdict

_SPLIT = re.compile(r"(?:[?!;]+|\.(?=\s|$)|,(?=\s)|\bthen\b|\band\b)", re.IGNORECASE)
_WORDS = (("multiplied by", "*"), ("divided by", "/"), ("plus", "+"), ("minus", "-"), ("times", "*"))
_CITY = re.compile(r"\b(?:in|of|for|at)\s+([A-Za-z][A-Za-z '-]*?)(?:\s+(?:today|tomorrow|now|please))?\s*$",
                   re.IGNORECASE)
# these take free text (a message body or code), so the rest of the prompt belongs to them
_TAKES_REST = {"send_email", "execute_code", "system_command"}
_lock = threading.Lock()


def _symbols(text: str) -> str:
    """"250 multiplied by 4" becomes "250 * 4". Only between two numbers."""
    for word, symbol in _WORDS:
        text = re.sub(rf"(?<=\d)\s*\b{word}\b\s*(?=\d)", f" {symbol} ", text, flags=re.IGNORECASE)
    return text


def plan_tools(text: str, plan_one) -> list:
    """Return a list of tool calls in the order the user asked for them.

    plan_one(text) -> (tool name or None, arguments)
    """
    if "{" in text:  # typed JSON arguments are one call
        tool, arguments = plan_one(text)
        return [{"name": tool, "arguments": arguments}] if tool else []

    text = _symbols(text)
    calls, start = [], 0
    ends = [(m.start(), m.end()) for m in _SPLIT.finditer(text)] + [(len(text), len(text))]
    for end, next_start in ends:
        part, part_start, start = text[start:end].strip(), start, next_start
        if not part:
            continue
        tool, arguments = plan_one(part)
        if tool is None:
            # "weather in Peshawar and Haripur": a lone place name repeats the weather call
            if calls and calls[-1]["name"] == "weather" and re.fullmatch(r"(?:in\s+)?[A-Z][a-z]+", part):
                calls.append({"name": "weather", "arguments": {"city": part.split()[-1]}})
            continue
        if tool == "weather":
            city = _CITY.search(part)
            if city:
                arguments = {"city": city.group(1).strip()}
        if tool in _TAKES_REST:
            tool, arguments = plan_one(text[part_start:].strip())
            calls.append({"name": tool, "arguments": arguments})
            break
        calls.append({"name": tool, "arguments": arguments})
    return calls


def record_execution(session_id, user_id, call_index, verdicts, final, outcome) -> dict:
    """Write one audit record for one call, whether it ran, failed or was stopped.

    Arguments are copied from PL-002, which has already hidden secrets. The tool's
    output is never stored.
    """
    tracked = next((v.evidence.get("audit_records") for v in verdicts if v.control_id == "PL-002"), None)
    tracked = tracked[0] if tracked else {}
    status = {"success": "success", "error": "failed", "unavailable": "not_connected"}.get(
        outcome.status, "blocked")
    record = {
        "execution_id": tracked.get("execution_id"),
        "call_index": call_index,
        "session_id": session_id,
        "user_id": user_id,
        "tool": tracked.get("tool", "unknown"),
        "arguments": tracked.get("arguments", ""),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "decision": final.status,
        "blocked_by": final.evidence.get("blocked_by"),
        "reasons": {v.control_id: v.reason[:200] for v in verdicts if v.status != "pass"},
        "execution_status": status,
        "duration_ms": outcome.duration_ms,
    }
    with _lock:  # one writer at a time inside this process
        log_verdict(session_id, Verdict(
            control_id="PL-002",
            domain="Domain 3: Plugin / Tool Abuse Monitoring",
            status=final.status,
            risk_score=final.risk_score,
            reason=f"Execution record: {status}",
            evidence={"execution_record": record},
        ))
    return record
