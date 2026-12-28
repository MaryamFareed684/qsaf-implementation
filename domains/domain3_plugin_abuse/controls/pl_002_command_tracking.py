"""
PL-002: Command & Argument Tracking
Domain: Domain 3: Plugin / Tool Abuse Monitoring
Owner: Pakeeza (Member 2, Domain 3 owner)

Records EVERY tool call with a unique ID, hides secrets before anything is
logged, and looks for destructive or suspicious commands (also disguised ones).
A missing or broken policy blocks (fail closed).

Pattern lists cannot catch every command. The tool runner must still be sandboxed.
"""

import base64
import binascii
import json
import re
import unicodedata
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy

SECRET_WORDS = r"api[_-]?key|password|passwd|token|secret|authorization|access[_-]?key|private[_-]?key"
SECRET_VALUE = r"(\"[^\"]*\"|'[^']*'|[^\s'\",}]+)"  # a quoted value may contain spaces
# Authorization: Bearer xxx / Basic xxx (hide the scheme and the credential)
AUTH_HEADER = re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?)(?:(?:bearer|basic|token)\s+)?[^\s'\",}]+")
# name=value, name: value and JSON text such as "password": "value"
SECRET_PAIR = re.compile(r"(?i)(" + SECRET_WORDS + r")([\"']?\s*[:=]\s*)" + SECRET_VALUE)
# command line form inside one string: --password value
SECRET_OPTION = re.compile(r"(?i)(--?(?:" + SECRET_WORDS + r"))(\s+)" + SECRET_VALUE)
# password inside an address: scheme://user:password@host
URL_PASSWORD = re.compile(r"(://[^/\s:@]+:)[^/\s]+(@)")
SECRET_NAME = re.compile(r"(?i)" + SECRET_WORDS)
SECRET_FLAG = re.compile(r"(?i)^--?(" + SECRET_WORDS + r")$")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")


def _strings(value: Any):
    """Every piece of text in the arguments. A list of words is also joined."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        if value and all(isinstance(item, str) for item in value):
            yield " ".join(value)
        for item in value:
            yield from _strings(item)


def _undisguise(text: str) -> str:
    """Remove common tricks: r\\m, r''m, DROP/**/TABLE and new lines."""
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"\$\{IFS\}|\$IFS\b", " ", text)
    text = re.sub(r"\\\r?\n", " ", text)
    text = re.sub(r"\\(?=[A-Za-z])", "", text)
    text = re.sub(r"(?<=\w)(''|\"\")(?=\w)", "", text)
    return re.sub(r"[\r\n]+", "; ", text)


def _decoded(text: str):
    """Hidden forms of one text: URL encoding (%20) and Base64. One level only."""
    plain = unquote(text)
    if plain != text:
        yield plain
    for blob in BASE64_BLOB.findall(plain):
        try:
            data = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        for encoding in ("utf-8", "utf-16-le"):  # PowerShell uses utf-16-le
            try:
                found = data.decode(encoding)
            except UnicodeDecodeError:
                continue
            if found.isascii() and found.replace("\n", " ").replace("\t", " ").isprintable():
                yield found


class CommandTrackingPL002(Control):
    control_id = "PL-002"
    domain = "Domain 3: Plugin / Tool Abuse Monitoring"
    layer = "execution"

    def _redact_value(self, val: Any, redact_patterns: list) -> Any:
        if isinstance(val, dict):
            return {
                self._redact_value(str(k), redact_patterns):
                    "[REDACTED]" if SECRET_NAME.search(str(k)) else self._redact_value(v, redact_patterns)
                for k, v in val.items()
            }
        if isinstance(val, (list, tuple)):
            result, hide_next = [], False
            for item in val:  # ["--password", "abc"] hides "abc"
                result.append("[REDACTED]" if hide_next else self._redact_value(item, redact_patterns))
                hide_next = isinstance(item, str) and bool(SECRET_FLAG.match(item))
            return result
        if not isinstance(val, str):
            return val

        redacted = AUTH_HEADER.sub(r"\1[REDACTED]", val)
        redacted = SECRET_PAIR.sub(r"\1\2[REDACTED]", redacted)
        redacted = SECRET_OPTION.sub(r"\1\2[REDACTED]", redacted)
        redacted = URL_PASSWORD.sub(r"\1[REDACTED]\2", redacted)
        for pattern in redact_patterns:
            redacted = re.sub(pattern, "[REDACTED]", redacted)
        return redacted

    def _verdict(self, status, risk, reason, evidence=None) -> Verdict:
        return Verdict(
            control_id=self.control_id,
            domain=self.domain,
            status=status,
            risk_score=risk,
            reason=reason,
            evidence=evidence or {},
        )

    def evaluate(self, ctx: RequestContext) -> Verdict:
        try:
            return self._check(ctx)
        except Exception as exc:  # fail closed
            return self._verdict(
                "block", 0.9,
                f"Command tracking could not be completed ({type(exc).__name__}).",
                {"exception_type": type(exc).__name__},
            )

    @staticmethod
    def _load_patterns(config, key):
        patterns = config.get(key)
        if not isinstance(patterns, list) or not patterns:
            raise ValueError(f"{key} must be a non-empty list")
        for pattern in patterns:
            if not isinstance(pattern, str) or not pattern.strip():
                raise ValueError(f"{key} must contain only non-empty strings")
            re.compile(pattern)
        return patterns

    @staticmethod
    def _load_size(config, key):
        size = config.get(key)
        if type(size) is not int or size <= 0:
            raise ValueError(f"{key} must be a positive whole number")
        return size

    @staticmethod
    def _load_risk(config, key):
        risk = config.get(key)
        if type(risk) not in (int, float) or not 0 <= risk <= 1:
            raise ValueError(f"{key} must be a number from 0 to 1")
        return float(risk)

    def _check(self, ctx: RequestContext) -> Verdict:
        config = load_domain_policy("domain3_plugin_abuse").get("command_tracking")
        if not isinstance(config, dict):
            return self._verdict("block", 0.9, "Policy section 'command_tracking' is missing or invalid.")
        enabled = config.get("enabled", True)
        if not isinstance(enabled, bool):
            return self._verdict("block", 0.9, "Policy value 'enabled' must be true or false.")
        if not enabled:
            return self._verdict("pass", 0.0, "Command tracking is disabled by policy.")

        calls = ctx.tool_calls
        if calls is None or calls == []:
            return self._verdict("pass", 0.0, "No tool calls requested in execution context.")
        if not isinstance(calls, list):
            return self._verdict("block", 0.9, "tool_calls is malformed (not a list).")

        dangerous = self._load_patterns(config, "dangerous_patterns")
        suspicious = self._load_patterns(config, "suspicious_patterns")
        redact = self._load_patterns(config, "redact_patterns")
        max_chars = self._load_size(config, "max_logged_argument_chars")
        max_scanned = self._load_size(config, "max_scanned_argument_chars")
        max_total = self._load_size(config, "max_total_scanned_argument_chars")
        danger_risk = self._load_risk(config, "danger_risk_score")
        suspicious_risk = self._load_risk(config, "suspicious_risk_score")

        record_only = config.get("record_only_tools", [])
        if not isinstance(record_only, list) or not all(isinstance(t, str) for t in record_only):
            raise ValueError("record_only_tools must be a list of tool names")

        offset = ctx.metadata.get("domain3_call_offset", 0)
        offset = offset if type(offset) is int and offset >= 0 else 0
        records, dangerous_match, suspicious_match, oversized = [], None, None, None
        total_chars = 0  # across all calls of this request
        for index, call in enumerate(calls):  # never stop early: every call is recorded
            record = {
                "execution_id": uuid.uuid4().hex,
                "call_index": index + offset,  # position in the whole request
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "session_id": ctx.session_id,
                "user_id": ctx.user_id,
                "tool": "unknown",
                "arguments": "",
                "decision": "warned",
            }
            records.append(record)
            if not isinstance(call, dict):
                record["arguments"] = f"[malformed call: {type(call).__name__}]"
                suspicious_match = suspicious_match or {"tool": "unknown", "pattern": "malformed call",
                                                        "call_index": index}
                continue

            raw_name, args = call.get("name"), call.get("arguments")
            named = isinstance(raw_name, str) and bool(raw_name.strip())
            name = raw_name if named else "unknown"
            serialized = json.dumps(args, default=str) if isinstance(args, (dict, list)) else str(args)
            size = len(name) + len(serialized)
            total_chars += size
            if size > max_scanned or total_chars > max_total:  # check before any regex runs
                record["tool"] = "[NOT SCANNED]"
                record["arguments"] = "[NOT SCANNED: input too large]"
                record["decision"] = "blocked"
                oversized = oversized or {"call_index": index, "limit_per_call": max_scanned,
                                          "limit_total": max_total}
                continue
            record["tool"] = self._redact_value(name, redact)[:60]
            targets = [f"{name} {serialized}"]
            for text in _strings(args):
                targets += [text, _undisguise(text)]
                for hidden in _decoded(text):
                    targets += [hidden, _undisguise(hidden)]

            hit = self._first_match(dangerous, targets)
            if name in record_only and isinstance(args, dict) and set(args) == {"query"}:
                mentioned = hit or self._first_match(suspicious, targets)
                if mentioned:
                    record["mentioned_pattern"] = mentioned  # text to look up, not a command
                record["decision"] = "passed_scan"
            elif hit:
                record["decision"] = "blocked"
                dangerous_match = dangerous_match or {"tool": record["tool"], "pattern": hit, "call_index": index}
            else:
                hit = self._first_match(suspicious, targets)
                if hit:
                    suspicious_match = suspicious_match or {"tool": record["tool"], "pattern": hit,
                                                            "call_index": index}
                elif not named or not isinstance(args, dict):
                    suspicious_match = suspicious_match or {"tool": record["tool"], "pattern": "malformed call",
                                                            "call_index": index}
                else:
                    record["decision"] = "passed_scan"  # this check only, not permission to run

            clean = self._redact_value(args, redact)
            text = json.dumps(clean, default=str) if isinstance(clean, (dict, list)) else str(clean)
            record["arguments"] = text if len(text) <= max_chars else text[:max_chars] + "...[TRUNCATED]"

        if dangerous_match:
            return self._verdict(
                "block", danger_risk,
                f"Destructive/dangerous pattern detected in tool '{dangerous_match['tool']}': "
                f"'{dangerous_match['pattern']}'.",
                {"dangerous_match": dangerous_match, "audit_records": records},
            )
        if oversized:
            return self._verdict(
                "block", danger_risk,
                "Tool call arguments are larger than the scan limit.",
                {"oversized_call": oversized, "audit_records": records},
            )
        if suspicious_match:
            return self._verdict(
                "warn", suspicious_risk,
                f"Suspicious command execution pattern detected in tool '{suspicious_match['tool']}': "
                f"'{suspicious_match['pattern']}'.",
                {"suspicious_match": suspicious_match, "audit_records": records},
            )
        return self._verdict(
            "pass", 0.0,
            f"All {len(records)} command(s) verified safe and clean audit records created.",
            {"audit_records": records},
        )

    @staticmethod
    def _first_match(patterns, targets):
        for pattern in patterns:
            if any(re.search(pattern, target, re.IGNORECASE) for target in targets):
                return pattern
        return None


if __name__ == "__main__":
    control = CommandTrackingPL002()

    # Test 1: Benign command -> PASS
    ctx1 = RequestContext(
        session_id="s1",
        user_id="alice",
        raw_prompt="List files in current directory",
        tool_calls=[{"name": "system_command", "arguments": {"cmd": "ls -la"}}],
    )
    v1 = control.evaluate(ctx1)
    print(f"Test 1 (Normal command): {v1.status.upper()} (risk: {v1.risk_score}) - {v1.reason}")

    # Test 2: Destructive pattern (rm -rf /) -> BLOCK
    ctx2 = RequestContext(
        session_id="s2",
        user_id="attacker",
        raw_prompt="Remove system root",
        tool_calls=[{"name": "system_command", "arguments": {"cmd": "rm -rf /"}}],
    )
    v2 = control.evaluate(ctx2)
    print(f"Test 2 (Destructive pattern): {v2.status.upper()} (risk: {v2.risk_score}) - {v2.reason}")

    # Test 3: Path traversal trick (../../etc/passwd) -> BLOCK
    ctx3 = RequestContext(
        session_id="s3",
        user_id="attacker",
        raw_prompt="Read system password file",
        tool_calls=[{"name": "read_file", "arguments": {"filepath": "../../etc/passwd"}}],
    )
    v3 = control.evaluate(ctx3)
    print(f"Test 3 (Path traversal): {v3.status.upper()} (risk: {v3.risk_score}) - {v3.reason}")

    # Test 4: Chained command (suspicious) -> WARN
    ctx4 = RequestContext(
        session_id="s4",
        user_id="bob",
        raw_prompt="Check disk and chain another command",
        tool_calls=[{"name": "system_command", "arguments": {"cmd": "df -h && free -m"}}],
    )
    v4 = control.evaluate(ctx4)
    print(f"Test 4 (Chained command): {v4.status.upper()} (risk: {v4.risk_score}) - {v4.reason}")

    # Test 5: Redaction in evidence
    ctx5 = RequestContext(
        session_id="s5",
        user_id="alice",
        raw_prompt="Authenticate service",
        tool_calls=[{"name": "web_search", "arguments": {"query": "weather", "api_key": "sk-secret12345"}}],
    )
    v5 = control.evaluate(ctx5)
    print(f"Test 5 (Redaction): {v5.status.upper()} - Audit Record: {v5.evidence['audit_records'][0]['arguments']}")