"""
PL-001: Tool Whitelist & Argument Check
Domain: Domain 3: Plugin / Tool Abuse Monitoring
Owner: Pakeeza (Member 2, Domain 3 owner)

Checks EVERY tool call in ctx.tool_calls before it may run:
  1. the call is well formed and the tool name is on the whitelist,
  2. only the listed arguments are present, with the right types,
  3. the values are safe (not empty, not too long, allowed format / folder / SQL).
Anything that cannot be checked is blocked (fail closed).

All settings live in config/policy.yaml under "tool_whitelist".
Evidence records names and positions only, never argument values.
"""

import ast
import math
import posixpath
import re
from pathlib import Path

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain3_plugin_abuse.controls.pl_002_command_tracking import CommandTrackingPL002

# Only simple values. Lists and dictionaries are refused because their contents are not checked.
TYPES = {"str": str, "int": int, "float": (int, float), "bool": bool}
PROJECT_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_LISTS = ("required_args", "path_args", "read_only_sql_args", "arithmetic_args")
SCHEMA_KEYS = set(SCHEMA_LISTS) | {"arg_types", "arg_patterns"}
# SQL words that may be followed by "(" without being a function call
SQL_WORDS = {
    "select", "from", "where", "and", "or", "not", "in", "exists", "as", "on", "join",
    "by", "having", "when", "then", "else", "union", "all", "any", "distinct",
}


MATH_NODES = (
    ast.Expression, ast.BinOp, ast.UnaryOp, ast.Constant, ast.Add, ast.Sub, ast.Mult,
    ast.Div, ast.FloorDiv, ast.Mod, ast.Pow, ast.UAdd, ast.USub,
)


def _is_arithmetic(text) -> bool:
    """True only for a complete sum such as (2+3)*4. The text is parsed, never run."""
    try:
        tree = ast.parse(text.strip(), mode="eval")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    return all(
        isinstance(node, MATH_NODES)
        and (not isinstance(node, ast.Constant) or type(node.value) in (int, float))
        for node in ast.walk(tree)
    )


def _is_too_large(text, max_chars, max_exponent) -> bool:
    """True for sums that could freeze a calculator, such as 9**9**9."""
    if len(text) > max_chars:
        return True
    for node in ast.walk(ast.parse(text.strip(), mode="eval")):
        if not (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow)):
            continue
        power = node.right
        if isinstance(power, ast.UnaryOp):
            power = power.operand
        # the power must be one small number, and the base must not hold another power
        if not isinstance(power, ast.Constant) or power.value > max_exponent:
            return True
        if any(isinstance(n, ast.Pow) for n in ast.walk(node.left)):
            return True
    return False


def _short(text) -> str:
    """Names come from the AI, so keep them short before they reach a log."""
    text = CommandTrackingPL002()._redact_value(str(text), [])  # hide secrets typed into a name
    return str(text)[:60]


class ToolWhitelistPL001(Control):
    control_id = "PL-001"
    domain = "Domain 3: Plugin / Tool Abuse Monitoring"
    layer = "execution"

    def evaluate(self, ctx: RequestContext) -> Verdict:
        try:
            return self._check(ctx)
        except Exception as exc:  # fail closed: an unchecked call must not run
            return self._verdict(
                "block", 0.9,
                f"Whitelist check could not be completed ({type(exc).__name__}).",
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
        config = load_domain_policy("domain3_plugin_abuse").get("tool_whitelist")
        if not isinstance(config, dict):
            return self._verdict("block", 0.9, "Policy section 'tool_whitelist' is missing or invalid.")
        if config.get("enabled", True) is False:
            return self._verdict("pass", 0.0, "Tool whitelist check is disabled by policy.")

        calls = ctx.tool_calls
        if calls is None or calls == []:
            return self._verdict("pass", 0.0, "No tool calls requested in execution context.")

        risk = float(config.get("violation_risk_score", 0.9))
        if not isinstance(calls, list):
            return self._verdict("block", risk, "tool_calls is malformed (not a list).")

        allowed = config.get("allowed_tools")
        if not isinstance(allowed, list) or not allowed:
            return self._verdict("block", risk, "Policy 'allowed_tools' must be a non-empty list.")

        approved = []
        for index, call in enumerate(calls):
            problem = self._check_call(call, config, allowed)
            if problem:
                reason, evidence = problem
                evidence["call_index"] = index
                return self._verdict("block", risk, reason, evidence)
            approved.append(call["name"])

        return self._verdict(
            "pass", 0.0,
            f"All {len(approved)} tool call(s) passed whitelist and argument validation.",
            {"approved_tools": approved},
        )

    def _check_call(self, call, config, allowed):
        """Return (reason, evidence) for the first problem in one call, or None."""
        if not isinstance(call, dict):
            return "Tool call is malformed (not a dictionary).", {}

        name = call.get("name")
        if not isinstance(name, str) or not name:
            return "Tool call has a missing or invalid tool name.", {}
        if name not in allowed:
            return (f"Tool '{_short(name)}' is not in the approved whitelist.",
                    {"blocked_tool": _short(name)})

        unknown_keys = [_short(k) for k in call if k not in config.get("allowed_call_keys", ["name", "arguments"])]
        if unknown_keys:
            return f"Tool '{name}' call has unexpected field(s).", {"tool": name, "fields": unknown_keys}

        schema = config.get("tool_schemas", {}).get(name)
        if not isinstance(schema, dict) or not isinstance(schema.get("arg_types"), dict):
            return f"Tool '{name}' has no argument schema in policy.", {"tool": name}
        # a misspelled or wrongly shaped setting would silently switch a check off
        if set(schema) - SCHEMA_KEYS or any(not isinstance(schema.get(k, []), list) for k in SCHEMA_LISTS):
            return f"Tool '{name}' has an invalid schema in policy.", {"tool": name}

        args = call.get("arguments", {})
        if not isinstance(args, dict):
            return f"Arguments for tool '{name}' must be a dictionary/object.", {"tool": name}

        arg_types = schema["arg_types"]
        extra = [_short(a) for a in args if a not in arg_types]
        if extra:
            return (f"Tool '{name}' received unexpected argument(s): {', '.join(extra)}.",
                    {"tool": name, "extra_args": extra})

        missing = [a for a in schema.get("required_args", []) if args.get(a) is None]
        if missing:
            return (f"Tool '{name}' missing required argument(s): {', '.join(missing)}.",
                    {"tool": name, "missing_args": missing})

        for arg, value in args.items():
            problem = self._check_value(value, arg_types[arg], schema, arg, config)
            if problem:
                return f"Tool '{name}' argument '{arg}' {problem}.", {"tool": name, "arg": arg}
        return None

    def _check_value(self, value, type_name, schema, arg, config):
        """Return a short description of what is wrong with one value, or None."""
        expected = TYPES.get(type_name)
        if expected is None:
            return f"has unsupported type '{type_name}' in policy"

        # bool is a subclass of int in Python, so it needs its own check
        wrong_bool = isinstance(value, bool) and type_name != "bool"
        if wrong_bool or not isinstance(value, expected):
            return f"expected type '{type_name}', got '{type(value).__name__}'"
        if isinstance(value, float) and not math.isfinite(value):
            return "is not a finite number"

        limit = int(config.get("max_argument_chars", 5000))
        if len(value if isinstance(value, str) else repr(value)) > limit:
            return f"is longer than {limit} characters"
        if not isinstance(value, str):
            return None

        if not value.strip():
            return "is empty"
        if "\x00" in value:
            return "contains a null character"

        pattern = schema.get("arg_patterns", {}).get(arg)
        if pattern and not re.fullmatch(pattern, value):
            return "is not in the allowed format"
        if arg in schema.get("arithmetic_args", []) and not _is_arithmetic(value):
            return "is not a complete arithmetic expression"
        if arg in schema.get("arithmetic_args", []) and _is_too_large(
            value,
            int(config.get("max_expression_chars", 200)),
            float(config.get("max_exponent", 100)),
        ):
            return "is too large to calculate safely"
        if arg in schema.get("path_args", []) and not self._path_allowed(value, config):
            return "points outside the approved files and folders"
        if arg in schema.get("read_only_sql_args", []) and not self._read_only_sql(value, config):
            return "must be a single read-only SELECT using approved functions"
        return None

    @staticmethod
    def _path_allowed(value, config) -> bool:
        """Only approved files and folders, checked after following shortcuts (symlinks).

        The program that opens the file must still open it safely, because a
        shortcut could be changed between this check and the actual read.
        """
        # encoded (%2e%2e) or control characters could be read differently by the file opener
        if "%" in value or any(ord(ch) < 32 for ch in value):
            return False
        path = value.replace("\\", "/")
        if path.startswith(("/", "~")) or ":" in path or ".." in path.split("/"):
            return False
        files = config.get("allowed_read_files", [])
        folders = config.get("allowed_read_dirs", [])
        # text instead of a list would match parts of words, so refuse it
        if not isinstance(files, list) or not isinstance(folders, list):
            return False

        root = (PROJECT_ROOT / config.get("read_base_dir", ".")).resolve()
        target = (root / path).resolve()
        if root not in target.parents:
            return False
        real = target.relative_to(root).as_posix()

        for candidate in (posixpath.normpath(path), real):
            parts = candidate.split("/")
            if any(p.startswith(".") for p in parts):  # .ssh, .env
                return False
            if candidate not in files and not (len(parts) > 1 and parts[0] in folders):
                return False
        return True

    @staticmethod
    def _read_only_sql(value, config) -> bool:
        """One SELECT that calls only approved functions.

        This is a strict filter, not a full SQL parser. The database account must
        also be read-only and have a query time limit.
        """
        sql = value.strip()
        if sql.endswith(";"):
            sql = sql[:-1]
        if "\\" in sql:
            return False
        code = re.sub(r"'(?:[^']|'')*'", " 0 ", sql)  # blank out text values
        if not code.isascii() or any(mark in code for mark in ("'", '"', "`", "[", "$", "#", ";", "--", "/*")):
            return False
        if not re.match(r"(?i)select\b", code):
            return False
        if re.search(r"(?i)\b(into|insert|update|delete|drop|alter|create|truncate|grant)\b", code):
            return False
        allowed = config.get("allowed_sql_functions", [])
        if not isinstance(allowed, list):
            return False
        approved = SQL_WORDS | {str(name).lower() for name in allowed}
        return all(name.lower() in approved for name in re.findall(r"([A-Za-z_][\w.]*)\s*\(", code))