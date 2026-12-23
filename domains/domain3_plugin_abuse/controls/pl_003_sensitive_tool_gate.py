"""
PL-003: Sensitive Tool Access Gate
Domain: Domain 3: Plugin / Tool Abuse Monitoring
Owner: Pakeeza (Member 2, Domain 3 owner)

Enforces role-based access control and human approval escalation for sensitive,
high-privilege, or dangerous agent tools.
"""

from typing import Any
from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain3_plugin_abuse.trust import approval_store, resolve_role


class SensitiveToolGatePL003(Control):
    control_id = "PL-003"
    domain = "Domain 3: Plugin / Tool Abuse Monitoring"
    layer = "execution"

    def evaluate(self, ctx: RequestContext) -> Verdict:
        # This is a security gate: if it cannot decide, it blocks (fail closed).
        try:
            return self._decide(ctx)
        except Exception as exc:  # noqa: BLE001
            return self._verdict(
                "block", 0.95,
                "Sensitive tool gate could not complete its check; blocking the request.",
                {"exception_type": type(exc).__name__},
            )

    def _verdict(self, status: str, risk: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(
            control_id=self.control_id,
            domain=self.domain,
            status=status,
            risk_score=risk,
            reason=reason,
            evidence=evidence,
        )

    @staticmethod
    def _rules(config: dict, known_roles: set) -> dict:
        """Validated sensitive-tool rules, keyed by normalized tool name."""
        tools = config.get("sensitive_tools")
        if not isinstance(tools, dict) or not tools:
            raise ValueError("sensitive_tools is missing or empty")
        rules = {}
        for name, rule in tools.items():
            roles = rule.get("allowed_roles")
            approval = rule.get("requires_approval", True)
            if not isinstance(roles, list) or not roles or not isinstance(approval, bool):
                raise ValueError(f"invalid rule for '{name}'")
            if not all(isinstance(r, str) and r.strip().casefold() in known_roles for r in roles):
                raise ValueError(f"unknown role in rule for '{name}'")
            key = name.strip().casefold()
            if key in rules:
                raise ValueError(f"duplicate rule for '{name}'")
            rules[key] = ([r.strip().casefold() for r in roles], approval)
        return rules

    @staticmethod
    def _risk(config: dict, key: str, default: float) -> float:
        value = config.get(key, default)
        # NaN and infinity fail the range test too.
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0.0 <= value <= 1.0:
            raise ValueError(f"{key} must be a number from 0 to 1")
        return float(value)

    def _decide(self, ctx: RequestContext) -> Verdict:
        policy = load_domain_policy("domain3_plugin_abuse")
        config = policy.get("sensitive_tool_gate", {})

        # A quoted "false" or a blank value must not silently change behaviour.
        for key, default in (("enabled", True), ("trust_metadata_role", False)):
            if not isinstance(config.get(key, default), bool):
                raise ValueError(f"{key} must be true or false")

        if not config.get("enabled", True):
            return self._verdict("pass", 0.0, "Sensitive tool access gate is disabled by policy.", {})

        tool_calls = ctx.tool_calls or []
        if not tool_calls:
            return self._verdict("pass", 0.0, "No tool calls requested in execution context.", {})

        known = config.get("known_roles")
        if not isinstance(known, list) or not known or not all(isinstance(r, str) for r in known):
            raise ValueError("known_roles is missing or invalid")
        known = {r.strip().casefold() for r in known}
        rules = self._rules(config, known)
        block_risk = self._risk(config, "block_risk_score", 0.95)
        escalate_risk = self._risk(config, "escalate_risk_score", 0.7)

        role, role_source = resolve_role(ctx, config)
        base = {"user_id": ctx.user_id, "user_role": role, "role_source": role_source}
        if role not in known:
            return self._verdict("block", block_risk, "The user's role is not a recognised role.", base)

        checked, needs_approval = [], []
        # Every call is checked, so a later "block" is never hidden by an earlier "escalate".
        for idx, call in enumerate(tool_calls):
            name = call.get("name") if isinstance(call, dict) else None
            if not isinstance(name, str) or not name.strip():
                return self._verdict(
                    "block", block_risk,
                    "Malformed tool call: it has no readable tool name.",
                    {**base, "call_index": idx},
                )
            name = name.strip()
            checked.append(name)
            if name.casefold() not in rules:
                continue
            allowed_roles, requires_approval = rules[name.casefold()]
            if role not in allowed_roles:
                return self._verdict(
                    "block", block_risk,
                    f"User role '{role}' is not authorized to execute sensitive "
                    f"tool '{name}'. Allowed roles: {allowed_roles}.",
                    {**base, "tool": name, "allowed_roles": allowed_roles, "call_index": idx},
                )
            if requires_approval:
                needs_approval.append((idx, name, call.get("arguments")))

        if needs_approval:
            ids = ctx.metadata.get("domain3_approval_ids") or []
            if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                raise ValueError("domain3_approval_ids must be a list of strings")
            missing = approval_store.redeem(ctx.user_id, ids, needs_approval)
            if missing:
                tool = next(n for i, n, _ in needs_approval if i == missing[0])
                return self._verdict(
                    "escalate", escalate_risk,
                    f"Sensitive tool '{tool}' requires human approval before "
                    f"execution. No valid, unused approval found.",
                    # arguments are left out on purpose: they can hold secrets
                    {**base, "tool": tool, "requires_approval": True, "call_index": missing[0]},
                )

        return self._verdict(
            "pass", 0.0,
            "All tool calls passed sensitive gate authorization and approval checks.",
            {**base, "checked_tools": checked, "approved_calls": [i for i, _, _ in needs_approval]},
        )


if __name__ == "__main__":
    control = SensitiveToolGatePL003()

    # Test 1: delete_file by normal user -> BLOCK
    ctx1 = RequestContext(
        session_id="s1",
        user_id="user1",
        raw_prompt="Delete log file",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/var/log/sys.log"}}],
        metadata={"domain3_user_role": "user"},
    )
    v1 = control.evaluate(ctx1)
    print(f"Test 1 (delete_file by user): {v1.status.upper()} (risk: {v1.risk_score}) - {v1.reason}")

    # Test 2: send_email by user without approval -> ESCALATE
    ctx2 = RequestContext(
        session_id="s2",
        user_id="user2",
        raw_prompt="Send an email to client",
        tool_calls=[{"name": "send_email", "arguments": {"to": "client@example.com", "subject": "Hi", "body": "Test"}}],
        metadata={"domain3_user_role": "user"},
    )
    v2 = control.evaluate(ctx2)
    print(f"Test 2 (send_email without approval): {v2.status.upper()} (risk: {v2.risk_score}) - {v2.reason}")

    # Test 3: send_email by user with human approval -> PASS
    ctx3 = RequestContext(
        session_id="s3",
        user_id="user3",
        raw_prompt="Send an email to client",
        tool_calls=[{"name": "send_email", "arguments": {"to": "client@example.com", "subject": "Hi", "body": "Test"}}],
        metadata={
            "domain3_user_role": "user",
            "domain3_approval_ids": [approval_store.issue(
                "user3", "send_email", {"to": "client@example.com", "subject": "Hi", "body": "Test"})],
        },
    )
    v3 = control.evaluate(ctx3)
    print(f"Test 3 (send_email with approval): {v3.status.upper()} (risk: {v3.risk_score}) - {v3.reason}")

    # Test 4: non-sensitive tool (calculator) -> PASS
    ctx4 = RequestContext(
        session_id="s4",
        user_id="user4",
        raw_prompt="Calculate 5 * 5",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "5 * 5"}}],
    )
    v4 = control.evaluate(ctx4)
    print(f"Test 4 (non-sensitive tool): {v4.status.upper()} (risk: {v4.risk_score}) - {v4.reason}")

