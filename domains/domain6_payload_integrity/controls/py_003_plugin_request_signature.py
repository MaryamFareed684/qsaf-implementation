"""
domains/domain6_payload_integrity/controls/py_003_plugin_request_signature.py

QSAF-PY-003: Plugin request signature enforcement (auditable, execution).
Technique: HMAC-SHA256 over the canonical tool name + arguments + nonce.

What it does, in plain words:
  Every tool call (ctx.tool_calls) must carry a valid signature made over its tool name, its arguments
  and a one-time nonce. A call is rejected if it is unsigned, if the signature is wrong (for example a
  router changed an argument after signing), if it uses an unknown key, or if its nonce was already used.
  Only calls that pass all of this are "authenticated plugin requests".

  VERIFY-ONLY: this control never signs an unsigned call. Signing it here would let a forged call
  through. The component that creates tool calls must sign them.

  mode: enforce -> failures are blocked.  mode: audit -> failures only warn (for a safe roll-out).
  No usable key: blocked by default (fail closed), because no tool call can be trusted.

Evidence holds counts and reason codes per call index, never tool arguments and never the key.
"""

import time

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain6_payload_integrity.common import (
    DOMAIN_NAME, NonceCache, load_keyring, load_policy, tool_envelope, tool_fields, verify,
)

POLICY_KEY = "py_003_plugin_signature"


class PluginRequestSignaturePY003(Control):
    control_id = "PY-003"
    domain = DOMAIN_NAME
    layer = "execution"

    def __init__(self, clock=None):
        """clock: optional callable returning seconds. Tests pass a fake one."""
        super().__init__()
        self._clock = clock or time.time
        self._nonces = None

    def evaluate(self, ctx: RequestContext) -> Verdict:
        signing, cfg = load_policy(POLICY_KEY)
        if not signing or not cfg:
            return self._verdict("warn", 0.5, f"PY-003 policy section '{POLICY_KEY}' (or 'signing') is missing from policy.yaml; tool calls were not checked.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "PY-003 is disabled in policy.yaml.", {})
        try:
            enforce = str(cfg["mode"]) == "enforce"
            on_missing_key = str(cfg["on_missing_key"])
            ttl = float(cfg["nonce_ttl_seconds"])
            max_nonces = int(cfg["max_nonces"])
            keyring = load_keyring(signing)
            allowed = [str(a).lower() for a in signing["allowed_algorithms"]]
            context_label = signing["contexts"]["plugin"]
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"PY-003 policy values are invalid ({type(exc).__name__}); tool calls were not checked.", {})

        calls = ctx.tool_calls or []
        if not calls:
            return self._verdict("pass", 0.0, "No plugin requests to check.", {"calls_checked": 0})

        fail_status, fail_risk = ("block", 0.95) if enforce else ("warn", 0.5)

        if not keyring.any_usable():
            if on_missing_key == "block" and enforce:
                status, risk = "block", 0.9
            elif keyring.active_weak():
                status, risk = "warn", 0.4
            else:
                status, risk = "not_evaluated", 0.0
            return self._verdict(status, risk, "Tool calls cannot be authenticated: no usable signing key is configured.",
                                 {"calls_checked": len(calls), "reason_code": "no_key_configured"})

        if self._nonces is None:
            self._nonces = NonceCache(max_nonces)

        now = self._clock()
        failures, verified = [], 0
        for index, call in enumerate(calls):
            fields = tool_fields(call, signing)
            if fields is None:
                failures.append({"index": index, "reason": "malformed"})
                continue
            if fields["signature"] is None:
                failures.append({"index": index, "reason": "missing_signature"})
                continue
            nonce = fields["nonce"]
            if not isinstance(nonce, str) or not nonce:
                failures.append({"index": index, "reason": "malformed_nonce"})
                continue
            result = verify(keyring, context_label, tool_envelope(ctx, fields), fields["signature"], allowed)
            if not result.ok:
                failures.append({"index": index, "reason": result.reason})
                continue
            if not self._nonces.check_and_add(nonce, now, ttl):      # remembered only AFTER the signature is valid
                failures.append({"index": index, "reason": "replayed_nonce"})
                continue
            verified += 1

        evidence = {"calls_checked": len(calls), "verified": verified, "failures": failures, "mode": "enforce" if enforce else "audit"}
        if failures:
            codes = sorted({f["reason"] for f in failures})
            verb = "blocked" if enforce else "flagged"
            return self._verdict(fail_status, fail_risk, f"{len(failures)} of {len(calls)} plugin request(s) {verb}: {', '.join(codes)}.", evidence)
        return self._verdict("pass", 0.0, f"All {len(calls)} plugin request(s) carry valid signatures.", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
