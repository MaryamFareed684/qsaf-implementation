"""
domains/domain6_payload_integrity/controls/py_004_signature_verification_middleware.py

QSAF-PY-004: Signature verification middleware (auditable, ingress).
Technique: ONE central verification function + key ids.

What it does, in plain words:
  Before anything else trusts a payload, this control runs the shared verification middleware
  (common.verify_all) over EVERY signature in the request: the prompt signature, a response
  signature, and any signed tool calls. For each one it checks, in a fixed order:
     1. the signature has the right shape,
     2. the algorithm is on the allow-list (so "none" or a weaker algorithm is refused),
     3. the key id is known (unknown key id = rejected),
     4. the HMAC matches (constant-time comparison).
  Key ids make key rotation safe: a signature made with a RETIRED key still verifies but raises a
  warning so the key can be replaced.

PY-001, PY-002 and PY-003 each enforce their own rules (sign, bind, enforce). This control is the
single consistent gate for all of them. If nothing is signed, there is nothing to verify: pass.

Evidence holds finding kinds and reason codes only, never signatures' inputs or keys.
"""

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain6_payload_integrity.common import DOMAIN_NAME, load_keyring, load_policy, verify_all

POLICY_KEY = "py_004_verification_middleware"


class SignatureVerificationMiddlewarePY004(Control):
    control_id = "PY-004"
    domain = DOMAIN_NAME
    layer = "ingress"

    def evaluate(self, ctx: RequestContext) -> Verdict:
        signing, cfg = load_policy(POLICY_KEY)
        if not signing or not cfg:
            return self._verdict("warn", 0.5, f"PY-004 policy section '{POLICY_KEY}' (or 'signing') is missing from policy.yaml; signatures were not checked.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "PY-004 is disabled in policy.yaml.", {})
        try:
            warn_on_retired = bool(cfg["warn_on_retired_key"])
            keyring = load_keyring(signing)
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"PY-004 policy values are invalid ({type(exc).__name__}); signatures were not checked.", {})

        findings = verify_all(ctx, signing, keyring, include_unsigned_tool_calls=False)
        if not findings:
            return self._verdict("pass", 0.0, "No signatures present; nothing to verify.", {"signatures_checked": 0})

        failures = [f for f in findings if not f.ok]
        retired = [f for f in findings if f.ok and f.retired]
        evidence = {"signatures_checked": len(findings), "findings": [f.to_dict() for f in findings if not f.ok or f.retired]}

        if failures:
            # Signatures are present but no key is configured: a configuration problem, not proof of tampering.
            if all(f.reason == "no_key_configured" for f in failures):
                return self._verdict("not_evaluated", 0.0, "Signatures are present but no usable signing key is configured, so they could not be verified.", evidence)
            codes = sorted({f.reason for f in failures})
            return self._verdict("block", 0.95, f"{len(failures)} of {len(findings)} signature(s) rejected: {', '.join(codes)}.", evidence)
        if retired and warn_on_retired:
            return self._verdict("warn", 0.3, f"All {len(findings)} signature(s) are valid, but {len(retired)} used a retired key: rotate to the active key.", evidence)
        return self._verdict("pass", 0.0, f"All {len(findings)} signature(s) verified.", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
