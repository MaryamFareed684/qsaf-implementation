"""
domains/domain6_payload_integrity/controls/py_002_response_payload_signing.py

QSAF-PY-002: Response payload signing (auditable, egress).
Technique: HMAC-SHA256 bound to the prompt hash.

What it does, in plain words:
  The reply is signed together with the HASH of the prompt it answers and the session id. Binding the
  reply to its prompt means a genuine reply cannot be moved to a different prompt or session.
    - If a response signature is already present (for example added by a gateway), it is VERIFIED.
      A reply that was edited after signing, or that was signed for another prompt, is blocked.
    - If a "response prompt hash" is supplied and differs from the real prompt hash, it is blocked
      (prompt_binding_mismatch).
    - If there is no signature the reply is SIGNED and the signature goes into the evidence.
    - Strict mode and missing-key behaviour are set in policy.yaml, as in PY-001.

The prompt hash is recomputed here from the context, so this control does not depend on PY-001
having run first. Evidence holds hashes and signatures only, never the reply text.
"""

import hmac

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain6_payload_integrity.common import (
    DOMAIN_NAME, CanonicalizationError, canonical_json, load_keyring, load_policy, md, prompt_hash,
    response_envelope, sha256_hex, sign, verify,
)

POLICY_KEY = "py_002_response_signing"


class ResponsePayloadSigningPY002(Control):
    control_id = "PY-002"
    domain = DOMAIN_NAME
    layer = "egress"

    def evaluate(self, ctx: RequestContext) -> Verdict:
        signing, cfg = load_policy(POLICY_KEY)
        if not signing or not cfg:
            return self._verdict("warn", 0.5, f"PY-002 policy section '{POLICY_KEY}' (or 'signing') is missing from policy.yaml; reply was not checked.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "PY-002 is disabled in policy.yaml.", {})
        try:
            require = bool(cfg["require_signature"])
            on_missing_key = str(cfg["on_missing_key"])
            keyring = load_keyring(signing)
            allowed = [str(a).lower() for a in signing["allowed_algorithms"]]
            context_label = signing["contexts"]["response"]
            signature = md(ctx, signing, "response_signature")
            bound_hash = md(ctx, signing, "response_prompt_hash")
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"PY-002 policy values are invalid ({type(exc).__name__}); reply was not checked.", {})

        if ctx.agent_output is None or not str(ctx.agent_output).strip():
            return self._verdict("pass", 0.0, "No agent output to sign.", {})

        try:
            phash = prompt_hash(ctx)
            envelope = response_envelope(ctx)
            rhash = sha256_hex(canonical_json({"response": ctx.agent_output}))
        except CanonicalizationError:
            return self._verdict("block", 0.9, "Reply cannot be turned into canonical form; it was rejected.", {"reason_code": "canonicalization_error"})

        # The reply must answer THIS prompt.
        if bound_hash is not None and not (isinstance(bound_hash, str) and hmac.compare_digest(bound_hash, phash)):
            return self._verdict("block", 0.95, "Reply is bound to a different prompt than the one in this session.",
                                 {"mode": "rejected", "reason_code": "prompt_binding_mismatch", "prompt_hash": phash, "response_hash": rhash})

        if not keyring.any_usable() or (signature is None and keyring.active() is None):
            note = "key is too short" if keyring.active_weak() else "no signing key is configured"
            if on_missing_key == "block":
                status, risk = "block", 0.9
            elif keyring.active_weak():
                status, risk = "warn", 0.4
            else:
                status, risk = "not_evaluated", 0.0
            return self._verdict(status, risk, f"Reply could not be authenticated: {note}.",
                                 {"reason_code": "no_key_configured", "prompt_hash": phash, "response_hash": rhash})

        if signature is not None:
            result = verify(keyring, context_label, envelope, signature, allowed)
            if result.ok:
                return self._verdict("pass", 0.0, f"Reply signature verified (key {result.kid}).",
                                     {"mode": "verified", "prompt_hash": phash, "response_hash": rhash, "kid": result.kid, "retired_key": result.retired})
            return self._verdict("block", 0.95, f"Reply signature rejected: {result.reason}. The reply may have been altered.",
                                 {"mode": "rejected", "reason_code": result.reason, "prompt_hash": phash, "response_hash": rhash, "kid": result.kid})

        if require:
            return self._verdict("block", 0.9, "Reply has no signature and strict mode requires one.",
                                 {"mode": "missing", "reason_code": "missing_signature", "prompt_hash": phash, "response_hash": rhash})

        new_signature = sign(keyring, context_label, envelope)
        return self._verdict("pass", 0.0, "Reply signed and bound to its prompt for audit (no signature was supplied).",
                             {"mode": "signed", "prompt_hash": phash, "response_hash": rhash, "signature": new_signature, "kid": keyring.active().key_id})

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
