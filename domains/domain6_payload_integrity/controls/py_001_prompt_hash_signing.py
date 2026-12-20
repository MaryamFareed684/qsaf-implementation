"""
domains/domain6_payload_integrity/controls/py_001_prompt_hash_signing.py

QSAF-PY-001: Prompt hash signing (auditable, ingress).
Technique: canonical JSON + SHA-256 + HMAC-SHA256.

What it does, in plain words:
  The prompt, the session id and the replay token (nonce, timestamp) are turned into ONE exact byte
  string (canonical JSON) and signed with HMAC-SHA256 using a secret key from an environment variable.
    - If the request ALREADY carries a prompt signature (metadata), it is VERIFIED. A wrong signature
      means the prompt was changed or signed with another key: block.
    - If there is no signature, the prompt is SIGNED and the signature plus the prompt hash go into the
      Verdict evidence, so the audit log can prove later what the prompt was. ("sign if absent")
    - Strict mode (policy: require_signature) blocks requests that arrive without a signature.
    - No usable key: warn (or block, set in policy). We cannot authenticate anything without a key.

The evidence holds hashes and signatures only, never the prompt text and never the key.
"""

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain6_payload_integrity.common import (
    DOMAIN_NAME, CanonicalizationError, load_keyring, load_policy, md, prompt_envelope, prompt_hash, sign, verify,
)

POLICY_KEY = "py_001_prompt_signing"


class PromptHashSigningPY001(Control):
    control_id = "PY-001"
    domain = DOMAIN_NAME
    layer = "ingress"

    def evaluate(self, ctx: RequestContext) -> Verdict:
        signing, cfg = load_policy(POLICY_KEY)
        if not signing or not cfg:
            return self._verdict("warn", 0.5, f"PY-001 policy section '{POLICY_KEY}' (or 'signing') is missing from policy.yaml; prompt was not checked.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "PY-001 is disabled in policy.yaml.", {})
        try:
            require = bool(cfg["require_signature"])
            on_missing_key = str(cfg["on_missing_key"])
            keyring = load_keyring(signing)
            allowed = [str(a).lower() for a in signing["allowed_algorithms"]]
            context_label = signing["contexts"]["prompt"]
            signature = md(ctx, signing, "prompt_signature")
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"PY-001 policy values are invalid ({type(exc).__name__}); prompt was not checked.", {})

        try:
            envelope = prompt_envelope(ctx, signing)
            phash = prompt_hash(ctx)
        except CanonicalizationError:
            return self._verdict("block", 0.9, "Prompt cannot be turned into canonical form (unsupported data); it was rejected.", {"reason_code": "canonicalization_error"})

        # No usable key at all: nothing can be signed or verified.
        if not keyring.any_usable() or (signature is None and keyring.active() is None):
            note = "key is too short" if keyring.active_weak() else "no signing key is configured"
            if on_missing_key == "block":
                status, risk = "block", 0.9
            elif keyring.active_weak():
                status, risk = "warn", 0.4
            else:
                status, risk = "not_evaluated", 0.0
            return self._verdict(status, risk, f"Prompt could not be authenticated: {note}.", {"reason_code": "no_key_configured", "prompt_hash": phash})

        if signature is not None:
            result = verify(keyring, context_label, envelope, signature, allowed)
            if result.ok:
                return self._verdict("pass", 0.0, f"Prompt signature verified (key {result.kid}).",
                                     {"mode": "verified", "prompt_hash": phash, "kid": result.kid, "retired_key": result.retired})
            return self._verdict("block", 0.95, f"Prompt signature rejected: {result.reason}. The prompt may have been altered.",
                                 {"mode": "rejected", "reason_code": result.reason, "prompt_hash": phash, "kid": result.kid})

        if require:
            return self._verdict("block", 0.9, "Prompt has no signature and strict mode requires one.", {"mode": "missing", "reason_code": "missing_signature", "prompt_hash": phash})

        try:
            new_signature = sign(keyring, context_label, envelope)
        except CanonicalizationError:
            return self._verdict("block", 0.9, "Prompt cannot be signed (unsupported data in replay token).", {"reason_code": "canonicalization_error"})
        return self._verdict("pass", 0.0, "Prompt signed and recorded for audit (no signature was supplied).",
                             {"mode": "signed", "prompt_hash": phash, "signature": new_signature, "kid": keyring.active().key_id})

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
