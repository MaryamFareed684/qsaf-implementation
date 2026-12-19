"""
domains/domain6_payload_integrity/controls/py_005_nonce_replay_control.py

QSAF-PY-005: Nonce / replay token control (auditable, ingress).
Technique: unique nonce + signed timestamp + expiring nonce cache.

What it does, in plain words:
  A valid signed request could be recorded and sent again later (a replay). To stop that, each request
  carries a one-time NONCE and a TIMESTAMP (metadata). This control rejects a request when:
     - the nonce or timestamp is malformed or only one of them is present,
     - the timestamp is too old (expired) or too far in the future (clock tricks),
     - the nonce has been seen before (replay).
  The nonce cache is bounded (oldest dropped first), entries expire by themselves, and the
  "check and remember" step is atomic, so two threads cannot both accept the same nonce.

  The nonce and timestamp are part of the data signed by PY-001. If a prompt signature is present, it is
  verified BEFORE the nonce is remembered, so an attacker cannot burn real users' nonces with forged
  requests. Without a signature the token is accepted on a best-effort basis and the evidence says
  "authenticated: false": replay protection is only as strong as the signatures behind it.

Limits: the cache lives in this process's memory. It is lost on restart, and several worker processes
each have their own cache (a shared store is future work).
"""

import re
import time

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain6_payload_integrity.common import (
    DOMAIN_NAME, NonceCache, load_keyring, load_policy, md, parse_timestamp, prompt_envelope, verify,
)

POLICY_KEY = "py_005_replay_control"
_NONCE_CHARS = re.compile(r"^[A-Za-z0-9_.:-]+$")


class NonceReplayControlPY005(Control):
    control_id = "PY-005"
    domain = DOMAIN_NAME
    layer = "ingress"

    def __init__(self, clock=None):
        """clock: optional callable returning seconds. Tests pass a fake one."""
        super().__init__()
        self._clock = clock or time.time
        self._nonces = None

    def evaluate(self, ctx: RequestContext) -> Verdict:
        signing, cfg = load_policy(POLICY_KEY)
        if not signing or not cfg:
            return self._verdict("warn", 0.5, f"PY-005 policy section '{POLICY_KEY}' (or 'signing') is missing from policy.yaml; replay check was not done.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "PY-005 is disabled in policy.yaml.", {})
        try:
            require = bool(cfg["require_replay_token"])
            max_age = float(cfg["max_age_seconds"])
            skew = float(cfg["max_future_skew_seconds"])
            min_len = int(cfg["nonce_min_length"])
            max_len = int(cfg["nonce_max_length"])
            ttl = float(cfg["nonce_ttl_seconds"])
            max_nonces = int(cfg["max_nonces"])
            if ttl < max_age + skew:
                raise ValueError("nonce_ttl_seconds must be at least max_age_seconds + max_future_skew_seconds")
            keyring = load_keyring(signing)
            allowed = [str(a).lower() for a in signing["allowed_algorithms"]]
            context_label = signing["contexts"]["prompt"]
            nonce = md(ctx, signing, "nonce")
            raw_timestamp = md(ctx, signing, "timestamp")
            signature = md(ctx, signing, "prompt_signature")
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"PY-005 policy values are invalid ({type(exc).__name__}: {exc}); replay check was not done.", {})

        if nonce is None and raw_timestamp is None:
            if require:
                return self._verdict("block", 0.9, "Request has no replay token (nonce and timestamp) and the policy requires one.", {"reason_code": "missing_replay_token"})
            return self._verdict("pass", 0.0, "No replay token supplied; nothing to check.", {"replay_token": "absent"})
        if nonce is None or raw_timestamp is None:
            return self._verdict("block", 0.9, "Replay token is incomplete: both a nonce and a timestamp are needed.", {"reason_code": "incomplete_replay_token"})
        if not (isinstance(nonce, str) and min_len <= len(nonce) <= max_len and _NONCE_CHARS.match(nonce)):
            return self._verdict("block", 0.9, "Nonce is malformed (wrong length or characters).", {"reason_code": "malformed_nonce"})
        timestamp = parse_timestamp(raw_timestamp)
        if timestamp is None:
            return self._verdict("block", 0.9, "Timestamp is malformed (not a number of seconds).", {"reason_code": "malformed_timestamp"})

        now = self._clock()
        age = now - timestamp
        if age > max_age:
            return self._verdict("block", 0.9, f"Request expired: it is {age:.0f}s old and the limit is {max_age:.0f}s.", {"reason_code": "expired", "age_seconds": round(age, 1)})
        if -age > skew:
            return self._verdict("block", 0.9, f"Timestamp is {-age:.0f}s in the future; the allowed clock difference is {skew:.0f}s.", {"reason_code": "timestamp_in_future", "age_seconds": round(age, 1)})

        # Authenticate the token (it is covered by the prompt signature) BEFORE remembering the nonce.
        authenticated = False
        if signature is not None:
            if not keyring.any_usable():
                return self._verdict("not_evaluated", 0.0, "Replay token could not be authenticated: no usable signing key is configured (nonce not recorded).", {"reason_code": "no_key_configured"})
            result = verify(keyring, context_label, prompt_envelope(ctx, signing), signature, allowed)
            if not result.ok:
                return self._verdict("block", 0.95, f"Replay token rejected because the request signature is invalid ({result.reason}); nonce not recorded.",
                                     {"reason_code": result.reason, "authenticated": False})
            authenticated = True

        if self._nonces is None:
            self._nonces = NonceCache(max_nonces)
        if not self._nonces.check_and_add(nonce, now, ttl):
            return self._verdict("block", 0.95, "Replay detected: this nonce was already used.", {"reason_code": "replayed_nonce", "authenticated": authenticated})
        return self._verdict("pass", 0.0, f"Replay token accepted (age {max(age, 0):.0f}s, nonce recorded).",
                             {"authenticated": authenticated, "age_seconds": round(age, 1), "nonces_remembered": len(self._nonces)})

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
