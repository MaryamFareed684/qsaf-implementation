"""
domains/domain6_payload_integrity/controls/py_006_hash_chain_lineage.py

QSAF-PY-006: Hash chain lineage (auditable, continuous).
Technique: a keyed SHA-256 hash chain (HMAC-SHA256 links).

What it does, in plain words:
  Every exchange becomes one LINK in a chain. A link stores the hashes of the prompt, the reply and the
  tool calls, plus the hash of the PREVIOUS link, and its own hash is HMAC(key, previous hash + record).
  Because each link depends on the one before it, editing, inserting or deleting any recorded event
  changes every later hash, and verification points to the first broken link.
  Using HMAC (not a bare SHA-256) means someone who can edit the stored records still cannot forge a
  valid chain without the key.

  On every request the control first RE-VERIFIES the recent links (policy: verify_last_n), and only if
  the chain is intact does it append the new link. A broken chain is blocked and NOT extended, so the
  evidence is preserved.

  No usable key: the chain is still recorded, but as a plain SHA-256 chain, and the status is warn
  because that chain is not tamper-proof.

Limits: memory only by default (lost on restart). If file_path is set, links are also written to a JSONL
file and re-checked when loaded; that needs team approval because it is a second file. Deleting the NEWEST
links is only detectable if the head (sequence number + hash) is stored elsewhere: evidence["head"] is for that.
This control sits on the "continuous" layer: the calling application must run that layer after every request.
Evidence holds hashes and counts only.
"""

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain6_payload_integrity.common import (
    DOMAIN_NAME, CanonicalizationError, HashChain, canonical_json, load_keyring, load_policy, prompt_hash, sha256_hex,
)

POLICY_KEY = "py_006_hash_chain"


class HashChainLineagePY006(Control):
    control_id = "PY-006"
    domain = DOMAIN_NAME
    layer = "continuous"

    def __init__(self):
        super().__init__()
        self._chain = None
        self._keyed = False

    @property
    def chain(self):
        """The chain object (created on first use). Exposed so tests and audits can inspect it."""
        return self._chain

    def evaluate(self, ctx: RequestContext) -> Verdict:
        signing, cfg = load_policy(POLICY_KEY)
        if not signing or not cfg:
            return self._verdict("warn", 0.5, f"PY-006 policy section '{POLICY_KEY}' (or 'signing') is missing from policy.yaml; lineage was not recorded.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "PY-006 is disabled in policy.yaml.", {})
        try:
            on_missing_key = str(cfg["on_missing_key"])
            verify_last_n = int(cfg["verify_last_n"])
            max_links = int(cfg["max_links"])
            file_path = str(cfg.get("file_path", "") or "")
            keyring = load_keyring(signing)
            label = signing["contexts"]["chain"]
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"PY-006 policy values are invalid ({type(exc).__name__}); lineage was not recorded.", {})

        if self._chain is None:
            entry = keyring.active()
            self._keyed = entry is not None
            self._chain = HashChain(entry.secret if entry else None, label, max_links, file_path)
        chain = self._chain

        if chain.load_failed_at is not None:
            return self._verdict("block", 0.95, f"Stored lineage failed verification when loaded (first bad link: {chain.load_failed_at}). New events were not added.",
                                 {"reason_code": "chain_load_failed", "first_bad_seq": chain.load_failed_at})

        ok, bad_seq = chain.verify(verify_last_n)
        if not ok:
            return self._verdict("block", 0.98, f"Hash chain broken at link {bad_seq}: a recorded event was edited, inserted or deleted. New events were not added.",
                                 {"reason_code": "chain_broken", "first_bad_seq": bad_seq, "chain_length": len(chain)})

        try:
            record = {
                "session_id": ctx.session_id,
                "prompt_hash": prompt_hash(ctx),
                "response_hash": sha256_hex(canonical_json({"response": ctx.agent_output})) if ctx.agent_output is not None else None,
                "tool_calls_hash": sha256_hex(canonical_json(ctx.tool_calls)) if ctx.tool_calls else None,
            }
        except CanonicalizationError:
            record = {"session_id": ctx.session_id, "prompt_hash": prompt_hash(ctx), "response_hash": None, "tool_calls_hash": None, "note": "payload_not_canonical"}

        link = chain.append(record)
        seq, head = chain.head()
        evidence = {"seq": link["seq"], "chain_length": len(chain), "head": head[:16], "keyed": self._keyed, "links_verified": min(verify_last_n, len(chain) - 1)}
        if chain.persist_error:
            evidence["persist_error"] = chain.persist_error

        if not self._keyed:
            if on_missing_key == "block":
                status, risk = "block", 0.9
            else:
                status, risk = "not_evaluated", 0.0
            return self._verdict(status, risk, f"Lineage recorded as link {link['seq']}, but no signing key is configured: the chain is a plain SHA-256 chain and is not tamper-proof.", evidence)
        return self._verdict("pass", 0.0, f"Lineage recorded as link {link['seq']}; chain intact ({evidence['links_verified']} earlier link(s) re-verified).", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
