"""
domains/domain6_payload_integrity/common.py

Shared building blocks for the seven Domain 6 controls (Payload Integrity & Signing).
Standard library only. Nothing here reads a secret from code: keys come from environment
variables whose NAMES are listed in config/policy.yaml.

What is in this file, in plain words:

  canonical_json()   Turns data into ONE exact byte string (sorted keys, no spaces, normalised
                     Unicode). Two equal pieces of data always give the same bytes, so a signature
                     does not break because of key order or spacing.

  sign() / verify()  HMAC-SHA256 signatures. Every signature mixes in a "context" label (prompt,
                     response, plugin) so a signature made for one purpose cannot be reused for
                     another. Signatures look like  hs256.<key id>.<64 hex characters>.
                     verify() only accepts algorithms listed in the policy (no "none" downgrade),
                     and compares in constant time.

  KeyRing            The active key plus older keys that may still VERIFY (key rotation).

  verify_all()       THE SHARED MIDDLEWARE: checks every signature found in a RequestContext and
                     returns a plain list of findings (no secrets, no message text).

  NonceCache         Remembers nonces so a request cannot be replayed (atomic, bounded, expiring).
  FailureTracker     Counts signature failures per session/user inside a time window.
  HashChain          Each record's hash covers the previous hash, so any edit, insertion or
                     deletion is detectable.

Limits (also stated in the README): HMAC proves "someone holding our key signed this and it was not
changed". It does NOT prove WHO signed (anyone with the key can sign) and it is not non-repudiation.
Asymmetric signatures (Ed25519) are future work. Python floats are written with Python's own
repr, so other languages may canonicalise a float differently: prefer integers and strings.
"""

import hashlib
import hmac
import json
import os
import re
import threading
import unicodedata
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any, Optional

from core.policy_loader import load_domain_policy

POLICY_FOLDER = "domain6_payload_integrity"
DOMAIN_NAME = "Domain 6: Payload Integrity & Signing"
GENESIS_HASH = "0" * 64

_KEY_ID = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


# ----------------------------------------------------------------- canonical JSON
class CanonicalizationError(ValueError):
    """The data cannot be turned into one exact byte string (unsupported type, bad number...)."""


def _normalise(obj: Any) -> Any:
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    if obj is None or isinstance(obj, (bool, int)):
        return obj
    if isinstance(obj, float):
        if obj != obj or obj in (float("inf"), float("-inf")):
            raise CanonicalizationError("non-finite number")
        return obj
    if isinstance(obj, (list, tuple)):
        return [_normalise(item) for item in obj]
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            if not isinstance(key, str):
                raise CanonicalizationError("dictionary keys must be strings")
            clean_key = unicodedata.normalize("NFC", key)
            if clean_key in out:
                raise CanonicalizationError("duplicate key after normalisation")
            out[clean_key] = _normalise(value)
        return out
    raise CanonicalizationError(f"unsupported type {type(obj).__name__}")


def canonical_json(obj: Any) -> bytes:
    """One exact byte string for the data: sorted keys, no spaces, NFC Unicode, UTF-8."""
    return json.dumps(_normalise(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _message(context_label: str, payload: Any) -> bytes:
    return context_label.encode("utf-8") + b"\n" + canonical_json(payload)


# ----------------------------------------------------------------- keys
@dataclass
class KeyEntry:
    key_id: str
    secret: Optional[bytes]
    status: str            # "active" or "retired"
    weak: bool = False

    @property
    def usable(self) -> bool:
        return self.secret is not None and not self.weak


class KeyRing:
    def __init__(self, entries: dict, active_id: str):
        self._entries = entries
        self._active_id = active_id

    def active(self) -> Optional[KeyEntry]:
        entry = self._entries.get(self._active_id)
        return entry if entry is not None and entry.usable else None

    def get(self, key_id: str) -> Optional[KeyEntry]:
        return self._entries.get(key_id)

    def any_usable(self) -> bool:
        return any(e.usable for e in self._entries.values())

    def active_weak(self) -> bool:
        entry = self._entries.get(self._active_id)
        return bool(entry is not None and entry.secret is not None and entry.weak)


def load_keyring(signing_cfg: dict, environ: Optional[dict] = None) -> KeyRing:
    """Read the secrets from the environment variables named in policy.yaml (never from code)."""
    environ = os.environ if environ is None else environ
    min_length = int(signing_cfg["min_key_length"])
    entries = {}
    for item in signing_cfg["keys"]:
        raw = environ.get(str(item["env_var"]))
        secret = raw.encode("utf-8") if raw else None
        entries[str(item["id"])] = KeyEntry(str(item["id"]), secret, str(item.get("status", "active")),
                                            weak=secret is not None and len(secret) < min_length)
    return KeyRing(entries, str(signing_cfg["active_key_id"]))


# ----------------------------------------------------------------- sign / verify
@dataclass
class VerifyResult:
    ok: bool
    reason: str                 # "ok" or a reason code (see policy.yaml py_007_escalation.reason_actions)
    kid: Optional[str] = None
    retired: bool = False


def format_signature(algorithm: str, key_id: str, digest: str) -> str:
    return f"{algorithm}.{key_id}.{digest}"


def parse_signature(signature: Any):
    """Return (algorithm, key_id, digest) or None if the text is not shaped like a signature."""
    if not isinstance(signature, str):
        return None
    parts = signature.split(".")
    if len(parts) != 3:
        return None
    algorithm, key_id, digest = parts
    if not algorithm or not _KEY_ID.match(key_id):
        return None
    return algorithm.lower(), key_id, digest.lower()


def sign(keyring: KeyRing, context_label: str, payload: Any) -> Optional[str]:
    """Sign with the active key. Returns None when no usable key is configured."""
    entry = keyring.active()
    if entry is None:
        return None
    return format_signature("hs256", entry.key_id, hmac_hex(entry.secret, _message(context_label, payload)))


def verify(keyring: KeyRing, context_label: str, payload: Any, signature: Any, allowed_algorithms: list) -> VerifyResult:
    parsed = parse_signature(signature)
    if parsed is None:
        return VerifyResult(False, "malformed")
    algorithm, key_id, digest = parsed
    if algorithm not in allowed_algorithms or algorithm != "hs256":
        return VerifyResult(False, "alg_not_allowed", key_id)
    if not _HEX64.match(digest):
        return VerifyResult(False, "malformed", key_id)
    entry = keyring.get(key_id)
    if entry is None:
        return VerifyResult(False, "unknown_key", key_id)
    if entry.secret is None:
        return VerifyResult(False, "no_key_configured", key_id)
    if entry.weak:
        return VerifyResult(False, "weak_key", key_id)
    try:
        expected = hmac_hex(entry.secret, _message(context_label, payload))
    except CanonicalizationError:
        return VerifyResult(False, "canonicalization_error", key_id)
    if not hmac.compare_digest(expected, digest):
        return VerifyResult(False, "bad_signature", key_id)
    return VerifyResult(True, "ok", key_id, retired=entry.status == "retired")


# ----------------------------------------------------------------- what gets signed
def md(ctx, signing_cfg: dict, name: str):
    """Read one of the Domain 6 metadata fields (names come from policy.yaml)."""
    return ctx.metadata.get(signing_cfg["metadata_keys"][name])


def prompt_hash(ctx) -> str:
    """SHA-256 of the canonical prompt + session id. Used to bind a response to its prompt."""
    return sha256_hex(canonical_json({"session_id": ctx.session_id, "prompt": ctx.raw_prompt}))


def prompt_envelope(ctx, signing_cfg: dict) -> dict:
    return {"session_id": ctx.session_id, "prompt": ctx.raw_prompt,
            "nonce": md(ctx, signing_cfg, "nonce"), "timestamp": md(ctx, signing_cfg, "timestamp")}


def response_envelope(ctx) -> dict:
    return {"session_id": ctx.session_id, "prompt_hash": prompt_hash(ctx), "response": ctx.agent_output}


def tool_fields(call: Any, signing_cfg: dict) -> Optional[dict]:
    """Read name / arguments / nonce / signature from a tool call dict (field names from policy)."""
    if not isinstance(call, dict):
        return None
    out = {}
    for field, aliases in signing_cfg["tool_call_fields"].items():
        out[field] = next((call[a] for a in aliases if a in call), None)
    return out


def tool_envelope(ctx, fields: dict) -> dict:
    return {"session_id": ctx.session_id, "name": fields["name"],
            "arguments": fields["arguments"] if fields["arguments"] is not None else {}, "nonce": fields["nonce"]}


# ----------------------------------------------------------------- the shared middleware
@dataclass
class Finding:
    kind: str                   # prompt | response | response_binding | tool_call
    index: Optional[int]
    ok: bool
    reason: str
    kid: Optional[str] = None
    retired: bool = False

    def to_dict(self) -> dict:
        return {"kind": self.kind, "index": self.index, "ok": self.ok, "reason": self.reason,
                "kid": self.kid, "retired": self.retired}


def verify_all(ctx, signing_cfg: dict, keyring: KeyRing, include_unsigned_tool_calls: bool = False) -> list:
    """
    THE MIDDLEWARE. Checks every signature present in the request and returns Findings.
    It never signs anything and never returns secrets or message text.
    """
    allowed = [str(a).lower() for a in signing_cfg["allowed_algorithms"]]
    contexts = signing_cfg["contexts"]
    findings = []

    signature = md(ctx, signing_cfg, "prompt_signature")
    if signature is not None:
        r = verify(keyring, contexts["prompt"], prompt_envelope(ctx, signing_cfg), signature, allowed)
        findings.append(Finding("prompt", None, r.ok, r.reason, r.kid, r.retired))

    signature = md(ctx, signing_cfg, "response_signature")
    if signature is not None and ctx.agent_output is not None:
        r = verify(keyring, contexts["response"], response_envelope(ctx), signature, allowed)
        findings.append(Finding("response", None, r.ok, r.reason, r.kid, r.retired))

    bound_hash = md(ctx, signing_cfg, "response_prompt_hash")
    if bound_hash is not None:
        same = isinstance(bound_hash, str) and hmac.compare_digest(bound_hash, prompt_hash(ctx))
        findings.append(Finding("response_binding", None, same, "ok" if same else "prompt_binding_mismatch"))

    for index, call in enumerate(ctx.tool_calls or []):
        fields = tool_fields(call, signing_cfg)
        if fields is None:
            findings.append(Finding("tool_call", index, False, "malformed"))
        elif fields["signature"] is None:
            if include_unsigned_tool_calls:
                findings.append(Finding("tool_call", index, False, "missing_signature"))
        else:
            r = verify(keyring, contexts["plugin"], tool_envelope(ctx, fields), fields["signature"], allowed)
            findings.append(Finding("tool_call", index, r.ok, r.reason, r.kid, r.retired))
    return findings


# ----------------------------------------------------------------- replay protection
def parse_timestamp(value: Any) -> Optional[float]:
    """Accept a number (seconds since 1970) or a numeric string. Anything else is not a timestamp."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if value == value and abs(value) != float("inf") else None
    if isinstance(value, str) and re.fullmatch(r"\d{1,12}(\.\d+)?", value.strip()):
        return float(value)
    return None


class NonceCache:
    """Remembers nonces for a limited time. check_and_add is ONE atomic step (no race between threads)."""

    def __init__(self, max_entries: int = 10000):
        self._items: "OrderedDict[str, float]" = OrderedDict()
        self._max = max(1, int(max_entries))
        self._lock = threading.Lock()

    def check_and_add(self, nonce: str, now: float, ttl: float) -> bool:
        """True = new nonce (remembered now). False = replay."""
        with self._lock:
            while self._items and next(iter(self._items.values())) <= now:
                self._items.popitem(last=False)
            expiry = self._items.get(nonce)
            if expiry is not None and expiry > now:
                return False
            self._items[nonce] = now + ttl
            self._items.move_to_end(nonce)
            while len(self._items) > self._max:
                self._items.popitem(last=False)
            return True

    def __len__(self) -> int:
        return len(self._items)


class FailureTracker:
    """Counts failures per subject (session id, user id) inside a time window."""

    def __init__(self, max_subjects: int = 5000):
        self._events: "OrderedDict[str, deque]" = OrderedDict()
        self._max = max(1, int(max_subjects))
        self._lock = threading.Lock()

    def record(self, subject: str, now: float, window: float) -> int:
        with self._lock:
            events = self._events.setdefault(subject, deque())
            events.append(now)
            while events and events[0] <= now - window:
                events.popleft()
            self._events.move_to_end(subject)
            while len(self._events) > self._max:
                self._events.popitem(last=False)
            return len(events)


# ----------------------------------------------------------------- hash chain
class HashChain:
    """
    Each link's hash covers the PREVIOUS link's hash plus the record, using HMAC when a key exists.
    Editing, inserting or deleting any record changes every later hash, so verify() finds it.
    Memory only by default. With file_path set, links are also appended to a JSONL file and
    re-checked when the chain is loaded.
    """

    def __init__(self, key: Optional[bytes], context_label: str, max_links: int = 10000, file_path: str = ""):
        self._key = key
        self._label = context_label.encode("utf-8")
        self._max = max(1, int(max_links))
        self._links: list = []
        self._anchor = GENESIS_HASH          # hash that the first retained link must point back to
        self._next_seq = 0
        self._lock = threading.Lock()
        self._file_path = file_path
        self.load_failed_at: Optional[int] = None
        self.persist_error: Optional[str] = None
        if file_path:
            self._load_file()

    # -- internals
    def _link_hash(self, prev: str, seq: int, record: dict) -> str:
        message = self._label + b"\n" + prev.encode("ascii") + b"\n" + canonical_json({"seq": seq, "record": record})
        return hmac_hex(self._key, message) if self._key else sha256_hex(message)

    def _load_file(self) -> None:
        try:
            with open(self._file_path, "r", encoding="utf-8") as handle:
                links = [json.loads(line) for line in handle if line.strip()]
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            self.load_failed_at = 0
            return
        if links:
            self._links = links
            self._anchor = links[0]["prev"]
            self._next_seq = links[-1]["seq"] + 1
            ok, bad = self.verify()
            if not ok:
                self.load_failed_at = bad

    def _persist(self, link: dict) -> None:
        if not self._file_path:
            return
        try:
            with open(self._file_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(link, sort_keys=True) + "\n")
        except OSError as exc:
            self.persist_error = type(exc).__name__

    # -- public
    def append(self, record: dict) -> dict:
        with self._lock:
            prev = self._links[-1]["hash"] if self._links else self._anchor
            seq = self._next_seq
            link = {"seq": seq, "prev": prev, "record": record, "hash": self._link_hash(prev, seq, record)}
            self._links.append(link)
            self._next_seq += 1
            self._persist(link)
            while len(self._links) > self._max:
                self._anchor = self._links.pop(0)["hash"]
            return link

    def verify(self, last_n: Optional[int] = None) -> tuple:
        """Return (True, None) or (False, seq_of_first_broken_link). last_n limits the check to recent links."""
        with self._lock:
            links = list(self._links)
        whole = last_n is None or last_n >= len(links)
        if not whole:
            links = links[-last_n:]
        expected_prev = self._anchor if whole else (links[0]["prev"] if links else GENESIS_HASH)
        previous_seq = None
        for link in links:
            try:
                if link["prev"] != expected_prev:
                    return False, link["seq"]
                if previous_seq is not None and link["seq"] != previous_seq + 1:
                    return False, link["seq"]
                if link["hash"] != self._link_hash(link["prev"], link["seq"], link["record"]):
                    return False, link["seq"]
            except (KeyError, TypeError, CanonicalizationError):
                return False, link.get("seq") if isinstance(link, dict) else None
            expected_prev = link["hash"]
            previous_seq = link["seq"]
        return True, None

    def head(self) -> tuple:
        """(sequence number, hash) of the latest link. Store it elsewhere to detect deletion of the newest links."""
        if not self._links:
            return None, self._anchor
        return self._links[-1]["seq"], self._links[-1]["hash"]

    def __len__(self) -> int:
        return len(self._links)


# ----------------------------------------------------------------- policy access
def load_policy(section_key: str) -> tuple:
    """Return (signing settings, this control's settings). Either may be None if missing from policy.yaml."""
    policy = load_domain_policy(POLICY_FOLDER)
    return policy.get("signing"), policy.get(section_key)
