"""
domains/domain8_data_governance/common.py

Shared building blocks for the seven Domain 8 controls (Data Governance & Retention).
Standard library only.

THE BIG IDEA, in plain words
  QSAF is an external wrapper: it does not own the application's databases. So Domain 8 works like this:
    1. The host application TELLS Domain 8 what it stored for each exchange (RequestContext.metadata:
       "domain8_stored_refs" = which store, which key, what kind of data).
    2. Domain 8 CLASSIFIES the data (public / internal / confidential / restricted) and gives every stored
       record an expiry date. These facts (never the content) go into the RETENTION LEDGER.
    3. When a record expires, is erased on request, or is too sensitive to keep, Domain 8 DELETES it through
       a STORE ADAPTER that the host registered (register_store). Then it checks the data is really gone.
  If a store is not registered, Domain 8 cannot delete from it. It says so ("unmanaged") instead of
  pretending, and the monitoring control (DG-006) reports it.

What is in this file
  classify_text / classify_context   Sensitivity labels from policy-driven patterns (own copy of the rules).
  Record / RetentionLedger           Metadata about stored data: where it is, its label, when it expires.
  InMemoryStore                      A tiny store adapter (used by tests and the demo). Real adapters need
                                     exists(key) and delete(key).
  RetentionState                     Ledger + registered stores, shared by the controls.
  purge_records                      Delete through the adapters and VERIFY the data is gone.
  pseudonymise                       Turns a user id into a pseudonym (the ledger never keeps raw user ids).
  resolve_log_path / rewrite_jsonl   Safe, atomic clean-up of JSONL log files inside allowed folders.

Limits (also stated in the README): the ledger lives in memory and is lost on restart; backups, copies and
caches outside the registered stores are not reachable; deleting records covered by Domain 6's hash chain
breaks that chain unless it holds hashes only (it does, by design).
"""

import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from core.policy_loader import load_domain_policy

POLICY_FOLDER = "domain8_data_governance"
DOMAIN_NAME = "Domain 8: Data Governance & Retention"
REPO_ROOT = Path(__file__).resolve().parents[2]
DAY = 86400.0


# ----------------------------------------------------------------- policy access
def load_policy(section_key: str) -> tuple:
    """Return (shared governance settings, this control's settings). Either may be None if missing."""
    policy = load_domain_policy(POLICY_FOLDER)
    return policy.get("governance"), policy.get(section_key)


def load_section(section_key: str) -> Optional[dict]:
    """Read one named section of policy.yaml (None if it is missing)."""
    return load_domain_policy(POLICY_FOLDER).get(section_key)


# ----------------------------------------------------------------- classification
def luhn_ok(number: str) -> bool:
    """Card-number checksum. Random digit strings usually fail it."""
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def label_rank(order: list, label: Optional[str]) -> int:
    return order.index(label) if label in order else -1


def max_label(order: list, *labels) -> Optional[str]:
    best = None
    for label in labels:
        if label is not None and label_rank(order, label) > label_rank(order, best):
            best = label
    return best


@dataclass
class Classification:
    label: str
    categories: dict = field(default_factory=dict)      # category -> how many matches
    invalid_rules: list = field(default_factory=list)


def classify_text(text: Any, gov: dict) -> Classification:
    """Label one piece of text by the strongest rule that matches (patterns come from policy.yaml)."""
    cfg = gov["classification"]
    order = cfg["labels"]
    best, categories, invalid, used = cfg["default_label"], {}, [], []
    text = "" if text is None else str(text)
    for rule in cfg["rules"]:
        try:
            pattern = re.compile(rule["pattern"])
            label, category = str(rule["label"]), str(rule["category"])
        except (re.error, KeyError, TypeError):
            invalid.append(str(rule.get("id", "?")) if isinstance(rule, dict) else "?")
            continue
        for match in pattern.finditer(text):
            start, end = match.span()
            if any(start < e and end > s for s, e in used):
                continue
            if rule.get("validator") == "luhn" and not luhn_ok(match.group(0)):
                continue
            used.append((start, end))
            categories[category] = categories.get(category, 0) + 1
            best = max_label(order, best, label)
    return Classification(best, categories, invalid)


@dataclass
class ContextClassification:
    prompt_label: str
    response_label: Optional[str]
    overall: str
    prompt: Classification
    response: Optional[Classification]
    docs_label: Optional[str]
    manual_label: Optional[str]
    downgrade_refused: bool


def classify_context(ctx, gov: dict) -> ContextClassification:
    """
    Label the prompt, the reply and the exchange as a whole.
    - A reply inherits the highest label of the documents it was built from.
    - A manual label (metadata) can RAISE a label but never lower one.
    """
    order = gov["classification"]["labels"]
    prompt = classify_text(ctx.raw_prompt, gov)
    has_reply = ctx.agent_output is not None and str(ctx.agent_output).strip() != ""
    response = classify_text(ctx.agent_output, gov) if has_reply else None

    docs_label = None
    for doc in ctx.retrieved_docs or []:
        if isinstance(doc, dict):
            for field_name in gov["classification"]["doc_label_fields"]:
                value = doc.get(field_name)
                if isinstance(value, str) and value in order:
                    docs_label = max_label(order, docs_label, value)

    prompt_label = prompt.label
    response_label = max_label(order, response.label, docs_label) if response is not None else docs_label

    manual = ctx.metadata.get(gov["metadata_keys"]["classification"])
    manual = manual if isinstance(manual, str) and manual in order else None
    downgrade = False
    if manual is not None:
        detected = max_label(order, prompt_label, response_label)
        downgrade = label_rank(order, manual) < label_rank(order, detected)
        prompt_label = max_label(order, prompt_label, manual)
        response_label = max_label(order, response_label, manual) if response_label is not None else None

    overall = max_label(order, prompt_label, response_label)
    return ContextClassification(prompt_label, response_label, overall, prompt, response, docs_label, manual, downgrade)


def label_for_kind(info: ContextClassification, kind: str) -> str:
    """Which label applies to a stored record of this kind."""
    if kind == "prompt":
        return info.prompt_label
    if kind == "response":
        return info.response_label or info.overall
    return info.overall


# ----------------------------------------------------------------- pseudonyms
def pseudonymise(value: Any, gov: dict, environ: Optional[dict] = None) -> tuple:
    """Return (pseudonym, keyed). The ledger stores this, never the raw user id."""
    environ = os.environ if environ is None else environ
    key = environ.get(gov["pseudonym"]["key_env_var"])
    length = int(gov["pseudonym"]["hash_chars"])
    data = str(value).encode("utf-8")
    digest = hmac.new(key.encode("utf-8"), data, hashlib.sha256).hexdigest() if key else hashlib.sha256(data).hexdigest()
    return digest[:length], bool(key)


# ----------------------------------------------------------------- the retention ledger
@dataclass
class Record:
    record_id: str
    kind: str
    label: str
    store: str
    key: str
    created_at: float
    expires_at: Optional[float]
    subject_ref: Optional[str] = None
    session_id: Optional[str] = None
    deleted_at: Optional[float] = None
    delete_reason: Optional[str] = None

    @property
    def active(self) -> bool:
        return self.deleted_at is None


def make_record_id(store: str, key: str, kind: str) -> str:
    return hashlib.sha256(f"{store}|{key}|{kind}".encode("utf-8")).hexdigest()[:16]


class RetentionLedger:
    """Metadata about stored data (never the data itself). Thread-safe."""

    def __init__(self):
        self._records: dict = {}
        self._requests: dict = {}
        self._lock = threading.RLock()

    def upsert(self, record: Record, label_order: list) -> Record:
        """Register a record. Registering again can only SHORTEN its life or RAISE its label, never the opposite."""
        with self._lock:
            old = self._records.get(record.record_id)
            if old is None or not old.active:
                self._records[record.record_id] = record
                return record
            candidates = [e for e in (old.expires_at, record.expires_at) if e is not None]
            old.expires_at = min(candidates) if candidates else None
            old.label = max_label(label_order, old.label, record.label)
            old.created_at = min(old.created_at, record.created_at)
            old.subject_ref = old.subject_ref or record.subject_ref
            old.session_id = old.session_id or record.session_id
            return old

    def get(self, record_id: str) -> Optional[Record]:
        return self._records.get(record_id)

    def find(self, store: str, key: str) -> Optional[Record]:
        """The active record for this storage location, whatever its kind."""
        with self._lock:
            for record in self._records.values():
                if record.active and record.store == store and record.key == key:
                    return record
        return None

    def active(self, kinds: Optional[list] = None) -> list:
        with self._lock:
            return [r for r in self._records.values() if r.active and (kinds is None or r.kind in kinds)]

    def expired(self, now: float, kinds: Optional[list] = None, grace: float = 0.0) -> list:
        return [r for r in self.active(kinds) if r.expires_at is not None and r.expires_at + grace <= now]

    def by_subject(self, subject_ref: str) -> list:
        return [r for r in self.active() if r.subject_ref == subject_ref]

    def mark_deleted(self, record_id: str, now: float, reason: str) -> None:
        with self._lock:
            record = self._records.get(record_id)
            if record is not None and record.active:
                record.deleted_at, record.delete_reason = now, reason

    def scrub(self, record_ids: list) -> None:
        """After an erasure, remove what identifies the person from the ledger entries (keep only the audit skeleton)."""
        with self._lock:
            for record_id in record_ids:
                record = self._records.get(record_id)
                if record is not None and not record.active:
                    record.subject_ref, record.session_id, record.key = None, None, "[erased]"

    def deleted_count(self) -> int:
        return sum(1 for r in self._records.values() if not r.active)

    # -- erasure requests (needed by DG-005 and DG-006)
    def open_request(self, request_id: str, subject_ref: str, now: float) -> dict:
        with self._lock:
            request = self._requests.get(request_id)
            if request is None:
                request = {"request_id": request_id, "subject_ref": subject_ref, "received_at": now, "completed_at": None, "receipt_id": None}
                self._requests[request_id] = request
            return dict(request)

    def complete_request(self, request_id: str, now: float, receipt_id: str) -> None:
        with self._lock:
            request = self._requests.get(request_id)
            if request is not None:
                request["completed_at"], request["receipt_id"] = now, receipt_id

    def requests(self) -> list:
        with self._lock:
            return [dict(r) for r in self._requests.values()]


# ----------------------------------------------------------------- stores and shared state
class InMemoryStore:
    """
    A tiny store adapter. A real adapter (database, file, vector index) only has to offer the same two calls:
        exists(key) -> bool
        delete(key) -> None      (deleting a key that is already gone is NOT an error; real failures must raise)
    """

    def __init__(self, items: Optional[dict] = None):
        self._items = dict(items or {})
        self._lock = threading.Lock()

    def put(self, key: str, value: Any = True) -> None:
        with self._lock:
            self._items[key] = value

    def get(self, key: str) -> Any:
        return self._items.get(key)

    def exists(self, key: str) -> bool:
        return key in self._items

    def delete(self, key: str) -> None:
        with self._lock:
            self._items.pop(key, None)

    def keys(self) -> list:
        return list(self._items)

    def __len__(self) -> int:
        return len(self._items)


class RetentionState:
    """The ledger plus the stores the host registered. The controls of one deployment share one state."""

    def __init__(self):
        self.ledger = RetentionLedger()
        self.stores: dict = {}

    def register_store(self, name: str, store: Any) -> None:
        self.stores[name] = store


_default_state: Optional[RetentionState] = None


def default_state() -> RetentionState:
    """The process-wide state used by the registered controls. Host applications register their stores on it."""
    global _default_state
    if _default_state is None:
        _default_state = RetentionState()
    return _default_state


def reset_default_state() -> RetentionState:
    global _default_state
    _default_state = RetentionState()
    return _default_state


# ----------------------------------------------------------------- stored references from the host
def parse_refs(ctx, gov: dict) -> tuple:
    """Read the list of stored references. Returns (valid refs, problem codes). Never raises."""
    raw = ctx.metadata.get(gov["metadata_keys"]["stored_refs"])
    if raw is None:
        return [], []
    if not isinstance(raw, (list, tuple)):
        return [], ["stored_refs_not_a_list"]
    kinds = set(gov["record_kinds"])
    refs, problems = [], []
    for index, item in enumerate(raw):
        valid = (isinstance(item, dict) and item.get("kind") in kinds
                 and isinstance(item.get("store"), str) and 0 < len(item["store"].strip()) <= 64
                 and isinstance(item.get("key"), str) and 0 < len(item["key"]) <= 256)
        if valid:
            refs.append(item)
        else:
            problems.append(f"ref_{index}_invalid")
    return refs, problems


def build_record(ref: dict, label: str, now: float, expires_at: Optional[float], ctx, subject_ref: Optional[str]) -> Record:
    return Record(record_id=make_record_id(ref["store"], ref["key"], ref["kind"]), kind=ref["kind"], label=label,
                  store=ref["store"], key=ref["key"], created_at=now, expires_at=expires_at,
                  subject_ref=subject_ref, session_id=ctx.session_id)


# ----------------------------------------------------------------- deleting, and proving it
@dataclass
class PurgeResult:
    deleted: list = field(default_factory=list)       # record ids
    failed: list = field(default_factory=list)        # (record id, error name)
    unmanaged: list = field(default_factory=list)     # record ids whose store is not registered


def purge_records(state: RetentionState, records: list, now: float, reason: str) -> PurgeResult:
    """Delete each record through its store adapter, VERIFY it is gone, and only then mark it deleted."""
    result = PurgeResult()
    for record in records:
        store = state.stores.get(record.store)
        if store is None:
            result.unmanaged.append(record.record_id)
            continue
        try:
            store.delete(record.key)
            if store.exists(record.key):
                raise RuntimeError("still present after delete")
        except Exception as exc:  # noqa: BLE001  a broken store must not crash the control
            result.failed.append((record.record_id, type(exc).__name__))
            continue
        state.ledger.mark_deleted(record.record_id, now, reason)
        result.deleted.append(record.record_id)
    return result


# ----------------------------------------------------------------- JSONL log files (DG-004, DG-005)
def resolve_log_path(path_text: str, allowed_roots: list, repo_root: Path = REPO_ROOT) -> Path:
    """Resolve a policy path and REFUSE anything outside the allowed folders (no ../ tricks, no symlink escapes)."""
    base = Path(repo_root)
    candidate = Path(path_text)
    real = (candidate if candidate.is_absolute() else base / candidate).resolve()
    for root in allowed_roots:
        root_path = Path(root)
        root_real = (root_path if root_path.is_absolute() else base / root_path).resolve()
        if real == root_real or root_real in real.parents:
            return real
    raise ValueError("log path is outside the allowed folders")


def parse_any_timestamp(value: Any) -> Optional[float]:
    """Seconds since 1970 from a number or an ISO-8601 text (no timezone = UTC). None if it is neither."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if value == value and abs(value) != float("inf") else None
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    return None


def read_jsonl(path: Path) -> list:
    """Return [(raw line, parsed object or None)]. Lines that are not JSON objects are kept with None."""
    entries = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            text = line.rstrip("\n")
            if not text.strip():
                continue
            try:
                obj = json.loads(text)
            except ValueError:
                obj = None
            entries.append((text, obj if isinstance(obj, dict) else None))
    return entries


def rewrite_jsonl(path: Path, drop) -> tuple:
    """
    Remove the entries for which drop(obj) is True. Lines that are not JSON are always KEPT.
    Atomic: the new file is written next to the old one and swapped in with os.replace.
    Returns (kept, removed).
    """
    entries = read_jsonl(path)
    keep = [text for text, obj in entries if obj is None or not drop(obj)]
    removed = len(entries) - len(keep)
    if removed:
        handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(path.parent), delete=False, suffix=".tmp")
        try:
            with handle:
                for text in keep:
                    handle.write(text + "\n")
            os.replace(handle.name, path)
        except Exception:
            try:
                os.unlink(handle.name)
            except OSError:
                pass
            raise
    return len(keep), removed
