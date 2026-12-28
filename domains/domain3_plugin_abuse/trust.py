"""
Trusted inputs for PL-003 and PL-007: who the user is, and what a human approved.

Only the host application's own server code may call set_role_provider() and
approval_store.issue(). Never expose either one to the user or to the model.

Approvals are held in memory: a restart drops them (the action is asked again),
and they are not shared between processes. A multi-server deployment needs a
shared store with an atomic "use once" operation.
"""

import json
import secrets
import threading
import time

_role_provider = None


def set_role_provider(provider):
    """provider(user_id) -> role name, or None. Pass None to remove it."""
    global _role_provider
    _role_provider = provider


def resolve_role(ctx, config: dict):
    """Returns (role, source). The role is normalized; None means unusable."""
    if _role_provider is not None:
        role, source = _role_provider(ctx.user_id), "provider"
    elif config.get("trust_metadata_role", False) is True and ctx.metadata.get("domain3_user_role"):
        role, source = ctx.metadata["domain3_user_role"], "metadata"
    else:
        role, source = config.get("default_role", "user"), "default"
    if not isinstance(role, str) or not role.strip():
        return None, source
    return role.strip().casefold(), source


def _fingerprint(user_id: str, tool: str, arguments) -> str:
    return json.dumps([user_id, tool.strip().casefold(), arguments], sort_keys=True)


class ApprovalStore:
    """Single-use, expiring approvals tied to one user, one tool and exact arguments."""

    MAX_TTL_SECONDS = 300

    def __init__(self):
        self._lock = threading.Lock()
        self._items = {}  # approval id -> (fingerprint, expires at)

    def issue(self, user_id: str, tool: str, arguments, ttl_seconds: float = MAX_TTL_SECONDS) -> str:
        """Call this only after a human has seen and approved exactly this action."""
        if not 0 < ttl_seconds <= self.MAX_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be between 0 and {self.MAX_TTL_SECONDS}")
        approval_id = secrets.token_urlsafe(24)
        record = (_fingerprint(user_id, tool, arguments), time.monotonic() + ttl_seconds)
        with self._lock:
            self._items[approval_id] = record
        return approval_id

    def redeem(self, user_id: str, approval_ids: list, calls: list) -> list:
        """
        calls: [(call_index, tool, arguments)] that need approval.
        Returns the indexes with no valid approval. All or nothing: approvals are
        used up only when every call is covered.
        """
        wanted = [(idx, _fingerprint(user_id, tool, args)) for idx, tool, args in calls]
        with self._lock:
            now = time.monotonic()
            self._items = {k: v for k, v in self._items.items() if v[1] > now}
            available = {i: self._items[i][0] for i in approval_ids if i in self._items}
            used, missing = [], []
            for idx, fingerprint in wanted:
                match = next((i for i, f in available.items() if f == fingerprint), None)
                if match is None:
                    missing.append(idx)
                else:
                    used.append(match)
                    del available[match]
            if not missing:
                for approval_id in used:
                    del self._items[approval_id]
        return missing


approval_store = ApprovalStore()
