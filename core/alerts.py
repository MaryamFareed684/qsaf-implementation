"""
core/alerts.py

Alert routing: every "escalate" verdict, from any control in any layer, is written as an alert for a
human reviewer to logs/audit/escalation_alerts.jsonl (the file PI-006 already uses).

Why it exists: PI-006 only alerts when PI-004's aggregated Domain 1 verdict is "escalate", so escalations
from other controls and layers (XR-001, PL-003, PL-005, PY-007) never reached a human.

Controls listed in alert_routing.skip_controls (global policy) are not alerted here, because PI-006
already routes them (PI-004 is its trigger, PI-005 only copies the worst earlier verdict).

Never raises: a failed write is reported to the caller so the layer coverage can record it. A missing or
invalid alert_routing section still alerts on everything, so an escalation is never lost silently.
"""

import json
import os
from datetime import datetime, timezone

from core.policy_loader import load_global_policy

ALERT_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "audit", "escalation_alerts.jsonl"
)


def _settings():
    """Returns (enabled, set of control ids to skip). Invalid or missing settings alert on everything."""
    policy = load_global_policy()
    cfg = policy.get("alert_routing") if isinstance(policy, dict) else None
    if not isinstance(cfg, dict):
        return True, set()
    enabled = cfg.get("enabled", True)
    skip = cfg.get("skip_controls", [])
    if not isinstance(enabled, bool) or not isinstance(skip, list) or not all(isinstance(item, str) for item in skip):
        return True, set()
    return enabled, set(skip)


def route_alerts(session_id: str, layer: str, verdicts: list):
    """Returns (control ids alerted, control ids whose alert could not be written)."""
    alerted, failed = [], []
    try:
        enabled, skip = _settings()
    except Exception:  # noqa: BLE001 - settings problems must not hide an escalation
        enabled, skip = True, set()
    if not enabled:
        return alerted, failed
    for verdict in verdicts:
        if verdict.status != "escalate" or verdict.control_id in skip:
            continue
        record = {
            "alert": "HUMAN REVIEW NEEDED",
            "session_id": session_id,
            "layer": layer,
            "triggering_control": verdict.control_id,
            "risk_score": verdict.risk_score,
            "reason": str(verdict.reason)[:300],
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        try:
            os.makedirs(os.path.dirname(ALERT_FILE), exist_ok=True)
            with open(ALERT_FILE, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record) + "\n")
            alerted.append(verdict.control_id)
        except Exception:  # noqa: BLE001 - reported to the caller, never raised
            failed.append(verdict.control_id)
    return alerted, failed