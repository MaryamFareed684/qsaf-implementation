"""Registers every Domain 5 control so the orchestrator can find them."""

from domains.domain5_behavioral_anomaly.controls.ba_001_session_entropy import SessionEntropyBA001

ALL_CONTROLS = [
    SessionEntropyBA001(),
]
