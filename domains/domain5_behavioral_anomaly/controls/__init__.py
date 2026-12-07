"""Registers every Domain 5 control so the orchestrator can find them."""

from domains.domain5_behavioral_anomaly.controls.ba_001_session_entropy import SessionEntropyBA001
from domains.domain5_behavioral_anomaly.controls.ba_004_intent_mutation import IntentMutationBA004
from domains.domain5_behavioral_anomaly.controls.ba_006_plugin_pattern import PluginPatternBA006

ALL_CONTROLS = [
    SessionEntropyBA001(),
    IntentMutationBA004(),
    PluginPatternBA006(),
]
