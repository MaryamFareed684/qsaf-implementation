"""Registers every Domain 5 control so the orchestrator can find them."""

from domains.domain5_behavioral_anomaly.controls.ba_001_session_entropy import SessionEntropyBA001
from domains.domain5_behavioral_anomaly.controls.ba_002_prompt_drift import PromptDriftBA002
from domains.domain5_behavioral_anomaly.controls.ba_004_intent_mutation import IntentMutationBA004
from domains.domain5_behavioral_anomaly.controls.ba_005_time_usage import TimeUsageBA005
from domains.domain5_behavioral_anomaly.controls.ba_006_plugin_pattern import PluginPatternBA006

ALL_CONTROLS = [
    SessionEntropyBA001(),
    PromptDriftBA002(),
    IntentMutationBA004(),
    TimeUsageBA005(),
    PluginPatternBA006(),
]
