"""Registers every Domain 10 control so the orchestrator can find them."""

from domains.domain10_cognitive_resilience.controls.bc_003_output_loss_monitor import OutputLossMonitorBC003

ALL_CONTROLS = [
    OutputLossMonitorBC003(),
]