"""Registers every Domain 10 control so the orchestrator can find them."""

from domains.domain10_cognitive_resilience.controls.bc_002_context_flood_monitor import ContextFloodMonitorBC002
from domains.domain10_cognitive_resilience.controls.bc_003_output_loss_monitor import OutputLossMonitorBC003
from domains.domain10_cognitive_resilience.controls.bc_004_planner_loop_detector import PlannerLoopDetectorBC004
from domains.domain10_cognitive_resilience.controls.bc_001_resource_starvation_detector import ResourceStarvationDetectorBC001
from domains.domain10_cognitive_resilience.controls.bc_005_role_override_detector import RoleOverrideDetectorBC005
from domains.domain10_cognitive_resilience.controls.bc_006_fatigue_drift_detector import FatigueDriftDetectorBC006
from domains.domain10_cognitive_resilience.controls.bc_007_memory_integrity_guard import MemoryIntegrityGuardBC007

ALL_CONTROLS = [
    ContextFloodMonitorBC002(),
    OutputLossMonitorBC003(),
    PlannerLoopDetectorBC004(),
    ResourceStarvationDetectorBC001(),
    RoleOverrideDetectorBC005(),
    FatigueDriftDetectorBC006(),
    MemoryIntegrityGuardBC007(),
]