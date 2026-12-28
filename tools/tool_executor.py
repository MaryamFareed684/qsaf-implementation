"""QSAF-gated generic tool executor.

Call only after the caller has run the QSAF execution layer. This executor
fails closed unless the aggregate execution result is exactly `pass`.
"""
import time
from dataclasses import dataclass
from typing import Any

from core.models import PipelineResult
from tools.registry import ToolRegistry


@dataclass(frozen=True)
class ToolExecutionResult:
    status: str
    tool_name: str | None = None
    output: Any = None
    reason: str = ""
    duration_ms: float | None = None  # measured here; None if the tool never ran


class ToolExecutor:
    def __init__(self, registry: ToolRegistry | None = None):
        self.registry = registry or ToolRegistry.default()

    def execute(self, call: dict, pipeline_result: PipelineResult,
                *, human_approved: bool = False) -> ToolExecutionResult:
        if not isinstance(pipeline_result, PipelineResult):
            return ToolExecutionResult("blocked", reason="A QSAF PipelineResult is required.")
        if pipeline_result.final_status != "pass":
            return ToolExecutionResult(
                "blocked", reason=f"QSAF execution verdict is '{pipeline_result.final_status}'; tool was not run."
            )
        if not isinstance(call, dict):
            return ToolExecutionResult("blocked", reason="Malformed tool call.")
        name = call.get("name")
        spec = self.registry.get(name)
        if spec is None:
            return ToolExecutionResult("unavailable", tool_name=name if isinstance(name, str) else None,
                                       reason="Tool is not registered in the executor.")
        args = call.get("arguments", {})
        if not isinstance(args, dict):
            return ToolExecutionResult("blocked", tool_name=spec.name, reason="Tool arguments must be an object.")
        if set(args) - set(spec.allowed_args):
            return ToolExecutionResult("blocked", tool_name=spec.name, reason="Unexpected tool argument.")
        if any(key not in args or args[key] is None for key in spec.required_args):
            return ToolExecutionResult("blocked", tool_name=spec.name, reason="Required tool argument is missing.")
        if spec.requires_approval and human_approved is not True:
            return ToolExecutionResult("approval_required", tool_name=spec.name,
                                       reason="Explicit human approval is required.")
        started = time.perf_counter()
        try:
            output = spec.handler(**args)
        except Exception as exc:
            # Do not expose argument values or internal exception text in the result.
            return ToolExecutionResult("error", tool_name=spec.name,
                                       reason=f"Tool execution failed ({type(exc).__name__}).",
                                       duration_ms=(time.perf_counter() - started) * 1000.0)
        return ToolExecutionResult("success", tool_name=spec.name, output=output,
                                   reason="Tool executed after QSAF approval.",
                                   duration_ms=(time.perf_counter() - started) * 1000.0)
