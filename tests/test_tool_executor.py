import pytest

from core.models import PipelineResult
from tools.calculator import calculate
from tools.registry import ToolRegistry, ToolSpec
from tools.tool_executor import ToolExecutor


def pipeline(status="pass"):
    return PipelineResult(session_id="test", final_status=status, overall_risk_score=0.0)


def test_calculator_runs_only_after_qsaf_pass():
    result = ToolExecutor().execute(
        {"name": "calculator", "arguments": {"expression": "(25 * 4) + 2"}},
        pipeline("pass"),
    )
    assert result.status == "success"
    assert result.output == 102


@pytest.mark.parametrize("status", ["warn", "escalate", "block", "not_evaluated"])
def test_non_pass_qsaf_result_fails_closed(status):
    result = ToolExecutor().execute(
        {"name": "calculator", "arguments": {"expression": "2+2"}},
        pipeline(status),
    )
    assert result.status == "blocked"
    assert result.output is None


def test_unknown_tool_is_not_executed():
    result = ToolExecutor().execute(
        {"name": "send_email", "arguments": {"to": "x", "subject": "y", "body": "z"}},
        pipeline(),
    )
    assert result.status == "unavailable"


def test_extra_or_missing_arguments_are_rejected():
    executor = ToolExecutor()
    assert executor.execute({"name": "calculator", "arguments": {}}, pipeline()).status == "blocked"
    assert executor.execute({"name": "calculator", "arguments": {"expression": "2+2", "cmd": "x"}},
                            pipeline()).status == "blocked"


def test_human_approval_required_for_registered_sensitive_tool():
    registry = ToolRegistry()
    registry.register(ToolSpec("sensitive_demo", lambda value: value, ("value",), ("value",), True))
    executor = ToolExecutor(registry)
    call = {"name": "sensitive_demo", "arguments": {"value": "ok"}}
    assert executor.execute(call, pipeline()).status == "approval_required"
    assert executor.execute(call, pipeline(), human_approved=True).output == "ok"


@pytest.mark.parametrize("expression", ["__import__('os').system('whoami')", "2 ** 1000", "1/0", ""])
def test_calculator_rejects_unsafe_or_invalid_expressions(expression):
    with pytest.raises(ValueError):
        calculate(expression)


def test_run_time_is_measured_only_when_the_tool_runs():
    call = {"name": "calculator", "arguments": {"expression": "2+2"}}
    assert ToolExecutor().execute(call, pipeline()).duration_ms >= 0
    assert ToolExecutor().execute(call, pipeline("warn")).duration_ms is None
