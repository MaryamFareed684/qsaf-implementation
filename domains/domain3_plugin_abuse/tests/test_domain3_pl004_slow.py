"""PL-004 with slow tools. Run times are made up, so nothing has to run slowly."""
import pytest

from core.models import RequestContext
from domains.domain3_plugin_abuse.controls.pl_004_tool_anomaly import ToolAnomalyPL004


def _check(control, tool, duration_ms):
    call = {"name": tool, "arguments": {}, "duration_ms": duration_ms}
    return control.evaluate(RequestContext(session_id="slow", user_id="u1", raw_prompt="run",
                                           tool_calls=[call]))


@pytest.mark.parametrize("tool,duration_ms,expected", [
    ("calculator", 40, "pass"),
    ("calculator", 500, "pass"),      # exactly the expected maximum
    ("calculator", 501, "warn"),
    ("web_search", 6000, "warn"),
    ("weather", 10000, "pass"),       # exactly the hard limit; weather has no own maximum
    ("weather", 10001, "block"),
    ("calculator", 15000, "block"),
])
def test_fixed_limits(tool, duration_ms, expected):
    assert _check(ToolAnomalyPL004(), tool, duration_ms).status == expected


def test_much_slower_than_usual_warns_once_there_is_a_baseline():
    control = ToolAnomalyPL004()
    for _ in range(10):
        assert _check(control, "weather", 800).status == "pass"
    verdict = _check(control, "weather", 3000)
    assert verdict.status == "warn"
    assert verdict.evidence["z_score"] > 3


def test_no_baseline_judgement_before_ten_samples():
    control = ToolAnomalyPL004()
    for _ in range(9):
        _check(control, "weather", 800)
    assert _check(control, "weather", 3000).status == "pass"


def test_slow_runs_do_not_become_the_new_normal():
    control = ToolAnomalyPL004()
    for _ in range(10):
        _check(control, "weather", 800)
    for _ in range(20):
        assert _check(control, "weather", 3000).status == "warn"
