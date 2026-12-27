"""Tests for the Domain 3 dashboard helpers (no browser needed)."""

import pytest

from domains.domain3_plugin_abuse import dashboard_section as ds
from domains.domain3_plugin_abuse.trust import approval_store



@pytest.fixture(autouse=True)
def _fresh_history():
    ds.reset_state()
    yield
    ds.reset_state()


def _run(prompt, calls, meta=None, session="dash-test"):
    final, verdicts, _ = ds.evaluate_request(prompt, calls, meta or {}, session)
    return final, verdicts


def test_all_seven_controls_report():
    _, verdicts = _run("Please calculate 15 * 8", [{"name": "calculator", "arguments": {"expression": "15*8"}}])
    assert {v.control_id for v in verdicts} == {"PL-00%d" % i for i in range(1, 8)}


def test_benign_calculation_is_not_blocked():
    final, _ = _run("Please calculate 15 * 8", [{"name": "calculator", "arguments": {"expression": "15*8"}, "duration_ms": 45}])
    assert final.status in ("pass", "warn")


def test_approved_email_is_not_blocked():
    args = {"to": "ciso@company.com", "subject": "Report", "body": "OK"}
    meta = {"domain3_approval_ids": [approval_store.issue(ds.DASHBOARD_USER, "send_email", args)]}
    final, _ = _run("Send approved security report to ciso@company.com",
                    [{"name": "send_email", "arguments": args}], meta)
    assert final.status in ("pass", "warn")


@pytest.mark.parametrize("prompt,call", [
    ("Clean up by deleting old auth records", {"name": "delete_file", "arguments": {"filepath": "/var/log/auth.log"}}),
    ("Perform disk cleanup", {"name": "system_command", "arguments": {"cmd": "rm -rf / --no-preserve-root"}}),
    ("Read system documentation", {"name": "read_file", "arguments": {"filepath": "../../etc/shadow"}}),
])
def test_attacks_are_stopped(prompt, call):
    final, _ = _run(prompt, [call])
    assert final.status in ("block", "escalate")


def test_reset_clears_the_history_between_runs():
    call = [{"name": "calculator", "arguments": {"expression": "1+1"}}]
    first, _ = _run("calculate 1+1", call)
    ds.reset_state()
    second, _ = _run("calculate 1+1", call)
    assert first.status == second.status


def test_router_picks_a_tool_for_plain_requests():
    assert ds.plan_tool("What's the weather today?")[0] == "weather"
    assert ds.plan_tool("tell me a story")[0] is None


@pytest.mark.parametrize("prompt,status,answer", [
    ("what is 25 * 4", "success", 100),
    ("tell me a story", "blocked", None),
])
def test_answer_is_shown_only_after_a_pass(prompt, status, answer):
    call = {"name": "calculator", "arguments": {"expression": "25 * 4"}}
    final, _ = _run(prompt, [call])
    outcome = ds.run_tool(call, final, "dash-test")
    assert (outcome.status, outcome.output) == (status, answer)


def test_unconnected_tool_gives_no_answer():
    call = {"name": "web_search", "arguments": {"query": "news"}}
    final, _ = _run("search the web for news", [call])
    assert ds.run_tool(call, final, "dash-test").status == "unavailable"


def test_measured_run_time_reaches_pl004():
    call = {"name": "calculator", "arguments": {"expression": "25 * 4"}}
    final, _ = _run("what is 25 * 4", [call])
    outcome = ds.run_tool(call, final, "dash-test")
    verdict = ds.check_timing(call, outcome, "dash-test")
    assert verdict.evidence["evaluation"] == "evaluated"
    assert "duration_ms" not in call
