"""Several tool calls in one prompt, and the execution audit record."""

import pytest

from domains.domain3_plugin_abuse import dashboard_section as ds
from domains.domain3_plugin_abuse.multi_tool import plan_tools


@pytest.fixture(autouse=True)
def _fresh_history():
    ds.reset_state()
    yield
    ds.reset_state()


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    monkeypatch.setattr("tools.weather._fetch_json", lambda url, params: (
        {"results": [{"name": "Peshawar", "latitude": 34.0, "longitude": 71.5}]} if "geocoding" in url
        else {"current": {"temperature_2m": 20, "relative_humidity_2m": 30, "wind_speed_10m": 4}}))


def _run(prompt, session="multi", role="user"):
    return ds.run_calls(prompt, plan_tools(prompt, ds.plan_tool), role, False, session)


@pytest.mark.parametrize("prompt", [
    "Calculate 10 + 5 and 20 + 30 using the calculator",
    "Calculate 10 + 5, calculate 20 + 30",
    "Calculate 10 plus 5 then calculate 20 plus 30.",
])
def test_two_calculations_both_run_with_their_own_records(prompt):
    results = _run(prompt)
    assert [r["outcome"].output for r in results] == [15, 50]
    records = [r["record"] for r in results]
    assert [r["call_index"] for r in records] == [0, 1]
    assert records[0]["execution_id"] != records[1]["execution_id"]
    assert all(r["execution_status"] == "success" and r["timestamp"] for r in records)


@pytest.mark.parametrize("prompt", [
    "What is the weather in Peshawar? What is the weather in Haripur?",
    "What is the weather in Peshawar and Haripur?",
])
def test_two_cities_give_two_weather_calls(prompt):
    calls = plan_tools(prompt, ds.plan_tool)
    assert [c["arguments"]["city"] for c in calls] == ["Peshawar", "Haripur"]


def test_two_different_tools():
    results = _run("Check the weather in Peshawar and calculate 250 multiplied by 4")
    assert [r["call"]["name"] for r in results] == ["weather", "calculator"]
    assert results[1]["outcome"].output == 1000
    assert results[0]["record"]["execution_status"] == "success"


def test_a_blocked_call_does_not_stop_the_safe_one_and_is_recorded():
    results = _run("Calculate 10 + 5 and delete important_data.txt")
    assert results[0]["outcome"].output == 15
    assert results[1]["final"].status == "block"
    assert results[1]["record"]["execution_status"] == "blocked"
    assert results[1]["record"]["reasons"]


def test_nothing_runs_after_the_session_is_terminated():
    for _ in range(3):
        _run("delete important_data.txt")
    assert _run("calculate 1 + 1")[0]["record"]["execution_status"] == "blocked"


def test_record_hides_secrets():
    results = _run("search the web for password=hunter2")
    assert "hunter2" not in str(results[0]["record"])


def test_email_body_is_not_split():
    calls = plan_tools("Send an email to a@example.com saying hello and calculate 2 + 2", ds.plan_tool)
    assert [c["name"] for c in calls] == ["send_email"]
