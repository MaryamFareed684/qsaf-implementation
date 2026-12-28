"""Weather tool tests. The network is replaced, so they also run offline."""
import pytest

from core.models import PipelineResult
from tools import weather
from tools.tool_executor import ToolExecutor

CALL = {"name": "weather", "arguments": {"city": "Haripur"}}


def _fake(url, params):
    if url == weather.GEOCODE_URL:
        return {"results": [{"name": params["name"], "country": "Pakistan", "latitude": 34.0, "longitude": 72.9}]}
    return {"current": {"temperature_2m": 18.5, "relative_humidity_2m": 40, "wind_speed_10m": 5.0}}


def _run(status="pass"):
    result = PipelineResult(session_id="w", final_status=status, overall_risk_score=0.0)
    return ToolExecutor().execute(CALL, result)


def test_weather_answer(monkeypatch):
    monkeypatch.setattr(weather, "_fetch_json", _fake)
    outcome = _run()
    assert outcome.status == "success"
    assert outcome.output.startswith("Haripur, Pakistan: 18.5 °C")


def test_nothing_is_sent_without_a_pass(monkeypatch):
    monkeypatch.setattr(weather, "_fetch_json", lambda *a: pytest.fail("network was used"))
    assert _run("warn").status == "blocked"


def test_network_failure_is_reported(monkeypatch):
    def offline(url, params):
        raise OSError("offline")
    monkeypatch.setattr(weather, "_fetch_json", offline)
    assert _run().status == "error"


def test_unknown_city(monkeypatch):
    monkeypatch.setattr(weather, "_fetch_json", lambda url, params: {})
    assert "No city" in _run().output
