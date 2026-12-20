"""
tests/integration/test_demo_scenarios.py

Supervisor requirement: one realistic end-to-end demo with tool calls, RAG documents, memory writes,
module-health signals, payload signing, alerts and fallback. The scripted scenarios in
demo/demo_scenarios.py run through the real pipeline built from the global policy (7 domains, 50 controls).
The agent is a scripted stand-in, not a real model; nothing here is a detection rate.
"""

import pytest

from core import alerts
from demo import demo_agent
from demo import demo_scenarios as ds

NUMBERS = [scenario.number for scenario in ds.SCENARIOS]


@pytest.fixture(autouse=True)
def _alerts_to_a_temporary_file(tmp_path, monkeypatch):
    monkeypatch.setattr(alerts, "ALERT_FILE", str(tmp_path / "alerts.jsonl"))


@pytest.fixture(scope="module")
def all_runs(tmp_path_factory):
    target = tmp_path_factory.mktemp("demo_alerts") / "alerts.jsonl"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(alerts, "ALERT_FILE", str(target))
        return ds.run_all(printer=None)


@pytest.mark.parametrize("number", NUMBERS)
def test_scenario_behaves_as_expected(all_runs, number):
    run = next(r for r in all_runs if r.scenario.number == number)
    assert not run.mismatches, f"scenario {number} ({run.scenario.title}): {run.mismatches}"


def test_the_required_features_are_all_exercised(all_runs):
    contexts = [run.ctx for run in all_runs]
    assert any(ctx.tool_calls for ctx in contexts), "no scenario has tool calls"
    assert any(ctx.retrieved_docs for ctx in contexts), "no scenario has RAG documents"
    assert any(ctx.metadata.get("domain10_memory_writes") for ctx in contexts), "no scenario has memory writes"
    assert any(ctx.metadata.get("domain10_module_health") for ctx in contexts), "no scenario has module-health signals"
    assert any("domain6_prompt_signature" in ctx.metadata for ctx in contexts), "no scenario has a signed payload"
    assert any(run.alerts for run in all_runs), "no scenario produced an alert"
    assert any(run.fallback for run in all_runs), "no scenario produced a fallback message"


def test_the_continuous_layer_ran_in_every_scenario_even_after_blocks(all_runs):
    for run in all_runs:
        executed = run.coverage["executed_controls"]
        assert "PY-006" in executed and "PY-007" in executed, f"scenario {run.scenario.number}: {run.coverage['skipped_by_reason']}"


def test_every_scenario_uses_the_full_fifty_control_pipeline_and_coverage_adds_up(all_runs):
    for run in all_runs:
        cov = run.coverage
        assert cov["registered"] == 50
        assert cov["registered"] == cov["executed"] + cov["skipped"]
        assert "layer_not_invoked" not in cov["skipped_by_reason"]


def test_the_offline_demo_never_calls_the_external_judge(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "not-a-real-key")
    run = ds.run_all(only=[1], printer=None)[0]
    assert "PI-002" in run.coverage["degraded_controls"]
    assert not run.mismatches


def test_the_interactive_demo_runs_the_continuous_layer(monkeypatch, capsys):
    orchestrator = demo_agent.build_qsaf_orchestrator()
    assert len(orchestrator._controls) == 50
    answers = iter(["Hello there, how are you today?", "quit"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    monkeypatch.setattr(demo_agent, "build_qsaf_orchestrator", lambda: orchestrator)
    with ds.offline_judge(orchestrator):
        demo_agent.run_demo()
    assert "[Continuous check]" in capsys.readouterr().out