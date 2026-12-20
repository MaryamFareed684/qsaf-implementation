"""
Tests for the Domain 6 demo runner and the Domain 6 dashboard tab.

The dashboard test replaces `streamlit` with a small fake, so it runs offline and needs no browser. It checks
our logic (which widgets are drawn, what happens on Run), not Streamlit's own rendering.

Run (PowerShell, repo root):
    python -m pytest domains/domain6_payload_integrity/tests/test_domain6_demo_dashboard.py -v
"""

import importlib
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

from domains.domain6_payload_integrity.demo_domain6 import SCENARIOS, build_controls, run_domain6, run_scenario

NAMES = [s.name for s in SCENARIOS]


# ------------------------------------------------------------------ demo runner
def test_every_scenario_runs_all_seven_controls_on_every_step():
    for scenario in SCENARIOS:
        for step in run_scenario(scenario):
            assert len(step.verdicts) == 7 and step.worst in step.verdicts


def test_multi_step_scenarios_really_have_several_steps():
    by_name = {s.name: len(run_scenario(s)) for s in SCENARIOS if s.name in ("Replayed request", "Replayed tool call", "Repeated bad signatures")}
    assert by_name == {"Replayed request": 2, "Replayed tool call": 2, "Repeated bad signatures": 3}


def test_each_scenario_gets_fresh_controls_so_state_never_leaks_between_runs():
    scenario = next(s for s in SCENARIOS if s.name == "Valid signed request")
    first, second = run_scenario(scenario), run_scenario(scenario)
    assert [v.status for v in first[-1].verdicts] == [v.status for v in second[-1].verdicts] == ["pass"] * 7


def test_one_broken_control_does_not_stop_the_others():
    class Boom:
        control_id = "PY-X"

        def safe_evaluate(self, ctx):
            from core.models import Verdict
            return Verdict("PY-X", "d", "warn", 0.5, "Control raised an internal error: boom", {})

    scenario = SCENARIOS[0]
    from domains.domain6_payload_integrity.demo_domain6 import Env, demo_environment
    with demo_environment():
        ctx = scenario.build(Env())[0]
        verdicts, _ = run_domain6(ctx, [Boom()] + build_controls())
    assert len(verdicts) == 8


def test_the_demo_key_is_removed_again_after_a_scenario():
    before = os.environ.get("QSAF_SIGNING_KEY")
    run_scenario(SCENARIOS[0])
    assert os.environ.get("QSAF_SIGNING_KEY") == before


def test_a_real_key_in_the_environment_is_used_and_kept():
    with patch.dict(os.environ, {"QSAF_SIGNING_KEY": "real-looking-FAKE-key-0123456789abcdef"}):
        assert [v.status for v in run_scenario(SCENARIOS[0])[-1].verdicts] == ["pass"] * 7
        assert os.environ["QSAF_SIGNING_KEY"] == "real-looking-FAKE-key-0123456789abcdef"


# ------------------------------------------------------------------ dashboard (faked streamlit)
class FakeContext:
    def __init__(self, fake):
        self.fake = fake

    def __enter__(self):
        self.fake.depth += 1
        self.fake.max_depth = max(self.fake.max_depth, self.fake.depth)
        return self

    def __exit__(self, *exc):
        self.fake.depth -= 1
        return False


class FakeStreamlit:
    """Records calls and lets a test decide which buttons are 'clicked'."""

    def __init__(self, clicked=(), state=None):
        self.session_state = dict(state or {})
        self.clicked = set(clicked)
        self.calls = []
        self.depth = 0
        self.max_depth = 0

    def selectbox(self, label, options, key=None, **kw):
        self.calls.append(("selectbox", key))
        self.options = list(options)
        return self.session_state.get(key)

    def button(self, label, key=None, **kw):
        self.calls.append(("button", key))
        return key in self.clicked

    def columns(self, spec):
        return [MagicMock() for _ in range(spec if isinstance(spec, int) else len(spec))]

    def expander(self, title, expanded=False):
        self.calls.append(("expander", title))
        return FakeContext(self)

    def __getattr__(self, name):
        def recorder(*args, **kwargs):
            self.calls.append((name, args[0] if args else None))
        return recorder

    def titles(self, method):
        return [t for m, t in self.calls if m == method]


def load_dashboard(fake):
    sys.modules.pop("domains.domain6_payload_integrity.dashboard_section", None)
    with patch.dict(sys.modules, {"streamlit": fake}):
        return importlib.import_module("domains.domain6_payload_integrity.dashboard_section")


def test_dashboard_exposes_the_agreed_function():
    assert callable(load_dashboard(FakeStreamlit()).render_domain6_tab)


def test_dashboard_offers_every_scenario_and_a_run_button():
    fake = FakeStreamlit()
    load_dashboard(fake).render_domain6_tab()
    assert fake.options == NAMES and "d6_run" in fake.titles("button")


def test_all_widget_keys_are_namespaced():
    fake = FakeStreamlit()
    load_dashboard(fake).render_domain6_tab()
    keys = fake.titles("selectbox") + fake.titles("button")
    assert keys and all(k.startswith("d6_") for k in keys)


def test_nothing_is_run_until_the_button_is_pressed():
    fake = FakeStreamlit()
    load_dashboard(fake).render_domain6_tab()
    assert "d6_result" not in fake.session_state and not fake.titles("expander")


@pytest.mark.parametrize("name", NAMES)
def test_running_any_scenario_shows_all_seven_controls_and_the_expected_outcome(name):
    fake = FakeStreamlit(clicked={"d6_run"}, state={"d6_scenario": name})
    load_dashboard(fake).render_domain6_tab()
    steps = {"Replayed request": 2, "Replayed tool call": 2, "Repeated bad signatures": 3}.get(name, 1)
    expanders = fake.titles("expander")
    assert len([t for t in expanders if t.startswith(("\u2705", "\u26a0", "\u26d4", "\U0001f6a8", "\u2796"))]) == 7      # one per control for the last request
    assert len(expanders) == 7 + (steps - 1)                                                                   # plus one per earlier request
    assert fake.titles("success") and not fake.titles("error")


def test_the_expected_control_is_marked():
    fake = FakeStreamlit(clicked={"d6_run"}, state={"d6_scenario": "Tampered prompt"})
    load_dashboard(fake).render_domain6_tab()
    marked = [t for t in fake.titles("expander") if "expected to react" in t]
    assert len(marked) == 1 and "PY-001" in marked[0] and "BLOCK" in marked[0]


def test_multi_step_scenarios_never_nest_expanders():
    fake = FakeStreamlit(clicked={"d6_run"}, state={"d6_scenario": "Repeated bad signatures"})
    load_dashboard(fake).render_domain6_tab()
    assert fake.max_depth == 1                     # Streamlit raises an error for an expander inside an expander
    assert any("Earlier request" in t for t in fake.titles("expander"))


def test_a_stale_result_for_another_scenario_is_not_shown():
    run = FakeStreamlit(clicked={"d6_run"}, state={"d6_scenario": NAMES[0]})
    load_dashboard(run).render_domain6_tab()
    other = FakeStreamlit(state={"d6_scenario": NAMES[1], "d6_result": run.session_state["d6_result"]})
    load_dashboard(other).render_domain6_tab()
    assert not other.titles("expander")


def test_a_failing_scenario_shows_an_error_instead_of_crashing_the_dashboard():
    fake = FakeStreamlit(clicked={"d6_run"}, state={"d6_scenario": NAMES[0]})
    module = load_dashboard(fake)
    with patch.object(module, "run_scenario", side_effect=RuntimeError("boom")):
        module.render_domain6_tab()
    assert fake.titles("error") and "d6_result" not in fake.session_state
