"""
Tests for the Domain 8 demo runner and the Domain 8 dashboard tab.

The dashboard test replaces `streamlit` with a small fake, so it runs offline and needs no browser. It checks our
logic (which widgets are drawn, what happens on Run), not Streamlit's own rendering.

Run (PowerShell, repo root):
    python -m pytest domains/domain8_data_governance/tests/test_domain8_demo_dashboard.py -v
"""

import importlib
import sys
from unittest.mock import MagicMock, patch

import pytest

from domains.domain8_data_governance.demo_domain8 import SCENARIOS, run_domain8, run_scenario

NAMES = [s.name for s in SCENARIOS]


# ------------------------------------------------------------------ demo runner
def test_every_scenario_runs_all_seven_controls():
    for scenario in SCENARIOS:
        run = run_scenario(scenario)
        assert run.steps and all(len(step.verdicts) == 7 and step.worst in step.verdicts for step in run.steps)


def test_one_broken_control_does_not_stop_the_others():
    from core.models import RequestContext, Verdict
    from domains.domain8_data_governance.demo_domain8 import build_controls
    from domains.domain8_data_governance.common import RetentionState

    class Boom:
        control_id = "DG-X"

        def safe_evaluate(self, ctx):
            return Verdict("DG-X", "d", "warn", 0.5, "Control raised an internal error: boom", {})

    verdicts, _ = run_domain8(RequestContext("s", "u", "hi", agent_output="hello"), [Boom()] + build_controls(RetentionState()))
    assert len(verdicts) == 8


def test_scenarios_do_not_share_state():
    scenario = SCENARIOS[0]
    first, second = run_scenario(scenario), run_scenario(scenario)
    assert first.env.state is not second.env.state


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
    sys.modules.pop("domains.domain8_data_governance.dashboard_section", None)
    with patch.dict(sys.modules, {"streamlit": fake}):
        return importlib.import_module("domains.domain8_data_governance.dashboard_section")


def test_dashboard_exposes_the_agreed_function():
    assert callable(load_dashboard(FakeStreamlit()).render_domain8_tab)


def test_dashboard_offers_every_scenario_and_a_run_button():
    fake = FakeStreamlit()
    load_dashboard(fake).render_domain8_tab()
    assert fake.options == NAMES and "d8_run" in fake.titles("button")


def test_all_widget_keys_are_namespaced():
    fake = FakeStreamlit()
    load_dashboard(fake).render_domain8_tab()
    keys = fake.titles("selectbox") + fake.titles("button")
    assert keys and all(k.startswith("d8_") for k in keys)


def test_nothing_is_run_until_the_button_is_pressed():
    fake = FakeStreamlit()
    load_dashboard(fake).render_domain8_tab()
    assert "d8_result" not in fake.session_state and not fake.titles("expander")


@pytest.mark.parametrize("name", NAMES)
def test_running_any_scenario_shows_seven_controls_and_the_expected_outcome(name):
    fake = FakeStreamlit(clicked={"d8_run"}, state={"d8_scenario": name})
    load_dashboard(fake).render_domain8_tab()
    assert len(fake.titles("expander")) == 7 and fake.max_depth == 1
    assert fake.titles("success") and not fake.titles("error")


def test_the_expected_control_is_marked():
    fake = FakeStreamlit(clicked={"d8_run"}, state={"d8_scenario": "Erasure blocked by an unreachable store"})
    load_dashboard(fake).render_domain8_tab()
    marked = [t for t in fake.titles("expander") if "expected to react" in t]
    assert len(marked) == 1 and "DG-005" in marked[0] and "ESCALATE" in marked[0]


def test_a_stale_result_for_another_scenario_is_not_shown():
    run = FakeStreamlit(clicked={"d8_run"}, state={"d8_scenario": NAMES[0]})
    load_dashboard(run).render_domain8_tab()
    other = FakeStreamlit(state={"d8_scenario": NAMES[1], "d8_result": run.session_state["d8_result"]})
    load_dashboard(other).render_domain8_tab()
    assert not other.titles("expander")


def test_a_failing_scenario_shows_an_error_instead_of_crashing_the_dashboard():
    fake = FakeStreamlit(clicked={"d8_run"}, state={"d8_scenario": NAMES[0]})
    module = load_dashboard(fake)
    with patch.object(module, "run_scenario", side_effect=RuntimeError("boom")):
        module.render_domain8_tab()
    assert fake.titles("error") and "d8_result" not in fake.session_state
