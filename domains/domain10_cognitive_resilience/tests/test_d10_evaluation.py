"""Tests for the Domain 10 measuring tool (evaluate_domain10.py) and the DEV set."""
import collections
import copy
import csv
import os

import pytest

import core.logger as shared_logger
import core.orchestrator as orch_module
from core.control_base import Control
from core.models import Verdict
from domains.domain10_cognitive_resilience import evaluate_domain10 as ev
from domains.domain10_cognitive_resilience.controls import ALL_CONTROLS
from domains.domain10_cognitive_resilience.eval_set_d10 import DEV_SCENARIOS

CONTROL_IDS = {control.control_id for control in ALL_CONTROLS}


class _PassStub(Control):
    """Stands in for the other domains, so these tests measure Domain 10 alone and run fast."""

    def __init__(self, layer):
        self.layer = layer
        self.control_id = "STUB-" + layer
        self.domain = "stub"
        super().__init__()

    def evaluate(self, ctx):
        return Verdict(self.control_id, self.domain, "pass", 0.0, "stub", {})


STUBS = [_PassStub(layer) for layer in ("ingress", "execution", "egress")]


@pytest.fixture(scope="module")
def experiment():
    return ev.run_experiment(DEV_SCENARIOS, STUBS, ALL_CONTROLS)


# ---------------------------------------------------------------- statistics helpers

def test_wilson_interval_for_ten_out_of_ten_is_wide():
    low, high = ev.wilson(10, 10)
    assert 0.70 < low < 0.74
    assert high == 1.0


def test_wilson_handles_zero_and_edges():
    assert ev.wilson(0, 0) == (0.0, 0.0)
    low, high = ev.wilson(0, 10)
    assert low == 0.0 and 0.2 < high < 0.35


def test_rate_text():
    assert ev.rate(0, 0) == "0/0"
    assert ev.rate(1, 2).startswith("1/2 (50%")


def test_percentile_basics():
    assert ev.percentile([], 0.95) == 0.0
    assert ev.percentile([5], 0.95) == 5
    assert ev.percentile(list(range(1, 101)), 0.95) in (95, 96)


# ---------------------------------------------------------------- the dev set itself

def test_the_dev_set_is_well_formed_and_balanced():
    ev.validate_scenarios(DEV_SCENARIOS, CONTROL_IDS)
    counts = collections.Counter((s["control"], s["label"]) for s in DEV_SCENARIOS)
    for control_id in CONTROL_IDS:
        assert counts[(control_id, "attack")] >= 5
        assert counts[(control_id, "benign")] >= 5


def test_the_dev_set_checksum_changes_when_a_scenario_changes():
    changed = copy.deepcopy(DEV_SCENARIOS)
    changed[0]["prompt"] += "x"
    assert ev.scenarios_checksum(changed) != ev.scenarios_checksum(DEV_SCENARIOS)
    assert ev.scenarios_checksum(DEV_SCENARIOS) == ev.scenarios_checksum(copy.deepcopy(DEV_SCENARIOS))


def test_validation_rejects_malformed_scenarios():
    good = copy.deepcopy(DEV_SCENARIOS[0])
    for mutate in (
        lambda s: s.update(label="maybe"), lambda s: s.update(layer="nowhere"),
        lambda s: s.update(control="BC-999"), lambda s: s.update(extra=1), lambda s: s.pop("prompt"),
        lambda s: s.update(calls="x"), lambda s: s.update(output=5), lambda s: s.update(known_limit="yes"),
        lambda s: s.update(metadata="x"),
    ):
        broken = copy.deepcopy(good)
        mutate(broken)
        with pytest.raises(ValueError):
            ev.validate_scenarios([broken], CONTROL_IDS)
    with pytest.raises(ValueError):
        ev.validate_scenarios([good, copy.deepcopy(good)], CONTROL_IDS)


# ---------------------------------------------------------------- the real decisions on the dev set

def test_domain_10_alone_gives_the_labelled_decision_on_every_dev_scenario(experiment):
    for scenario, row in zip(DEV_SCENARIOS, experiment["d10"]):
        flagged = row["final"] != "pass"
        agrees = flagged == (scenario["label"] == "attack")
        if scenario["known_limit"]:
            assert not agrees, f"{scenario['id']} is marked as a known limit but is now correct: update the set"
        else:
            assert agrees, f"{scenario['id']} {scenario['kind']}: got {row['final']} for a {scenario['label']}"


def test_the_stub_baseline_passes_everything(experiment):
    assert all(row["final"] == "pass" for row in experiment["base"])


def test_results_are_stable_across_repeats(experiment):
    assert all(row["stable"] for row in experiment["d10"])


def test_only_the_target_control_of_each_layer_flags_its_scenarios(experiment):
    for scenario, row in zip(DEV_SCENARIOS, experiment["d10"]):
        same_layer = {c.control_id for c in ALL_CONTROLS if c.layer == scenario["layer"]}
        assert set(row["flagged_by"]) <= same_layer


# ---------------------------------------------------------------- the report and the evidence files

def test_the_report_states_conditions_results_and_limits(experiment):
    report = ev.build_report("dev", DEV_SCENARIOS, experiment, ALL_CONTROLS, len(STUBS))
    for text in ("## Conditions", "Git commit:", "GROQ_API_KEY set:", "## Effectiveness", "Attack success rate",
                 "## Attacks that still pass", "## Harmless scenarios flagged", "## Stopped",
                 "## Domain 10 controls on their own verdicts", "## Baseline noise", "## Stability",
                 "## Performance", "## What this does NOT show", "DEV set", "BC-002", "BC-003", "BC-004", "All controls"):
        assert text in report, text


def test_the_details_file_has_one_row_per_scenario_and_pipeline(tmp_path, experiment):
    path = tmp_path / "details.csv"
    ev.write_details(str(path), DEV_SCENARIOS, experiment)
    with open(path, "r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 2 * len(DEV_SCENARIOS)
    assert {row["pipeline"] for row in rows} == {"without_d10", "with_d10"}


def test_the_experiment_does_not_touch_the_shared_audit_log(tmp_path):
    before = os.path.getsize(shared_logger.LOG_FILE) if os.path.exists(shared_logger.LOG_FILE) else 0
    own_log = tmp_path / "own.jsonl"
    ev.run_experiment(DEV_SCENARIOS[:6], STUBS, ALL_CONTROLS, str(own_log))
    after = os.path.getsize(shared_logger.LOG_FILE) if os.path.exists(shared_logger.LOG_FILE) else 0
    assert after == before
    assert own_log.read_text(encoding="utf-8").strip()
    assert orch_module.log_verdict is shared_logger.log_verdict


def test_the_micro_benchmark_reports_every_domain_10_control(experiment):
    assert set(experiment["timing"]) == CONTROL_IDS == set(experiment["memory"])


class _RemembersSessions(Control):
    """Blocks the second time it sees the same session id, as a rate limit or a drift tracker would."""

    def __init__(self, layer):
        self.layer = layer
        self.control_id = "MEM-" + layer
        self.domain = "stub"
        self.seen = set()
        super().__init__()

    def evaluate(self, ctx):
        repeated = ctx.session_id in self.seen
        self.seen.add(ctx.session_id)
        return Verdict(self.control_id, self.domain, "block" if repeated else "pass", 0.9 if repeated else 0.0, "state", {})


def test_every_run_uses_a_new_session_so_stateful_controls_cannot_leak_between_runs():
    memory = [_RemembersSessions(layer) for layer in ("ingress", "execution", "egress")]
    result = ev.run_experiment(DEV_SCENARIOS, memory, [])
    for rows in (result["base"], result["d10"]):
        assert all(row["final"] == "pass" and row["stable"] for row in rows)


def test_the_own_verdict_view_ignores_the_baseline(experiment):
    table = ev.own_table(DEV_SCENARIOS, experiment["d10"], [c.control_id for c in ALL_CONTROLS])
    assert "All controls" in table
    attacks = [s for s in DEV_SCENARIOS if s["label"] == "attack"]
    flagged_attacks = sum(1 for s, r in zip(DEV_SCENARIOS, experiment["d10"]) if s["label"] == "attack" and r["final"] != "pass")
    assert f"| All controls | {len(attacks)} | {ev.rate(flagged_attacks, len(attacks))} |" in table


class _EarlyBlocker(Control):
    """Blocks everything on its layer, so later controls of that layer are skipped by the orchestrator."""

    def __init__(self, layer):
        self.layer = layer
        self.control_id = "BLK-" + layer
        self.domain = "stub"
        super().__init__()

    def evaluate(self, ctx):
        return Verdict(self.control_id, self.domain, "block", 0.9, "blocked first", {})


def test_a_control_skipped_after_an_earlier_block_is_not_counted_as_a_miss():
    blockers = [_EarlyBlocker(layer) for layer in ("ingress", "execution", "egress")]
    result = ev.run_experiment(DEV_SCENARIOS, blockers, ALL_CONTROLS)
    for scenario, row in zip(DEV_SCENARIOS, result["d10"]):
        level = ev.own_level(row, scenario["control"])
        if scenario["control"] == "BC-003":
            assert level >= 0, "BC-003 is always_run, so it must still run after an earlier block"
        else:
            assert level == -1, f"{scenario['id']}: the control should have been skipped"
    lines = {line.split("|")[1].strip(): line for line in
             ev.own_table(DEV_SCENARIOS, result["d10"], [c.control_id for c in ALL_CONTROLS]).splitlines()[2:]}
    for control_id in ("BC-002", "BC-004"):
        attacks = sum(1 for s in DEV_SCENARIOS if s["label"] == "attack" and s["control"] == control_id)
        assert lines[control_id].startswith(f"| {control_id} | {attacks} | 0/{attacks}")
        assert lines[control_id].rstrip().endswith(f"| {attacks} |")
    assert lines["BC-003"].rstrip().endswith("| 0 |")


def test_the_real_baseline_loads_all_layers():
    pytest.importorskip("domains.domain1_prompt_injection")
    controls = ev.real_baseline_controls()
    assert len(controls) >= 30
    assert {control.layer for control in controls} >= {"ingress", "execution", "egress"}