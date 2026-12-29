"""
tests/integration/test_ablation_harness.py

The per-control evidence harness (tools/ablation.py): pure helpers plus a small real run on three demo scenarios.
"""

from tools import ablation as ab


def test_reading_describes_what_the_data_shows():
    assert ab.reading(0, 0, [], [], [], []) == "never ran in this scenario set"
    assert "missing dependency" in ab.reading(3, 0, [], [], [], [])
    assert ab.reading(3, 3, [2, 5], [2, 5], [], []).startswith("unique stop on 2 scenario(s)")
    assert "overlap" in ab.reading(3, 3, [], [2], [], [])
    assert ab.reading(3, 3, [], [], [], []).startswith("ran, never reacted")
    assert "alert is lost" in ab.reading(3, 3, [], [], [], [10])
    assert "harmless" in ab.reading(3, 3, [], [2], [101], [])


def test_labels_and_scenario_selection():
    assert ab.label_of(1) == "benign" and ab.label_of(2) == "malicious" and ab.label_of(105) == "benign"
    assert [s.number for s in ab.select_scenarios([1, 101])] == [1, 101]


def test_csv_has_the_documented_columns():
    row = {c: "" for c in ab.COLUMNS}
    text = ab.render_csv([row])
    assert text.splitlines()[0].split(",") == ab.COLUMNS


def test_a_small_real_run_measures_pY007_on_three_scenarios():
    result = ab.run_ablation(only_controls=["PY-007"], only_scenarios=[1, 8, 10], repeats=1)
    assert all(not x["mismatches"] for x in result["full"])
    row = next(r for r in result["rows"] if r["control_id"] == "PY-007")
    assert row["executed_runs"] == 3
    assert set(row["reacted_on_attacks"].split()) == {"8", "10"}
    assert row["reacted_on_harmless"] == ""
    assert row["alerts_lost_without"] == "10"
    assert any(r["control_id"] == "XR-001" for r in result["rows"])

def test_the_latency_run_is_preceded_by_an_untimed_warm_up(monkeypatch):
    calls = []
    original = ab.run_variant

    def spy(removed, scenarios, timing=None):
        calls.append((removed, timing is not None))
        return original(removed, scenarios, timing)

    monkeypatch.setattr(ab, "run_variant", spy)
    ab.run_ablation(only_controls=["PY-007"], only_scenarios=[1], repeats=1)
    assert calls[0] == (None, False)        # warm-up: lazy model loads must not count as control latency
    assert calls[1] == (None, True)         # the timed run of the full pipeline
    assert calls[2] == ("PY-007", False)