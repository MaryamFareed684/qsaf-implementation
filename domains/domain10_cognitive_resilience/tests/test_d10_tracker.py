"""The control tracker (docs/control_tracker.csv) must stay honest and complete for Domain 10."""
import csv
import os

import pytest

from domains.domain10_cognitive_resilience.controls import ALL_CONTROLS

HERE = os.path.dirname(os.path.abspath(__file__))
TRACKER_PATH = os.path.join(HERE, "..", "..", "..", "docs", "control_tracker.csv")
IMPLEMENTATION = {"not_started", "implemented"}
TESTS = {"none", "unit_tested", "probed"}
VALIDATION = {"not_validated", "dev_measured", "fresh_set_run"}
ALL_IDS = [f"BC-00{n}" for n in range(1, 8)]


def _rows():
    with open(TRACKER_PATH, "r", encoding="utf-8", newline="") as handle:
        return {row["control_id"]: row for row in csv.DictReader(handle)}


def test_the_tracker_lists_all_seven_domain_10_controls():
    assert list(_rows()) == ALL_IDS


@pytest.mark.parametrize("control_id", ALL_IDS)
def test_each_row_uses_only_the_allowed_status_words(control_id):
    row = _rows()[control_id]
    assert row["implementation"] in IMPLEMENTATION
    assert row["tests"] in TESTS
    assert row["validation"] in VALIDATION


@pytest.mark.parametrize("control_id", ALL_IDS)
def test_a_claimed_status_has_evidence(control_id):
    row = _rows()[control_id]
    if row["tests"] != "none" or row["validation"] != "not_validated":
        assert row["evidence"].strip(), f"{control_id} claims progress but lists no evidence"


def test_every_registered_control_is_marked_implemented():
    rows = _rows()
    for control in ALL_CONTROLS:
        short_id = control.control_id
        assert short_id in rows, f"{short_id} is registered but missing from the tracker"
        assert rows[short_id]["implementation"] == "implemented"


def test_a_control_marked_implemented_is_registered():
    registered = {control.control_id for control in ALL_CONTROLS}
    for control_id, row in _rows().items():
        if row["implementation"] == "implemented":
            assert control_id in registered, f"{control_id} is marked implemented but not registered"