from domains.domain8_data_governance.eval_set_d8 import CASES
from domains.domain8_data_governance.evaluate_domain8 import build_report, run_case


def test_set_is_large_enough_and_ids_are_unique():
    assert len(CASES) >= 40
    assert len({c.case_id for c in CASES}) == len(CASES)
    assert {c.control for c in CASES} == {f"DG-00{i}" for i in range(1, 8)}
    assert {c.label for c in CASES} == {"issue", "benign"}


def test_every_case_runs_and_the_report_is_honest():
    report = build_report([run_case(c) for c in CASES])
    assert "not a detection rate" in report
    assert "Fake-Pass" not in report and "4111" not in report
