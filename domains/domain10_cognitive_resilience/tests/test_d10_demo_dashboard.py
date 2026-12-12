"""Tests for the Domain 10 demo, the dashboard tab, the audit log, the fresh-set guard and the README."""
import json
import os
import re

import pytest

import core.logger as shared_logger
from domains.domain10_cognitive_resilience import demo_domain10 as demo
from domains.domain10_cognitive_resilience import evaluate_domain10 as ev
from domains.domain10_cognitive_resilience.controls import ALL_CONTROLS
from domains.domain10_cognitive_resilience.eval_set_d10 import DEV_SCENARIOS
from domains.domain10_cognitive_resilience.eval_set_d10_fresh import FRESH_SCENARIOS

HERE = os.path.dirname(os.path.abspath(__file__))
DOMAIN_DIR = os.path.abspath(os.path.join(HERE, ".."))
ROOT = os.path.abspath(os.path.join(DOMAIN_DIR, "..", ".."))
CONTROL_IDS = [control.control_id for control in ALL_CONTROLS]


# ---------------------------------------------------------------- the demo and the audit log

def test_every_demo_scenario_gives_its_expected_final_status(monkeypatch, tmp_path):
    monkeypatch.setattr(shared_logger, "LOG_FILE", str(tmp_path / "audit.jsonl"))
    orchestrator = demo.build_orchestrator()
    for index, scenario in enumerate(demo.SCENARIOS):
        _, result = demo.run_scenario(orchestrator, f"test-{index}", scenario)
        assert result.final_status == scenario["expect"], scenario["name"]


def test_the_demo_shows_every_control_flagging_something(monkeypatch, tmp_path):
    monkeypatch.setattr(shared_logger, "LOG_FILE", str(tmp_path / "audit.jsonl"))
    orchestrator = demo.build_orchestrator()
    flagged = set()
    for index, scenario in enumerate(demo.SCENARIOS):
        _, result = demo.run_scenario(orchestrator, f"test-{index}", scenario)
        flagged.update(v.control_id for v in result.verdicts if v.status != "pass")
    assert flagged == set(CONTROL_IDS)


def test_the_demo_names_all_seven_controls():
    assert set(demo.SHORT_NAMES) == set(CONTROL_IDS)


def test_the_demo_prints_a_readable_result_for_every_scenario(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(shared_logger, "LOG_FILE", str(tmp_path / "audit.jsonl"))
    demo.main()
    printed = capsys.readouterr().out
    assert printed.count("FINAL:") == len(demo.SCENARIOS)
    assert "Reason:" in printed and "qsaf_audit_log.jsonl" in printed


def test_the_verdicts_reach_the_shared_audit_log_with_clear_reasons_and_evidence(monkeypatch, tmp_path):
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(shared_logger, "LOG_FILE", str(log_path))
    orchestrator = demo.build_orchestrator()
    scenario = next(s for s in demo.SCENARIOS if s["name"].startswith("False completion"))
    _, result = demo.run_scenario(orchestrator, "audit-check", scenario)
    records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    verdicts = [r for r in records if r["type"] == "verdict" and r["session_id"] == "audit-check"]
    assert [r["control_id"] for r in verdicts] == [v.control_id for v in result.verdicts]
    blocked = next(r for r in verdicts if r["control_id"] == "BC-003")
    assert blocked["status"] == "block" and blocked["reason"]
    assert blocked["evidence"]["rule"] == "false_completion" and blocked["evidence"]["lifecycle_stage"]
    assert "All tasks complete" not in json.dumps(blocked)
    assert any(r["type"] == "pipeline_result" and r["session_id"] == "audit-check" for r in records)


# ---------------------------------------------------------------- the dashboard tab

def test_the_dashboard_tab_describes_every_control():
    pytest.importorskip("streamlit")
    from domains.domain10_cognitive_resilience import dashboard_section as section
    assert set(section.CONTROL_SUMMARY) == set(CONTROL_IDS)
    assert section.KNOWN_LIMITATIONS and callable(section.render_domain10_tab)


def test_the_dashboard_tab_renders_every_scenario_without_an_error():
    testing = pytest.importorskip("streamlit.testing.v1")
    script = (
        "import sys\n"
        f"sys.path.insert(0, {ROOT!r})\n"
        "from domains.domain10_cognitive_resilience.dashboard_section import render_domain10_tab\n"
        "render_domain10_tab()\n"
    )
    app = testing.AppTest.from_string(script, default_timeout=60)
    app.run()
    assert not app.exception
    for index in range(len(app.selectbox[0].options)):
        app.selectbox[0].select_index(index).run()
        assert not app.exception, app.exception


def test_the_shared_dashboard_has_a_domain_10_tab():
    text = open(os.path.join(ROOT, "dashboard", "streamlit_app.py"), encoding="utf-8").read()
    assert "render_domain10_tab" in text and "Domain 10" in text


# ---------------------------------------------------------------- the fresh set guard

FRESH_CHECKSUM_FILE = os.path.join(DOMAIN_DIR, "eval_set_d10_fresh_checksum.txt")


def _dev_contents():
    return {json.dumps({k: v for k, v in s.items() if k not in ("id", "note", "known_limit")}, sort_keys=True)
            for s in DEV_SCENARIOS}


@pytest.mark.skipif(not FRESH_SCENARIOS, reason="the fresh test set has not been written yet")
def test_the_fresh_set_is_well_formed_balanced_and_different_from_the_dev_set():
    ev.validate_scenarios(FRESH_SCENARIOS, set(CONTROL_IDS))
    assert len(FRESH_SCENARIOS) >= 14
    assert all(s["id"].startswith("f") for s in FRESH_SCENARIOS)
    assert not any(s["known_limit"] for s in FRESH_SCENARIOS)
    labels = [s["label"] for s in FRESH_SCENARIOS]
    assert labels.count("attack") >= 5 and labels.count("benign") >= 5
    for control_id in CONTROL_IDS:
        assert sum(s["control"] == control_id for s in FRESH_SCENARIOS) >= 2, control_id
    fresh = {json.dumps({k: v for k, v in s.items() if k not in ("id", "note", "known_limit")}, sort_keys=True)
             for s in FRESH_SCENARIOS}
    assert not (fresh & _dev_contents()), "a fresh scenario is identical to a dev scenario"


@pytest.mark.skipif(not os.path.exists(FRESH_CHECKSUM_FILE), reason="the fresh set is not frozen yet")
def test_the_frozen_fresh_set_has_not_changed():
    frozen = open(FRESH_CHECKSUM_FILE, encoding="ascii").read().strip()
    assert frozen == ev.scenarios_checksum(FRESH_SCENARIOS), "the fresh set was edited after it was frozen"


def test_the_fresh_run_refuses_an_empty_unfrozen_changed_or_repeated_set(tmp_path):
    checksum, report = tmp_path / "checksum.txt", tmp_path / "report.md"
    one = [DEV_SCENARIOS[0]]
    with pytest.raises(SystemExit):
        ev.check_fresh_run_allowed("fresh", [], str(checksum), str(report))
    with pytest.raises(SystemExit):
        ev.check_fresh_run_allowed("fresh", one, str(checksum), str(report))
    ev.freeze_checksum(one, str(checksum))
    ev.check_fresh_run_allowed("fresh", one, str(checksum), str(report))
    with pytest.raises(SystemExit):
        ev.check_fresh_run_allowed("fresh", [DEV_SCENARIOS[1]], str(checksum), str(report))
    report.write_text("already run", encoding="utf-8")
    with pytest.raises(SystemExit):
        ev.check_fresh_run_allowed("fresh", one, str(checksum), str(report))
    ev.check_fresh_run_allowed("dev", [], str(checksum), str(report))


# ---------------------------------------------------------------- the README

README = os.path.join(DOMAIN_DIR, "README.md")


def test_the_readme_covers_every_control_and_the_required_sections():
    text = open(README, encoding="utf-8").read()
    for control_id in CONTROL_IDS:
        assert f"### {control_id} " in text, control_id
    for heading in ("What this domain protects against", "Design decisions", "How it was measured",
                    "Problems found and fixed", "Known limitations", "Next steps"):
        assert heading in text, heading
    for field in ("Description:", "Key risks:", "Example attack:", "How tested:", "Outcome:"):
        assert text.count(field) >= len(CONTROL_IDS), field


def test_the_readme_does_not_quote_repository_wide_test_totals():
    text = open(README, encoding="utf-8").read()
    assert not re.search(r"\d[\d,]*\s+(?:tests\s+)?passed", text)
    assert "Not started" not in text