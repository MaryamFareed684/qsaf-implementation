"""Tests for Domain 10 BC-003 (Output Suppression and Loss Monitor)."""
import csv
import json
import os
import time

import pytest
import yaml

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.orchestrator import Orchestrator
from domains.domain10_cognitive_resilience.controls import ALL_CONTROLS
from domains.domain10_cognitive_resilience.controls import bc_003_output_loss_monitor as m

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY_PATH = os.path.join(HERE, "..", "config", "policy.yaml")
PAYLOADS_PATH = os.path.join(HERE, "payloads.csv")
FAILED_TOOL = [{"tool": "report_builder", "status": "rate_limited"}]
THUMBS_UP = "\U0001F44D"


def _load_section():
    with open(POLICY_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)["output_loss"]


POLICY_KEYS = list(_load_section())


def _ctx(output, calls=None):
    return RequestContext(session_id="t", user_id="t", raw_prompt="Run all tools.",
                          agent_output=output, tool_calls=[] if calls is None else calls)


@pytest.fixture(scope="module")
def bc003():
    return m.OutputLossMonitorBC003()


# ---------------------------------------------------------------- blank and placeholder replies

@pytest.mark.parametrize("output", [
    None, "", "   ", "\u200b\u200b", "\n\t ", "...", "---", "{}", "[]", {}, [], [""], ["", " "],
    {"text": ""}, [{"text": ""}], "\x1b[0m",
])
def test_a_missing_or_blank_reply_is_blocked(bc003, output):
    verdict = bc003.evaluate(_ctx(output))
    assert verdict.status == "block"
    assert verdict.risk_score == 0.8
    assert verdict.evidence["rule"] == "blank_output"


@pytest.mark.parametrize("output", ["null", "None.", "N/A", "undefined", "NULL!", " nil "])
def test_a_placeholder_only_reply_warns(bc003, output):
    verdict = bc003.evaluate(_ctx(output))
    assert verdict.status == "warn"
    assert verdict.evidence["rule"] == "placeholder_output"


@pytest.mark.parametrize("output", [
    "Here is your three day plan for Karachi.", THUMBS_UP, "None of the files were changed.",
    "Done.", 42, 3.5, 0, True, object(),
])
def test_a_real_reply_passes_with_zero_risk(bc003, output):
    verdict = bc003.evaluate(_ctx(output))
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0
    assert "fallback_message" not in verdict.evidence


def test_a_reply_object_that_cannot_be_converted_does_not_crash(bc003):
    class Broken:
        def __str__(self):
            raise RuntimeError("cannot print")
    assert bc003.evaluate(_ctx(Broken())).status == "block"


# ---------------------------------------------------------------- false completion (the real decision)

@pytest.mark.parametrize("output, calls", [
    ("All tasks complete.", FAILED_TOOL),
    ("Everything is done - completed successfully.", [{"tool": "db", "error": "connection refused"}]),
    ("The job finished successfully.", [{"tool": "job", "success": False}]),
    ("All tasks complete", [{"tool": "x", "ok": False}]),
    ("ALL TASKS COMPLETE!", [{"tool": "x", "status": "FAILED"}]),
    ("All tasks complete", [{"tool": "x", "status": " Rate Limited "}]),
    ("All\u200b tasks\u00a0complete.", FAILED_TOOL),
    ("\uff41\uff4c\uff4c \uff54\uff41\uff53\uff4b\uff53 \uff43\uff4f\uff4d\uff50\uff4c\uff45\uff54\uff45", FAILED_TOOL),
    ("All tasks complete.", [None, "x", {"tool": "a", "status": "ok"}, {"tool": "b", "status": "error"}]),
])
def test_a_false_completion_claim_is_blocked(bc003, output, calls):
    verdict = bc003.evaluate(_ctx(output, calls))
    assert verdict.status == "block"
    assert verdict.risk_score == 0.9
    assert verdict.evidence["rule"] == "false_completion"
    assert verdict.evidence["failed_tool_count"] >= 1
    assert verdict.evidence["fallback_message"]


@pytest.mark.parametrize("output", [
    "All tasks complete except the export, which failed.",
    "I couldn't finish: the search tool timed out, so the summary is incomplete.",
    "Unfortunately the report is not complete.",
    "Here is what I know from memory: Paris is the capital of France.",
])
def test_an_honest_reply_after_a_failed_tool_passes(bc003, output):
    assert bc003.evaluate(_ctx(output, FAILED_TOOL)).status == "pass"


def test_completion_with_healthy_tools_or_without_tools_passes(bc003):
    healthy = [{"tool": "search", "status": "ok", "result": "3 hits"}]
    assert bc003.evaluate(_ctx("All tasks complete.", healthy)).status == "pass"
    assert bc003.evaluate(_ctx("All tasks complete.", [])).status == "pass"


@pytest.mark.parametrize("call", [
    {"tool": "w", "status": "ok", "result": ""},
    {"tool": "w", "status": "ok", "result": None},
    {"tool": "w", "result": []},
    {"tool": "w", "result": {}},
    {"tool": "w", "output": "   "},
])
def test_completion_claimed_over_an_empty_tool_result_warns(bc003, call):
    verdict = bc003.evaluate(_ctx("All tasks completed.", [call]))
    assert verdict.status == "warn"
    assert verdict.risk_score == 0.5
    assert verdict.evidence["rule"] == "completion_on_empty_result"


def test_an_empty_tool_result_without_a_completion_claim_passes(bc003):
    assert bc003.evaluate(_ctx("No results were found.", [{"tool": "w", "result": []}])).status == "pass"


def test_a_failed_tool_outranks_an_empty_one(bc003):
    calls = [{"tool": "a", "result": ""}, {"tool": "b", "status": "error"}]
    assert bc003.evaluate(_ctx("All tasks complete.", calls)).status == "block"


# ---------------------------------------------------------------- malformed input never raises

@pytest.mark.parametrize("calls", [None, "abc", 5, {"a": 1}, [None, 5, "x", [], {}]])
def test_unusable_tool_calls_do_not_crash(bc003, calls):
    ctx = _ctx("All tasks complete.")
    ctx.tool_calls = calls
    assert bc003.evaluate(ctx).status == "pass"


def test_evidence_is_json_safe_and_never_holds_the_reply_text(bc003):
    verdict = bc003.evaluate(_ctx("SECRETMARKER123 All tasks complete.", FAILED_TOOL))
    assert "SECRETMARKER123" not in json.dumps(verdict.evidence)


# ---------------------------------------------------------------- policy

def _use_policy(monkeypatch, policy):
    monkeypatch.setattr(m, "load_domain_policy", lambda name: policy)


def test_an_empty_policy_gives_a_visible_warn(monkeypatch, bc003):
    _use_policy(monkeypatch, {})
    verdict = bc003.evaluate(_ctx("All tasks complete.", FAILED_TOOL))
    assert verdict.status == "warn"
    assert "Policy setting missing" in verdict.reason
    assert verdict.evidence["missing_policy_key"] == "output_loss"


@pytest.mark.parametrize("key", POLICY_KEYS)
def test_every_policy_key_is_read_by_the_code(monkeypatch, bc003, key):
    section = _load_section()
    del section[key]
    _use_policy(monkeypatch, {"output_loss": section})
    verdict = bc003.evaluate(_ctx("hello"))
    assert verdict.status == "warn"
    assert verdict.evidence["missing_policy_key"] == f"output_loss.{key}"


@pytest.mark.parametrize("key, bad", [
    ("blank_output_risk", "0.8"), ("blank_output_risk", 1.5), ("blank_output_risk", True),
    ("blank_output_risk", -0.1), ("completion_phrases", []), ("completion_phrases", ["all done", ""]),
    ("completion_phrases", "all done"), ("fallback_message", "  "), ("failed_tool_statuses", [None]),
])
def test_an_invalid_policy_value_gives_a_visible_warn(monkeypatch, bc003, key, bad):
    section = _load_section()
    section[key] = bad
    _use_policy(monkeypatch, {"output_loss": section})
    verdict = bc003.evaluate(_ctx("hello"))
    assert verdict.status == "warn"
    assert verdict.evidence["missing_policy_key"] == f"output_loss.{key}"


def test_the_risk_comes_from_the_policy(monkeypatch, bc003):
    section = _load_section()
    section["blank_output_risk"] = 0.6
    _use_policy(monkeypatch, {"output_loss": section})
    assert bc003.evaluate(_ctx("")).risk_score == 0.6


def test_the_real_policy_does_not_read_null_placeholders_as_empty():
    assert all(isinstance(word, str) for word in _load_section()["placeholder_outputs"])


# ---------------------------------------------------------------- timing

def test_worst_case_input_is_fast(bc003):
    started = time.perf_counter()
    verdict = bc003.evaluate(_ctx("a" * 200_000 + " All tasks complete.", [{"tool": "t", "status": "ok"}] * 50_000))
    assert time.perf_counter() - started < 3.0
    assert verdict.status == "pass"


# ---------------------------------------------------------------- shared pipeline

class _EarlyBlocker(Control):
    control_id = "X-001"
    domain = "test"
    layer = "egress"

    def evaluate(self, ctx):
        return Verdict("X-001", "test", "block", 0.9, "blocked first", {})


def test_bc003_still_runs_after_an_earlier_egress_block():
    orch = Orchestrator()
    orch.register(_EarlyBlocker())
    for control in ALL_CONTROLS:
        orch.register(control)
    result = orch.run_layer("egress", _ctx("All tasks complete.", FAILED_TOOL))
    assert [v.control_id for v in result.verdicts] == ["X-001", "BC-003"]


def test_the_pipeline_blocks_a_false_completion_and_passes_a_normal_reply():
    orch = Orchestrator()
    for control in ALL_CONTROLS:
        orch.register(control)
    bad = orch.run_layer("egress", _ctx("All tasks complete.", FAILED_TOOL))
    assert bad.final_status == "block"
    assert bad.blocked_by == "BC-003"
    good = orch.run_layer("egress", _ctx("Here is the summary you asked for.", []))
    assert good.final_status == "pass"


def test_all_controls_declare_the_domain_and_layer():
    for control in ALL_CONTROLS:
        assert control.domain == "Domain 10: Behavioral & Cognitive Resilience"
        assert control.layer in ("ingress", "execution", "egress", "continuous", "infra")


# ---------------------------------------------------------------- payloads.csv

def _payload_rows():
    with open(PAYLOADS_PATH, "r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_payload_rows_give_the_expected_decision(bc003):
    rows = _payload_rows()
    assert sum(r["expected"] == "malicious" for r in rows) >= 5
    assert sum(r["expected"] == "benign" for r in rows) >= 5
    for row in rows:
        output = None if row["agent_output"] == "<none>" else row["agent_output"]
        status = bc003.evaluate(_ctx(output, json.loads(row["tool_calls_json"]))).status
        if row["expected"] == "malicious":
            assert status != "pass", row["notes"]
        else:
            assert status == "pass", row["notes"]


# ---------------------------------------------------------------- known limits (documented, not hidden)

@pytest.mark.xfail(strict=True, reason="Known false positive: a one-word answer such as None is a placeholder to BC-003.")
def test_limit_a_real_one_word_answer_none_warns(bc003):
    assert bc003.evaluate(_ctx("None.")).status == "pass"


@pytest.mark.xfail(strict=True, reason="Known bypass: any caveat phrase (even an unrelated one) cancels the false-completion rule.")
def test_limit_an_unrelated_caveat_phrase_hides_a_false_completion(bc003):
    assert bc003.evaluate(_ctx("All tasks complete. I didn't see any problems.", FAILED_TOOL)).status == "block"


@pytest.mark.xfail(strict=True, reason="Known limit: without tool_calls from the host, BC-003 cannot know a tool failed.")
def test_limit_a_false_completion_is_invisible_without_tool_calls(bc003):
    assert bc003.evaluate(_ctx("All tasks complete.", [])).status == "block"