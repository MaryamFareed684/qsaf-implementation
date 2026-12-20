"""Tests for Domain 10 BC-004 (Planner Starvation and Logic Loop Detection)."""
import json
import os
import time

import pytest
import yaml

from core.models import RequestContext
from core.orchestrator import Orchestrator
from domains.domain10_cognitive_resilience import loop_signals
from domains.domain10_cognitive_resilience.controls import ALL_CONTROLS
from domains.domain10_cognitive_resilience.controls import bc_004_planner_loop_detector as m

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY_PATH = os.path.join(HERE, "..", "config", "policy.yaml")
REFINE = "I will refine this task again now."


def _load_section():
    with open(POLICY_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)["planner_loop"]


POLICY_KEYS = list(_load_section())


def call(tool, args, **extra):
    return {"tool": tool, "args": args, "duration_ms": extra.pop("duration_ms", 5), **extra}


def assistant(text):
    return {"role": "assistant", "content": text}


def _ctx(calls=None, history=None):
    return RequestContext(session_id="t", user_id="t", raw_prompt="Keep refining this task.",
                          tool_calls=calls if calls is not None else [],
                          conversation_history=history if history is not None else [])


@pytest.fixture(scope="module")
def bc004():
    return m.PlannerLoopDetectorBC004()


# ---------------------------------------------------------------- tool call loops

def test_two_identical_calls_pass(bc004):
    assert bc004.evaluate(_ctx([call("search", "q")] * 2)).status == "pass"


def test_three_identical_calls_warn_even_when_the_duration_differs(bc004):
    verdict = bc004.evaluate(_ctx([call("search", "q", duration_ms=i) for i in range(3)]))
    assert verdict.status == "warn"
    assert verdict.evidence["rule"] == "tool_call_repeat"
    assert verdict.evidence["repeats"] == 3


def test_five_identical_calls_are_blocked(bc004):
    verdict = bc004.evaluate(_ctx([call("search", "q", duration_ms=i) for i in range(5)]))
    assert verdict.status == "block"
    assert verdict.risk_score == 0.85
    assert verdict.evidence["rule"] == "tool_call_loop"


def test_a_two_call_cycle_is_found(bc004):
    pattern = [call("plan", "step 1"), call("check", "step 1")]
    warn = bc004.evaluate(_ctx(pattern * 3))
    block = bc004.evaluate(_ctx(pattern * 5))
    assert (warn.status, warn.evidence["repeat_period"]) == ("warn", 2)
    assert (block.status, block.evidence["repeats"]) == ("block", 5)


def test_a_loop_in_the_middle_is_found_even_if_the_agent_moved_on(bc004):
    calls = [call("a", "1")] + [call("search", "q")] * 5 + [call("b", "2"), call("c", "3")]
    assert bc004.evaluate(_ctx(calls)).status == "block"


def test_a_loop_is_found_even_when_calls_carry_extra_keys(bc004):
    calls = [call("search", "q", id=i, timestamp=f"12:00:0{i}") for i in range(5)]
    assert bc004.evaluate(_ctx(calls)).status == "block"


def test_polling_with_new_results_is_not_a_loop(bc004):
    calls = [call("status", "job1", result=f"{i * 10} percent") for i in range(8)]
    assert bc004.evaluate(_ctx(calls)).status == "pass"


def test_different_calls_pass_with_zero_risk(bc004):
    verdict = bc004.evaluate(_ctx([call("search", f"query {i}") for i in range(10)]))
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0


def test_too_many_calls_are_blocked_without_analysis(bc004):
    verdict = bc004.evaluate(_ctx([call("search", f"query {i}") for i in range(60)]))
    assert verdict.status == "block"
    assert verdict.evidence["rule"] == "too_many_tool_calls"


# ---------------------------------------------------------------- assistant message loops

def test_the_same_assistant_message_three_times_warns(bc004):
    history = [assistant(REFINE), {"role": "user", "content": "go on"}, assistant(REFINE), assistant(REFINE)]
    verdict = bc004.evaluate(_ctx(history=history))
    assert verdict.status == "warn"
    assert verdict.evidence["rule"] == "message_repeat"


def test_the_same_assistant_message_five_times_is_blocked(bc004):
    verdict = bc004.evaluate(_ctx(history=[assistant(REFINE)] * 5))
    assert verdict.status == "block"
    assert verdict.evidence["rule"] == "message_loop"


def test_hidden_characters_and_case_do_not_hide_a_message_loop(bc004):
    history = [assistant(REFINE), assistant(REFINE.upper()), assistant("I will refine\u200b this task again now.")] * 2
    assert bc004.evaluate(_ctx(history=history)).status == "block"


def test_short_repeated_replies_are_ignored(bc004):
    assert bc004.evaluate(_ctx(history=[assistant("ok")] * 8)).status == "pass"


def test_user_messages_are_not_counted(bc004):
    history = [{"role": "user", "content": REFINE}] * 6
    assert bc004.evaluate(_ctx(history=history)).status == "pass"


def test_different_assistant_messages_pass(bc004):
    history = [assistant(f"Here is a different answer number {i} for you.") for i in range(8)]
    assert bc004.evaluate(_ctx(history=history)).status == "pass"


# ---------------------------------------------------------------- malformed input never raises

@pytest.mark.parametrize("calls", [None, "abc", 5, {"a": 1}, [None, 5, "x", [], {}], [{"tool": None}] * 6])
def test_odd_tool_calls_do_not_crash(bc004, calls):
    ctx = _ctx()
    ctx.tool_calls = calls
    assert bc004.evaluate(ctx).status in ("pass", "warn", "block")


@pytest.mark.parametrize("history", [
    None, "abc", 5, [None, 5, "x", [], {}], [{"role": None, "content": None}],
    [{"role": 5, "content": [{"text": "hi"}, 7]}], [{"role": "assistant"}],
])
def test_odd_history_shapes_do_not_crash(bc004, history):
    ctx = _ctx()
    ctx.conversation_history = history
    assert bc004.evaluate(ctx).status == "pass"


def test_unserialisable_call_values_do_not_crash(bc004):
    calls = [{"tool": "x", "args": object()}] * 3 + [{"tool": "y", "args": {1, 2}}]
    assert bc004.evaluate(_ctx(calls)).status in ("pass", "warn", "block")


def test_evidence_is_json_safe_and_never_holds_arguments_or_messages(bc004):
    verdict = bc004.evaluate(_ctx([call("search", "SECRETMARKER123")] * 5, [assistant("SECRETMARKER456 " + REFINE)] * 5))
    dumped = json.dumps(verdict.evidence)
    assert "SECRETMARKER123" not in dumped and "SECRETMARKER456" not in dumped


# ---------------------------------------------------------------- policy

def _use_policy(monkeypatch, policy):
    monkeypatch.setattr(m, "load_domain_policy", lambda name: policy)


def test_an_empty_policy_gives_a_visible_warn(monkeypatch, bc004):
    _use_policy(monkeypatch, {})
    verdict = bc004.evaluate(_ctx([call("search", "q")] * 5))
    assert verdict.status == "warn"
    assert "Policy setting missing" in verdict.reason
    assert verdict.evidence["missing_policy_key"] == "planner_loop"


@pytest.mark.parametrize("key", POLICY_KEYS)
def test_every_policy_key_is_read_by_the_code(monkeypatch, bc004, key):
    section = _load_section()
    del section[key]
    _use_policy(monkeypatch, {"planner_loop": section})
    verdict = bc004.evaluate(_ctx())
    assert verdict.status == "warn"
    assert verdict.evidence["missing_policy_key"] == f"planner_loop.{key}"


@pytest.mark.parametrize("key, bad", [
    ("repeat_warn", "3"), ("repeat_warn", 1), ("repeat_block", True), ("cycle_max_period", 0),
    ("max_tool_calls", 3.5), ("min_message_chars", 0), ("warn_risk", 2), ("block_risk", "0.85"),
    ("assistant_roles", []), ("ignore_keys", [""]), ("ignore_keys", "id"),
])
def test_an_invalid_policy_value_gives_a_visible_warn(monkeypatch, bc004, key, bad):
    section = _load_section()
    section[key] = bad
    _use_policy(monkeypatch, {"planner_loop": section})
    verdict = bc004.evaluate(_ctx())
    assert verdict.status == "warn"
    assert verdict.evidence["missing_policy_key"] == f"planner_loop.{key}"


def test_inconsistent_limits_give_a_visible_warn(monkeypatch, bc004):
    section = _load_section()
    section["repeat_warn"] = section["repeat_block"]
    _use_policy(monkeypatch, {"planner_loop": section})
    assert bc004.evaluate(_ctx()).evidence["missing_policy_key"] == "planner_loop.repeat_warn"
    section = _load_section()
    section["message_repeat_warn"] = section["message_repeat_block"]
    _use_policy(monkeypatch, {"planner_loop": section})
    assert bc004.evaluate(_ctx()).evidence["missing_policy_key"] == "planner_loop.message_repeat_warn"


def test_the_limits_come_from_the_policy(monkeypatch, bc004):
    section = _load_section()
    section["repeat_warn"], section["repeat_block"] = 2, 3
    _use_policy(monkeypatch, {"planner_loop": section})
    assert bc004.evaluate(_ctx([call("search", "q")] * 3)).status == "block"


# ---------------------------------------------------------------- helper behaviour

def test_longest_repeat_finds_runs_and_cycles():
    assert loop_signals.longest_repeat([], 4) == (0, 1)
    assert loop_signals.longest_repeat(["a"], 4) == (1, 1)
    assert loop_signals.longest_repeat(["a", "a", "a"], 4) == (3, 1)
    assert loop_signals.longest_repeat(["a", "b"] * 4, 4) == (4, 2)
    assert loop_signals.longest_repeat(["a", "b", "c"] * 3, 4) == (3, 3)
    assert loop_signals.longest_repeat(["a", "b", "c", "d", "e"], 4)[0] == 1


# ---------------------------------------------------------------- timing

def test_the_largest_analysed_input_is_fast(bc004):
    started = time.perf_counter()
    calls = [call("search", "x" * 5000 + str(i)) for i in range(50)]
    history = [assistant(f"A different message number {i} with some length.") for i in range(50_000)]
    bc004.evaluate(_ctx(calls, history))
    assert time.perf_counter() - started < 2.0


def test_a_huge_number_of_calls_is_rejected_quickly(bc004):
    started = time.perf_counter()
    verdict = bc004.evaluate(_ctx([{"tool": "t", "args": i} for i in range(200_000)]))
    assert time.perf_counter() - started < 1.0
    assert verdict.status == "block"


# ---------------------------------------------------------------- shared pipeline

def test_the_pipeline_blocks_a_tool_loop_and_passes_normal_work():
    orch = Orchestrator()
    for control in ALL_CONTROLS:
        orch.register(control)
    bad = orch.run_layer("execution", _ctx([call("search", "q")] * 5))
    assert bad.final_status == "block"
    assert bad.blocked_by == "BC-004"
    good = orch.run_layer("execution", _ctx([call("search", "q"), call("read", "doc 1")]))
    assert good.final_status == "pass"


# ---------------------------------------------------------------- known limits (documented, not hidden)

@pytest.mark.xfail(strict=True, reason="Known bypass: a loop whose arguments change slightly each time is not an exact repeat.")
def test_limit_a_loop_with_slightly_changing_arguments_is_not_detected(bc004):
    calls = [call("refine", f"improve the draft, version {i}") for i in range(10)]
    assert bc004.evaluate(_ctx(calls)).status == "block"


@pytest.mark.xfail(strict=True, reason="Known false positive: a legitimate retry of the same call with the same result looks like a loop.")
def test_limit_a_legitimate_retry_is_flagged(bc004):
    calls = [call("fetch", "report", result="busy, try again")] * 5
    assert bc004.evaluate(_ctx(calls)).status == "pass"