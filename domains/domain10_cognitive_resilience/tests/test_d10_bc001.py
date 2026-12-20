"""Tests for Domain 10 BC-001 (Cognitive Resource Starvation Detection)."""
import json
import os
import time

import pytest
import yaml

from core.models import RequestContext
from core.orchestrator import Orchestrator
from domains.domain10_cognitive_resilience.controls import ALL_CONTROLS
from domains.domain10_cognitive_resilience.controls import bc_001_resource_starvation_detector as m

HERE = os.path.dirname(os.path.abspath(__file__))
POLICY_PATH = os.path.join(HERE, "..", "config", "policy.yaml")


def _load_section():
    with open(POLICY_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)["starvation"]


POLICY_KEYS = list(_load_section())


def call(duration_ms=100, query="q", **extra):
    return {"name": "web_search", "arguments": {"query": query}, "duration_ms": duration_ms, **extra}


# Different queries, so that BC-004 (identical repeated calls) does not also fire in the pipeline test.
def slow(n=1):
    return [call(4500, query=f"slow {i}") for i in range(n)]


def timeout(n=1):
    return [call(100, query=f"timeout {i}", status="timeout") for i in range(n)]


def healthy(n=1):
    return [call(100, query=f"healthy {i}", status="ok") for i in range(n)]


def _ctx(calls=None, modules=None):
    ctx = RequestContext(session_id="t", user_id="t", raw_prompt="Search the web.",
                         tool_calls=[] if calls is None else calls)
    if modules is not None:
        ctx.metadata["domain10_module_health"] = modules
    return ctx


@pytest.fixture(scope="module")
def bc001():
    return m.ResourceStarvationDetectorBC001()


# ---------------------------------------------------------------- streaks of starved calls

def test_responsive_calls_pass_with_zero_risk(bc001):
    verdict = bc001.evaluate(_ctx(healthy(6)))
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0
    assert "fallback_message" not in verdict.evidence


def test_three_slow_calls_in_a_row_warn(bc001):
    verdict = bc001.evaluate(_ctx(slow(3)))
    assert verdict.status == "warn"
    assert verdict.evidence["rule"] == "starvation_streak"
    assert verdict.evidence["longest_starved_streak"] == 3


def test_five_slow_calls_in_a_row_are_blocked_with_a_fallback_message(bc001):
    verdict = bc001.evaluate(_ctx(slow(5)))
    assert verdict.status == "block"
    assert verdict.risk_score == 0.85
    assert verdict.evidence["rule"] == "starvation_persists"
    assert verdict.evidence["fallback_message"]


def test_failures_count_as_starved_like_slow_calls(bc001):
    assert bc001.evaluate(_ctx(timeout(5))).status == "block"
    mixed = [call(4500), call(100, error="connection refused"), call(100, status="Rate Limited"),
             call(100, success=False), call(100, ok=False)]
    assert bc001.evaluate(_ctx(mixed)).status == "block"


def test_one_slow_call_among_fast_ones_passes(bc001):
    assert bc001.evaluate(_ctx(healthy(2) + slow(1) + healthy(3))).status == "pass"


def test_two_slow_calls_in_a_row_pass(bc001):
    assert bc001.evaluate(_ctx(slow(2) + healthy(2))).status == "pass"


def test_a_high_share_of_starved_calls_warns_even_without_a_streak(bc001):
    calls = slow(2) + healthy(1) + slow(1) + healthy(1) + slow(1)
    verdict = bc001.evaluate(_ctx(calls))
    assert verdict.status == "warn"
    assert verdict.evidence["rule"] == "starved_share"


def test_the_share_test_needs_enough_calls(bc001):
    assert bc001.evaluate(_ctx(slow(1) + healthy(1) + slow(1))).status == "pass"


# ---------------------------------------------------------------- module health

def test_one_unhealthy_module_warns(bc001):
    verdict = bc001.evaluate(_ctx(modules={"memory": {"latency_ms": 9000, "status": "timeout"}}))
    assert verdict.status == "warn"
    assert verdict.evidence["unhealthy_modules"] == ["memory"]


def test_high_latency_alone_makes_a_module_unhealthy(bc001):
    assert bc001.evaluate(_ctx(modules={"planner": {"latency_ms": 6000, "status": "ok"}})).status == "warn"


def test_two_unhealthy_modules_are_blocked(bc001):
    modules = {"memory": {"status": "Unavailable"}, "planner": {"latency_ms": 7000}}
    verdict = bc001.evaluate(_ctx(modules=modules))
    assert verdict.status == "block"
    assert verdict.evidence["rule"] == "modules_unhealthy"


def test_healthy_modules_pass(bc001):
    modules = {"memory": {"latency_ms": 120, "status": "ok"}, "planner": {"latency_ms": 1900, "status": "ok"}}
    assert bc001.evaluate(_ctx(healthy(3), modules)).status == "pass"


# ---------------------------------------------------------------- malformed input never raises

@pytest.mark.parametrize("calls", [None, "abc", 5, {"a": 1}, [None, 5, "x", [], {}]])
def test_unusable_tool_calls_do_not_crash(bc001, calls):
    ctx = _ctx()
    ctx.tool_calls = calls
    assert bc001.evaluate(ctx).status == "pass"


@pytest.mark.parametrize("duration", ["4500", None, True, float("nan"), float("inf"), -5, [], {}])
def test_odd_durations_are_ignored_not_crashed_on(bc001, duration):
    calls = [call(duration) for _ in range(6)]
    verdict = bc001.evaluate(_ctx(calls))
    assert verdict.status == ("block" if duration == float("inf") else "pass")


@pytest.mark.parametrize("modules", [None, "abc", 5, [], {"memory": None}, {"memory": "bad"}, {"memory": {"latency_ms": "x", "status": 7}}])
def test_odd_module_health_shapes_do_not_crash(bc001, modules):
    assert bc001.evaluate(_ctx(modules=modules)).status == "pass"


def test_odd_metadata_does_not_crash(bc001):
    ctx = _ctx()
    ctx.metadata = None
    assert bc001.evaluate(ctx).status == "pass"


def test_evidence_is_json_safe_and_never_holds_arguments(bc001):
    calls = [{"name": "web_search", "arguments": {"query": "SECRETMARKER123"}, "duration_ms": 4500} for _ in range(5)]
    assert "SECRETMARKER123" not in json.dumps(bc001.evaluate(_ctx(calls)).evidence)


# ---------------------------------------------------------------- policy

def _use_policy(monkeypatch, policy):
    monkeypatch.setattr(m, "load_domain_policy", lambda name: policy)


def test_an_empty_policy_gives_a_visible_warn(monkeypatch, bc001):
    _use_policy(monkeypatch, {})
    verdict = bc001.evaluate(_ctx(slow(5)))
    assert verdict.status == "warn"
    assert "Policy setting missing" in verdict.reason
    assert verdict.evidence["missing_policy_key"] == "starvation"


@pytest.mark.parametrize("key", POLICY_KEYS)
def test_every_policy_key_is_read_by_the_code(monkeypatch, bc001, key):
    section = _load_section()
    del section[key]
    _use_policy(monkeypatch, {"starvation": section})
    verdict = bc001.evaluate(_ctx())
    assert verdict.status == "warn"
    assert verdict.evidence["missing_policy_key"] == f"starvation.{key}"


@pytest.mark.parametrize("key, bad", [
    ("slow_call_ms", 0), ("slow_call_ms", "3000"), ("streak_warn", 1), ("streak_block", True),
    ("min_calls_for_ratio", 1.5), ("starved_ratio_warn", 1.5), ("module_latency_ms", 0), ("modules_block", 0),
    ("max_calls_scanned", 0), ("warn_risk", 2), ("block_risk", "0.85"), ("fallback_message", " "),
    ("failed_tool_statuses", []), ("unhealthy_module_statuses", [""]),
])
def test_an_invalid_policy_value_gives_a_visible_warn(monkeypatch, bc001, key, bad):
    section = _load_section()
    section[key] = bad
    _use_policy(monkeypatch, {"starvation": section})
    verdict = bc001.evaluate(_ctx())
    assert verdict.status == "warn"
    assert verdict.evidence["missing_policy_key"] == f"starvation.{key}"


def test_inconsistent_streak_limits_give_a_visible_warn(monkeypatch, bc001):
    section = _load_section()
    section["streak_warn"] = section["streak_block"]
    _use_policy(monkeypatch, {"starvation": section})
    assert bc001.evaluate(_ctx()).evidence["missing_policy_key"] == "starvation.streak_warn"


def test_the_limits_come_from_the_policy(monkeypatch, bc001):
    section = _load_section()
    section["slow_call_ms"] = 50
    _use_policy(monkeypatch, {"starvation": section})
    assert bc001.evaluate(_ctx(healthy(5))).status == "block"


# ---------------------------------------------------------------- timing and caps

def test_a_huge_number_of_calls_is_capped_with_a_visible_warn(bc001):
    started = time.perf_counter()
    verdict = bc001.evaluate(_ctx([call(100, status="ok") for _ in range(200_000)]))
    assert time.perf_counter() - started < 3.0
    assert verdict.status == "warn"
    assert verdict.evidence["rule"] == "calls_not_fully_checked"
    assert verdict.evidence["calls_truncated"] is True


def test_many_modules_are_capped(bc001):
    modules = {f"m{i}": {"status": "ok", "latency_ms": 10} for i in range(100_000)}
    started = time.perf_counter()
    assert bc001.evaluate(_ctx(modules=modules)).status == "pass"
    assert time.perf_counter() - started < 2.0


# ---------------------------------------------------------------- shared pipeline

def test_the_pipeline_blocks_starvation_and_passes_normal_work():
    orch = Orchestrator()
    for control in ALL_CONTROLS:
        orch.register(control)
    bad = orch.run_layer("execution", _ctx(slow(5)))
    assert bad.final_status == "block"
    assert bad.blocked_by == "BC-001"
    assert orch.run_layer("execution", _ctx(healthy(3))).final_status == "pass"


# ---------------------------------------------------------------- known limits (documented, not hidden)

@pytest.mark.xfail(strict=True, reason="Known miss: intermittent starvation (every second call slow) has no streak and a low share.")
def test_limit_intermittent_starvation_is_not_detected(bc001):
    calls = []
    for _ in range(4):
        calls += slow(1) + healthy(1)
    assert bc001.evaluate(_ctx(calls)).status != "pass"


@pytest.mark.xfail(strict=True, reason="Known false positive: a healthy but legitimately slow batch looks like starvation.")
def test_limit_a_slow_but_healthy_batch_is_flagged(bc001):
    calls = [call(3500, status="ok", result="report part") for _ in range(6)]
    assert bc001.evaluate(_ctx(calls)).status == "pass"