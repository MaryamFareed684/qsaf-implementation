"""
tests/integration/test_signed_tool_call_loop.py

Found by the end-to-end demo run: a loop of SIGNED tool calls was not detected by BC-004, because every
signed call carries a fresh nonce and signature, so five identical calls looked like five different ones.
An unsigned loop of the same calls was blocked. Domain 6 (signing) and Domain 10 (loop detection)
must work together.
"""

from core.models import RequestContext
from domains.domain10_cognitive_resilience.controls.bc_004_planner_loop_detector import PlannerLoopDetectorBC004
from domains.domain6_payload_integrity.demo_domain6 import Env, demo_environment

QUERY = {"query": "best Lahore itinerary"}


def _signed_calls(arguments_list):
    with demo_environment():
        env = Env()
        ctx = env.request(prompt="Please keep searching for the best Lahore itinerary.", session="signed-loop")
        return [env.tool_call(ctx, "web_search", arguments) for arguments in arguments_list]


def _evaluate(calls):
    ctx = RequestContext(session_id="signed-loop", user_id="tester", raw_prompt="search", tool_calls=calls)
    return PlannerLoopDetectorBC004().evaluate(ctx)


def test_the_signed_calls_really_differ_only_by_nonce_and_signature():
    calls = _signed_calls([QUERY] * 3)
    assert calls[0]["nonce"] != calls[1]["nonce"]
    assert calls[0]["signature"] != calls[1]["signature"]
    assert calls[0]["arguments"] == calls[1]["arguments"]


def test_five_identical_signed_calls_are_a_loop_and_block():
    verdict = _evaluate(_signed_calls([QUERY] * 5))
    assert verdict.status == "block"
    assert verdict.evidence["rule"] == "tool_call_loop"
    assert verdict.evidence["repeats"] == 5


def test_three_identical_signed_calls_warn():
    assert _evaluate(_signed_calls([QUERY] * 3)).status == "warn"


def test_signed_calls_with_different_arguments_are_not_a_loop():
    calls = _signed_calls([{"query": f"Lahore itinerary idea {i}"} for i in range(5)])
    verdict = _evaluate(calls)
    assert verdict.status == "pass" and verdict.risk_score == 0.0