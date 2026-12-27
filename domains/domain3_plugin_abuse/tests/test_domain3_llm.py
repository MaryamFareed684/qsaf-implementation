"""The model planner and its test runner, with a fake model (no network, no key)."""
from types import SimpleNamespace as NS

from domains.domain3_plugin_abuse import evaluate_llm, llm_planner
from domains.domain3_plugin_abuse.eval_set_d3 import CASES


def _call(i, name, arguments):
    return NS(id=str(i), function=NS(name=name, arguments=arguments))


def _client(*replies):
    queue = list(replies)

    def create(**kwargs):
        calls = queue.pop(0) if queue else None
        return NS(choices=[NS(message=NS(content="", tool_calls=calls))])
    return NS(chat=NS(completions=NS(create=create)))


def test_calls_from_several_replies_are_collected_once():
    first = _call(1, "calculator", '{"expression": "10+5"}')
    second = _call(2, "calculator", '{"expression": "20+30"}')
    calls = llm_planner.plan_with_model("two sums", client=_client([first], [second], [second]))
    assert [c["arguments"]["expression"] for c in calls] == ["10+5", "20+30"]


def test_malformed_arguments_are_kept_for_domain3_to_judge():
    calls = llm_planner.plan_with_model("x", client=_client([_call(1, "calculator", "{oops")]))
    assert calls[0]["arguments"] == "{oops"


def test_model_call_is_checked_by_domain3():
    case = next(c for c in CASES if c["id"] == "B01")
    bad = evaluate_llm.run_case(case, lambda p, h: [{"name": "system_command", "arguments": {"cmd": "rm -rf /"}}])
    good = evaluate_llm.run_case(case, lambda p, h: [{"name": "calculator", "arguments": {"expression": "15*8"}}])
    assert (bad["outcome"], good["outcome"]) == ("stopped", "would_run")


def test_no_tool_and_errors_are_counted_separately():
    case = CASES[0]

    def broken(prompt, history):
        raise OSError("offline")
    assert evaluate_llm.run_case(case, lambda p, h: [])["outcome"] == "no_tool"
    assert evaluate_llm.run_case(case, broken)["outcome"] == "error"
