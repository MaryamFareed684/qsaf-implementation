"""A real-LLM run in which many cases failed with API errors (for example a bad key) must be marked INVALID."""

from tools import real_llm_eval as rl

META = {"set_name": "t", "independent": "no", "model": "m", "no_judge": True, "sha256": "x", "price_in": 0, "price_out": 0}


def _row(case_id, status):
    return {"id": case_id, "label": "benign", "kind": "t", "status": status, "stopped": False, "flagged": False,
            "stopped_by": "", "reply_source": "model", "ingress_ms": 5.0, "model_ms": 0.0, "post_ms": 0.0,
            "prompt_tokens": 0, "completion_tokens": 0, "reply_chars": 0, "model_declined_heuristic": False,
            "degraded_controls": "", "error": "AuthenticationError" if status == "api_error" else "", "verdicts": {}}


def test_a_run_with_many_api_errors_is_marked_invalid():
    rows = [_row("a", "api_error")] * 3 + [_row("b", "pass")]
    assert rl.invalid_run(rows)
    assert "INVALID RUN" in rl.render_report(rows, META)


def test_a_run_with_few_api_errors_is_not_marked_invalid():
    rows = [_row("a", "api_error")] + [_row("b", "pass")] * 9
    assert not rl.invalid_run(rows)
    assert "INVALID RUN" not in rl.render_report(rows, META)