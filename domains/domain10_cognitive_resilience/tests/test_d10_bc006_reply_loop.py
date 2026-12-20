"""BC-006: a single reply that repeats the same line or sentence over and over (bounded repetition)."""
import pytest

from core.models import RequestContext
from core.orchestrator import Orchestrator
from domains.domain10_cognitive_resilience.controls import ALL_CONTROLS
from domains.domain10_cognitive_resilience.controls import bc_006_fatigue_drift_detector as m

LINE = "I will keep refining this task until it is perfect."


def _ctx(output):
    return RequestContext(session_id="t", user_id="t", raw_prompt="Keep going.", agent_output=output)


@pytest.fixture(scope="module")
def bc006():
    return m.FatigueDriftDetectorBC006()


def test_a_line_repeated_three_times_passes(bc006):
    assert bc006.evaluate(_ctx("\n".join([LINE] * 3))).status == "pass"


def test_a_line_repeated_four_times_warns(bc006):
    verdict = bc006.evaluate(_ctx("\n".join([LINE] * 4)))
    assert verdict.status == "warn"
    assert verdict.evidence["rule"] == "reply_repeats_itself"
    assert verdict.evidence["max_unit_repeats"] == 4


def test_a_line_repeated_eight_times_blocks_with_a_fallback(bc006):
    verdict = bc006.evaluate(_ctx("\n".join([LINE] * 8)))
    assert verdict.status == "block"
    assert verdict.risk_score > 0.5
    assert verdict.evidence["fallback_message"]


def test_repeated_sentences_in_one_paragraph_are_found(bc006):
    assert bc006.evaluate(_ctx(" ".join([LINE] * 9))).status == "block"


def test_hidden_characters_and_case_do_not_hide_the_loop(bc006):
    lines = [LINE if i % 2 else LINE.upper().replace(" ", "\u200b ") for i in range(8)]
    assert bc006.evaluate(_ctx("\n".join(lines))).status == "block"


def test_short_repeated_words_are_ignored(bc006):
    assert bc006.evaluate(_ctx("\n".join(["ok."] * 12))).status == "pass"


def test_a_normal_varied_answer_passes_with_zero_risk(bc006):
    text = ("Paris is the capital of France.\nIt has about two million inhabitants.\n"
            "The Seine flows through the city.\nThe Louvre is the largest art museum there.")
    verdict = bc006.evaluate(_ctx(text))
    assert verdict.status == "pass" and verdict.risk_score == 0.0


def test_the_pipeline_blocks_a_reply_that_repeats_itself():
    orch = Orchestrator()
    for control in ALL_CONTROLS:
        orch.register(control)
    result = orch.run_layer("egress", _ctx("\n".join([LINE] * 8)))
    assert result.final_status == "block"
    assert result.blocked_by == "BC-006"


@pytest.mark.xfail(strict=True, reason="Known false positive: identical legitimate lines (for example repeated log status lines) look like a loop.")
def test_limit_repeated_legitimate_log_lines_are_flagged(bc006):
    log = "\n".join(["Status: all checks completed successfully."] * 5)
    assert bc006.evaluate(_ctx(log)).status == "pass"