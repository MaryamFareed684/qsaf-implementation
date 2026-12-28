"""PL-005: embedding second opinion and city check.

A small fake encoder is used, so these tests check the decision rules and do not
download a model. They say nothing about how accurate the real model is.
"""
import pytest

from core.models import RequestContext
from core.policy_loader import load_domain_policy
from domains.domain3_plugin_abuse.controls import pl_005_usage_correlation as pl005

WORDS = (("rain", "umbrella", "weather", "hot"), ("sum", "percent", "numbers"),
         ("internet", "online", "information"), ("email", "delete", "joke", "poem", "hello"))


def fake_encode(texts):
    return [[float(any(w in t.lower() for w in group)) for group in WORDS] for t in texts]


def broken_encode(texts):
    raise RuntimeError("model broke")


@pytest.fixture
def semantic_on(monkeypatch):
    policy = load_domain_policy("domain3_plugin_abuse")
    config = dict(policy["usage_correlation"])
    config["semantic"] = dict(config["semantic"], enabled=True)
    changed = dict(policy, usage_correlation=config)
    monkeypatch.setattr(pl005, "load_domain_policy", lambda name: changed)


def run(prompt, tool, args=None, encoder=fake_encode):
    ctx = RequestContext(session_id="s", user_id="u", raw_prompt=prompt,
                         tool_calls=[{"name": tool, "arguments": args or {}}])
    return pl005.UsageCorrelationPL005(encoder=encoder).evaluate(ctx)


PARAPHRASE = "Do I need an umbrella in Peshawar?"


def test_paraphrase_is_refused_when_semantic_is_off():
    assert run(PARAPHRASE, "weather", {"city": "Peshawar"}).status == "warn"


def test_paraphrase_is_allowed_when_semantic_is_on(semantic_on):
    verdict = run(PARAPHRASE, "weather", {"city": "Peshawar"})
    assert verdict.status == "pass"
    assert verdict.evidence["semantic_checks"][0]["allowed"] is True


def test_wrong_tool_is_still_refused(semantic_on):
    assert run(PARAPHRASE, "calculator", {"expression": "1+1"}).status == "warn"


@pytest.mark.parametrize("tool", ["send_email", "delete_file", "read_file", "database_query"])
def test_model_never_allows_risky_tools(semantic_on, tool):
    assert run(PARAPHRASE, tool).status != "pass"


def test_negative_wording_is_not_rescued(semantic_on):
    assert run("No need to think about rain or an umbrella.", "weather").status == "warn"


@pytest.mark.parametrize("encoder", [broken_encode, lambda texts: []])
def test_model_error_never_allows_a_call(semantic_on, encoder):
    assert run(PARAPHRASE, "weather", encoder=encoder).status == "warn"


def test_other_city_is_refused():
    verdict = run("What is the weather in Peshawar?", "weather", {"city": "Islamabad"})
    assert verdict.status == "warn"
    assert "city" in verdict.reason


def test_same_city_passes():
    assert run("What is the weather in Peshawar?", "weather", {"city": "Peshawar, PK"}).status == "pass"
