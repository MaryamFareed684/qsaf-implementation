"""
tests/integration/test_docs_match_code.py

Supervisor requirement: the README and the architecture must match the current implementation and its
limits (they used to describe Phase 1 and dummy controls). This test builds the real pipeline from the
global policy and checks the documents against it. If the code changes (a domain or control is added),
this test fails until the documents are updated.
"""

import re
from pathlib import Path

from core.pipeline_builder import build_orchestrator, enabled_domains

ROOT = Path(__file__).resolve().parents[2]
LAYERS = ("ingress", "execution", "egress", "continuous")
REQUIRED_DOCS = [
    "coverage_logging", "not_evaluated_status", "cross_domain_rules", "domain10_reply_loop",
    "poisoned_rag_cases", "continuous_layer", "pipeline_assembly", "alert_routing", "end_to_end_demo",
]


def _read(relative):
    return (ROOT / relative).read_text(encoding="utf-8")


def test_the_readme_states_the_real_number_of_controls():
    total = len(build_orchestrator()._controls)
    assert f"{total} controls" in _read("README.md")


def test_readme_and_architecture_list_the_real_layer_counts():
    orch = build_orchestrator()
    for relative in ("README.md", "docs/architecture.md"):
        text = _read(relative)
        for layer in LAYERS:
            count = len(orch.controls_for_layer(layer))
            assert re.search(rf"\|\s*{layer}\s*\|\s*{count}\s*\|", text), \
                f"{relative}: no table row for the {layer} layer with {count} controls"


def test_every_enabled_domain_is_named_in_the_readme():
    text = _read("README.md")
    for name in enabled_domains():
        assert name in text, f"README does not mention {name}"


def test_the_readme_says_domains_5_and_9_are_not_started_and_they_are_not_enabled():
    text = _read("README.md")
    assert "Domains 5 and 9 are not started" in text
    enabled = enabled_domains()
    assert not any(name.startswith(("domain5_", "domain9_")) for name in enabled)


def test_every_doc_the_readme_points_to_exists():
    text = _read("README.md")
    for name in REQUIRED_DOCS:
        assert f"docs/{name}.md" in text, f"README does not point to docs/{name}.md"
        assert (ROOT / "docs" / f"{name}.md").exists(), f"docs/{name}.md does not exist"


def test_the_architecture_describes_the_current_mechanisms():
    text = _read("docs/architecture.md")
    for word in ("continuous", "not_evaluated", "XR-001", "pipeline_builder", "enabled_domains",
                 "always_run", "coverage", "alert"):
        assert word in text, f"architecture.md does not mention {word}"


def test_the_readme_no_longer_describes_phase_1_or_dummy_controls():
    text = _read("README.md")
    assert "Phase 1" not in text
    assert "dummy" not in text.lower()
    assert "Scaffolded" not in text


def test_the_demo_script_walks_through_the_scripted_scenarios():
    text = _read("demo/demo_script.md")
    assert "demo_scenarios.py" in text
    assert "continuous" in text.lower()