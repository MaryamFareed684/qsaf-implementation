"""
tests/integration/test_domain_readmes.py

Every domain in the pipeline must have its own README (the implementation guide, stage 10) that names every
control of that domain. Domain 6 had no README until this test was added.
"""

import os

import pytest

from core.pipeline_builder import enabled_domains, load_domain_controls

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOMAINS = enabled_domains()


def _readme(folder):
    return os.path.join(ROOT, "domains", folder, "README.md")


@pytest.mark.parametrize("folder", DOMAINS)
def test_every_enabled_domain_has_a_readme(folder):
    assert os.path.exists(_readme(folder)), f"domains/{folder}/README.md does not exist"


@pytest.mark.parametrize("folder", DOMAINS)
def test_each_readme_names_every_control_of_its_domain(folder):
    if not os.path.exists(_readme(folder)):
        pytest.fail(f"domains/{folder}/README.md does not exist")
    with open(_readme(folder), encoding="utf-8") as handle:
        text = handle.read()
    missing = [c.control_id for c in load_domain_controls(folder) if c.control_id not in text]
    assert not missing, f"domains/{folder}/README.md does not mention {missing}"