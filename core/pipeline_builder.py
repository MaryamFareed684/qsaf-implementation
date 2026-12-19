"""
core/pipeline_builder.py

Builds the Orchestrator from enabled_domains in config/global_policy.yaml, so the list is the single
place that decides which domains are part of the pipeline. The demo agent and the integration test use
the same function.

Rules:
- every entry must be a domain folder name such as "domain6_payload_integrity";
- an unknown domain, a duplicate, or a missing / empty list is a clear PipelineConfigError, never a
  silent skip;
- controls are registered in the order of the list (the order inside a layer is the run order).
"""

import importlib
import re

from core.orchestrator import Orchestrator
from core.policy_loader import load_global_policy

_DOMAIN_FOLDER = re.compile(r"^domain\d+_[a-z0-9_]+$")


class PipelineConfigError(ValueError):
    """The pipeline cannot be built from the global policy."""


def enabled_domains() -> list:
    policy = load_global_policy()
    names = policy.get("enabled_domains") if isinstance(policy, dict) else None
    if (not isinstance(names, list) or not names
            or not all(isinstance(name, str) and name.strip() for name in names)):
        raise PipelineConfigError(
            "enabled_domains in config/global_policy.yaml must be a non-empty list of domain folder names")
    names = [name.strip() for name in names]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise PipelineConfigError(f"enabled_domains lists {', '.join(duplicates)} more than once")
    return names


def load_domain_controls(name: str) -> list:
    if not _DOMAIN_FOLDER.match(name):
        raise PipelineConfigError(f"'{name}' in enabled_domains is not a domain folder name (for example domain6_payload_integrity)")
    try:
        module = importlib.import_module(f"domains.{name}.controls")
    except ModuleNotFoundError as exc:
        raise PipelineConfigError(
            f"enabled_domains lists '{name}' but domains/{name}/controls could not be imported ({exc})") from exc
    controls = getattr(module, "ALL_CONTROLS", None)
    if not isinstance(controls, list) or not controls:
        raise PipelineConfigError(f"domains/{name}/controls has no ALL_CONTROLS list with controls in it")
    return controls


def build_orchestrator(domains=None) -> Orchestrator:
    """domains: optional list of domain folder names (tests); default is enabled_domains of the global policy."""
    names = list(domains) if domains is not None else enabled_domains()
    orchestrator = Orchestrator()
    for name in names:
        for control in load_domain_controls(name):
            orchestrator.register(control)
    return orchestrator