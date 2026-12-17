"""
domains/domain8_data_governance/controls/dg_003_data_classification_tagging.py

QSAF-DG-003: Data classification tagging (auditable, egress).
Technique: policy-driven pattern rules + label inheritance + a "raise only" manual override.

What it does, in plain words:
  It tags the prompt, the reply and the whole exchange with a sensitivity label:
      public < internal < confidential < restricted
  - Personal data such as an email or phone number makes data "confidential".
  - Secrets and financial or national identifiers (API keys, passwords, card numbers checked with the Luhn formula,
    CNIC / SSN, IBAN) make data "restricted".
  - A reply inherits the highest label of the retrieved documents it was built from.
  - The host may supply a manual label, but it can only RAISE the label. A manual label lower than what was
    detected is refused and reported (a downgrade attempt could be used to shorten retention or hide data).
  The labels drive the retention periods of DG-001, DG-002 and DG-007.

Statuses: pass; warn when the data is at or above warn_at_label (it needs special handling) or a downgrade was refused.
Evidence holds labels and match COUNTS per category, never the matched text.
"""

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain8_data_governance.common import DOMAIN_NAME, classify_context, label_rank, load_policy

POLICY_KEY = "dg_003_classification_tagging"


class DataClassificationTaggingDG003(Control):
    control_id = "DG-003"
    domain = DOMAIN_NAME
    layer = "egress"

    def evaluate(self, ctx: RequestContext) -> Verdict:
        gov, cfg = load_policy(POLICY_KEY)
        if not gov or not cfg:
            return self._verdict("warn", 0.5, f"DG-003 policy section '{POLICY_KEY}' (or 'governance') is missing from policy.yaml; data was not tagged.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "DG-003 is disabled in policy.yaml.", {})
        try:
            labels = gov["classification"]["labels"]
            warn_at = str(cfg["warn_at_label"])
            warn_downgrade = bool(cfg["warn_on_downgrade_attempt"])
            if warn_at not in labels:
                raise ValueError("warn_at_label is not a known label")
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"DG-003 policy values are invalid ({type(exc).__name__}); data was not tagged.", {})

        info = classify_context(ctx, gov)
        invalid = sorted(set(info.prompt.invalid_rules + (info.response.invalid_rules if info.response else [])))
        evidence = {
            "prompt_label": info.prompt_label, "response_label": info.response_label, "overall_label": info.overall,
            "prompt_categories": info.prompt.categories, "response_categories": info.response.categories if info.response else {},
            "inherited_from_documents": info.docs_label, "manual_label": info.manual_label, "downgrade_refused": info.downgrade_refused,
        }
        if invalid:
            evidence["invalid_rules"] = invalid

        found = dict(info.prompt.categories)
        if info.response:
            for category, count in info.response.categories.items():
                found[category] = found.get(category, 0) + count
        detail = ", ".join(f"{category} x{count}" for category, count in sorted(found.items())) or "no sensitive patterns"
        summary = f"prompt {info.prompt_label}, reply {info.response_label or 'none'}, overall {info.overall} ({detail})"

        if info.downgrade_refused and warn_downgrade:
            return self._verdict("warn", 0.4, f"A manual label lower than the detected one was refused. Tagged: {summary}.", evidence)
        if label_rank(labels, info.overall) >= label_rank(labels, warn_at):
            return self._verdict("warn", 0.3, f"Data needs special handling. Tagged: {summary}.", evidence)
        return self._verdict("pass", 0.0, f"Tagged: {summary}.", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
