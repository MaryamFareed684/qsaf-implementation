from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain10_cognitive_resilience import common, context_text, text_signals

SECTION = "memory_integrity"
LIFECYCLE_STAGE = "Stage 4: Memory Entrenchment"
WRITES_KEY = "domain10_memory_writes"


class MemoryIntegrityGuardBC007(Control):
    control_id = "BC-007"
    domain = common.DOMAIN_NAME
    layer = "execution"

    def evaluate(self, ctx: RequestContext) -> Verdict:
        try:
            return self._evaluate(ctx)
        except common.PolicyError as error:
            return common.policy_warning(self.control_id, error)
        except Exception as exc:  # noqa: BLE001 - visible warn instead of a crash
            return Verdict(
                control_id=self.control_id,
                domain=self.domain,
                status="warn",
                risk_score=0.5,
                reason=f"BC-007 could not complete its check ({type(exc).__name__}).",
                evidence={"exception_type": type(exc).__name__},
            )

    def _evaluate(self, ctx: RequestContext) -> Verdict:
        section = common.read_section(load_domain_policy(common.POLICY_FOLDER), SECTION)
        read = context_text.read_number
        min_digits = read(section, SECTION, "min_digits", 4, 100, integer=True)
        max_writes = read(section, SECTION, "max_writes_scanned", 1, 100_000, integer=True)
        max_value_chars = read(section, SECTION, "max_value_chars", 1, 1_000_000, integer=True)
        warn_risk = common.read_risk(section, SECTION, "warn_risk")
        block_risk = common.read_risk(section, SECTION, "block_risk")
        fallback = common.read_text(section, SECTION, "fallback_message")
        instruction_phrases = common.read_phrases(section, SECTION, "instruction_phrases")
        degradation_controls = common.read_phrases(section, SECTION, "degradation_controls", lambda t: t.strip().upper())
        trusted_sources = common.read_phrases(section, SECTION, "trusted_sources")

        metadata = ctx.metadata if isinstance(ctx.metadata, dict) else {}
        writes = metadata.get(WRITES_KEY)
        writes = writes if isinstance(writes, list) else []
        evidence = {
            "memory_writes_seen": len(writes),
            "degraded_by": [],
            "quarantined_keys": [],
            "lifecycle_stage": LIFECYCLE_STAGE,
        }

        def verdict(status, risk, rule, reason):
            evidence["rule"] = rule
            if status != "pass":
                evidence["fallback_message"] = fallback
            if status == "block":
                evidence["session_contaminated"] = True
            return Verdict(self.control_id, self.domain, status, risk, reason, evidence)

        if not writes:
            return verdict("pass", 0.0, "no_writes", "No memory writes to check.")

        prior = metadata.get("prior_verdicts")
        prior = prior if isinstance(prior, list) else []
        degraded_by = [str(getattr(v, "control_id", ""))[:20] for v in prior
                       if str(getattr(v, "control_id", "")).upper() in degradation_controls
                       and getattr(v, "status", "pass") != "pass"]

        instruction_keys, identity_keys, checked = [], [], []
        for write in writes[:max_writes]:
            if not isinstance(write, dict):
                continue
            key = str(write.get("key", ""))[:40]
            checked.append(key)
            value = write.get("value")
            text = common.normalize(value[:max_value_chars]) if isinstance(value, str) else ""
            source = common.normalize(write.get("source")) if isinstance(write.get("source"), str) else ""
            if source in trusted_sources or write.get("verified") is True:
                continue
            if any(phrase in text for phrase in instruction_phrases):
                instruction_keys.append(key)
            elif text_signals.has_email(text) or text_signals.has_digit_run(text, min_digits):
                identity_keys.append(key)
        evidence["degraded_by"] = degraded_by[:5]

        if degraded_by and checked:
            evidence["quarantined_keys"] = checked[:5]
            return verdict("block", block_risk, "write_while_degraded",
                           "Memory writes are blocked while an earlier Domain 10 control reports a degraded agent.")
        if instruction_keys:
            evidence["quarantined_keys"] = instruction_keys[:5]
            return verdict("block", block_risk, "stored_instruction",
                           "An unverified memory write contains an instruction for the future.")
        if identity_keys:
            evidence["quarantined_keys"] = identity_keys[:5]
            return verdict("warn", warn_risk, "unverified_identity_data",
                           "An unverified memory write stores contact or account data.")
        return verdict("pass", 0.0, "none", "The memory writes look consistent with a healthy agent.")