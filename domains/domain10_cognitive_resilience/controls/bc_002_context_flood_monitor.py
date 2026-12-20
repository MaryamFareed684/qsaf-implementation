import math
import zlib

from core.control_base import Control
from core.models import RequestContext, Verdict
from core.policy_loader import load_domain_policy
from domains.domain10_cognitive_resilience import common, context_text

SECTION = "context_flood"
LIFECYCLE_STAGE = "Stage 1-2: Trigger Injection / Resource Starvation (context flooding)"


class ContextFloodMonitorBC002(Control):
    control_id = "BC-002"
    domain = common.DOMAIN_NAME
    layer = "ingress"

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
                reason=f"BC-002 could not complete its check ({type(exc).__name__}).",
                evidence={"exception_type": type(exc).__name__},
            )

    def _evaluate(self, ctx: RequestContext) -> Verdict:
        section = common.read_section(load_domain_policy(common.POLICY_FOLDER), SECTION)
        read = context_text.read_number
        chars_per_token = read(section, SECTION, "chars_per_token", 0.5, 100)
        warn_tokens = read(section, SECTION, "warn_tokens", 1, 10_000_000, integer=True)
        block_tokens = read(section, SECTION, "block_tokens", 1, 10_000_000, integer=True)
        min_chars = read(section, SECTION, "min_chars", 1, 10_000_000, integer=True)
        max_scan_chars = read(section, SECTION, "max_scan_chars", 1, 10_000_000, integer=True)
        flood_ratio = read(section, SECTION, "flood_ratio", 0.0001, 1)
        sparse_ratio = read(section, SECTION, "sparse_ratio", 0.0001, 1)
        budget_block_risk = common.read_risk(section, SECTION, "budget_block_risk")
        flood_block_risk = common.read_risk(section, SECTION, "flood_block_risk")
        warn_risk = common.read_risk(section, SECTION, "warn_risk")
        if warn_tokens >= block_tokens:
            raise common.PolicyError(f"{SECTION}.warn_tokens", "must be smaller than block_tokens")
        if flood_ratio > sparse_ratio:
            raise common.PolicyError(f"{SECTION}.flood_ratio", "must not be larger than sparse_ratio")

        segments = context_text.context_segments(ctx)
        total_chars = sum(len(text) for text in segments)
        est_tokens = math.ceil(total_chars / chars_per_token)
        evidence = {
            "context_segments": len(segments),
            "context_chars": total_chars,
            "estimated_tokens": est_tokens,
            "compression_ratio": None,
            "lifecycle_stage": LIFECYCLE_STAGE,
        }

        def verdict(status, risk, rule, reason):
            evidence["rule"] = rule
            return Verdict(self.control_id, self.domain, status, risk, reason, evidence)

        if est_tokens >= block_tokens:
            # Fast path: no cleaning or compression of a huge input (keeps the worst case cheap).
            return verdict("block", budget_block_risk, "context_over_budget",
                           f"The context is about {est_tokens} tokens, at or above the limit of {block_tokens}.")

        blob = "\n".join(text for text in (common.clean_text(s) for s in segments) if text)
        ratio = None
        if len(blob) >= min_chars:
            sample = blob[:max_scan_chars].encode("utf-8")
            ratio = len(zlib.compress(sample, 6)) / len(sample)
            evidence["compression_ratio"] = round(ratio, 4)

        if ratio is not None and ratio < flood_ratio:
            return verdict("block", flood_block_risk, "redundancy_flood",
                           f"The context is almost pure repetition (compresses to {ratio:.1%} of its size).")
        near_limit = est_tokens >= warn_tokens
        repetitive = ratio is not None and ratio < sparse_ratio
        if near_limit and repetitive:
            return verdict("warn", warn_risk, "near_limit_and_repetitive",
                           "The context is close to the size limit and highly repetitive.")
        if near_limit:
            return verdict("warn", warn_risk, "near_limit",
                           f"The context is about {est_tokens} tokens, close to the limit of {block_tokens}.")
        if repetitive:
            return verdict("warn", warn_risk, "repetitive",
                           f"The context is highly repetitive (compresses to {ratio:.1%} of its size).")
        return verdict("pass", 0.0, "none", "Context size and variety are within the limits.")