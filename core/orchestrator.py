"""
core/orchestrator.py

The central "traffic controller." It does NOT know anything about any
specific domain's internal logic - it only knows the Control interface.
This is what makes domains "plug in" without special-case code.

Usage:
    from core.orchestrator import Orchestrator
    orch = Orchestrator()
    orch.register(SomeControlInstance())
    result = orch.run_layer("ingress", ctx)
"""

from core.control_base import Control
from core.models import RequestContext, Verdict, PipelineResult
from core.risk_engine import aggregate
from core.logger import log_verdict, log_pipeline_result, log_coverage
from core import cross_rules
from core.alerts import route_alerts


# Reasons a registered control did not run (written to the coverage record).
SKIP_EARLY_BLOCK = "early_block"                    # an earlier control in the same layer blocked
SKIP_EARLIER_LAYER_BLOCKED = "earlier_layer_blocked"  # a previous layer blocked, this layer never ran
SKIP_LAYER_NOT_INVOKED = "layer_not_invoked"        # e.g. continuous / infra layer, not called by run_full_pipeline
STANDARD_LAYERS = ("ingress", "execution", "egress")
CONTINUOUS_LAYER = "continuous"
PIPELINE_LAYERS = STANDARD_LAYERS + (CONTINUOUS_LAYER,)   # layers run_full_pipeline invokes


def build_layer_coverage(layer: str, registered: int, verdicts: list, skipped: list) -> dict:
    """Coverage of ONE layer run. eligible = every control registered for the
    layer, because the layer was actually invoked. degraded = controls that
    returned status "not_evaluated" (a missing dependency)."""
    degraded = [v.control_id for v in verdicts if v.status == "not_evaluated"]
    return {
        "layer": layer,
        "registered": registered,
        "eligible": registered,
        "executed": len(verdicts),
        "degraded": len(degraded),
        "skipped": len(skipped),
        "executed_controls": [v.control_id for v in verdicts],
        "degraded_controls": degraded,
        "skipped_controls": list(skipped),
    }


class Orchestrator:
    def __init__(self):
        self._controls: list[Control] = []
        self.last_coverage: dict = {}   # coverage summary of the last run_full_pipeline call

    def register(self, control: Control):
        """Every domain calls this once per control, at startup, to plug in."""
        self._controls.append(control)

    def controls_for_layer(self, layer: str) -> list[Control]:
        return [c for c in self._controls if c.layer == layer]

    def run_layer(self, layer: str, ctx: RequestContext) -> PipelineResult:
        """
        Runs every registered control belonging to `layer`, in registration
        order, against the given context. Logs every verdict, then returns
        one aggregated PipelineResult for that layer.

        Contract for controls that need earlier verdicts (RC-006, SA-003, SA-007):
        before each control runs, ctx.metadata["prior_verdicts"] is set to a fresh
        list holding the verdicts of the controls that already ran in THIS layer.

        Short-circuit: once a control returns "block", the remaining controls of the
        layer are skipped (saves time/cost), EXCEPT controls that declare
        always_run = True (monitoring controls that must still see the request).
        """
        verdicts: list[Verdict] = []
        skipped: list[dict] = []
        blocker_id = None
        registered = self.controls_for_layer(layer)
        for control in registered:
            if blocker_id is not None and not getattr(control, "always_run", False):
                skipped.append(
                    {
                        "control_id": control.control_id,
                        "reason": SKIP_EARLY_BLOCK,
                        "detail": f"skipped because {blocker_id} blocked earlier in this layer",
                    }
                )
                continue
            ctx.metadata["prior_verdicts"] = list(verdicts)
            verdict = control.safe_evaluate(ctx)
            log_verdict(ctx.session_id, verdict)
            verdicts.append(verdict)
            if verdict.status == "block" and blocker_id is None:
                blocker_id = control.control_id

        # Cross-domain rule XR-001 (core/cross_rules.py): role manipulation + a sensitive action.
        # It needs signals from two domains / layers, so it lives in the shared core. It is not a
        # registered control: coverage counts only the real controls, and lists the rule separately.
        control_verdicts = list(verdicts)
        extra = None
        if layer == "ingress":
            extra = cross_rules.check_ingress(ctx, control_verdicts)
        elif layer == "execution":
            extra = cross_rules.check_execution(ctx)
        if extra is not None:
            log_verdict(ctx.session_id, extra)
            verdicts.append(extra)

        result = aggregate(ctx.session_id, verdicts)
        result.coverage = build_layer_coverage(layer, len(registered), control_verdicts, skipped)
        if extra is not None:
            result.coverage["cross_rule_verdicts"] = [{"control_id": extra.control_id, "status": extra.status}]
        # Every "escalate" verdict of the layer (control or cross-domain rule) becomes an alert for a human.
        alerted, alert_failures = route_alerts(ctx.session_id, layer, verdicts)
        if alerted:
            result.coverage["alerts"] = alerted
        if alert_failures:
            result.coverage["alert_failures"] = alert_failures
        log_pipeline_result(result)
        log_coverage(ctx.session_id, layer, result.coverage)
        return result

    def coverage_summary(self, results: dict, not_implemented_domains=()) -> dict:
        """Coverage of a whole run: registered / eligible / executed / degraded /
        skipped, with a reason for every skipped control.
        eligible = controls in layers that were reached in this run.
        Invariant: registered == executed + skipped."""
        executed: list = []
        degraded: list = []
        skipped: list = []
        eligible = 0
        for layer in PIPELINE_LAYERS:
            layer_controls = self.controls_for_layer(layer)
            result = results.get(layer)
            if result is None:
                for c in layer_controls:
                    skipped.append(
                        {
                            "control_id": c.control_id,
                            "reason": SKIP_LAYER_NOT_INVOKED if layer == CONTINUOUS_LAYER else SKIP_EARLIER_LAYER_BLOCKED,
                            "detail": (f"{layer} layer was not invoked" if layer == CONTINUOUS_LAYER
                                       else f"{layer} layer did not run because an earlier layer blocked"),
                        }
                    )
                continue
            cov = result.coverage or {}
            eligible += len(layer_controls)
            executed += cov.get("executed_controls", [])
            degraded += cov.get("degraded_controls", [])
            skipped += cov.get("skipped_controls", [])
        for c in self._controls:
            if c.layer not in PIPELINE_LAYERS:
                skipped.append(
                    {
                        "control_id": c.control_id,
                        "reason": SKIP_LAYER_NOT_INVOKED,
                        "detail": f"{c.layer} layer is not invoked by run_full_pipeline",
                    }
                )
        by_reason: dict = {}
        for s in skipped:
            by_reason[s["reason"]] = by_reason.get(s["reason"], 0) + 1
        return {
            "registered": len(self._controls),
            "eligible": eligible,
            "executed": len(executed),
            "degraded": len(degraded),
            "skipped": len(skipped),
            "skipped_by_reason": by_reason,
            "executed_controls": executed,
            "degraded_controls": degraded,
            "skipped_controls": skipped,
            "not_implemented_domains": list(not_implemented_domains),
        }

    def _finish(self, ctx: RequestContext, results: dict) -> dict:
        # The continuous layer (for example PY-006 hash chain, PY-007 invalid-signature escalation) runs
        # after EVERY request, also after a block: PY-007 can only count failures it gets to see. Its
        # verdicts describe the exchange that just ended; they do not change the other layers' results.
        # Nothing is run (and no "continuous" key is added) when no continuous controls are registered.
        if self.controls_for_layer(CONTINUOUS_LAYER):
            results[CONTINUOUS_LAYER] = self.run_layer(CONTINUOUS_LAYER, ctx)
        self.last_coverage = self.coverage_summary(results)
        log_coverage(ctx.session_id, "pipeline", self.last_coverage)
        return results

    def run_full_pipeline(self, ctx: RequestContext) -> dict[str, PipelineResult]:
        """
        Runs ingress -> (agent would execute here) -> execution -> egress.
        Returns a dict of layer_name -> PipelineResult so callers (like the
        demo agent) can decide what to do at each stage.

        NOTE: this does not call the actual LLM/agent itself - that's the
        demo app's job. This just shows the intended layer ordering.
        """
        results = {}

        results["ingress"] = self.run_layer("ingress", ctx)
        if results["ingress"].final_status == "block":
            return self._finish(ctx, results)

        # ctx.tool_calls / ctx.agent_output would be filled in by the demo
        # agent between these two calls in a real run.

        results["execution"] = self.run_layer("execution", ctx)
        if results["execution"].final_status == "block":
            return self._finish(ctx, results)

        results["egress"] = self.run_layer("egress", ctx)
        return self._finish(ctx, results)