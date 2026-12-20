r"""
demo/demo_agent.py

The demo entry point: a tiny toy "agent" wrapped by the full QSAF pipeline (Domains 1, 2, 3, 4, 6, 7 and 10,
built from enabled_domains in config/global_policy.yaml). The reply is a fixed template, not a real model.

Run:
    py demo\demo_agent.py               interactive: type a message
    py demo\demo_agent.py --scenarios   scripted end-to-end scenarios (see demo_scenarios.py)
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.models import RequestContext
from core.pipeline_builder import build_orchestrator
from domains.domain6_payload_integrity.demo_domain6 import demo_environment


def build_qsaf_orchestrator():
    """Built from the global policy, so listing a domain there really switches it on."""
    return build_orchestrator()


def fake_llm_response(prompt: str) -> str:
    """Stand-in for a real LLM call; replace with an actual API call later."""
    return f"[demo agent response to]: {prompt[:80]}"


def _report(layer, result):
    print(f"[{layer.capitalize()} check] status={result.final_status} risk={result.overall_risk_score}")
    for control_id in result.coverage.get("alerts", []):
        print(f"  -> ALERT for a human reviewer: {control_id} escalated.")


def _process_request(orchestrator, ctx, user_input):
    ingress_result = orchestrator.run_layer("ingress", ctx)
    print()
    _report("ingress", ingress_result)
    if ingress_result.final_status == "block":
        print(f"  -> BLOCKED by {ingress_result.blocked_by}. Request rejected.")
        return

    # In a real agent, tool calls would happen here and populate ctx.tool_calls
    execution_result = orchestrator.run_layer("execution", ctx)
    _report("execution", execution_result)
    if execution_result.final_status == "block":
        print(f"  -> BLOCKED by {execution_result.blocked_by}. Tool use rejected.")
        return

    ctx.metadata["domain7_rag_used"] = False  # this toy agent does not retrieve documents
    ctx.agent_output = fake_llm_response(user_input)

    egress_result = orchestrator.run_layer("egress", ctx)
    _report("egress", egress_result)
    if egress_result.final_status == "block":
        print(f"  -> Response BLOCKED by {egress_result.blocked_by}.")
        return

    print(f"\nAgent > {ctx.agent_output}")


def _run_continuous(orchestrator, ctx):
    """The continuous layer (PY-006 hash chain, PY-007 escalation) runs after EVERY request, also blocked ones."""
    if orchestrator.controls_for_layer("continuous"):
        _report("continuous", orchestrator.run_layer("continuous", ctx))


def run_demo():
    orchestrator = build_qsaf_orchestrator()
    print("=" * 60)
    print(" QSAF DEMO AGENT - Domains 1, 2, 3, 4, 6, 7 and 10")
    print(" A toy agent: the reply is a fixed template, not a real model.")
    print(" PI-002 uses the external judge when GROQ_API_KEY is set (your prompts then leave this machine).")
    print(" Type a message. Type 'quit' to exit.")
    print("=" * 60)

    session_id = "demo-session-1"

    with demo_environment():   # a clearly FAKE signing key, only when no real key is set
        while True:
            user_input = input("\nUser > ")
            if user_input.strip().lower() == "quit":
                break

            ctx = RequestContext(session_id=session_id, user_id="demo-user", raw_prompt=user_input)
            _process_request(orchestrator, ctx, user_input)
            _run_continuous(orchestrator, ctx)


if __name__ == "__main__":
    if "--scenarios" in sys.argv[1:]:
        from demo import demo_scenarios
        sys.exit(demo_scenarios.main([a for a in sys.argv[1:] if a != "--scenarios"]))
    run_demo()