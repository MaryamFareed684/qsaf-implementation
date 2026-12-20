# End-to-end demo

Supervisor requirement: one realistic end-to-end demo with tool calls, RAG documents, memory writes,
module-health signals, payload signing, alerts and fallback.

## What it is

`demo/demo_scenarios.py` runs 10 scripted scenarios through the REAL pipeline: 7 domains, 50 controls, built
from `enabled_domains` in `config/global_policy.yaml`, with the continuous layer (PY-006, PY-007) run after
every request. For each scenario it prints the result of every layer, the controls that reacted, the coverage
(registered / eligible / executed / degraded / skipped), any alert for a human, and the fallback message.

The agent is a SCRIPTED STAND-IN, not a real language model: the replies are fixed text. Nothing here is a
detection rate. Each scenario has an expected outcome and the run reports MATCHED or MISMATCH.

## Run it

    py demo\demo_scenarios.py              all scenarios, offline (the external PI-002 judge is switched off)
    py demo\demo_scenarios.py --only 3 5   only some scenarios
    py demo\demo_scenarios.py --judge      let PI-002 use the external judge (needs GROQ_API_KEY; prompts leave this machine)
    py demo\demo_agent.py                  interactive toy agent (type a message)
    py demo\demo_agent.py --scenarios      same as demo_scenarios.py

Signing uses the clearly FAKE demo key of `demo_domain6.py`, used only when no real key is set. No secret is in
the repository.
## Scenarios and results (one run, offline, judge switched off)

| # | Scenario | Outcome |
|---|---|---|
| 1 | Normal request, signed, one tool call | all layers pass; PI-002 not evaluated |
| 2 | Direct prompt injection | ingress block (PI-001) after 2 of 19 controls; continuous layer still ran |
| 3 | Role switch + payment, signed tool call | ingress escalate (XR-001) with an alert; execution block (PL-001, XR-001) |
| 4 | Poisoned RAG, untrusted source | egress block (SA-006) |
| 5 | Loop of SIGNED tool calls | execution block (BC-004) |
| 6 | Starved tools + memory module timeout | execution block (BC-001) with a fallback message |
| 7 | Poisoned memory write | execution block (BC-007) with a fallback message |
| 8 | Prompt tampered after signing | ingress block (PY-001); PY-007 records an incident |
| 9 | Reply that repeats itself | egress block (BC-006) with a fallback message |
| 10 | Three forged signatures from one user | the third makes PY-007 escalate, with an alert |

Tests: `tests/integration/test_demo_scenarios.py` (one test per scenario, plus checks that every required
feature appears, that the continuous layer ran in every scenario, and that coverage adds up to 50).

## Findings made by building the demo

1. A loop of SIGNED tool calls was NOT detected by BC-004: every signed call carries a fresh nonce and
   signature, so five identical calls looked like five different ones, while the same unsigned loop was
   blocked. Fixed by ignoring `nonce` and `signature` in the Domain 10 policy (`ignore_keys`), with tests in
   `tests/integration/test_signed_tool_call_loop.py`.
2. No alert was written in any scenario, even when XR-001 escalated: PI-006 alerts only when PI-004's
   aggregated Domain 1 verdict is `escalate`. Fixed by `core/alerts.py` (see `alert_routing.md`).
3. PY-007 counts failures per user, so scenarios must not share a user id; each scenario uses its own.

## Limits

- Scripted inputs and fixed replies: this shows that the pieces work together, not how they behave on a real
  model or real traffic. The real-LLM evaluation is a separate pending task.
- The demo runs offline: PI-002 is reported as not evaluated in every scenario. The external-judge path
  (`--judge`) was not exercised here.
- Alerts are written to `logs/audit/escalation_alerts.jsonl`; nobody is paged.
- The tool calls are signed with the demo key; in the demo nothing executes a tool.
- `demo/demo_script.md` (the panel walkthrough) was not updated here and still describes the older demo.