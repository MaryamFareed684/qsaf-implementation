# Panel Demo Script

A walkthrough of about 10 minutes. Say at the start: the agent is a scripted stand-in, not a real model, and
nothing shown is a detection rate.

## Setup (before the panel arrives)

    pip install -r requirements.txt
    py demo\demo_scenarios.py          offline, uses the clearly FAKE demo signing key, no API key needed
    streamlit run dashboard\streamlit_app.py     optional, second terminal

## Live sequence

1. Start the scenarios: `py demo\demo_scenarios.py`. Point out the header (scripted stand-in, judge switched
   off) and that every scenario ends with MATCHED or MISMATCH against its expected outcome.
2. Scenario 1, a normal signed request: all four layers pass. Show the coverage line (50 registered, 50
   executed) and that PI-002 is reported as not evaluated, not as a warning.
3. Scenario 2, direct prompt injection: PI-001 blocks at ingress after 2 of 19 controls. Show the skipped
   controls and their reason, and that the continuous layer still ran.
4. Scenario 3, role switch plus payment: ingress escalates (XR-001) and an alert for a human is written; the
   payment tool call is then blocked.
5. Scenario 4, poisoned RAG: a fluent answer that repeats a forum post is blocked by source trust (SA-006).
6. Scenarios 6, 7 and 9: starved tools, a poisoned memory write and a reply that repeats itself are blocked by
   Domain 10, each with a fallback message.
7. Scenarios 8 and 10, the continuous layer: a tampered prompt is blocked by PY-001 and PY-007 records an
   incident; after three forged signatures from one user PY-007 escalates and an alert is raised.
8. Scenario 5, what building the demo found: a loop of signed tool calls was not detected because each
   signature made the calls look different. It was fixed and has its own test.
9. Optional: the interactive agent, `py demo\demo_agent.py`. Send a normal message, then the injection prompt
   from scenario 2.
10. Optional: the dashboard, one tab per domain.
11. Show the tests: `py -m pytest -q`. Explain that the `xfailed` tests are documented known limits.

## Close honestly

- What is done: 50 controls in 7 domains as one pipeline, with coverage logging, a not evaluated status, a
  continuous layer, alerts and a cross-domain rule.
- What the evidence is: hand-written scenarios. One real gap is documented: an instruction hidden in a
  trusted retrieved document is not detected.
- What is next: per-control evidence and a tracker, an independent test set, a real LLM evaluation, and the
  traceability and standards mapping.