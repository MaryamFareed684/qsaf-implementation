# QSAF Implementation

This repository implements QSAF, the Qorvex Security AI Framework (Control Book by Hammad Atta, Qorvex
Consulting), as a runnable security pipeline for LLM agents. Every request is checked before the agent acts
(ingress), while it uses tools (execution), before the reply is shown (egress), and again after the exchange
by a continuous layer. Domain 10 (behavioral and cognitive resilience) comes from the paper "QSAF: A Novel
Mitigation Framework for Cognitive Degradation in Agentic AI" (arXiv 2507.15330), not from the Control Book.

## Status

- 50 controls are implemented in 7 of the 10 domains and run together as one pipeline, built from
  `config/global_policy.yaml`.
- Domains 5 and 9 are not started. Domain 8 (data governance) has work-in-progress code on main; it is frozen,
  is not listed in `enabled_domains`, and is not counted here.
- All evidence so far comes from small, hand-written scenarios written by the team that built the controls.
  Nothing in this repository is a detection rate, and no real language model has been evaluated yet.

| Domain | Folder | Controls | Layers |
|---|---|---|---|
| 1 Prompt Injection Protection | domain1_prompt_injection | 8 (PI-001 to PI-008; PI-008 is in the Domain 1 detail manual, not in the Control Book's one-line list) | ingress |
| 2 Role and Context Manipulation | domain2_role_context | 7 | ingress |
| 3 Plugin Abuse Monitoring | domain3_plugin_abuse | 7 | execution |
| 4 Output Risk and Response Control | domain4_output_risk | 7 | egress |
| 6 Payload Integrity and Signing | domain6_payload_integrity | 7 | ingress 3, execution 1, egress 1, continuous 2 |
| 7 Source Attribution and RAG Monitoring | domain7_source_attribution_rag | 7 | egress |
| 10 Behavioral and Cognitive Resilience | domain10_cognitive_resilience | 7 (BC-001 to BC-007) | ingress 1, execution 3, egress 3 |
| 5 Behavioral Anomaly, 8 Data Governance, 9 Cross-Environment | - | not in the pipeline | not started (8: frozen work in progress) |

## The pipeline

| Layer | Controls | When it runs |
|---|---|---|
| ingress | 19 | when the request arrives, before the agent acts |
| execution | 11 | while the agent uses tools (the tool calls are in the request context) |
| egress | 18 | when the agent's reply exists, before it is shown |
| continuous | 2 | after every request, also after a blocked one (PY-006 hash chain, PY-007 invalid-signature escalation) |

How a request is decided:

- Every control returns a Verdict: a status, a risk score from 0 to 1, a reason and evidence. Statuses are
  `pass`, `warn`, `escalate`, `block` and `not_evaluated`.
- `not_evaluated` means a control could not run because a dependency is missing (the PI-002 judge has no
  key, Domain 6 has no signing key). It carries risk 0 and is not a warning; coverage counts it as degraded.
- Within a layer the worst status wins and the highest risk is kept. A block stops the remaining controls of
  that layer (except controls that declare `always_run`) and the later layers; the continuous layer still runs.
- A cross-domain rule (XR-001, `core/cross_rules.py`) escalates or blocks a role-switching attempt that comes
  together with a sensitive action (payment wording in the prompt, or a call to a sensitive tool).
- Every `escalate` verdict, from any layer, is written as an alert for a human reviewer to
  `logs/audit/escalation_alerts.jsonl`. A file is not a notification channel: nobody is paged.
- Every run records coverage: registered, eligible, executed, degraded and skipped controls, with a reason for
  each skipped control. Read results together with their coverage.
- Every verdict is written to `logs/audit/qsaf_audit_log.jsonl`.

## Quick start

    pip install -r requirements.txt
    python -m pytest -q                         # the whole test suite
    python demo/demo_scenarios.py               # 10 scripted end-to-end scenarios (offline)
    python demo/demo_agent.py                   # interactive toy agent
    streamlit run dashboard/streamlit_app.py    # dashboard

On Windows use `py` instead of `python`. A passing run shows some `xfailed` tests: each one documents a known
limit on purpose and fails loudly if the limit ever disappears. The CI workflow
(`.github/workflows/test.yml`) runs `pytest tests/integration/` and `pytest domains/` on every pull request.

Configuration:

- PI-002 (Domain 1) uses an external judge when `GROQ_API_KEY` is set; your prompts then leave this machine.
  Without a key it reports `not_evaluated`.
- Domain 6 signs and verifies with a key from the `QSAF_SIGNING_KEY` environment variable. Without a key its
  controls report `not_evaluated`. The demos use a clearly FAKE demo key only when no real key is set. Never
  commit a key.

## Evaluation and its limits

- Scenario sets are small and hand-written by the people who built the controls; they show that a control does
  what its rules say, not how it behaves on real attackers or real traffic.
- The end-to-end demo and the poisoned-RAG scenarios use scripted inputs and fixed replies, not a real model.
- Thresholds are provisional and were not calibrated on real traffic.
- Several controls match listed phrases, so paraphrased attacks can pass.
- Known gaps: an instruction hidden inside a TRUSTED retrieved document and repeated faithfully by the model is
  not detected by any control (see `docs/poisoned_rag_cases.md`).
- Stateful controls (replay cache, hash chain, failure counters) keep their state in memory for the life of the
  process.

## Documents

- `docs/architecture.md`: components, layers, decision rules, trust boundaries.
- `docs/coverage_logging.md`: what registered / eligible / executed / degraded / skipped mean.
- `docs/not_evaluated_status.md`: the not evaluated status and which cases use it.
- `docs/cross_domain_rules.md`: rule XR-001, role manipulation plus a sensitive action.
- `docs/continuous_layer.md`: the continuous layer runs after every request.
- `docs/pipeline_assembly.md`: the pipeline is built from `enabled_domains`.
- `docs/alert_routing.md`: escalations become alerts for a human.
- `docs/domain10_reply_loop.md`: BC-006 detects a reply that repeats itself.
- `docs/poisoned_rag_cases.md`: fluent poisoned answers and the documented gap.
- `docs/end_to_end_demo.md`: the scripted demo and what building it found.
- `docs/traceability.md`: the control register and the standards mapping (files in `docs/traceability/`, alignment only).
- Each domain folder has its own README with its controls, tests and limits.

## Repository structure

    core/            shared contract: models, Control base class, orchestrator, risk engine, logger,
                     pipeline builder, cross-domain rules, alert routing
    domains/         one folder per domain: controls/, config/policy.yaml, tests/, README.md
    config/          global_policy.yaml: enabled_domains, cross-domain rule and alert settings
    dashboard/       one shared Streamlit dashboard
    tests/integration/   tests across all domains together
    demo/            scripted scenarios, interactive agent, panel script
    docs/            architecture and the documents above

## Not done yet

- Per-control evidence package (control off against control on, performance, residual risks) and a control tracker
  for every domain.
- An independent test set written by someone who did not build the controls, and a test against a real LLM or
  agent workflow.
- Review of the traceability register and the standards mapping by the supervisor and the team. The mapping is a
  team proposal (alignment only, not a compliance claim) and the control-by-control evidence is still thin.
- Domains 5 and 9.

## Contributing

Read `CONTRIBUTING.md` first. It defines the shared contract every control must follow.