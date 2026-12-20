# QSAF System Architecture

## 1. Problem

AI agents can be attacked or can fail at several independent stages: the input they receive, the tools they
call, the reply they produce, and their own internal state over time (loops, starvation, poisoned memory).
This project implements QSAF as a runnable pipeline in which these defenses work together and report honestly
what ran and what did not.

## 2. What exists

50 controls in 7 domains (1, 2, 3, 4, 6, 7 and 10) run as one pipeline. Domains 5 and 9 are not started;
Domain 8 has frozen work-in-progress code that is not part of the pipeline. Evidence comes from hand-written
scenarios, not from real traffic or a real model (see section 9).

## 3. Request flow

    request
       |
    INGRESS   (19 controls)  Domains 1, 2, 6, 10        a block here rejects the request
       |
    agent core (the LLM and its tools; not part of this repository)
       |
    EXECUTION (11 controls)  Domains 3, 6, 10           checks the tool calls
       |
    EGRESS    (18 controls)  Domains 4, 6, 7, 10        checks the reply before it is shown
       |
    reply to the user

    CONTINUOUS (2 controls)  Domain 6 (PY-006, PY-007)  runs after EVERY request, also after a block

| Layer | Controls | Domains |
|---|---|---|
| ingress | 19 | 1 (8), 2 (7), 6 (3), 10 (1) |
| execution | 11 | 3 (7), 6 (1), 10 (3) |
| egress | 18 | 4 (7), 6 (1), 7 (7), 10 (3) |
| continuous | 2 | 6 (2) |

## 4. Components

| Component | Responsibility |
|---|---|
| `core/models.py` | The shared data contract: RequestContext, Verdict, PipelineResult |
| `core/control_base.py` | The interface every control implements (layer, `always_run`, `safe_evaluate`) |
| `core/pipeline_builder.py` | Builds the orchestrator from `enabled_domains` in `config/global_policy.yaml` |
| `core/orchestrator.py` | Runs the controls of a layer in order, records coverage, routes alerts, runs the full pipeline |
| `core/risk_engine.py` | Combines the verdicts of a layer into one result |
| `core/cross_rules.py` | Cross-domain rule XR-001 (role manipulation plus a sensitive action) |
| `core/alerts.py` | Writes an alert for every `escalate` verdict |
| `core/logger.py` | The shared audit log (verdicts, layer results, coverage) |
| `core/policy_loader.py` | Loads each domain's thresholds from YAML (nothing is hardcoded) |
| `domains/*/controls/` | The detection logic of each domain |
| `dashboard/`, `demo/` | One shared dashboard; the scripted scenarios and the interactive demo agent |

## 5. How a decision is made

- A Verdict has a status (`pass`, `warn`, `escalate`, `block`, `not_evaluated`), a risk score, a reason and
  evidence. A pass carries risk 0.
- Within a layer the risk engine keeps the worst status and the highest risk. `not_evaluated` verdicts are
  ignored when choosing the worst status; if every verdict of a layer is `not_evaluated`, the layer result is
  `not_evaluated`, never `pass`.
- Controls run in registration order. Some read the verdicts that ran before them in the same layer
  (`prior_verdicts`), so the order inside a layer matters.
- After a block the remaining controls of that layer are skipped, except controls that declare `always_run`
  (for example BC-003, SA-007 and PY-007). The later layers do not run, but the continuous layer still does.
- XR-001 runs inside the orchestrator: a role-switching verdict (RC-001) plus sensitive wording in the prompt
  gives `escalate` at ingress; plus a call to a sensitive tool gives `block` at execution. Its settings are in
  the global policy.
- Every `escalate` verdict becomes an alert record for a human reviewer (PI-004, PI-005 and PI-006 are left to
  PI-006 so they are not alerted twice).

## 6. Coverage: reading a result correctly

Not every control runs on every request. Each layer result and each full run records registered, eligible,
executed, degraded and skipped controls, and a reason for every skipped control:

- `early_block`: an earlier control in the same layer blocked;
- `earlier_layer_blocked`: a previous layer blocked;
- `layer_not_invoked`: the control is in a layer the standard pipeline does not call (the `infra` layer).

`degraded` counts controls that returned `not_evaluated`. Registered equals executed plus skipped. A result
from a run with degraded or skipped controls must be quoted together with its coverage.

## 7. Building the pipeline

`enabled_domains` in `config/global_policy.yaml` is the single place that decides which domains are part of the
pipeline; the builder (`core/pipeline_builder.py`) is used by the demo agent and the integration test. An unknown
domain, a duplicate or a missing list is an error, never a silent skip. Domain 6 is listed last so the relative
order of the other domains is unchanged. Callers that run layers one by one instead of `run_full_pipeline` must
run the continuous layer themselves (the demo agent does).

## 8. Trust boundaries and configuration

- PI-002 can send prompts to an external judge (Groq) when `GROQ_API_KEY` is set. Without a key it reports
  `not_evaluated` and nothing leaves the machine.
- Domain 6 reads its signing key from the `QSAF_SIGNING_KEY` environment variable. No secret is stored in the
  repository; the demos use a clearly FAKE key only when no real key is set.
- Alerts and the audit log are files under `logs/audit/`. They are not a notification channel.
- Controls never raise: an internal error becomes a visible warning, and a missing policy setting is reported
  with the name of the setting, never replaced by a hidden default.

## 9. Known limitations

- Scenario sets are small, hand-written by the people who built the controls, and no real model has been
  evaluated: no detection rate can be claimed.
- Thresholds are provisional and were not calibrated on real traffic.
- Many controls match listed phrases, so paraphrased attacks can pass.
- An instruction hidden inside a trusted retrieved document and repeated faithfully by the model is not
  detected by any control.
- Stateful controls keep their state in memory for the life of the process.

## 10. Not done yet

Per-control evidence package and tracker for every domain, an independent test set, a real LLM or agent
evaluation, the traceability matrix and standards alignment mapping, and Domains 5 and 9.