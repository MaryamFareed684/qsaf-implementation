# Domain 5: Behavioral Anomaly Detection

**Layers:** `ingress` (BA-001, BA-004) and `execution` (BA-006)
**Owner:** Pakeeza (Domain 5)
**Status:** In progress. 3 of 7 controls implemented and tested (BA-001, BA-004, BA-006).

## Overview

**Threat protected against:** Automated or probing behaviour that no single message reveals. Examples are bot-like sessions, a user who keeps rewording a refused request, and an agent session that suddenly starts using tools in a new way.

**Attacker / failure source:** Scripts and bots, users probing for a wording that gets through a filter, and an agent whose tool use drifts away from the session's usual pattern.

**Pipeline stage:** Ingress for the controls that read the prompt and conversation history (BA-001, BA-004). Execution for the control that reads tool calls (BA-006).

All three controls only return `pass`, `warn` or `escalate`. They never block, because an unusual pattern is a reason for review and not proof of an attack.

## Controls in this domain

| Control ID | File | Description | Status |
|---|---|---|---|
| BA-001 | `ba_001_session_entropy.py` | Session entropy score (random text, filler text, repeated messages) | Implemented and tested |
| BA-002 | not started | Prompt embedding drift detector | Not started |
| BA-003 | not started | Response volatility monitor | Not started |
| BA-004 | `ba_004_intent_mutation.py` | Repeated intent mutation heuristic (the same request, reworded) | Implemented and tested |
| BA-005 | not started | Time-based usage anomalies | Not started |
| BA-006 | `ba_006_plugin_pattern.py` | Plugin execution pattern deviance (session tool habits) | Implemented and tested |
| BA-007 | not started | Unified behavioral risk score | Not started |

Shared text helpers for the controls are in `common.py`.

## Domain Metadata Contract

The controls use only fields of `RequestContext`. No custom `metadata` keys are needed.

| Field | Used by | Expected shape |
|---|---|---|
| `raw_prompt` | BA-001, BA-004 | text of the current user message |
| `conversation_history` | BA-001, BA-004 | list of `{"role": "user" or "assistant", "content": "..."}`. Only user messages are compared. |
| `tool_calls` | BA-006 | list of `{"name": "tool_name", ...}`. Entries without a text name are ignored. |
| `session_id` | BA-006 | identifies the session whose tool habits are remembered |

All thresholds are in `config/policy.yaml`, under the keys `ba_001`, `ba_004` and `ba_006`. If a section or key is missing, the control returns `warn` with the reason, and does not crash.

## Control Details

### BA-001: Session Entropy Score
Entropy measures how random a text looks, in bits per character. Normal English is about 4 to 4.5. Random or encoded text is about 5.4 or more. Repeated filler is close to 0.

Signals:
1. `random_text`: the prompt has at least `min_chars` characters and entropy at or above `high_entropy_bits`.
2. `repetitive_text`: the prompt has at least `min_chars` characters and entropy at or below `low_entropy_bits`.
3. `repeated_messages`: among the last `history_messages` user messages plus the current one (at least `min_messages`), the share of different messages is at or below `max_unique_ratio`.

One signal gives `warn` (`warn_risk_score`). Two or more give `escalate` (`escalate_risk_score`).

### BA-004: Repeated Intent Mutation
Compares the current prompt with the user's recent earlier messages using text similarity (0.0 to 1.0, `difflib`). A message counts as a reworded copy when its similarity is at least `min_similarity` and it is not identical. Identical repeats are left to BA-001. Messages shorter than `min_chars` are ignored, and only the first `max_compare_chars` characters are compared.

`warn_variants` reworded copies give `warn`. `escalate_variants` or more give `escalate`.

### BA-006: Plugin Execution Pattern Deviance
Remembers, for each session, which tools were used and how many calls each request made. A session is judged only after `min_baseline_calls` tool calls (the warm-up). Signals:
1. `new_tool`: the request uses a tool the session has never used.
2. `tool_sweep`: the session has now introduced `sweep_new_tools` different new tools.
3. `burst`: the request has at least `burst_min_calls` calls and at least `burst_factor` times the session's usual calls per request.

One signal gives `warn`. Two or more give `escalate`. At most `max_sessions` sessions are remembered; the oldest is forgotten first. `reset_history()` clears all sessions. The difference from Domain 3 PL-006 is that PL-006 applies fixed limits to everyone, while BA-006 compares a session with its own habits.

## Known limits

- BA-001: base64 made from plain English scores about 5.0 and can be missed. A user who legitimately sends the same message 5 times (for example, retrying) gets a warning.
- BA-004: a user who refines one request ("make it shorter", "make it longer", "make it simpler") also gets a warning. Wording similarity does not capture meaning, so a true paraphrase using different words is missed. The control cannot tell whether earlier attempts were refused.
- BA-006: a normal session that starts using a second tool gets a warning. Session memory is kept in the program's memory only and is forgotten on restart. If another control blocks a request first, BA-006 does not run and does not learn from it. It does not know which tools are dangerous (that is Domain 3).
- No accuracy figures are claimed. The test results below are test results, not detection accuracy.

## How to Test Domain 5

```
# Run the Domain 5 test suite (55 tests: 12 payload rows, 1 registry test, 13 for BA-001, 13 for BA-004, 16 for BA-006)
python -m pytest domains/domain5_behavioral_anomaly -v

# Run the complete end-to-end integration test
python -m pytest tests/integration/ -v
```

`tests/payloads.csv` columns: `control`, `prompt`, `history` (earlier user messages separated by ` || `), `warmup` (for BA-006, for example `calculator x5` means 5 earlier requests with one calculator call), `tools` (tool names of the current request, separated by `;`), `expected`, `notes`.

## Not done yet

- BA-002, BA-003, BA-005 and BA-007.
- A standalone demo (`demo_domain5.py` is still a placeholder).
- Wiring into the shared pipeline: `config/global_policy.yaml`, `demo/demo_agent.py`, the integration test and the dashboard are shared files and were not changed. This needs agreement with the project owner.
