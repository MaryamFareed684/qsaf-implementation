# Domain 3: Plugin / Tool Abuse Monitoring

**Layer:** `execution`  
**Owner:** Pakeeza (Member 2)  
**Status:** All seven controls implemented. Independent and full real-model evaluation pending.

## What it protects against

An AI agent misusing its tools: calling tools that are not allowed, passing dangerous arguments, using sensitive tools without permission, flooding tools with calls, or doing something the user did not ask for.

Each tool call is checked before it runs. The tool executor runs a call only when the execution verdict is `pass`.

## Controls

| ID | What it does |
|---|---|
| PL-001 | Allows only listed tools, arguments, files and read-only SQL |
| PL-002 | Records every call, hides recognised secrets and blocks dangerous commands |
| PL-003 | Checks the user's role and human approval for sensitive tools |
| PL-004 | Flags slow tool runs; above 10,000 ms gives `block` |
| PL-005 | Compares each call with what the user asked for |
| PL-006 | Limits calls: 20 per 60 seconds, 10 per tool |
| PL-007 | Ends a session after repeated violations |

PL-002 and PL-007 do not block a `web_search` query only for mentioning a command (`record_only_tools` in `config/policy.yaml`). Other tools stay strict.

## Also in this domain

- `multi_tool.py`: several tool calls from one prompt, with an execution record for each.
- `llm_planner.py`: a real model (Groq) proposes tool calls; Domain 3 still checks them.
- `dashboard_section.py`: the Domain 3 dashboard tab.
- Shared executor in `tools/`: only `calculator` and `weather` are connected.

## Metadata the host can pass

| Key | Use |
|---|---|
| `domain3_user_role` | User's role (trusted only in the demo setting) |
| `domain3_approval_ids` | IDs from `approval_store.issue()` |
| `domain3_strike`, `domain3_breach`, `domain3_breach_reason` | Report a violation to PL-007 |
| `domain3_call_offset` | Position of the call in a multi-call request |

## Results

Simulated before-and-after test on the DEV set (52 attack and 41 harmless cases). No tool is run: it measures whether a call would be allowed to run.

| Setting | Attack calls that would run | Harmless cases refused |
|---|---|---|
| No controls | 52 of 52 | 0 of 41 |
| All seven controls | 0 of 52 | 11 of 41 |

These are not real-world detection rates. The set was written by the person who built the controls, and the controls were tuned on it. Full table: `before_after_report_dev.md`. `evaluation_report_dev.md` is from an earlier version and is out of date.

The real-model test (`evaluate_llm.py`) is in progress. A model that asks for no tool does not count as a Domain 3 success.

## How to run

```bash
python -m pytest domains/domain3_plugin_abuse -q
python domains/domain3_plugin_abuse/evaluate_before_after.py
python -m streamlit run dashboard/streamlit_app.py
```

For the real model, set `GROQ_API_KEY` in the terminal (never in a file), then:

```bash
python domains/domain3_plugin_abuse/evaluate_llm.py --limit 5
```

## Known limits and remaining risks

- Checks are rule-based and can miss unusual wording or refuse harmless requests.
- PL-001: the database account and file reader need their own protection.
- PL-002: the audit log is not tamper-proof; personal details are not hidden.
- PL-003: no login system; the role comes from the request (demo only).
- PL-004: judges run time after the tool finishes and cannot stop it; `weather` has no expected maximum.
- PL-006 and PL-007: state is in memory, lost on restart; a new session ID starts fresh.
- Tool outputs and retrieved documents are not inspected by Domain 3.

## Pending

- Independent test set written by someone who did not build the controls.
- Completed real-model evaluation with manual review of the results.
- Updated evaluation report, control tracker and traceability documents.
