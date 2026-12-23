\# Domain 3: Plugin / Tool Abuse Monitoring



\*\*Layer:\*\* `execution`  

\*\*Owner:\*\* Pakeeza (Member 2, Domain 3 owner)  

\*\*Status:\*\* In Progress (Day 1: Allow-or-deny controls)



\## Overview



\*\*Threat protected against:\*\* Plugin / Tool abuse — unauthorized tool invocation, execution of dangerous command arguments (e.g., shell injection, path traversal, bulk deletion), unauthorized access to sensitive tools, rapid tool-call flooding (denial of service), and multi-step data exfiltration via tool parameters.



\*\*Attacker / failure source:\*\* External prompt injection attacks instructing the agent to run unauthorized actions, malicious or poisoned tool outputs, or autonomous agent hallucination/drift deviating from user intent.



\*\*Pipeline stage:\*\* Execution — intercepts and monitors every tool invocation in `ctx.tool\_calls` while the agent is executing, deciding whether to allow (`pass`), flag (`warn`), block (`block`), or require human intervention (`escalate`) before tool actions run or after results return.



\## Controls in this domain



| Control ID | File | Description | Status |

|---|---|---|---|

| PL-001 | `pl\_001\_tool\_whitelist.py` | Tool/Plugin Whitelist Enforcement \& Schema Check | ✅ Implemented \& tested |

| PL-002 | `pl\_002\_command\_tracking.py` | Command \& Argument Tracking (Secrets Redacted) | ✅ Implemented \& tested |

| PL-003 | `pl\_003\_sensitive\_tool\_gate.py` | Sensitive Tool Access Gate (Role RBAC \& Escalation) | ✅ Implemented \& tested |

| PL-004 | `pl\_004\_tool\_anomaly.py` | Tool Execution Anomaly Detector (Z-Score \& Latency Caps) | ✅ Implemented \& tested |

| PL-005 | `pl\_005\_usage\_correlation.py` | Cross-Tool Usage Correlation / Intent Matching | ✅ Implemented \& tested |

| PL-006 | `pl\_006\_rate\_limiter.py` | Tool Call Rate Limiter (Sliding Window \& Burst Cap) | ✅ Implemented \& tested |

| PL-007 | `pl\_007\_session\_terminator.py` | Session Termination on Critical Abuse (Strike System) | ✅ Implemented \& tested |





\---



\## Domain Metadata Contract



Per QSAF architectural rules, domain-specific parameters passed in `ctx.metadata` are prefixed with `domain3\_`:



| Metadata Key | Type | Description | Used By |

|---|---|---|---|

| `domain3\_user\_role` | `str` | Security role of the invoking user (e.g., `"user"`, `"admin"`, `"analyst"`). Read only when `trust\_metadata\_role` is true and no role provider is set; otherwise `"user"` or the provider's answer. | PL-003, PL-007 |

| `domain3\_approval\_ids` | `list\[str]` | IDs returned by `approval\_store.issue()`. |

| `domain3\_strike` / `domain3\_breach` | `bool` | Explicit signal indicating an external or cross-domain security breach strike. | PL-007 |

| `domain3\_breach\_reason` | `str` | Reason description accompanying an explicit breach strike. | PL-007 |

| `domain3\_tool\_definitions` | `list\[dict]` | Registered tool specifications (name, description, parameters) used for integrity hashing. | PL-008 (Day 3) |



\---



\## Control Details



\### PL-001 — Tool Whitelist \& Argument Check
Checks every tool call before it may run.

- Tool name must match the whitelist exactly (no extra spaces).
- Only listed arguments are accepted; every allowed tool needs a schema.
- Values must have the right type, be non-empty and within `max_argument_chars`.
- `calculator` accepts complete arithmetic of a safe size only.
- `read_file` opens only approved files and folders, after following shortcuts (symlinks).
- `database_query` accepts a single `SELECT` using only `allowed_sql_functions`.
- A tool call may carry the pipeline fields in `allowed_call_keys` (timing, status, signing). Any other field is blocked.
- `pass` when every call is valid; otherwise `block`, including a malformed call or broken policy.
- Evidence holds names and positions, never argument values.

Known limits: the SQL check is a strict filter, not a parser, so the database account must be read-only with a query time limit. The file tool must open files safely. PL-001 only reports a verdict; the agent must not run a blocked call.

### PL-002 — Command \& Argument Tracking
Records every tool call and checks it for destructive or suspicious commands.

- Each call gets a unique `execution_id`, session, user, tool, cleaned arguments and a decision (passed_scan, warned or blocked). `passed_scan` is not permission to run; only the result of the whole layer decides that.
- Secrets are hidden before logging.
- Also checks lists of words, new lines and simple disguises.
- A call without a tool name, or with arguments that are not key/value pairs, is marked `warned`. This includes missing arguments.
- A call larger than `max_scanned_argument_chars` is blocked without being scanned.
- All calls of one request together are limited by `max_total_scanned_argument_chars`.
- The project has no tool runner yet. The runner must run a tool only after the execution layer returns without a block, and must not run it if the layer raises an error.
- Secrets are found by their format or label. A secret with no label can still be logged.
- Empty patterns, bad sizes or risk scores outside 0 to 1 give `block`.
- A missing or broken policy gives `block`.
- The records are saved by the shared audit logger (`core/logger.py`) as part of the verdict.

Known limits: if an earlier control blocks the request, the pipeline skips PL-002, so that call has no PL-002 record. Pattern matching cannot catch every command, so the tool runner must be sandboxed. PL-002 runs before a tool, so it cannot record whether the tool finished or failed. The shared log file is not tamper-proof.

### PL-003 — Sensitive Tool Access Gate

\- \*\*Description:\*\* Gatekeeper for high-privilege tools (e.g., file deletion, sending external email, code execution). Enforces role-based permissions and human-in-the-loop escalation.

\- \*\*Key risks addressed:\*\* Privilege escalation, unauthorized high-impact operations, unreviewed actions taking effect autonomously.

\- \*\*What it checks:\*\*

&#x20; - Gets the role from `trust.set\_role\_provider()`. Metadata is used only if `trust\_metadata\_role` is true (demo setting). Unknown roles are blocked.

&#x20; - Checks every tool call against the tool's `allowed\_roles`.

&#x20; - If `requires\_approval` is true, needs an ID from `approval\_store.issue(user, tool, arguments)` in `metadata\["domain3\_approval\_ids"]`. It is single-use, lasts at most 300 seconds and matches the exact user, tool and arguments.

\- \*\*Verdict behavior:\*\*

&#x20; - `pass` (risk `0.0`): Tool is non-sensitive, or role is permitted and human approval was provided.

&#x20; - `block` (risk `0.95`): User role is not authorized for this sensitive tool.

&#x20; - `escalate` (risk `0.7`): Role is permitted, but required human approval is missing.

\- \*\*Fail closed:\*\* malformed calls, invalid policy and internal errors block.

\- \*\*Known limits:\*\* no login system is included; approvals are in one process's memory; an approval is used when PL-003 passes, even if a later control stops the request; the tool runner must execute only the checked calls; nested calls made inside a tool are not seen.

\- \*\*Example scenarios:\*\*

&#x20; - `delete\_file` invoked by role `"user"` $\\rightarrow$ `block`

&#x20; - `send\_email` invoked by role `"user"` without human approval $\\rightarrow$ `escalate`

&#x20; - `send\_email` with a matching ID in `domain3\_approval\_ids` $\\rightarrow$ `pass`



\### PL-004 — Tool Execution Anomaly Detector

\- \*\*Description:\*\* Monitors execution duration (`duration\_ms`) of tool calls. Flags runs that take unusually long via statistical z-score analysis ($z > 3.0$) or expected baseline cutoffs, and immediately blocks runs exceeding the hard safety limit (10,000 ms).

\- \*\*Key risks addressed:\*\* Hanging tool invocations, denial-of-service, runaway recursions, computational resource exhaustion.

\- \*\*Verdict behavior:\*\*

&#x20; - `pass` (risk `0.0`): Execution duration within normal statistical range, or duration missing (cannot judge).

&#x20; - `warn` (risk `0.5`-`0.65`): Duration exceeds tool's expected maximum or statistical baseline outlier ($z > 3.0$).

&#x20; - `block` (risk `0.95`): Duration exceeds hard safety limit (10,000 ms).



\### PL-005 — Cross-Tool Usage Correlation / Intent Matching

\- \*\*Description:\*\* Verifies that tool calls in `ctx.tool\_calls` match the intent of the user prompt and recent conversation history using keyword correlation mappings.

\- \*\*Key risks addressed:\*\* Tool drift, indirect prompt injection tricking an agent into using unrequested tools, silent exfiltration.

\- \*\*Verdict behavior:\*\*

&#x20; - `pass` (risk `0.0`): Tool call matches intent keywords in user prompt.

&#x20; - `warn` (risk `0.5`): Tool call does not match prompt intent for a normal tool.

&#x20; - `escalate` (risk `0.75`): Uncorrelated invocation of a sensitive tool (requires human confirmation).



\### PL-006 — Tool Call Rate Limiter

\- \*\*Description:\*\* Tracks total and per-tool invocations over a sliding window (60s) per session. Prevents rapid automated abuse, high-frequency flooding, and denial-of-service.

\- \*\*Key risks addressed:\*\* Rate limit flooding, agent loop runaway, automated scraping and API quota exhaustion.

\- \*\*Verdict behavior:\*\*

&#x20; - `pass` (risk `0.0`): Calls within safe threshold (< 80% capacity).

&#x20; - `warn` (risk `0.5`): Calls approaching window limit (80%-100% capacity).

&#x20; - `block` (risk `0.9`): Calls exceed window limit (> 20 calls/min or > 10 calls/tool).



\### PL-007 — Session Termination on Critical Abuse

\- \*\*Description:\*\* Maintains persistent strike tracking per user session. Accumulates strikes on security violations (disallowed tools, destructive commands, unapproved sensitive access) and issues warnings before hard session termination.

\- \*\*Key risks addressed:\*\* Persistent brute-forcing, repeated attack payloads, multi-turn escalation attempts.

\- \*\*Verdict behavior:\*\*

&#x20; - `pass` (risk `0.0`): Clean session (0-1 strikes).

&#x20; - `warn` (risk `0.7`): Approaching threshold (2 strikes).

&#x20; - `block` (risk `1.0`): Session terminated (3 strikes reached within 300s window; `evidence\["terminate\_session"] = True`).



\---



\## Evaluation Metrics \& Standalone Demo



Run the standalone demo:

```bash

python domains/domain3\_plugin\_abuse/demo\_domain3.py

```



> \*\*Evaluation Methodology:\*\* Metrics are evaluated across the 10 demonstration scenarios, covering benign executions (math calculation, file reading, web search, approved email), authorization gates, command injection, path traversal, prompt-tool drift, call flooding, and persistent strike accumulation.



\### Verified Metrics Output:

\- \*\*Attack-Blocking Rate:\*\* 100.0% (target: $\\ge$ 90%)

\- \*\*False-Positive Rate:\*\* 0.0% (target: $\\le$ 5%)

\- \*\*Average Check Latency:\*\* 5.09 ms (target: < 50 ms)

\- \*\*Active Controls:\*\* 7 of 7 official QSAF execution controls active and tested



\---



\## How to Test Domain 3



```bash

\# Run Domain 3 standalone test suite (113 tests)

pytest domains/domain3\_plugin\_abuse/tests/ -v



\# Run the complete end-to-end integration test

pytest tests/integration/ -v

```



\## Demo Package Checklist

\- \[x] Stage 1 overview filled in

\- \[x] Full `policy.yaml` skeleton established

\- \[x] PL-001 implemented and tested

\- \[x] PL-002 implemented and tested

\- \[x] PL-003 implemented and tested

\- \[x] PL-004 implemented and tested

\- \[x] PL-005 implemented and tested

\- \[x] PL-006 implemented and tested

\- \[x] PL-007 implemented and tested

\- \[x] `tests/test\_domain3\_plugin\_abuse.py` passes (112 passed, 1 skipped)

\- \[x] Integration tests pass (4/4 passed)

\- \[x] Standalone demo (`demo\_domain3.py`) fully working with metrics output