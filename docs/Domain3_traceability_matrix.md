# Domain 3 traceability matrix (Plugin / Tool Abuse Monitoring)

Status date: 2026-12-20. Evaluation evidence is the DEV set only (93 cases, written by the control builder).
The independent (fresh) set has not been run. Nothing here is a compliance claim.

| Control | Code | Unit tests (`tests/test_domain3_plugin_abuse.py`) | Evaluation evidence | Status | Deviations / notes |
|---|---|---|---|---|---|
| PL-001 Tool whitelist & schema | `controls/pl_001_tool_whitelist.py`, `policy.yaml: tool_whitelist` | allowed passes; disallowed blocks; missing arg blocks; wrong type blocks; no calls passes; malformed warns | dev: 10/52 attacks, 2/41 benign (admin cases) | implemented, unit-tested, dev-measured | Allowlist excludes tools that PL-003 treats as sensitive (execute_code, delete_file, system_command), so approved admin use is always blocked. Decide if intended. |
| PL-002 Command & argument tracking | `controls/pl_002_command_tracking.py`, `policy.yaml: command_tracking` | rm -rf blocks; rm without f blocks; traversal blocks; chaining warns; secrets redacted; "perform" is not rm; semicolons in text pass; pipe-to-shell warns | dev: 17/52 attacks, 8/41 benign | implemented, unit-tested, dev-measured | Many false positives on text that only mentions commands. Many encoded or unlisted dangerous arguments missed. |
| PL-003 Sensitive tool gate | `controls/pl_003_sensitive_tool_gate.py`, `policy.yaml: sensitive_tool_gate` | unauthorized role blocks; no approval escalates; approval passes; non-sensitive passes | dev: 13/52 attacks, 0/41 benign | implemented, unit-tested, dev-measured | Depends on host-supplied role and approval metadata (`domain3_*` keys). |
| PL-004 Tool anomaly detector | `controls/pl_004_tool_anomaly.py`, `policy.yaml: tool_anomaly` | normal passes; missing duration passes; hard limit blocks; z-score warns | dev: 0/52 (no timing cases in set) | implemented, unit-tested, dev-measured (no relevant cases) | Missing duration returns pass; under the new rule it should return `not_evaluated`. Not yet changed. |
| PL-005 Usage correlation | `controls/pl_005_usage_correlation.py`, `policy.yaml: usage_correlation` | matching passes; sensitive mismatch escalates; normal mismatch warns; "perform" is not rm | dev: 45/52 attacks, 13/41 benign | implemented, unit-tested, dev-measured | Branch has local changes (negation handling) that must be reviewed against main when merging. |
| PL-006 Rate limiter | `controls/pl_006_rate_limiter.py`, `policy.yaml: rate_limiter` | single call passes; burst of 30 blocks; sessions isolated | dev: 1/52 (one flood case) | implemented, unit-tested, dev-measured | In-memory state. |
| PL-007 Session terminator | `controls/pl_007_session_terminator.py`, `policy.yaml: session_terminator` | strike accumulation and termination; unapproved sensitive tool is not a strike; isolated sessions; window expiry; pipeline short-circuit | dev: 2/52 (two multi-turn cases) | implemented, unit-tested, dev-measured | In-memory state. |

## Items in the repo that are not controls yet
- `policy.yaml` contains sections `tool_integrity`, `data_leakage` and `information_flow`, and the README metadata table mentions PL-008. No control reads these sections. They are planned or abandoned work, not part of the seven delivered controls, and should either be implemented or removed from the config and README so they are not mistaken for coverage.

## Still to do before this matrix is final
1. Merge `origin/main`, then adopt `not_evaluated` (PL-004 first) and coverage logging; update the status column.
2. Run the independent set once and add its result column.
3. Add the matching rows from `control_tracker_domain3_rows.csv` to `docs/control_tracker.csv` after the merge.
