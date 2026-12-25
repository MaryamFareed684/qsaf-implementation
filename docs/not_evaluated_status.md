# The "not_evaluated" status

A control that cannot run because a dependency is missing (for example the PI-002 judge has no
API key, or Domain 6 has no signing key) used to return `warn`. That made harmless requests
look suspicious and mixed setup problems with real findings. It now returns `not_evaluated`.

## Rules

- `not_evaluated` carries `risk_score = 0.0` (the `Verdict` rejects anything else).
- The risk engine ignores it when choosing the worst status and the highest risk.
- If every verdict of a layer is `not_evaluated`, the layer result is `not_evaluated`, never `pass`.
- Coverage counts it as **degraded** (see `coverage_logging.md`).
- PI-004 and PI-005 leave `not_evaluated` verdicts out of their aggregation.

## Which cases became `not_evaluated`

| Control | Case | Status |
|---|---|---|
| PI-002 | judge call failed (missing key, network, model error), kind `error` | `not_evaluated` |
| PI-002 | judge answered but refused, returned no JSON, or an invalid score | still `warn` (PI-004 escalates for human review) |
| PY-001, PY-002, PY-003, PY-006 | no signing key and `on_missing_key: warn` | `not_evaluated` |
| PY-004, PY-005 | signatures present but no key to verify them | `not_evaluated` |
| Domain 6 | `on_missing_key: block` | still `block` |
| Domain 6 | key configured but too short | still `warn` (real misconfiguration) |
| SA-007 | no Domain 7 verdict was supplied (another domain blocked first, or the Domain 7 controls did not run) | `not_evaluated`; it does not count towards disabling RAG |

## Limits

- With the judge down, an attack that only the judge would catch ends as `pass` with `degraded`
  coverage. Never quote detection results from a run with degraded controls without saying so.
- Dashboards show `not_evaluated` with a neutral colour or icon; only Domain 6 has an explicit icon.
- Tests: `tests/integration/test_not_evaluated_status.py`, `test_not_evaluated_controls.py`,
  `test_benign_missing_dependencies.py`.