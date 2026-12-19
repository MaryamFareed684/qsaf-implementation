# The continuous layer

Supervisor requirement: the continuous-layer controls (PY-006 hash chain, PY-007 invalid-signature
escalation) must run in the full pipeline, not be silently skipped.

## Behaviour

- `Orchestrator.run_full_pipeline` runs the `continuous` layer after EVERY request, also when ingress
  or execution blocked it. PY-007 can only count failures it gets to see, and its documentation
  requires the layer to run after every request.
- The result is stored under `results["continuous"]`. It describes the exchange that just ended and does
  NOT change the ingress, execution or egress results: a block there means "incident recorded /
  escalate", not "undo the answer".
- Nothing is run, and no `continuous` key is added, when no continuous controls are registered.
- Coverage counts continuous controls as executed; the continuous layer writes its own coverage record to
  the audit log (scope `continuous`). Only `infra` controls are still reported as `layer_not_invoked`.
- Code: `core/orchestrator.py` (`run_full_pipeline`, `_finish`). Tests: `tests/integration/test_continuous_layer.py`.

## Limits

- Tested here with stand-in controls. The real PY-006 and PY-007 are registered in the integration step.
- Controls of one layer run in registration order and a block skips the rest of that layer. PY-007 is
  registered after PY-006, so a PY-006 block would skip PY-007 unless PY-007 declares `always_run`.
- Callers that run layers one by one (not through `run_full_pipeline`) must run the continuous layer
  themselves.