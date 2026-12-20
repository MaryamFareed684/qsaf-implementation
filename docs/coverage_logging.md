# Coverage logging

Every evaluation run records which controls ran, which were skipped and why.
This exists because not every control runs on every request: an early block stops
the remaining controls of a layer, and a block in one layer stops the later layers.
A result is only meaningful together with its coverage.

## Definitions

| Term | Meaning |
|---|---|
| registered | Controls registered in the orchestrator. |
| eligible | Registered controls in layers that were actually reached in this run. |
| executed | Controls that returned a verdict. |
| degraded | Executed controls that returned status `not_evaluated` (missing dependency). Always 0 until the `not_evaluated` status exists. |
| skipped | Registered controls that did not run, each with a reason. |

Invariant checked by a test: `registered = executed + skipped`.

## Skip reasons

| Reason | Meaning |
|---|---|
| `early_block` | An earlier control in the same layer blocked. Controls with `always_run = True` still run. |
| `earlier_layer_blocked` | A previous layer blocked, so this layer never ran. |
| `layer_not_invoked` | The control is in a layer that `run_full_pipeline` does not call (`infra`). A `continuous` control is reported with this reason only when the continuous layer was not invoked. |

Domains 5 and 9 have no controls yet and Domain 8 is not part of the pipeline, so they are
neither registered nor counted.

## Where it is recorded

- `PipelineResult.coverage`: coverage of one layer, set by `Orchestrator.run_layer`.
- `Orchestrator.last_coverage`: coverage of the whole run, set by `run_full_pipeline`.
- Audit log (`logs/audit/qsaf_audit_log.jsonl`): records with `"type": "coverage"`, scope is a layer name or `"pipeline"`.

## Known limits

- The `continuous` layer now runs after every request (see `continuous_layer.md`); only `infra` controls are still reported as `layer_not_invoked`.
- No dashboard view of coverage exists yet.
- Tests: `tests/integration/test_coverage_logging.py`.