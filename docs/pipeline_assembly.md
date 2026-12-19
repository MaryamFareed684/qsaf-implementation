# Building the pipeline from the global policy

`config/global_policy.yaml` has an `enabled_domains` list. Before this change no code read it, so
listing a domain there did nothing. Now `core/pipeline_builder.py` reads it and registers each listed
domain's `ALL_CONTROLS`. The integration test uses it; the demo agent will use it in the next step.

## Rules

- Entries are domain folder names (for example `domain6_payload_integrity`).
- Unknown domain, duplicate entry, malformed name, or a missing or empty list: `PipelineConfigError`
  with a clear message. Nothing is skipped silently.
- Domains 5 and 9 have no controls yet and Domain 8 is frozen: they are not listed.
- Domain 6 is listed last, so the relative order of the other domains did not change (several controls
  read `prior_verdicts` and depend on the order inside a layer).

## Result

7 domains, 50 controls. Ingress 19, execution 11, egress 18, continuous 2 (PY-006, PY-007).

## PY-007 always_run

PY-007 is registered after PY-006 in the continuous layer. Without `always_run`, a PY-006 block (broken
hash chain) would skip PY-007 for exactly the request that showed tampering. PY-007 now declares
`always_run = True`.

## Limits

- Controls are module-level objects, so stateful ones (PY-005 nonce cache, PY-006 chain, PY-007 counters)
  keep their state for the lifetime of the process.
- The unit tests of Domain 6 still build their own fresh controls; this change did not touch them.

Tests: `tests/integration/test_pipeline_builder.py`, `tests/integration/test_end_to_end.py`