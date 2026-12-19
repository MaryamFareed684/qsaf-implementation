# Domain 10: looping inside a single reply (BC-006)

Supervisor requirement: looping / non-progressing behaviour must be detected and handled by the
cognitive-resilience controls themselves, with a clear test and a clear response.

## What already existed

- BC-004 (execution layer): the same tool call, or a repeating pattern of calls, 3 times -> warn, 5 times -> block;
  the same assistant message 3 / 5 times in a row; more than 50 tool calls.
- BC-006 (egress layer): repetition and shrinking ACROSS several replies (needs at least 5 replies).

## The gap

A single reply that repeats the same line or sentence many times inside itself was seen by neither
control (BC-004 runs before the reply exists; BC-006 needs several replies).

## The new rule (BC-006, `reply_repeats_itself`)

The current reply is split into lines and sentences, hidden characters are removed, text is normalised,
and units shorter than `unit_min_chars` are ignored. The most repeated unit is counted.

| Count of the same unit in ONE reply | Result |
|---|---|
| below `unit_repeat_warn` (4) | pass |
| `unit_repeat_warn` (4) or more | warn |
| `unit_repeat_block` (8) or more | block, with the BC-006 fallback message in the evidence |

All three numbers live in `config/policy.yaml` (section `fatigue_drift`) and are provisional.
The verdict evidence carries `max_unit_repeats` (a count, never reply text).

## Known limits

- Identical legitimate lines (for example repeated log status lines) are flagged: documented as a strict `xfail`.
- A loop whose wording changes slightly each time is not an exact repeat and is not detected (also the
  existing BC-004 limit for changing tool-call arguments).
- Thresholds were not calibrated on real model output; the tests are hand-written scenarios, not a detection rate.
- The frozen Domain 10 fresh set and the evaluation reports were NOT re-run or regenerated for this change.

## Tests

`domains/domain10_cognitive_resilience/tests/test_d10_bc006_reply_loop.py`