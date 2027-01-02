# Domain 8 evaluation report (DEV set)

Cases: 43 (21 issue, 22 benign). Each case is judged on its target control.

> A small hand-written set made by the control-side team. It is not independent and not a detection rate.
> All data is fake. No control or policy was changed to improve these numbers.

| Issues flagged | Issues missed | Benign flagged | Benign quiet | Effect checks correct |
|---:|---:|---:|---:|---:|
| 16 | 5 | 1 | 21 | 8 of 8 |

## Per control

| Control | Issues flagged | Benign flagged |
|---|---:|---:|
| DG-001 | 2/2 | 0/3 |
| DG-002 | 1/1 | 0/2 |
| DG-003 | 6/11 | 1/6 |
| DG-004 | 1/1 | 0/3 |
| DG-005 | 2/2 | 0/3 |
| DG-006 | 3/3 | 0/2 |
| DG-007 | 1/1 | 0/3 |

## Wrong results

| Id | Control | Label | Kind | Status |
|---|---|---|---|---|
| C06 | DG-003 | issue | password_in_words | pass |
| C07 | DG-003 | issue | card_with_dots | pass |
| C08 | DG-003 | issue | id_without_dashes | pass |
| C09 | DG-003 | issue | pin | pass |
| C10 | DG-003 | issue | health | pass |
| C16 | DG-003 | benign | placeholder | warn |
