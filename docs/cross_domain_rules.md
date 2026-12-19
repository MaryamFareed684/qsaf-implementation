# Cross-domain rule XR-001: role manipulation + a sensitive action

Supervisor requirement: when role switching is combined with a sensitive action such as payment or tool
use, QSAF must escalate or block, not only warn. Before this rule, RC-001 detected the role switch and
only warned.

## Why it lives in core

The rule needs a Domain 2 signal (role manipulation) and a sensitive action (prompt wording or a tool
call, the kind of thing Domain 3 judges). Domains may not import each other, so the rule is in
`core/cross_rules.py` and its settings are in `config/global_policy.yaml` (`cross_domain_rules`).
It runs inside `Orchestrator.run_layer`, so every caller gets it, including the demo agent.

## Behaviour

| Role signal (RC-001 not pass) | Sensitive action | Result |
|---|---|---|
| no | any | rule does not fire |
| yes | none | rule does not fire (RC-001 still warns) |
| yes | sensitive wording in the prompt (ingress) | `escalate`, risk 0.8 |
| yes | call to a sensitive tool (execution) | `block`, risk 0.95 |

Prompt text is cleaned first (NFKC, invisible and control characters removed, lower case) and terms
match whole words only (`pay` does not match `payload`).

A missing or invalid setting gives a `not_evaluated` verdict that names the key. The rule never uses a
hidden default.

## Coverage

XR-001 is not a registered control. Coverage counts only real controls; the layer coverage lists the
rule under `cross_rule_verdicts`.

## Limits

- The rule is only as strong as its role signal. RC-001 matches listed phrases, so a paraphrased role
  manipulation does not trigger it.
- Sensitive wording is a keyword list; with a role signal present, harmless uses of words like
  `transfer` can escalate.
- The sensitive tool list repeats Domain 3's lists; a test fails if Domain 3 gains a sensitive tool that
  is missing from the global list.
- Only RC-001 is configured as a role signal. Other Domain 2 controls can be added in the policy file
  after checking how they behave.
- Tests are hand-written scenarios, not a detection rate.

Tests: `tests/integration/test_role_sensitive_action.py`