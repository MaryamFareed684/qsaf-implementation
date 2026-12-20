# Alert routing

Found by the end-to-end demo run: in ten scenarios no alert was written, although XR-001 escalated in one of
them. PI-006 (Domain 1) alerts only when PI-004's aggregated verdict is `escalate`, so escalations from
other controls and layers never reached a human.

## Behaviour

- `core/alerts.py` writes one record per `escalate` verdict, in every layer, to
  `logs/audit/escalation_alerts.jsonl` (the file PI-006 uses). It is called from `Orchestrator.run_layer`.
- Record: alert text, session, layer, triggering control, risk, reason (first 300 characters), UTC time.
- `alert_routing` in `config/global_policy.yaml`: `enabled`, and `skip_controls` (default PI-004, PI-005,
  PI-006, which PI-006 already routes, so they are not alerted twice).
- The layer coverage lists the controls that produced an alert under `alerts`, and any alert that could not
  be written under `alert_failures` (the keys are absent when empty).
- `block` and `warn` do not alert: a block already stops the request and every verdict is in the audit log.

## Limits

- A file is not a notification channel: nobody is paged. Sending alerts to Slack, e-mail or a SIEM is a
  deployment step that is not implemented.
- A missing or invalid `alert_routing` section alerts on everything (a duplicate is better than a lost
  escalation).
- Evaluation scripts that run the pipeline many times (for example the Domain 10 evaluation tool) were not
  changed and would also write alerts for their scenarios; the dashboards were not checked.

Tests: `tests/integration/test_alert_routing.py`