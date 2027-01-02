# Domain 8: Data Governance & Retention

**Status:** the seven controls are built and tested on their own. The domain is **not** in the shared pipeline.

## 1. What this domain protects against

Prompts, replies, embeddings and logs that are kept too long, are not labelled by sensitivity, or cannot be
deleted when a person asks. Sensitive values (keys, card numbers, national IDs) that stay in storage.

The domain is in the Control Book (DG-001 to DG-007), which gives one line per control. The techniques, numbers
and patterns are the team's own design. Retention periods are examples, not legal advice.

## 2. Controls

| ID | Class | Layer | What it does | Statuses |
|---|---|---|---|---|
| DG-001 | `PromptResponseTTLDG001` | egress | gives stored prompts and replies an expiry date and deletes expired ones | pass / warn |
| DG-002 | `EmbeddingStoreExpiryDG002` | egress | expires embeddings, never later than their source text | pass / warn |
| DG-003 | `DataClassificationTaggingDG003` | egress | labels data public, internal, confidential or restricted | pass / warn |
| DG-004 | `LogRetentionGovernanceDG004` | infra | finds log entries past the limit; removes them only in enforce mode | pass / warn |
| DG-005 | `RightToEraseDG005` | infra | erases one person's records, verifies and issues a receipt | pass / warn / escalate |
| DG-006 | `RetentionAwareMonitoringDG006` | infra | reports overdue records and late erasure requests | pass / warn / escalate |
| DG-007 | `SensitiveDataAutoDeletionDG007` | egress | deletes restricted data automatically | pass / warn / escalate |

Settings are in `config/policy.yaml`; shared code is in `common.py`.

## 3. Design decisions

1. **Metadata only.** The retention ledger stores where data is and when it expires, never the text.
2. **Pseudonyms.** The ledger holds a pseudonym, not the user id: HMAC with `QSAF_DATA_GOV_KEY`, or plain SHA-256
   without a key.
3. **Verified deletion.** A record is marked deleted only after the store confirms it is gone.
4. **Only stricter.** Registering again can shorten a record's life or raise its label, never the opposite.
5. **Safe log default.** DG-004 only reports, and DG-005 does not edit logs unless `erase_from_logs` is true.
6. **Evidence holds no data:** labels, counts, ages, store names and shortened ids.

## 4. What the host application must provide

| Need | Used by |
|---|---|
| `domain8_stored_refs`: kind, store and key of each stored item | DG-001, DG-002, DG-007 |
| `domain8_erasure_request`: subject id and request id | DG-005 |
| `domain8_classification` (optional manual label) | DG-003 and the labels used for retention |
| A delete adapter registered for every store | DG-001, DG-002, DG-005, DG-007 |

## 5. How it was tested

- `tests/test_domain8_data_governance.py`: unit tests for the controls and shared code.
- `tests/payloads.csv` and `demo_domain8.py`: 14 scenarios (7 benign, 7 with a problem).
- `tests/test_domain8_demo_dashboard.py`: the demo and the dashboard tab.

The scenarios were written by the builders of the controls. They show the rules work as written. They are not a
detection rate, and there is no independent set yet.

Dev set (`eval_set_d8.py`, 43 cases): 16 of 21 issues flagged, 1 of 22 benign flagged, 8 of 8 deletion checks
correct. All wrong results are in DG-003. See `evaluation_report_dev.md`.

## 6. Known limitations

- The ledger is in memory and is lost on restart.
- Data the host never declares (backups, caches, exports) cannot be reached.
- DG-005 does not check who is asking; the host must authenticate the requester.
- Classification uses patterns, so unusual formats are missed.
- No control returns `not_evaluated` yet, including when a store or the pseudonym key is missing.
- This is not a claim of GDPR or other compliance.

## 7. Status note for the integration plan

- DG-001, 002, 003 and 007 are egress controls. None declares `always_run`, so an earlier block in the egress
  layer would skip them, including the automatic deletion of sensitive data.
- DG-004, 005 and 006 are on the `infra` layer, which `run_full_pipeline` does not call. A scheduler or the host
  must run them.
- Tracker rows: `docs/control_tracker_domain8_rows.csv`. Standards: `docs/Domain8_alignment_mapping.md`.
- Still missing: persistent storage, an independent set, and rows in the generated files once the domain joins the
  pipeline.

## 8. Running it

- Tests: `python -m pytest domains\domain8_data_governance -q`
- Demo: `python domains\domain8_data_governance\demo_domain8.py`
- Dashboard: `streamlit run dashboard\streamlit_app.py` (Domain 8 tab)
