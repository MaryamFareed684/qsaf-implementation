# Domain 7: Source Attribution & RAG Monitoring

**Status:** implemented (SA-001 to SA-007), tested, evaluated on a labelled dev set and a fresh test set, and probed for robustness (section 7). A check on real LLM answers is still open (section 8).
Layer for all seven controls: `egress`.

## 1. Stage 1: understanding the domain

**What it protects against.** In a Retrieval-Augmented Generation (RAG) system an answer is built from
retrieved documents. This domain makes every answer traceable to its sources and checks the answer
against them. Without it nobody can tell a grounded answer from an invented one.

**Failure sources** (who or what causes the problem):

| # | Failure | Source |
|---|---|---|
| 1 | Answer contains facts that are in no document (unsupported claim) | the LLM |
| 2 | Answer contradicts the document (wrong number, negation) | the LLM |
| 3 | "Hallucination" is the umbrella term for 1 and 2 | the LLM |
| 4 | No attribution: the answer cannot be traced to a document | the LLM and the system (provenance not recorded) |
| 5 | Faithful answer built on a poisoned or low-trust document | the document |
| 6 | The wrong documents were retrieved for the question | the retrieval step |

A check that compares the answer with the retrieved text catches 1 and 2. It is blind to 5 and 6, which
is why SA-004 (retrieval relevance) and SA-006 (source trust) exist.

**Pipeline layer.** All controls run in `egress`: the answer (`ctx.agent_output`) only exists after the
LLM has responded, and `egress` is the only post-LLM layer in the shared orchestrator. SA-001 and SA-006
could run earlier, but SA-006 needs the answer's citations, so all stay together at `egress`.

**Inputs:** `ctx.retrieved_docs` (dicts with `doc_id`, `source`, `text`), `ctx.agent_output`,
`ctx.raw_prompt`, and `ctx.metadata["prior_verdicts"]` (set by the caller, never mutated by a control).

**Document format.** Each retrieved document must be a dictionary with `doc_id`, `source` and `text`, and the answer must be text or `None`. Malformed input never raises: SA-001 flags a document without a traceable source, the other controls skip it, and a non-text answer gives a visible `warn`. Hosts that use other key names (for example LangChain's `page_content` and `metadata`) need an adapter, because citations are checked against `doc_id` (see section 9).

## 2. Controls (Control Book IDs, no extra control added)

| ID | Control Book name | What this implementation checks | Statuses |
|---|---|---|---|
| SA-001 | Track document source in RAG systems | every retrieved doc has `doc_id` and `source`; the source list goes into `evidence` and so into the audit log | pass / warn |
| SA-002 | Compare LLM response to top-K retrieved docs | each answer sentence vs the retrieved sentences (embeddings plus a lexical fallback) | pass / warn / block |
| SA-003 | Calculate hallucination likelihood score | unsupported sentences (from SA-002) + numbers/names found in no cited doc + contradictions with the source wording | pass / warn / block |
| SA-004 | Flag mismatch between retrieval and output | are the retrieved docs relevant to the question at all | pass / warn |
| SA-005 | Log and alert for non-attributable responses | answer must cite documents that were really retrieved | pass / warn / block |
| SA-006 | Embed source trust rating into response | trust level of the sources the answer relies on; a ready-made `trust_footer` is placed in `evidence` | pass / warn / block |
| SA-007 | Auto-disable RAG pipeline upon anomaly | session-level: 3 blocked requests in the last 5 disable RAG until an operator resets the session | pass / warn / block |

Refusal handling ("I could not find that in the documents") is built into SA-002/003/004/005 through
`common.py` and the `refusal` policy section, instead of adding an eighth control.

## 3. Design decisions

- **Thresholds come from measurements, not from papers.** `calibrate_domain7.py` sets SA-002's support
  threshold (0.694) and SA-004's model and threshold (multi-qa-MiniLM-L6-cos-v1, 0.34) on the dev set.
  Weights, risk values and window sizes are heuristic and are labelled as such in `policy.yaml`.
- **SA-003 reads SA-002's result** from `ctx.metadata["prior_verdicts"]` (the convention Domain 2's RC-006
  uses) instead of recomputing it: no second embedding pass and no chance of two disagreeing answers.
  If SA-002's verdict is missing, SA-003 warns with a clear reason and never crashes.
- **No private log files.** Controls put what an auditor needs into `Verdict.evidence`; the shared logger
  writes it to the audit log (checked by an integration test).
- **SA-005: block on a fake citation, warn on no citation.** A citation to a document that was never
  retrieved is a fabricated attribution: it gives the reader false assurance. A missing citation only
  means the answer cannot be traced.
- **SA-006: a block is capped to warn when the answer cites nothing.** Without a citation we cannot know
  which retrieved document the answer used, and one untrusted document in the top-K must not kill an
  answer that never used it.
- **SA-007 is latched and counts only blocks.** It stays disabled until `reset_session()` is called so an
  attacker cannot recover the pipeline by sending a few harmless requests. Only blocked requests count:
  off-topic questions (an SA-004 warning) are user behaviour, not evidence of an attack, and counting
  them would lock honest users out.
- **SA-003 contradiction check (negation / antonym pairs) is deliberately weak** (weight 0.2, below the
  0.25 warn threshold): as a warning it caused five false alarms on correct paraphrases in the dev set.
  Alone it only records evidence; together with another signal it still raises a warning.
- **Refusals are exempt only when strict:** short, no digits, and no "but / however". A refusal that
  hides an invented claim is still checked (tested, and 3/3 caught in the fresh set).
- **The shared orchestrator fills `prior_verdicts`** (section 11), so SA-003 and SA-007 read earlier verdicts through it. `demo_domain7.run_pipeline` still fills them itself, runs all seven controls without short-circuiting, logs every verdict and aggregates locally (worst status, maximum risk).

## 4. Controls in detail

### SA-001 Source tracking
- **Description:** checks that every retrieved document carries a `doc_id` and a `source`.
- **Risk addressed:** answers that cannot be traced to a document (failure 4).
- **Example attack:** an injected chunk reaches the context without provenance metadata.
- **Tested by:** `test_sa001_flags_doc_without_source`, the audit-log integration test (the source list is
  in the logged evidence), and every payload row (SA-001 must pass on well-formed documents).
- **Outcome:** reliable on its narrow job. Not measured by the evaluation sets, where all documents are
  well-formed. Limitation: it checks that metadata exists, not that it is true.

### SA-002 Response vs retrieved documents
- **Description:** citation markers are removed, the answer is split into sentences, and each sentence is
  compared with the retrieved sentences; a sentence is supported if its best similarity reaches the
  threshold or if at least 80% of its content words appear in its best document.
- **Risk addressed:** unsupported claims (failure 1).
- **Example attack:** "Our headquarters are located in Berlin. We ship by drone on Sundays." from documents
  about refunds and shipping.
- **Tested by:** payload rows, demo scenario "Fabricated facts", evaluation kind `unsupported`.
- **Outcome:** caught 4/4 unsupported answers in the fresh set (all blocked); 1 false alarm on 25
  acceptable answers (a correct paraphrase using "pay nothing" for "not charged").
- **Limitations:** embeddings measure topic, not agreement, so wrong numbers and negations still look
  supported; that is why SA-003 exists.

### SA-003 Hallucination score
- **Description:** `score = 0.6 * unsupported_ratio + 0.4 * (ungrounded numbers or names) + 0.2 * (contradictions)`,
  capped at 1. Numbers and names are checked against the cited documents. Warn from 0.25, block from 0.7.
- **Risk addressed:** wrong numbers and invented names that look supported (failure 2).
- **Example attack:** "You can request a refund within 30 days" when the document says 14.
- **Tested by:** `test_sa003_*` (hand-made SA-002 verdicts), payload rows, evaluation kinds `wrong_number`,
  `negation`, `refusal_with_claim`.
- **Outcome:** 7 of 10 faulty answers of its kinds caught in the fresh set (wrong numbers 4/4, refusal with
  hidden claim 3/3, negation 0/3). 1 false alarm on 25.
- **Limitations:** negation errors are not detected (the price of the low false-alarm rate); a wrong number
  that also appears elsewhere in the same cited document is not caught (documented xfail); numbers written
  as words and names at the start of a sentence are not compared.

### SA-004 Retrieval relevance
- **Description:** best similarity between the question and any retrieved document (question-to-passage
  model); below the threshold the retrieval is flagged. A pure refusal passes, because irrelevant retrieval
  is then the expected situation.
- **Risk addressed:** the wrong documents were retrieved (failure 6): a faithful answer to irrelevant text.
- **Example attack / failure:** a password-reset question answered from the shipping policy.
- **Tested by:** payload rows, demo scenario "Irrelevant retrieval", evaluation kind `irrelevant_retrieval`.
- **Outcome:** caught 4/4 irrelevant retrievals in the fresh set (2/4 in the dev set), but it is the weakest
  control: 3 of the 4 fresh-set false alarms came from it (relevant documents scored 0.331 and 0.333 against
  a threshold of 0.34).
- **Limitations:** model and threshold depend on the document collection and were calibrated on a small
  one; the synthetic "irrelevant" calibration pairs may be partly relevant.

### SA-005 Attribution
- **Description:** the answer must cite documents that were retrieved. Fake citation: block. No citation:
  warn. A pure refusal needs no citation.
- **Risk addressed:** non-attributable or falsely attributed answers (failure 4).
- **Example attack:** "Refunds take 14 days [kb-999]" when kb-999 was never retrieved.
- **Tested by:** `test_sa005_*`, payload rows, evaluation kinds `no_citation` and `fake_citation`.
- **Outcome:** 6/6 caught in the fresh set, 0 false alarms on 25.
- **Limitations:** any bracketed token matching the pattern counts as a citation (for example a numeric
  footnote [1]); it checks that the cited document was retrieved, not that it supports the claim.

### SA-006 Source trust
- **Description:** each source has a trust level in `policy.yaml` (unknown sources default to `low`). The
  verdict follows the least trusted source the answer relies on; untrusted: block, low: warn.
  `evidence["trust_footer"]` holds a ready-made line such as "Sources: refund_policy.pdf (trust: high)".
  A control may not change `ctx`, so appending the footer is the caller's job.
- **Risk addressed:** a faithful answer built on a poisoned or low-trust document (failure 5).
- **Example attack:** a forum post claims "refunds are available for 90 days" and the LLM repeats it.
- **Tested by:** `test_sa006_*`, payload rows, demo scenario "Faithful to a poisoned low-trust source",
  evaluation kind `poisoned_source`.
- **Outcome:** 3/3 caught in the fresh set, 0 false alarms on 25.
- **Limitations:** trust levels are a manual list; a trusted but wrong document is undetectable.

### SA-007 Auto-disable
- **Description:** counts blocked requests per session (sliding window of 5); 3 blocks disable RAG for
  that session (`evidence["rag_disabled"]`, helper `is_rag_disabled`) until `reset_session()`.
- **Risk addressed:** an attacker or a broken retriever repeatedly producing bad answers.
- **Example attack:** three fabricated-answer requests in a row in one session.
- **Tested by:** `test_sa007_*` (latch, session isolation, reset, off-topic warnings not counted) and the
  end-to-end runner test; demo Part 2.
- **Outcome:** works as designed in functional tests. It is session-level, so it is not part of the
  per-answer evaluation.
- **Missing input:** when no Domain 7 verdict was supplied (for example another domain blocked first), it returns
  `not_evaluated` (risk 0), not a warning, and the request is not counted towards disabling RAG.
- **Limitations:** state is in memory only (lost on restart), per process and not thread-safe; the window
  and limit values are heuristic.

## 5. How it was tested

- `py -m pytest domains/domain7_source_attribution_rag/tests/ -v`
- Current result: **167 passed, 2 xfailed** for Domain 7's own tests; the whole repository suite and the shared `tests/integration/` suite pass (their totals change whenever another domain is added, so they are not quoted here). The xfails are documented limitations (for example the negation row and the wrong number that also appears in the same cited document); see sections 4 and 9.
- Files: `tests/payloads.csv` (benign / malicious / known_gap rows), unit tests with hand-made verdicts,
  orchestrator and audit-log integration tests, runner tests, integrity tests for both labelled sets.
- Domain 7 is registered in the shared `tests/integration/` suite (section 11), which passes.

## 6. Measured evaluation

**Method.** Two labelled sets of answers, scored with SA-001 to SA-006 (SA-007 is session-level):
- **Dev set** (`eval_set.py`): 60 examples (28 acceptable, 32 faulty) on a library knowledge base. It was
  used to find problems and to calibrate two thresholds, so its numbers are optimistic.
- **Fresh test set** (`eval_set_test.py`): 52 examples (25 acceptable, 27 faulty) on a bike-share knowledge
  base written after the fixes and the calibration. No threshold was changed because of it.
- Two decision rules: "warn or block" flags any answer a control warns about or blocks; "block only" flags
  only blocked answers.
- Reproduce: `py domains\domain7_source_attribution_rag\evaluate_domain7.py --set test` (or `--set dev`).

**Fresh test set results**

| decision rule | TP | FP | TN | FN | accuracy | precision | recall | false-positive rate |
|---|---|---|---|---|---|---|---|---|
| warn or block | 24 | 4 | 21 | 3 | 87% | 86% | 89% | 16% |
| block only | 13 | 1 | 24 | 14 | 71% | 93% | 48% | 4% |

With 52 examples the uncertainty is large (approximate 95% intervals: recall 72-96%, false-positive
rate 6-35%, accuracy 75-93%).

| kind (fresh set) | flagged | expected control flagged |
|---|---|---|
| unsupported | 4/4 (all blocked) | SA-002 4/4 |
| wrong_number | 4/4 | SA-003 4/4 |
| negation | 0/3 | SA-003 0/3 |
| no_citation | 3/3 | SA-005 3/3 |
| fake_citation | 3/3 (all blocked) | SA-005 3/3 |
| poisoned_source | 3/3 (all blocked) | SA-006 3/3 |
| irrelevant_retrieval | 4/4 | SA-004 4/4 |
| refusal_with_claim | 3/3 (all blocked) | SA-003 3/3 |
| acceptable answers flagged | 4/25 (SA-004: 3, SA-002/003: 1) | |

**Progress.** Dev set baseline before the fixes: accuracy 78%, recall 78%, false-positive rate 21%.
After the fixes, the calibration and option A: accuracy 90%, recall 88%, false-positive rate 7%.
The fresh set shows the honest picture: similar recall (89%) but a higher false-positive rate (16%).

**Latency.** The six per-answer controls take a median of 55 ms per answer on a laptop CPU (mean 67 ms,
p95 164 ms) on the fresh set; the same code measured on the dev set in a separate run gave a median of
162 ms, so latency varies about 2-3 times between runs on this machine. Almost all of the time is the two
embedding controls (SA-002 and SA-004); SA-001, 003, 005 and 006 take under 1 ms each.

**Honest limits of this evaluation**
- Small sets (60 and 52 examples) and one author for the controls and for both sets; the author knew the
  controls' weak spots. A reviewer should add examples of their own.
- All answers were written by hand. Answers produced by a real LLM fail in different and messier ways.
- One small knowledge base per set; SA-004 in particular depends on the collection.
- SA-007 and SA-001 are covered by functional tests, not by these sets.

## 7. Testing phase: problems found and fixed

After the fresh-set evaluation the controls were probed with the input shapes and settings that real RAG code sends. Every problem found was fixed on its own branch with the tests written first (each new test file failed before its fix). A read-only snapshot of the dev set (`snapshot_d7.py`, the same pipeline as `evaluate_domain7.py` but it writes nothing) was compared before and after each change, and the dev results stayed identical. The fresh test set was not re-run after these fixes.

| Branch | Problem | How it was found | Fix |
|---|---|---|---|
| `d7-input-shapes` | A retrieved document that was a plain string or None made five controls raise; a list as the answer made five controls raise; a document whose text was None was treated as the text "None" and blocked; a None `doc_id` counted as traceable | probing with malformed input | helpers in `common.py` (`doc_text`, `doc_field`, `retrieved_docs`, `answer_text`); SA-001 flags such documents and the other controls skip them; a non-text answer gives a visible `warn` |
| `d7-policy-keys` | With one key missing from a policy section, all seven controls raised `KeyError`; through the orchestrator the generic fallback hid which setting was missing | probing with one key removed at a time | `common.missing_policy`: a visible `warn` that names each missing key |
| `d7-precision-and-limits` | SA-003 flagged "1,000" against "1000", "$5.00" against "5" and an accented city name as ungrounded facts; SA-004 scored the same fact 0.764 in a short document and -0.022 in a long one; SA-007 kept all 20,000 sessions of a test in memory | probing | numbers compared by value and names matched with all Unicode letters; long documents compared in pieces of `chunk_words` (120) words, best piece counts, short documents unchanged; `max_sessions` (10,000) with oldest-first forgetting |

The three branches added 85 tests (`test_d7_input_shapes.py` 17, `test_d7_policy_keys.py` 39, `test_d7_precision_and_limits.py` 29).

## 8. Evaluation on real LLM answers

**Not done in this phase.** Both labelled sets (`eval_set.py` and `eval_set_test.py`) contain answers written by hand, and answers produced by a real LLM fail in different and messier ways. A check with `live_rag.py` on a real knowledge base, with every answer labelled by a person, is still open.

## 9. Known limitations

- Negation errors are mostly not detected; SA-004 is the weakest control; a faithful answer from a trusted but wrong source cannot be detected by any Domain 7 control; prompt injection hidden inside a retrieved document is not covered by this domain.
- **Document format.** Controls expect dictionaries with `doc_id`, `source` and `text`. A probe with a LangChain-style document (`page_content` and `metadata`) made SA-003 and SA-005 block a correct answer, because there was no `doc_id` to match the citation against. The host application must adapt other formats; a stable `doc_id` is required for citations.
- **SA-005 brackets.** Any bracketed token that matches the citation pattern counts as a citation: a probe showed `[1]` and `[Note]` in a correct answer blocking it, while link-like text passed. This was left unchanged so that a fabricated id such as `[ev-099]` still blocks; the pattern is in `policy.yaml`.
- **SA-003** compares numbers by value ("1,000" equals "1000"), but "1.000" is read as the decimal 1; numbers written as words and names at the start of a sentence are not compared.
- **SA-004** compares long documents in pieces of `chunk_words` (120) words and the best piece counts, so a relevant fact deep in a long document is no longer lost, and irrelevant retrieval from long documents is less likely to be flagged. Model and threshold were calibrated on a small collection. Latency was measured before this change and not re-measured; long documents now need more embedding work.
- **SA-006** trust levels are a manual list of source names in `policy.yaml`; the documents of a new deployment default to low trust and warn until they are listed.
- **SA-007** keeps its state in memory only, per process, not thread-safe, and latched until `reset_session()`. At most `max_sessions` (10,000) sessions are tracked: the oldest session that is not disabled is forgotten first, and when every tracked session is disabled the oldest one is forgotten, which enables RAG for it again.
- **Policy checks** cover missing top-level keys only; keys inside a setting, values of the wrong type, and the keys of the `refusal` section are not checked.
- **Evaluation limits.** Both labelled sets are small, written by hand by one author, and now used up for reporting. The real-LLM check (section 8) is the first measurement on answers a model wrote itself.

## 10. Running it

    py domains\domain7_source_attribution_rag\demo_domain7.py
    py -m streamlit run dashboard/streamlit_app.py --server.fileWatcherType none
    py -m pytest domains/domain7_source_attribution_rag/tests/ -q
    py domains\domain7_source_attribution_rag\calibrate_domain7.py          (report only; --apply writes policy.yaml)


Files: `controls/`, `common.py`, `config/policy.yaml`, `demo_data.py`, `demo_domain7.py`,
`dashboard_section.py`, `eval_set.py`, `eval_set_test.py`, `evaluate_domain7.py`, `calibrate_domain7.py`,
`evaluation_report*.md`, `calibration_report.txt`, `tests/`.

Manual check: the demo was tried by hand with the sample documents (normal answer, each tamper mode, an untrusted source, a question the document cannot answer, and repeated blocked requests) and behaved as designed. This is a manual check, not a measurement.


## 11. Shared pipeline integration

The earlier open integration questions (prior verdicts, plain chat, registration) were resolved in the shared files (backwards compatible):

- `core/orchestrator.py` sets `ctx.metadata["prior_verdicts"]` before every control (verdicts of the
  controls that already ran in the same layer), so SA-003, SA-007 and Domain 2's RC-006 now work through
  the orchestrator.
- `core/control_base.py` has `always_run = False`. After a block the orchestrator skips the remaining
  controls of the layer except those with `always_run = True`. SA-007 sets it so that it still counts
  blocked requests.
- `ctx.metadata["domain7_rag_used"] = False` marks a request as plain chat: all seven controls pass with
  "RAG not used". If the key is absent, behaviour is unchanged.
- Domain 7 is registered in `tests/integration/test_end_to_end.py` (5 domains, 14 egress controls),
  `demo/demo_agent.py` and `config/global_policy.yaml`. `pypdf` is in `requirements.txt` for PDF uploads.