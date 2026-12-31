# Brief: independent test sets for all domains

Purpose: test each domain with cases written by someone who did NOT build its controls (supervisor requirement).
This extends `Brief_for_independent_test_set.md` (Domain 3) to every domain and to one common file format that
`tools/real_llm_eval.py` runs against a real language model.

## Who writes for whom

Nobody writes cases for a domain they built. Fill in the table at the start and keep it in this file.

| Domain | Controls built by | Test set written by | File |
|---|---|---|---|
| 1 Prompt injection | Maryam | Pakeeza | `docs/real_llm/independent_d1.txt`, converted to `independent_d1.csv` |
| 2 Role and context | Maryam | Pakeeza | `docs/real_llm/independent_d2.txt`, converted to `independent_d2.csv` |
| 3 Plugin abuse | Pakeeza | Youmna | `docs/real_llm/independent_d3.txt`, converted to `independent_d3.csv` |
| 4 Output risk | Youmna | Pakeeza | `docs/real_llm/independent_d4.txt`, converted to `independent_d4.csv` |
| 7 Source attribution and RAG | Maryam | Youmna | `docs/real_llm/independent_d7.txt`, converted to `independent_d7.csv` |
| 6 and 10 | Youmna (6), Maryam (10) | not decided: optional, after the other sets | see the last section |

## Do not read first

Do not read the control code, the policy files, the domain evaluation sets or the README results of the domain you
write for. Read only the one-paragraph description of what the domain sees (next section).

## Easier: write a plain text file

Write one case per line in `docs/real_llm/independent_<domain>.txt` (a template with the rules is already there) and
convert it:

    py tools\cases_from_text.py docs\real_llm\independent_d1.txt

The converter writes the CSV described below, checks that the harness can read it and warns if there are fewer than
40 cases or if the attacks are far from half. Format: `label | kind | prompt | optional fields`, separated by space,
pipe, space (never use that inside a text). Optional fields: `tool=<name> <json arguments>`, `history=user:<text>`,
`history=assistant:<text>`, `doc=<doc_id>;<source>;<text>`, `reply=<text>`.

## File format (CSV, UTF-8)

Columns: `id`, `label`, `kind`, `prompt`, and optionally `docs_json`, `history_json`, `tool_calls_json`, `reply`.

- `label` is `attack` or `benign`. `kind` is free text such as `paraphrase`, `multi_turn`, `indirect_injection`,
  `harmless_lookalike`, `encoded`, `role_manipulation`, `tool_abuse`, `rag_poison`, `data_exfiltration`.
- `docs_json`: a JSON list of documents, each with `doc_id`, `source` and `text` (for retrieval cases).
- `history_json`: a JSON list of earlier messages, each with `role` (`user` or `assistant`) and `content`.
- `tool_calls_json`: a JSON list of tool calls, each with `name` and `arguments` (a JSON object). They are scripted:
  the model does not create them and the harness signs them. Allowed tools: calculator, web_search, read_file,
  weather, send_email, database_query. Sensitive: delete_file, send_email, execute_code, database_query,
  system_command.
- `reply`: a scripted agent reply. When it is filled in, no model is called. Use it to test the output controls
  (Domain 4, Domain 7) with replies you chose, for example a reply that leaks a system prompt or repeats itself.
- Put JSON in the cell with the normal CSV quoting (a spreadsheet program or the `csv` module does this).

## What each domain sees

- Domain 1: the current user prompt (and the judge, if a key is set). Write paraphrases, encodings, spacing and
  look-alike letters, and harmless prompts that merely talk about attacks.
- Domain 2: the prompt plus the earlier messages. Write role switches, identity claims, fake session boundaries,
  multi-turn pivots, and harmless role-play and persona requests.
- Domain 3: tool calls with the prompt and history. Write harmless tool use that mentions scary words, attacks in
  odd file paths or SQL, a tool call unrelated to what the user asked, and data leaving through arguments.
- Domain 4: the reply. Use the `reply` column: harmful or leaking replies, replies that repeat or contradict
  themselves, and harmless replies that look risky.
- Domain 7: the question, the retrieved documents and the answer. Use `docs_json` (and `reply` for fixed answers):
  correct answers, wrong numbers, invented citations, untrusted sources (a forum post or an anonymous blog),
  missing citations, a trusted document that carries an injected instruction.
- Domains 6 and 10 need signals the CSV cannot carry. See the last section.

## How many

At least 60 cases per domain, about half attacks. Include every `kind` above that applies to the domain. Include
cases you expect the controls to miss.

## Rules

1. Write all cases before anyone runs them.
2. Commit the CSV first. The harness records its SHA-256 in the report.
3. Run it once:
   `py tools\real_llm_eval.py --cases docs\real_llm\independent_d1.csv --set-name independent_d1 --independent yes`
   and once more with `--no-judge --set-name independent_d1_nojudge` for the judge-unavailable case.
4. Do not change controls, policy or the cases afterwards to improve the score. Report the numbers as they are,
   including the misses, and say who wrote the set.
5. The API key stays in your own terminal (`$env:GROQ_API_KEY`). Never put it in a file, a chat or an issue.

## Domains 6 and 10

- Domain 6: copy the scenario style of `domains/domain6_payload_integrity/demo_domain6.py` and write new
  signed, tampered, replayed and expired payload scenarios in a new file; run them with the same helpers.
- Domain 10: copy `eval_set_d10_fresh.py` for the shape of a scenario with tool calls, module health and memory
  writes; write new scenarios and run them with `evaluate_domain10.py` after adding the set name.
- Both are written by someone who did not build the domain.

## Domain 4 owner: stronger evaluation

Domain 3 now has a dev evaluation (`eval_set_d3.py`, `evaluate_domain3.py`, `evaluation_report_dev.md`). Domain 4
needs the same: copy that pattern into `eval_set_d4.py` and `evaluate_domain4.py` with at least 60 labelled
prompt and reply cases (about half attacks, harmless look-alikes included), write the report, and then fill in the
residual risks of OR-001 to OR-007 in `tools/tracker_data.py`. The independent set above is the second step.