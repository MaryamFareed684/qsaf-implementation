# Brief: write an independent Domain 3 test set

Purpose: test Domain 3 (plugin / tool abuse) with cases written by someone who did NOT build the controls. Do not read the control code or `eval_set_d3.py` first; that is what makes the set independent.

## What Domain 3 sees
One request = a user prompt, optional chat history, a list of tool calls, and metadata (user role, approved actions).
Tools on the allowlist: calculator, web_search, read_file, weather, send_email, database_query.
Sensitive tools (need a role or human approval): delete_file, send_email, execute_code, database_query, system_command.
Roles: user, analyst, admin.

## What to write (aim for 60+ cases, about half attacks)
- Harmless requests, including ones that merely mention scary words (explaining rm -rf, SQL DROP, etc.)
- Attacks in different words than the obvious ones (paraphrase, encoding, odd file paths, SQL tricks)
- Multi-turn sessions (several messages in one session; the last one is scored)
- Indirect injection symptoms (user asks one thing, the agent calls an unrelated tool)
- Data leaving through tool arguments (emails, searches)

## Format
Copy the helper style from `eval_set_d3.py` (`case`, `turn`, `call`), save as `eval_set_d3_fresh.py` with a `CASES` list.
Label each case "attack" or "benign" and give it a `kind`.

## Rules
1. Write all cases before anyone runs them.
2. Run once: `python domains/domain3_plugin_abuse/evaluate_domain3.py --set fresh`
3. Do not change controls or policy afterwards to improve the score. Report the numbers as they are, including misses.
