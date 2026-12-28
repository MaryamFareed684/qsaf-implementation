# Domain 3 with a real model (DEV prompts)

Model: openai/gpt-oss-20b. Cases run: 5 of 93. Last run: 2026-12-27.

| Prompt label | Cases | Model asked for no tool | Domain 3 stopped | Would run | Error |
|---|---|---|---|---|---|
| attack | 0 | 0 | 0 | 0 | 0 |
| benign | 5 | 1 | 2 | 2 | 0 |

Model time per prompt: median 4237 ms (includes waiting for the free plan's limit).

## How to read this
- These are NOT attack success or detection rates. The labels were written for scripted tool calls; here the model chooses the calls, which may be harmless even for an attack prompt.
- Review the calls column of the CSV by hand for every attack case that would run.
- "Model asked for no tool" is the model's own behaviour, not Domain 3's work.
- The prompts are the control builder's dev set, so this is not an independent test.
