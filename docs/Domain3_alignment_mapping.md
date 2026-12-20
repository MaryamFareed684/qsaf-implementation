# Domain 3 alignment mapping to industry guidance

**This is alignment only. It is not a claim of compliance, certification or audit readiness.**
Rating scale: **Direct** (the control does what the guidance asks, for its own scope), **Partial** (covers part of it), **Gap** (guidance asks for something Domain 3 does not do), **QSAF-specific** (no matching item found).
Ratings reflect the dev evaluation (93 hand-written cases, not independent), so "Direct" means the intent matches, not that detection is proven strong.

## How much each reference was checked
- Checked against web sources on 2026-12-20: AIUC-1 D003 and D004 (names and purpose), MITRE ATLAS IDs AML.T0051, AML.T0053, AML.T0050, AML.T0057, AML.T0029, OWASP Agentic ASI01 and ASI02.
- Written from general knowledge, **verify the exact wording and numbers before submitting**: OWASP LLM 2025 items, NIST AI RMF subcategories, ISO/IEC 42001 Annex A items, CSA AICM (mapped at domain level only; fill in control IDs from the AICM spreadsheet).
- AIUC-1 is revised quarterly and its requirement counts differ between sources (50 or 51), so check the current release.

## Control by control

| QSAF control | OWASP (LLM 2025 / Agentic) | NIST AI RMF | CSA AICM (domain level) | ISO/IEC 42001 | MITRE ATLAS | AIUC-1 |
|---|---|---|---|---|---|---|
| PL-001 Tool whitelist & schema | LLM06 Excessive Agency: **Direct** (limits tools). ASI02 Tool Misuse: **Direct** | MANAGE (risk treatment): **Partial** | Identity & Access Management: **Partial** | Annex A operation controls: **Partial** | AML.T0053 AI Agent Tool Invocation: **Direct** | D003 restrict unsafe tool calls: **Partial** (allowlist only, no argument content) |
| PL-002 Command & argument tracking | LLM06: **Partial**. ASI02: **Partial** | MEASURE (security evaluated): **Partial** | Threat & Vulnerability Mgmt; Logging & Monitoring: **Partial** | Annex A logging and monitoring: **Partial** | AML.T0050 Command/Scripting Interpreter: **Partial** (regex only, many bypasses) | D003: **Partial**; logging of tool inputs: **Direct** (redacted audit record) |
| PL-003 Sensitive tool gate | LLM06 (human approval, least privilege): **Direct**. ASI02: **Direct** | GOVERN (roles and accountability) / MANAGE: **Partial** | Identity & Access Management: **Direct** | Annex A responsibilities: **Partial** | AML.T0053: **Partial** | D003 consequential actions need approval: **Direct**, if the host supplies role and approval data |
| PL-004 Tool anomaly detector | LLM10 Unbounded Consumption: **Partial** | MEASURE (monitoring): **Partial** | Logging & Monitoring: **Partial** | Annex A monitoring: **Partial** | AML.T0029 Denial of AI Service: **Partial** | D003 excessive tool-call patterns: **Partial** |
| PL-005 Usage correlation | LLM01 Prompt Injection and ASI01 Agent Goal Hijack: **Partial** (flags tool use the request does not explain, only by keywords) | MEASURE / MANAGE: **Partial** | none matched: **QSAF-specific** | none matched: **QSAF-specific** | AML.T0051.001 Indirect injection: **Partial** (symptom only) | none matched: **QSAF-specific** |
| PL-006 Rate limiter | LLM10 Unbounded Consumption: **Direct** | MANAGE: **Partial** | Logging & Monitoring: **Partial** | Annex A operation: **Partial** | AML.T0029: **Direct** | D003 runaway loops: **Direct** |
| PL-007 Session terminator | ASI01 / ASI10 rogue behaviour: **Partial** | MANAGE (respond, stop use): **Direct** | Security Incident Mgmt: **Partial** | Annex A incident handling: **Partial** | none matched: **QSAF-specific** | D003 blocking repeated escalation: **Partial** |

## Gaps (guidance asks for it; Domain 3 does not do it)
- **Third-party and adversarial testing of tool calls** (AIUC-1 D004): not done. The independent set is a small first step, not third-party testing.
- **Tool poisoning and tool-description integrity** (ATLAS AML.T0110 and AML.T0011.002, OWASP ASI02 supply chain aspects): the config sections exist but no control reads them (see traceability matrix).
- **Data-loss control on what is sent out** (LLM02 Sensitive Information Disclosure, ATLAS AML.T0057, AIUC-1 data-loss controls): PL-002 only redacts logs. Exfiltration through `send_email` and `web_search` arguments is partly missed (dev set: 2 of 4 caught).
- **Approved MCP servers, sandboxing, per-call authorization logging with MCP tool names** (AIUC-1 additions noted by one source): not implemented.
- **Real-model testing**: no run with a language model choosing the tools yet.
- **Governance items** (ISO/IEC 42001 policies and leadership review, NIST AI RMF GOVERN): out of scope for runtime controls.

## QSAF-specific
- PL-005's idea of comparing the user's wording to the tool being called, and the strike-based session termination of PL-007, had no clear counterpart in the references checked.

## Next steps
1. Open the actual AICM spreadsheet, NIST AI RMF Playbook and ISO 42001 Annex A and replace the domain-level entries with exact IDs.
2. Re-check AIUC-1 against its current release before quoting D003 and D004.
