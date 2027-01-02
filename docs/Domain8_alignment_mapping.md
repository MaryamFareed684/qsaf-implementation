# Domain 8 alignment mapping (proposal)

Alignment only. This makes no claim that QSAF meets any standard. All relations are `partial`: design intent, not measured.
Domain 8 is not in the pipeline, so these rows are kept here and not in the generated traceability files.

| Control | Reference | Relation | Basis |
|---|---|---|---|
| DG-001 | ISO/IEC 42001 A.7 Data for AI systems | partial | expiry for prompts and replies |
| DG-001 | CSA AICM Data Security and Privacy | partial | expiry for prompts and replies |
| DG-001 | AIUC-1 Data and Privacy | partial | expiry for prompts and replies |
| DG-002 | ISO/IEC 42001 A.7 Data for AI systems | partial | expiry for embeddings |
| DG-002 | CSA AICM Data Security and Privacy | partial | expiry for embeddings |
| DG-002 | AIUC-1 Data and Privacy | partial | expiry for embeddings |
| DG-003 | ISO/IEC 42001 A.7 Data for AI systems | partial | sensitivity labels |
| DG-003 | CSA AICM Data Security and Privacy | partial | sensitivity labels |
| DG-003 | AIUC-1 Data and Privacy | partial | sensitivity labels |
| DG-004 | ISO/IEC 42001 A.7 Data for AI systems | partial | retention of log entries |
| DG-004 | CSA AICM Data Security and Privacy | partial | retention of log entries |
| DG-004 | AIUC-1 Data and Privacy | partial | retention of log entries |
| DG-005 | ISO/IEC 42001 A.7 Data for AI systems | partial | erasure of one person's data |
| DG-005 | CSA AICM Data Security and Privacy | partial | erasure of one person's data |
| DG-005 | AIUC-1 Data and Privacy | partial | erasure of one person's data |
| DG-006 | ISO/IEC 42001 A.7 Data for AI systems | partial | watching overdue records |
| DG-006 | CSA AICM Data Security and Privacy | partial | watching overdue records |
| DG-006 | AIUC-1 Data and Privacy | partial | watching overdue records |
| DG-007 | ISO/IEC 42001 A.7 Data for AI systems | partial | deletion of restricted data |
| DG-007 | CSA AICM Data Security and Privacy | partial | deletion of restricted data |
| DG-007 | AIUC-1 Data and Privacy | partial | deletion of restricted data |
| DG-003 | OWASP LLM02:2026 Sensitive Information Disclosure | partial | labels sensitive data |
| DG-007 | OWASP LLM02:2026 Sensitive Information Disclosure | partial | limits how long secrets stay stored |
| DG-002 | OWASP LLM09:2026 Vector and Embedding Weaknesses | partial | weak link: only limits embedding lifetime |
| DG-006 | NIST AI RMF MANAGE | partial | function level only |

No MITRE ATLAS technique has been matched; the team should review this. The ISO/IEC 42001 text was not checked.
