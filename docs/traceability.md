# Traceability and standards alignment

Supervisor requirement: a traceability matrix (every control: code, tests, evidence, status, deviations) and a
mapping to OWASP, NIST AI RMF, CSA AICM, ISO/IEC 42001, MITRE ATLAS and AIUC-1, marked direct, partial, gap or
QSAF-specific. This is alignment only: it makes no claim that QSAF meets any standard and no claim of a certificate.

## Files (docs/traceability/)

| File | What it is | How it is made |
|---|---|---|
| `control_register.csv` | One row per control (50 registered controls plus the cross-domain rule XR-001): domain, class, layer, `always_run`, code file, policy file, Control Book or paper ID and type, source, status, evaluation basis, tests and documents that mention it, deviations | Generated from the real pipeline plus `tools/traceability_data.py` |
| `standards_mapping.csv` | One row per control and reference: standard, reference ID and name, relation, basis | Generated from `tools/traceability_data.py` |
| `standards_gap_register.csv` | One row per reference: which controls map to it and its status (direct design intent, partial only, gap, no QSAF control) | Generated from the mapping |
| `reference/*.csv` | The reference lists used (IDs and names), each row with its source and a `verified` flag | Written from official sources, see below |

Regenerate with `py tools\build_traceability.py`. A test (`tests/integration/test_traceability.py`) fails if the
register no longer matches the real pipeline or if the committed mapping and gap register are out of date.

## What the relations mean

They describe design intent, not measured effectiveness. No control was measured against the references.

- direct: the control was built to do what the reference describes (only used for OWASP and MITRE ATLAS).
- partial: the control covers a part of the reference (the usual case).
- gap: the reference expects something in this area that QSAF does not provide.
- qsaf-specific: the control has no counterpart in OWASP LLM 2026 or MITRE ATLAS.
- NIST, ISO, CSA AICM and AIUC-1 are mapped at function, objective or domain level only, so they never get `direct`.

## Sources and versions

| Standard | Version used | Checked |
|---|---|---|
| OWASP LLM Top 10 | 2026 edition (the 2025 numbering is different) | list taken from the official repository README |
| OWASP Agentic Top 10 | names as cited for the December 2025 edition | partly: a 2026 edition exists, check the names |
| MITRE ATLAS | data file ATLAS-2026.07.yaml | IDs and names read from the official file |
| NIST AI RMF | 1.0, four functions | function level only |
| CSA AICM | v1.1, 18 domains | names only; domain codes differ between sources; check against the AICM workbook |
| ISO/IEC 42001 | Annex A objective groups | the standard text is paywalled and was not checked |
| AIUC-1 | six domains | domain level only; requirement counts differ between sources and the standard is revised quarterly |

The mapping has not been verified by the owners of any of these standards. It is a team proposal for the supervisor
and the team to review.

## Deviations from the Control Book

- Domain 2: the numbering differs from the Control Book (inferred from the Domain 2 README and the control names).
  The Control Book's RC-003 (role continuity across sessions) is not implemented, and RC-007 has no counterpart
  in its list.
- PI-008 is in the Domain 1 detail manual but not in the Control Book's one-line list.
- Domain 10 comes from the paper (arXiv 2507.15330), not from the Control Book.
- Many controls that the Control Book classifies as auditable run here as runtime checks that also write
  audit-log evidence.
- XR-001 and the alert routing are project additions.

## References with no QSAF control

The gap register marks a reference as "no QSAF control" when the mapping has no row for it. That can mean the area is out
of scope or that the mapping misses something, so every entry needs the team's review. At the time of writing these
are OWASP LLM04 Supply Chain, and from the OWASP Agentic list ASI04 (supply chain) and ASI09 (human-agent trust
exploitation). QSAF has no control for dependency, model or tool provenance and none for trust exploitation of human
reviewers. ASI05 and ASI10 first showed up here, were checked against the controls and now have partial rows.

## Limits

- The Control Book text is not copied into the repository. Only IDs, short names and the type labels are used.
- The evaluation basis is stated per domain: small hand-written sets by the people who built the controls. There is
  no per-control measurement yet; the per-control evidence package and tracker are still to do.
- Domain 6 has no README yet. Domains 5 and 9 are not started and Domain 8 is frozen, so they are not in the
  register.
- The references above were checked in one session (December 2026) and the standards change; recheck before
  quoting.