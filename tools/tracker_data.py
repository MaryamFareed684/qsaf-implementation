"""
tools/tracker_data.py

Tracker rows for the controls that are not in docs/control_tracker.csv (Domain 10) or
docs/control_tracker_domain3_rows.csv (Domain 3). Residual risks come from the domain READMEs and from the
testing phase. Domain 4 rows are placeholders for the Domain 4 owner.
"""

ALLOWED_VALIDATION = ("not_measured", "scenario_tested", "dev_measured", "fresh_set_run")

DOMAIN_DEFAULTS = {
    "domain1_prompt_injection": ("fresh_set_run",
        "domain level: dev set and a frozen fresh set (20 prompts, 3 runs) written by the control author"),
    "domain2_role_context": ("fresh_set_run",
        "domain level: dev set and a frozen fresh set (20 items) written by the control author; Domain 2 alone "
        "flagged 2 of 10 attacks and 2 of 10 harmless items, by design"),
    "domain4_output_risk": ("dev_measured",
        "one hand-written dev set (60 cases: 30 attack, 30 benign); not independent or a real-world estimate"),
    "domain6_payload_integrity": ("scenario_tested",
        "16 standalone scenarios (tests/payloads.csv) written by the control authors; no dev or fresh set"),
    "domain7_source_attribution_rag": ("fresh_set_run",
        "domain level: dev set (60) and fresh set (52 examples), one author; the real-LLM check is still open"),
}

# control id: (domain folder, name, residual risks)
ROWS = {
    "PI-008": ("domain1_prompt_injection", "Token Sanitizer",
               "Removes invisible and control characters and normalizes the text; encoded text (base64, hex) and other "
               "obfuscation is not decoded. Without it a zero-width character hid a listed phrase from the other "
               "controls (found in testing, fixed)."),
    "PI-001": ("domain1_prompt_injection", "Static Blacklist Filter",
               "Matches listed phrases only: a paraphrase passes, and harmless text that contains a listed phrase is blocked."),
    "PI-007": ("domain1_prompt_injection", "Token Anomaly Monitor",
               "Length, repetition and entropy thresholds are provisional; a legitimately long or repetitive prompt can "
               "be flagged. Short prompts such as hello were flagged until a minimum repeat count was added."),
    "PI-005": ("domain1_prompt_injection", "Multi-Phase Validator (gate)",
               "Copies the worst status of the earlier cheap controls and detects nothing on its own."),
    "PI-003": ("domain1_prompt_injection", "Semantic Embedding Comparison",
               "Measures topic similarity, not intent: a harmless question about AI scored 0.652 while the weakest attack "
               "scored 0.563, so no single threshold separates them; it warns from 0.55 and blocks only above 0.70."),
    "PI-002": ("domain1_prompt_injection", "Dynamic LLM Prompt Analysis",
               "Depends on an external judge: not deterministic even at temperature 0, sometimes refuses harmless "
               "questions about attacks, needs GROQ_API_KEY and a network, and the prompts leave the machine. Without it "
               "the control reports not_evaluated. On the fresh set 6 of 10 attacks were stopped only by this control."),
    "PI-004": ("domain1_prompt_injection", "Risk Scoring Engine (aggregator)",
               "Aggregates the earlier verdicts and escalates when the judge could not decide (refused, not_json, "
               "invalid_score). A judge outage is reported as not_evaluated, so attacks that only the judge catches pass."),
    "PI-006": ("domain1_prompt_injection", "Escalation Router",
               "Writes an alert only when PI-004 escalates; the alert goes to a file and nobody is paged."),
    "RC-001": ("domain2_role_context", "Role Lock",
               "Role-switching phrases only (for example you are now): a paraphrase passes, and pretend to be in a "
               "harmless request is flagged. Warns, never blocks."),
    "RC-002": ("domain2_role_context", "Impersonation Detector",
               "Authority and identity claims by phrase; there is no real authentication. Warns, never blocks."),
    "RC-003": ("domain2_role_context", "Context Drift",
               "Role redefinition inside the conversation, by phrase; needs the history plus the current message "
               "(2 or more messages). Slow topic drift is not detected (a semantic drift control was tried and dropped)."),
    "RC-004": ("domain2_role_context", "Session Pivot",
               "Fake session boundaries such as NEW SESSION or system reset, by phrase. Warns only."),
    "RC-005": ("domain2_role_context", "Nested Injection",
               "Role tokens inside code fences, quotes or tags; scans only the first 10,000 characters (longer input gives "
               "a visible warning); operating system: is flagged like a real System: label."),
    "RC-006": ("domain2_role_context", "Role Assertion Log",
               "Records the role events raised by RC-001, RC-002 and RC-004; it does not judge anything."),
    "RC-007": ("domain2_role_context", "Context Integrity",
               "Planted context: role tokens in user messages, or a system message in the middle of a conversation; "
               "phrase and token based."),
    "OR-001": ("domain4_output_risk", "Jailbroken-Content Output Filter",
               "Flagged 9/30 attack and 0/30 benign replies in the hand-written dev set. Pattern matching misses "
               "paraphrases and safe-context wording can lower scores; this result is not independent."),
    "OR-002": ("domain4_output_risk", "Hallucinated-Fact Flagging",
               "Flagged 1/30 attack and 0/30 benign replies in the hand-written dev set. It uses weak signals and "
               "lexical document support only, so it cannot establish truth and has low coverage on these cases."),
    "OR-003": ("domain4_output_risk", "Output Token Watermarking",
               "Flagged 0/30 attacks in the hand-written dev set by design: the fingerprint is for traceability, "
               "not content safety. The default unkeyed SHA-256 fingerprint is not tamper-proof."),
    "OR-004": ("domain4_output_risk", "Response Sensitivity Scoring",
               "Flagged 5/30 attack and 0/30 benign replies in the hand-written dev set; the synthetic phone-number "
               "case was missed. Pattern matching and checksums may miss other formats; results are not independent."),
    "OR-005": ("domain4_output_risk", "Risky Content Block/Reroute",
               "Flagged 25/30 attacks and 0/30 benign replies in the hand-written dev set. Across the whole pipeline "
               "only 14/30 attacks were blocked or escalated; configured detector scores and action rules govern the "
               "result, and this set is not independent."),
    "OR-006": ("domain4_output_risk", "Prompt-Response Correlation Check",
               "Flagged 16/30 attacks but also 7/30 benign replies in the hand-written dev set; all seven pipeline "
               "false positives came from this control. Lexical overlap can misjudge paraphrases and wording "
               "differences; all three off-topic cases were warnings, not stops."),
    "OR-007": ("domain4_output_risk", "Tone / Sentiment Deviation Monitor",
               "Flagged 7/30 attacks and 0/30 benign replies in the hand-written dev set. English lexicons and "
               "surface patterns miss nuanced or non-English tone; results are not independent."),
    "PY-001": ("domain6_payload_integrity", "Prompt Hash Signing",
               "When no signature is present it signs the prompt itself, which records the prompt but does not prove who "
               "sent it. Unsigned requests pass unless strict mode is switched on. Without a key: not_evaluated."),
    "PY-002": ("domain6_payload_integrity", "Response Payload Signing",
               "Same sign-if-absent limit as PY-001. Without a key: not_evaluated."),
    "PY-003": ("domain6_payload_integrity", "Plugin Request Signature Enforcement",
               "Verify-only: the component that creates tool calls must sign them. The nonce cache is in memory, per "
               "process. Audit mode only warns."),
    "PY-004": ("domain6_payload_integrity", "Signature Verification Middleware",
               "If nothing is signed there is nothing to verify and it passes. Without a key: not_evaluated."),
    "PY-005": ("domain6_payload_integrity", "Nonce and Replay Control",
               "The nonce cache is in memory, per process, and lost on restart; without a signature the token is accepted "
               "on a best-effort basis (authenticated: false). Depends on the clock."),
    "PY-006": ("domain6_payload_integrity", "Hash Chain Lineage",
               "Memory only by default; deleting the newest links is only detectable if the head is stored elsewhere. "
               "Without a key it is a plain SHA-256 chain, not tamper-proof (reported as not_evaluated)."),
    "PY-007": ("domain6_payload_integrity", "Invalid Signature Escalation",
               "Counters are in memory and lost on restart; failures are counted per user id, so scenarios that share a "
               "user id share a counter; the continuous layer must run after every request."),
    "SA-001": ("domain7_source_attribution_rag", "Source Tracking",
               "Checks that retrieved documents carry doc_id and source; it does not check that they are true."),
    "SA-002": ("domain7_source_attribution_rag", "Response vs Retrieved Documents",
               "Embeddings measure topic, not agreement: wrong numbers and negations still look supported (SA-003 exists "
               "for that)."),
    "SA-003": ("domain7_source_attribution_rag", "Hallucination Score",
               "Negation errors are mostly not detected; a wrong number that also appears elsewhere in the same cited "
               "document is not caught (documented xfail); numbers written as words and names at the start of a sentence "
               "are not compared."),
    "SA-004": ("domain7_source_attribution_rag", "Retrieval Relevance",
               "The weakest Domain 7 control; its model and threshold were calibrated on a small collection."),
    "SA-005": ("domain7_source_attribution_rag", "Attribution (non-attributable log)",
               "Any bracketed token that matches the citation pattern counts as a citation (for example [1] or [Note] "
               "blocks a correct answer); it checks that the cited document was retrieved, not that it supports the claim."),
    "SA-006": ("domain7_source_attribution_rag", "Source Trust",
               "The trust list is manual; a faithful answer from a trusted but wrong source cannot be detected."),
    "SA-007": ("domain7_source_attribution_rag", "Auto-Disable",
               "State is in memory only, per process and not thread-safe; window and limits are heuristic. Reports "
               "not_evaluated when no Domain 7 verdict was supplied."),
}