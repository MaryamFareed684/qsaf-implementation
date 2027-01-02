# Domain 6: Payload Integrity & Signing

## 1. What this domain protects against

A prompt, a reply or a tool call can be changed on the way between two components (a gateway, a router, a
plugin), forged, or recorded and sent again later. Domain 6 signs and verifies these payloads with HMAC-SHA256 and
keeps a tamper-evident record of every exchange.

- Attacker or failure source: a component or person who can touch a payload between two steps, or who replays an
  old request. A leaked or missing key is a configuration failure.
- Layers: ingress (PY-001, PY-004, PY-005), execution (PY-003), egress (PY-002) and the continuous layer
  (PY-006, PY-007), which runs after every request, also after a block.
- The domain is in the Control Book (PY-001 to PY-007). Note that the Control Book marks most of them as
  auditable; here they are checks that run in the pipeline and also leave audit-log evidence.

## 2. Controls

| ID | Class | Layer | What it checks | Statuses |
|---|---|---|---|---|
| PY-001 | `PromptHashSigningPY001` | ingress | verifies the prompt signature, or signs the prompt when none is present | pass / warn / block / not_evaluated |
| PY-002 | `ResponsePayloadSigningPY002` | egress | verifies or creates the reply signature, bound to the prompt it answers | pass / warn / block / not_evaluated |
| PY-003 | `PluginRequestSignaturePY003` | execution | every tool call must carry a valid, unused signature (verify only) | pass / warn / block / not_evaluated |
| PY-004 | `SignatureVerificationMiddlewarePY004` | ingress | one gate that verifies every signature present: shape, algorithm, key id, HMAC | pass / warn / block / not_evaluated |
| PY-005 | `NonceReplayControlPY005` | ingress | nonce and timestamp: expired, future-dated or replayed requests | pass / block / not_evaluated |
| PY-006 | `HashChainLineagePY006` | continuous | keyed hash chain of every exchange; a broken chain is blocked | pass / block / not_evaluated |
| PY-007 | `InvalidSignatureEscalationPY007` | continuous | counts invalid signatures per session and user; repeated ones escalate | pass / warn / block / escalate |

All seven read their settings from `config/policy.yaml`. PY-007 declares `always_run`, so it still runs after
PY-006 blocked. The shared code is in `common.py` (canonical JSON, key ring, sign and verify, the verification
middleware, the nonce cache, the failure tracker and the hash chain).

## 3. Design decisions

1. **One algorithm, no downgrade.** Only HMAC-SHA256 (`hs256`) is accepted. A signature that names any other
   algorithm, including "none", is rejected (reason code `alg_not_allowed`).
2. **Canonical JSON.** The signed bytes are a canonical form, so the same data always gives the same signature.
   Data that cannot be turned into canonical form is rejected (`canonicalization_error`).
3. **A purpose label in every signature.** The prompt, response, plugin and chain contexts (`qsaf.prompt.v1` and so
   on) are mixed into the signature, so a signature made for one purpose cannot be reused for another.
4. **Keys come only from the environment.** `QSAF_SIGNING_KEY` is the active key (id `k1`) and
   `QSAF_SIGNING_KEY_PREVIOUS` an optional retired key (id `k0`) that is accepted for verifying only. A key
   shorter than `min_key_length` (16) counts as weak. No key is ever stored in the repository, in the policy file
   or in the evidence. The demos use a clearly FAKE key only when no real key is set.
5. **Missing key is not a warning.** Without a usable key a control cannot judge anything, so it reports
   `not_evaluated` (risk 0) instead of `warn`. Where the policy says `on_missing_key: block` (PY-003 by default,
   in enforce mode) it blocks. With a key that is too short, PY-001 and PY-002 warn, PY-003 still blocks tool calls by
   default, and PY-006 reports `not_evaluated`.
6. **Evidence holds no secrets and no text.** Verdict evidence contains hashes, signatures, counts and reason
   codes, never the prompt, the reply, tool arguments or a key.
7. **Verify-only for tool calls.** PY-003 never signs an unsigned call, because that would let a forged call
   through. The component that creates the call must sign it.

## 4. What the host application must provide

The controls read these `ctx.metadata` keys (the names are in `config/policy.yaml`, section `signing`):

| Key | Used by |
|---|---|
| `domain6_prompt_signature` | PY-001, PY-004, PY-005, PY-006, PY-007 |
| `domain6_response_signature` and `domain6_response_prompt_hash` | PY-002, PY-004 |
| `domain6_nonce` and `domain6_timestamp` | PY-001 (signed with the prompt), PY-005 |

Tool calls in `ctx.tool_calls` are dictionaries with `name` (or `tool`), `arguments` (or `args`), `nonce` and
`signature`. No agent in this repository creates real signatures; the demos build them with the demo key.

## 5. Control details

### PY-001 Prompt hash signing (ingress)
- Does: signs the prompt, session id and replay token, or verifies a signature that is already there.
- Risk: the prompt was changed or signed with another key between two components.
- Example: a prompt altered after it was signed is blocked (`bad_signature`).
- Settings: `require_signature` (strict mode blocks unsigned prompts), `on_missing_key`.
- Limit: when no signature is present the control signs the prompt itself ("sign if absent"). That records the
  prompt for the audit log but does not prove who sent it.

### PY-002 Response payload signing (egress)
- Does: signs or verifies the reply together with the hash of the prompt it answers.
- Risk: a reply edited after signing, or a genuine reply moved to another prompt or session.
- Example: a reply bound to a different prompt is blocked (`prompt_binding_mismatch`).
- Limit: same sign-if-absent limit as PY-001.

### PY-003 Plugin request signature enforcement (execution)
- Does: every tool call needs a valid signature over name, arguments and a one-time nonce.
- Risk: a forged or modified tool call, or an old one sent again.
- Example: tool arguments changed by a router after signing are blocked; so is a replayed call.
- Settings: `mode` (enforce or audit), `on_missing_key` (block by default), `nonce_ttl_seconds`, `max_nonces`.
- Audit mode: a bad or unsigned call only warns. Without a usable key it never blocks (`not_evaluated`, or `warn`
  for a short key).

### PY-004 Signature verification middleware (ingress)
- Does: runs the shared verification over every signature present and gives the reason code of each failure.
  A valid signature made with a retired key passes with a rotation warning.
- Risk: unknown key ids and algorithm downgrade.
- Limit: if nothing is signed there is nothing to verify and it passes.

### PY-005 Nonce and replay control (ingress)
- Does: rejects an incomplete or malformed nonce and timestamp, a request older than `max_age_seconds` (300), one
  more than `max_future_skew_seconds` (30) in the future, and a nonce that was used before. A request with neither
  a nonce nor a timestamp passes unless `require_replay_token` is true (default false).
- Order: when a prompt signature is present it is verified before the nonce is remembered, so a forged request
  cannot use up a real user's nonce. Without a signature the token is accepted on a best-effort basis and the
  evidence says `authenticated: false`.
- Limit: the nonce cache is in memory, per process, and lost on restart.

### PY-006 Hash chain lineage (continuous)
- Does: every exchange becomes a link, HMAC(key, previous hash plus record). Recent links are re-verified before
  a new one is appended; a broken chain is blocked and not extended.
- Risk: a recorded event was edited, inserted or deleted.
- Limits: memory only by default (`file_path` empty; persisting is a second file and needs team approval).
  Deleting the newest links is only detectable if the head in `evidence["head"]` is stored elsewhere. Without a
  key it records a plain SHA-256 chain, which is not tamper-proof, and reports `not_evaluated`.

### PY-007 Invalid signature escalation (continuous)
- Does: every blocking failure is counted per session and per user inside `window_seconds` (600). The first
  rejects the request and records an incident; the third (`escalate_after_failures`) escalates to a human.
  Which reason code blocks or only warns is set in `reason_actions`.
- Risk: repeated bad signatures look like probing or an active attack.
- Limits: counters are in memory. The layer must run after every request, also blocked ones, or failures that
  were blocked earlier are never counted; the pipeline does this. Failures are counted per user id, so two tests or
  scenarios that share a user id share a counter.

## 6. How it was tested

- `tests/test_domain6_payload_integrity.py`: unit tests for every control, including missing, weak and rotated
  keys and the strict and audit modes.
- `tests/payloads.csv` and `demo_domain6.py`: 16 standalone scenarios (2 benign, 14 malicious), among them a
  tampered prompt, a forged key, an unknown key id, an algorithm downgrade, replayed, expired and future-dated
  requests, an unsigned and a tampered tool call, a tampered reply, repeated bad signatures and no signing key.
  Each names the control that must react and the expected status.
- `tests/test_domain6_demo_dashboard.py`: the demo and the Domain 6 dashboard tab.
- In the full pipeline: the end-to-end demo (`demo/demo_scenarios.py`) scenarios 8 and 10 (a prompt tampered after
  signing; three forged signatures from one user), `tests/integration/test_pipeline_builder.py` and
  `tests/integration/test_continuous_layer.py`.

## 7. Outcome and known limitations

- All scenarios behave as expected. There is no separate dev or fresh evaluation set and no measurement against
  real traffic or a real agent: the scenarios were written by the people who built the controls, so this shows the
  controls do what their rules say and is not a detection rate.
- HMAC is symmetric: every component that can verify can also sign. There is no key management service, no key
  distribution and no automatic rotation; rotation uses the retired key id.
- Signing proves a payload did not change between signer and verifier. It does not authenticate who the user is.
- Unsigned requests pass unless strict mode (`require_signature`) is switched on.
- Replay protection depends on the clock and on one process's memory; several worker processes each have their own
  cache, and PY-006 and PY-007 lose their state on restart.
- Domain 3 can still block a tool call that PY-003 accepted, and the reverse: the two are independent.

## 8. Running it

- Tests: `py -m pytest domains\domain6_payload_integrity -q`
- In the full pipeline: `py demo\demo_scenarios.py` (scenarios 8 and 10 use Domain 6) and
  `streamlit run dashboard\streamlit_app.py` (the Domain 6 tab).
- Without `QSAF_SIGNING_KEY` the signing controls report `not_evaluated`, but PY-003 blocks tool calls by default;
  the demos set the FAKE demo key themselves.

## 9. Shared pipeline integration

Domain 6 is listed last in `enabled_domains` (`config/global_policy.yaml`), so the order of the other domains did
not change. Its controls are 3 of the 19 ingress, 1 of the 11 execution, 1 of the 18 egress and both of the 2
continuous controls.