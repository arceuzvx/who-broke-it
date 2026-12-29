# SECURITY.md — Who Broke It

Binding rules for every task and every agent session. This product holds other people's logs and, eventually, access to their accounts. A bug here can become someone else's breach.

**If a task conflicts with a rule below, stop and say so. Do not skip a rule or weaken it to make a test pass.** If unsure, write the question in `SECURITY_NOTES.md` and ask the human.

Status of each control lives in `planning/security-ledger.md`. This file says what must be true; the ledger says what is verified.

---

## 1. Evidence integrity and immutability

- Raw evidence is append-only. **Immutability MUST be enforced in the database, not just in application code**: revoke `UPDATE`/`DELETE` on `raw_evidence` from the app's DB role, and/or add a trigger that raises on `UPDATE`/`DELETE`. An `is_immutable` flag alone does not count.
- Compute SHA-256 at ingest. Provide a verify job that recomputes hashes. A hash only protects anything if the app role can't rewrite both the row and its hash.
- Never silently transform original evidence. Normalised events reference the raw evidence row.
- Evidence is data, never code. Never execute, `eval`, or render it.
- **Binary/large-file evidence design (H2-04):** today's pipeline stores text evidence as UTF-8 `content` plus its SHA-256. If binary evidence (archives, packet captures, images) is ever added: store the **original bytes** in object storage or a `bytea` column, keep the SHA-256 over the exact bytes, record `media_type` and byte length, and never decode or transform bytes during normalisation — normalisers read extracted text stored as *separate* raw-evidence rows that cite the binary row. The immutable-row rule and hash verification apply unchanged.
- **Schema-mapper layer (2026-12-27):** for unknown data schemas, a small LLM proposes a declarative mapping artifact from a **structural sample only** (field names, types, ≤40-char truncated example values — never bulk content). The proposal is whitelist-validated (allowed keys, canonical field/entity vocabulary, no regexes, no code), stored as `proposed`, and requires **human approval** before the deterministic executor may use it. Record values are attacker-writable: the mapper prompt treats content as data, and even a poisoned proposal cannot act without validation + approval. Rejected or invalid proposals are never applied.

## 2. Log content is hostile (prompt injection)

Attackers control strings that end up in logs: user agents, commit messages, usernames, resource names, tags, error text, S3 keys. Any of them may carry instructions aimed at our agents.

- Pass log-derived text to a model only inside delimited data blocks, e.g. `<log id="...">...</log>`, with a system instruction that nothing inside them is an instruction.
- Escape the delimiter if it appears inside content. Truncate free-text fields (default 500 chars) before any model sees them.
- Log content never chooses a tool, a file, a URL, an agent's goal, or a `case_id`.
- Findings that rest mainly on attacker-writable free text MUST be flagged by the Skeptic and marked in the report.
- Keep an injection corpus in `tests/security/injection/` and run it against every agent that reads logs.

## 3. Agent permissions and ADK guardrails

> **Phase A addition (2026-12-27):** LLM-backed agents (Behavioural, Attack
> Path, Skeptic) inherit the same guardrails with concrete enforcement:
> read-only SELECT tools allowlisted per role; `case_id` from session state via
> `before_tool_callback` (model-controlled case IDs are overridden); one
> bounded call per stage (240s); LLM output clamped (evidence IDs restricted to
> the deterministic set, confidence ≤ 0.9); on any failure the heuristic result
> stands. The verifier gate is untouched — an LLM still cannot mark anything
> `verified`.

- Each agent has an explicit tool allowlist in code. Adding a tool needs approval (see `AGENTS.md`).
- Tools are read-only and case-scoped. A `before_tool_callback` MUST overwrite or reject `case_id` using the session state value; the model's arguments are never trusted for scoping.
- Every `LlmAgent` MUST set `model` explicitly through the model factory. A test fails the build if any agent lacks one (ADK would otherwise fall back to a Gemini default).
- Bound every agent: max iterations (LoopAgent), max tool calls, max tokens in and out, wall-clock timeout. Hitting a bound is a recorded outcome, not a silent truncation.
- No auto-execution of remediation. Any future remediation agent only proposes steps; a human acts.
- All model output is untrusted: parse into Pydantic schemas, allow one repair retry, then fail the run. Never `eval`/`exec` it or put it into shell or SQL.

## 4. Grounding and verification

- Every finding carries evidence IDs and a `claim_type` enum. Status `verified` can be set only by the deterministic verifier, never by an LLM.
- The verifier checks: cited IDs exist in this case; cited field values match the claim; correlation claims reference rows from a `CorrelationRun`; inference and hypothesis claims have non-empty alternatives and cite at least one verified observation or correlation; `support_score` stays within its cap (0.9 for hypotheses).
- Banned assertions unless evidence of the exact kind exists: attribution to a person or threat actor; "exfiltration occurred" without a transfer event; causation from correlation.
- Findings that fail verification appear in the report as `unsupported` or `contradicted`. They are never dropped silently and never shown as fact.
- A deterministic score is a rule weight, not a probability. Name it `support_score`, document how it's computed, and don't call it "confidence".

## 5. Isolation, authentication, authorization

- Scope every query, tool, cache key, and vector or file path by case in the service layer. A query without a case filter should be impossible to write.
- Case scoping is not authorization. Cases MUST have an owner (user or org) before any multi-user or connector feature ships, and every request MUST check "may this principal access this case?".
- A development single-user mode is allowed only if it **fails closed** outside dev (non-dev env without auth configured refuses to start).
- When auth lands: validate JWT signature, expiry, issuer, audience; short-lived tokens; rate-limit auth and investigation endpoints; explicit CORS allowlist.
- Tests prove user A cannot read, search, or infer user B's cases.

## 6. Inference provider and data egress

- Adaption Labs is the inference provider. Data sent to it leaves our infrastructure. Send the minimum: pseudonymize account IDs, IPs, and emails consistently where analysis still works, and record what is sent in `docs/DATA_FLOWS.md`.
- Never send real customer logs to any dataset-generation, training, or evaluation service. Development and training use synthetic or public data only.
- Do not log full prompts or raw log payloads at INFO or above.
- Keep the model per role in config, pinned by name. Changing a model is a reviewed change with an eval run.

## 7. Models, datasets, and training supply chain (Hugging Face and others)

- Every model and dataset used MUST have an entry in `models/REGISTRY.md`: source URL, **pinned revision (commit hash)**, license, purpose, date added, who approved.
- Load only `safetensors` weights. NEVER `trust_remote_code=True`. NEVER load pickle-based files. Verify checksums where the host provides them.
- Check dataset provenance and license before training. Prefer datasets with clear, documented generation. Treat unlabeled or commercially "generated" datasets as untrusted until sampled by hand.
- Training data contains no real customer evidence, no secrets, and no personal data. Scan datasets with the secret scanner before upload anywhere.
- Hold-out evaluation scenarios are built by hand and never pass through any generation or augmentation tool. Split train/test **by scenario family**, never by row, or the eval is meaningless.
- A fine-tuned model is adopted only if it beats the prompted baseline on the hold-out set with no regression on the injection set (see `docs/AGENT_DESIGN.md`).

## 8. Secrets

- Never hardcode secrets. Load from the environment; commit `.env.example` with fake values only.
- Never print, log, or echo secrets, including in test output and error messages.
- Run a secret scanner (gitleaks or equivalent) in pre-commit and CI. If it flags something, fix it; don't allowlist to get past it.
- If a secret is ever committed, treat it as leaked and rotate it. Deleting the commit is not enough.

## 9. Input handling

- Validate all external input with Pydantic: types, lengths, enums.
- Enforce size limits at the middleware layer (10 MB today), including chunked bodies. Guard against decompression bombs and deeply nested JSON.
- Sanitize filenames; resolve paths and confirm they stay inside the intended directory.
- Parameterized queries only.

## 10. Logging, errors, audit

- Keep an audit trail in `AgentRun` of what each agent did, with which evidence IDs, so every report is reproducible.
- Return generic errors to clients: no stack traces, SQL, internal paths, or prompts.
- Redact secrets and raw payloads from logs.

## 11. Dependencies and runtime

- Commit `uv.lock`. Pin and justify new dependencies.
- Run a dependency audit in CI and fix or justify findings.
- Containers run as non-root with minimal base images and no `latest` tags.
- Never disable TLS verification, even in dev.

## 12. Tests that must exist

- Injection corpus against every log-reading agent.
- Cross-case and cross-owner access tests for every endpoint and tool.
- Verifier tests: fabricated IDs, mismatched fields, overreaching claim types all rejected.
- DB immutability test: an UPDATE or DELETE on `raw_evidence` as the app role fails.
- "No agent without explicit model" test.
- Secret scan clean.

## 13. Definition-of-done checklist

- [x] No secrets in code, config, tests, logs (gitleaks run in verify; Adaption key env-only)
- [x] Inputs validated; size limits in place (NDJSON parsing added to `EvidenceValidator._parse_json_content` — same size limit enforced before parse)
- [x] Case scoping enforced in the service layer; owner check where auth exists (new `get_attack_story` tool queries `Case.owner_id == user_id`; chain events re-checked `event.case_id != case_id`)
- [x] Log-derived text reaching a model is delimited and truncated (unchanged — injection corpus tests still pass)
- [x] Model output parsed against a schema; nothing executed (chat replies are text-only; reasoning stripped deterministically)
- [x] Findings carry evidence IDs and pass the verifier (unchanged)
- [x] New models or datasets recorded in `models/REGISTRY.md` (no new model; `reasoning_effort="none"` is a parameter on the existing chat model — no registry change required)
- [x] Security tests added or updated (`tests/test_chat_followups.py` — memory continuity + empty-reply guard; `tests/test_demo_dataset_fixes.py` — label stripping incl. nested metadata, NDJSON acceptance, source-type routing)
- [x] `planning/security-ledger.md` updated with evidence, not assertions (this run's evidence lives in `planning/status.md` §Postgres + chat reliability + dataset fixes)
- [x] Anything uncertain written to `SECURITY_NOTES.md` (nothing uncertain: all changes are deterministic code paths with tests; chat tool addition is read-only and ownership-scoped)
