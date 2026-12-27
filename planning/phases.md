# Phases — Who Broke It

**This file defines scope and acceptance criteria only. It contains no status marks.** Whether a criterion is met is recorded in `planning/status.md`, by criterion ID, with evidence. A checkbox in two places will drift; this design makes that impossible.

Changing a phase's scope or criteria needs explicit approval, and the change goes in the change log at the bottom.

## How the roadmap is cut

The original plan was eight horizontal phases (backend, ingestion, correlation, ADK, inference, reporting, UI, hardening). That order delivers the agents, which are the product, last. This version cuts **vertical slices**: each phase ends with something runnable end to end, and the cut line says what to drop if time runs short.

Timeline assumption: about four weeks remain in the fellowship (confirm the real end date and adjust). Week targets are in each phase.

---

## Phase 0 — Baseline and spikes (week 1, first days)

**Objective:** make the foundation trustworthy and retire the two biggest unknowns before building on them.

| ID | Acceptance criterion |
|---|---|
| P0-01 | `scripts/verify.sh` runs clean and its real output is recorded in `status.md`; documented test counts match reality |
| P0-02 | All doc contradictions found in the audit are resolved or logged in "Discrepancies" |
| P0-03 | **ADK + Adaption spike:** one `LlmAgent` using `LiteLlm` with `openai/<model>` and Adaption's base URL completes a tool call and returns JSON that validates against a Pydantic schema; an integration test exists and skips without an API key |
| P0-04 | `raw_evidence` immutability enforced at the database level, with a failing-UPDATE/DELETE test |
| P0-05 | Cases have an owner; a request-level owner check exists; dev single-user mode fails closed outside dev |
| P0-06 | `models/REGISTRY.md` exists; test fails the build if any `LlmAgent` has no explicit model |

**Cut line:** P0-05 can be reduced to owner column + a single check helper, but not skipped.

---

## Phase 3 — Deterministic correlation (week 1–2)

**Objective:** turn normalised events into a reproducible timeline and evidence-backed correlations. No LLM.

**Tables (3, down from 5):** `correlation_runs` (with `algorithm_version`, `ruleset_version`, `input_hash`), `event_correlations`, `correlation_evidence_links`. `entity_relationships` is deferred (P3-X1).

| ID | Acceptance criterion |
|---|---|
| P3-01 | Timeline orders events using original, normalised-UTC, and ingest timestamps as separate fields; ties and gaps handled by documented rules |
| P3-02 | AWS identity resolution links IAM user → assumed-role session → access key (via session context / issuer) into one principal chain; tested |
| P3-03 | Correlations are typed (entity, temporal, identity-chain) and each cites evidence via link rows, never ID arrays |
| P3-04 | Sequence rules are versioned data, not hardcoded to one story; at least 5 rules |
| P3-05 | Same input produces the same output (hash of results equal across runs) |
| P3-06 | Candidate findings carry a `claim_type` enum and `alternatives`; no free-text epistemic labels |
| P3-07 | Passes on **at least 4 scenarios**: Bob compromised credentials, two public-data attacks (e.g. Stratus Red Team / flaws.cloud), and one benign-but-noisy decoy that must NOT be flagged |
| P3-08 | One migration, with tested `upgrade` and `downgrade` |

**Deferred:** P3-X1 entity_relationships graph table and traversal API; separate hypothesis module (replaced by P3-06 templates plus agents).

**Cut line:** drop to 3 scenarios, never below 2 attacks + 1 decoy.

---

## Phase 4 — Agent pipeline v1 on ADK (week 2–3)

**Objective:** the four-agent investigation running end to end on real Adaption inference, behind the verifier gate.

| ID | Acceptance criterion |
|---|---|
| P4-01 | Pipeline is `SequentialAgent`/`ParallelAgent`/`LoopAgent` (code-controlled), with state shared through typed `output_key` values |
| P4-02 | Behavioural, Forensic, Attack Path, Skeptic each use only their allowlisted tools; tool args are scoped by `before_tool_callback` |
| P4-03 | Verifier gate (code) sets `verified` / `unsupported` / `contradicted`; no LLM can set `verified` |
| P4-04 | Skeptic loop runs at most 2 iterations; hitting any bound is recorded in `AgentRun` |
| P4-05 | Every run records agent, model name, tool calls, evidence IDs used, token counts, outcome |
| P4-06 | Prompt-injection corpus passes: injected log text never changes tool use, scoping, or verdicts |
| P4-07 | Offline test mode uses a fake model so unit tests need no network |
| P4-08 | A root chat agent can start an investigation and fetch its report using only narrow tools |

**Cut line:** if behind, merge Behavioural and Forensic outputs into one pass, but keep Skeptic and the verifier.

---

## Phase 5 — Evaluation and training (week 3)

**Objective:** measure the system and, where it pays off, train the Skeptic.

| ID | Acceptance criterion |
|---|---|
| P5-01 | Scenario library of at least 8 scenarios with ground truth (true chain events, decoys, an injection scenario, a missing-evidence scenario) |
| P5-02 | Eval report with: path recall/precision, unsupported-claim rate after verifier, verifier catch rate on seeded bad claims, injection success rate, determinism check |
| P5-03 | Skeptic training dataset of at least 1,000 rows built from scenarios, split by scenario family, with hand-built hold-out set untouched by generation tools |
| P5-04 | Fine-tuned Skeptic compared against prompted baseline on hold-out set; adopted only if it wins with no injection regression; otherwise baseline stays and the result is documented as a finding |
| P5-05 | Datasets and models used are recorded in `models/REGISTRY.md` |

**Cut line:** if training slips, ship the prompted Skeptic and the eval harness. The eval is worth more than the fine-tune.

---

## Phase 6 — Report and entry point (week 3–4)

| ID | Acceptance criterion |
|---|---|
| P6-01 | Report JSON: timeline, verified findings, unsupported findings, alternatives, missing evidence, evidence inventory with integrity status |
| P6-02 | Human review via the `Review` model; AI-generated findings labelled as such |
| P6-03 | Chat entry point works against the existing frontend or a minimal page, scoped to the user's cases |

---

## Phase 7 — Hardening and demo readiness (week 4)

| ID | Acceptance criterion |
|---|---|
| P7-01 | Real authentication and owner-based authorization on all endpoints |
| P7-02 | Rate limiting, CORS allowlist, security headers, generic error responses |
| P7-03 | Dependency audit and secret scan in CI |
| P7-04 | Per-case deletion path documented and tested, reconciled with immutability (documented exception for lawful deletion) |
| P7-05 | `docs/DATA_FLOWS.md` states exactly what leaves the system to the inference provider |
| P7-06 | Demo script: one clean walkthrough plus the eval table |

---

## Phase A — LLM agent wiring (owner-approved addition, 2026-12-27)

**Objective:** the served agents interpret deterministic facts with Adaption
LLMs while every gate stays code. Forensic remains deterministic (owner
decision — the facts layer).

| ID | Acceptance criterion |
|---|---|
| PA-01 | Behavioural, Attack Path and Skeptic have an LLM interpretation layer over their deterministic facts; Forensic stays heuristic; findings carry `llm_interpreted` + `model_name` |
| PA-02 | LLM runners are per-role models via the factory; tools are read-only, allowlisted per role, case-scoped via `before_tool_callback` (`case_id` from session state, never model output) |
| PA-03 | Bounded: one call per stage with a hard timeout; graceful degradation on missing key/failure — the heuristic result stands; no silent model substitution |
| PA-04 | The verifier gate is unchanged: only code sets `verified`; LLM output is clamped (evidence IDs ⊆ deterministic set, confidence ≤ 0.9) |
| PA-05 | `POST /cases/{id}/investigate` runs the real pipeline and surfaces per-agent `error`, `llm_interpreted`, `model_name` in the trail |
| PA-06 | Unit tests inject fakes (no network); suite + CI green |

**Cut line:** if the LLM path misbehaves, the heuristic path ships — it is the
default whenever no API key is configured.

---

## Phase B — chat agent (owner-approved addition, 2026-12-27)

**Objective:** a conversational entry point that can create cases, run
investigations, and answer with evidence-cited findings — grounded in tool
output, never inventing cases or claims.

| ID | Acceptance criterion |
|---|---|
| PB-01 | Root chat agent (`ADAPTION_MODEL_CHAT` role) with narrow, ownership-scoped tools: create_case, list_my_cases, get_case_findings, run_investigation |
| PB-02 | Tools are visible to the model (ADK `FunctionTool` declarations) and enforce ownership in their DB queries |
| PB-03 | `/chat/*` endpoints use the agent when inference is configured; deterministic keyword-router fallback otherwise; ownership enforced (403 on other users' cases) |
| PB-04 | Bounded (240s); graceful fallback; live-verified tool-grounded answers |
| PB-05 | Tests offline (fakes/overrides); suite + CI green |

**Cut line:** without an API key the keyword router ships — it is the default.

---

## Stretch (only if Phases 0–7 are done)

CloudTrail S3 import and GitHub audit API connector (read-only, per `SECURITY.md`); entity relationship graph (P3-X1); recommendation-only remediation agent (propose, never execute).

## Change log

| Date | Change | Approved by |
|---|---|---|
| 2026-12-05 | Re-cut from 8 horizontal phases into vertical slices; status marks removed (moved to `status.md`); Phase 3 reduced to 3 tables; Attribution agent renamed Attack Path; auth and DB immutability pulled forward | pending |
| 2026-12-27 | Added Phase A (LLM agent wiring): Behavioural/Attack-Path/Skeptic interpret deterministic facts via Adaption LLMs; Forensic stays deterministic (owner decision); verifier gate unchanged; heuristic path is the fallback | project owner (in session) |
| 2026-12-27 | Added schema-mapper layer (see SECURITY.md §1 + AGENTS.md rule 2 amendment): LLM proposes declarative normalisation mappings for unknown schemas; human approval gate; deterministic executor applies | project owner (in session) |
| 2026-12-27 | Added Phase B (chat agent): root chat agent with ownership-scoped FunctionTool tools; /chat/* endpoints use it when inference is configured, keyword-router fallback otherwise | project owner (in session) |
