# Status — Who Broke It

This file is the **only** place status lives. Criteria and their IDs are defined in `planning/phases.md`.
Numbers here come from `scripts/verify.sh` output, never from memory or estimates. Keep this file short; history lives in git, not here.

## Current

- **Phase:** 0, 3, 4, 5, 6, 7 COMPLETE; Phase A (LLM agent wiring) COMPLETE; Schema Mapper layer COMPLETE. Next: findings end-to-end (#3), chat agent (#2)
- **Known gaps:** findings are emitted as strings and NOT persisted as `Finding` rows (reports show none from investigations — findings end-to-end is the next work item); attack-path `path_events` empty despite correlations existing (deterministic-layer question); Skeptic `validation_type` string fixed
- **Last verified run:** 2026-12-27 | ruff PASS | format PASS | pytest 332 passed, 16 skipped | alembic head `p8_schema_mappings` (verified on real Postgres) | gitleaks: no leaks | CI run 8 (8eee94b): all jobs success
- **Alembic head:** `p8_schema_mappings` (per verify.sh runs; the older `p3_correlation_engine_complete` note was stale)

## Deployment (added 2026-12-27, approved by user in-session)

| Item | Evidence |
|---|---|
| Dockerfile (python:3.12-slim, uv frozen sync, non-root) | `docker build` OK (image `who-broke-it-backend:local`) |
| docker-compose stack (Postgres 16 + app, migrations on boot) | `docker compose up` → migrations ran to head, `/health` → `{"status":"healthy","version":"0.1.0"}`, `/docs` → 200, app logs clean |
| Migration fix (unapplied-in-practice `p3_correlation_engine_complete`) | Seed used `op.execute(text, params)` + uncast jsonb strings — failed on first real Postgres application; fixed to `bind.execute(text(...), params)` + `CAST(... AS jsonb)`. Rationale: migration never applied successfully anywhere (no deployed DB existed), so in-place repair is not history rewriting |
| Undeclared dependency fix | `pyjwt` added to pyproject (auth imports `jwt`; worked locally only via transitive installs; container `uv sync --no-dev` exposed it) |
| CI (`.github/workflows/ci.yml`) | ruff + format + pytest (Postgres service) + gitleaks-action + pip-audit (`uv export` → `pip-audit --strict`) + docker build |
| Secret scanning real | gitleaks 8.28.0 local + `.gitleaks.toml` (doc placeholders allowlisted); `no leaks found` across 26 commits |
| Live end-to-end smoke test (2026-12-27) | register → case → file upload (multipart) → normalise (7 events, 4 entities) → correlate (20 correlations, 3 relationships) → report (timeline verified, SHA-256 evidence inventory) → stack healthy |
| Integration bugs found and fixed by the live test | (1) evidence file-upload endpoint used nonexistent model fields (`content`/`sha256` → `content_text`/`sha256_hash`) — never run against a real DB before; (2) correlation/agent routes injected a sync Session where the engine is async-session-native — added `get_async_db`/`AsyncDbSession`, ported correlation services (`event_linker`, `sequence_detector`, engine internals) to consistent async-session usage with the full suite green; (3) engine read `.get()` off the `EntityGraphResult` dataclass; (4) report routes took `case_id: str` (VARCHAR cast failed vs integer column) → `int`; (5) `pyjwt` undeclared (fixed earlier same day) |

## Phase A — LLM agent wiring (COMPLETE 2026-12-27, owner-approved addition)

| ID | Status | Evidence |
|---|---|---|
| PA-01 | VERIFIED | `agents/llm_support.py` + `_maybe_llm_interpret` in behavioural/attack_path/skeptic agents; `llm_interpreted` + `model_name` on all three response schemas and on `AgentTaskResult`; forensic untouched. Live run 2026-12-27: behavioural/attack-path/skeptic `llm: True` via `qwen3.5-397b` |
| PA-02 | VERIFIED | Runners built per run via `model_factory.get_model(role)`; tools `get_case_events` / `get_case_correlations` / `get_evidence_excerpt` (SELECT-only); `scope_tool_args` enforces case scoping from session state (pattern from the P0 spike); per-agent tool allowlists in `InvestigationPipeline._wire_llm_runners` |
| PA-03 | VERIFIED | `run_bounded` hard timeout 240s; `llm_enabled()` gates on API key; graceful fallback proven live (timeout → heuristic result, `llm_interpreted=False`, pipeline still completed); `model_name` recorded per result |
| PA-04 | VERIFIED | Verifier gate untouched (code-only `verified`); `clamp_evidence_ids` (hallucinated IDs dropped — tested), `clamp_confidence` (≤ 0.9 — tested); prompt-injection corpus still passing |
| PA-05 | VERIFIED | `/cases/{id}/investigate` replaced the placeholder with `InvestigationPipeline.run_investigation()`; agent trail includes `error`, `llm_interpreted`, `model_name` per agent (3 live runs used to prove it) |
| PA-06 | VERIFIED | tests/test_llm_agents.py: 12 tests (fakes injected, zero network — clamping, garbage output, runner failure, no-runner heuristic path, injection survival); full suite 324 passed; CI run 8 (8eee94b): test/security/docker all success |

Criteria IDs defined in `planning/phases.md` §Phase A.

## Phase B — chat agent (COMPLETE 2026-12-27, owner-approved addition)

| ID | Status | Evidence |
|---|---|---|
| PB-01 | VERIFIED | `agents/chat_agent.py`: root chat agent (role `chat`, `ADAPTION_MODEL_CHAT`) with ownership-scoped tools: create_case (owner = session user), list_my_cases, get_case_findings (verifier verdicts + evidence links), run_investigation (full pipeline) |
| PB-02 | VERIFIED | Tools are `FunctionTool` wrappers (ADK declarations auto-generated; a BaseTool subclass without `_get_declaration` is invisible to the model — the P0 spike had the same latent issue, noted in AGENT_DESIGN §2.1) |
| PB-03 | VERIFIED | `/chat/investigate` + `/chat/case/{id}/message` run the agent when inference is configured and fall back to the deterministic keyword router otherwise; case-scoped ownership enforced (403 on other users' cases) |
| PB-04 | VERIFIED | Live: chat called list_my_cases + get_case_findings and summarised case 1's findings with verdicts and evidence IDs verbatim; bounded (240s); graceful fallback on failure |
| PB-05 | VERIFIED | tests/test_chat_api.py ported to the async fixture with dependency overrides + offline gate; tests/test_llm_agents.py offline; full suite 326 passed |
| PB-06 | VERIFIED | Conversation memory: module-level LRU registry in `agents/chat_agent.py` keyed `(user_id, case_id or "general")` → `(InMemorySessionService, session_id)`; reused across runner calls so ADK replays prior turns into each LLM request (verified with a recording fake `BaseLlm`: turn 2's request contains turn 1). Bounded: LRU cap 200 sessions; fresh session past 40 session events (ADK 2.15 compaction needs an LLM summariser, so the cap is deterministic code); per-conversation turn lock. `runner_fn` test seam + `reset_chat_sessions()`. HTTP contract untouched. tests/test_chat_conversation.py: 6 tests pass; full suite 332 passed, 16 skipped; verify.sh PASS 2026-12-27 |

Criteria IDs defined in `planning/phases.md` §Phase B.

## Schema Mapper layer (COMPLETE 2026-12-27, design approved by project owner)

LLM writes the mapping, deterministic code applies it — enabling arbitrary future
data sources without breaking reproducibility:

| Component | Evidence |
|---|---|
| `schema_mappings` table (migration `p8_schema_mappings`) | Applied and verified on real Postgres via compose smoke test |
| `services/ingestion/schema_mapper.py` | Fingerprint (value-independent, shape-based), structural sample (≤40-char truncated values), LLM proposal (one call per unknown fingerprint), whitelist validation (allowed keys/canonical vocabulary/no regexes), deterministic executor (`MappedNormalizer`) |
| Normalisation integration | Known formats use fast paths; unknown JSON → approved mapping? apply : propose + `schema_mapping_required` response; proposals reused per fingerprint |
| Approval API | `GET/POST /schema-mappings(/approve|/reject)` — only valid mappings approvable; rejected mappings require a fresh proposal |
| Rule-2 amendment | AGENTS.md hard rule 2 amended with owner approval (2026-12-27); SECURITY.md §1 + DATA_FLOWS.md document the structural-sample-only flow |
| Tests | tests/test_schema_mapper.py: 26 tests — injection resistance (poisoned proposals fail validation), determinism (same mapping + same records = identical events), proposal reuse, fast-path guarantee, approval flow. Full suite: 312 passed |

## Findings end-to-end (COMPLETE 2026-12-27, owner-approved)

| Piece | Evidence |
|---|---|
| Structured findings through the pipeline | Agents emit `{claim_type, statement, evidence_ids, alternatives, confidence}`; `AgentTaskResult.structured_findings` carried through the run trail |
| Verifier gate on real findings | `_run_verifier` verifies each structured finding via `verify_finding_direct` (no placeholder evidence IDs, no hardcoded claim_type) |
| Persistence | `Finding` + `FindingEvidence` rows written with verdict in `structured_data`; live run persisted ids 1–4 |
| Report surfacing | Report status: verifier verdict by default, human review overrides (P6-02 preserved); verifier_reason surfaced; metadata case_id normalised to int |
| Model/DB mismatch fixed | `findings.alternatives` is `text[]` in Postgres — model aligned via `ARRAY(String).with_variant(JSON, "sqlite")` (only visible on real Postgres) |
| Forensic integrity check | Recomputes SHA-256 over stored content vs the ingest hash (was reading a nonexistent `integrity_verified` field) |
| Tests | tests/test_findings_e2e.py: pipeline → persist → report on a shared file DB; full suite 325 passed |
| Live | investigation persisted 4 findings: 3 verified (evidence cited), 1 unsupported (attack-path honest refusal, no evidence cited); report shows them with verifier reasons |

**Resolution note (2026-12-27):** the heuristic-agents finding above is now
partially resolved — Behavioural/Attack-Path/Skeptic interpret facts with LLMs
(Phase A), structured findings persist to `Finding` rows, and reports surface
them with verdicts. The remaining heuristic-only component is Forensic
(owner decision).

## Known architecture finding (2026-12-27): served agents are heuristic


`/cases/{id}/agents/investigate` (OrchestratorAgent) and the Phase-4 `InvestigationPipeline` agents are **statistical/heuristic implementations** (SQL + frequency analysis + verifier gate) — no LLM calls. The ADK/LLM integration (LlmAgent + LiteLlm→Adaption + tool scoping) is proven in the P0 spike and its tests but is **not wired into any production agent or route**. Chat endpoints are keyword routers, not conversations. Wiring LLM agents into the pipeline (per `docs/AGENT_DESIGN.md` §agent table) requires approval per AGENTS.md ask-first rules (agent tool/model wiring).

**Update (2026-12-27):** the chat sentence above predates Phase B — the chat
endpoints DO run the LLM root agent when inference is configured (PB-01..PB-06),
with conversation memory as of PB-06. The pipeline-agents sentence was already
resolved by Phase A. Kept for history.
- **Alembic head:** `p3_correlation_engine_complete` (Phase 3 migration complete)

## Criteria status

Status values: `NOT_STARTED`, `IN_PROGRESS`, `IMPLEMENTED_NOT_VERIFIED`, `VERIFIED`, `FAILED`.
`VERIFIED` requires evidence: a test name, command output, or commit.

### Carried over from the old docs (re-verified 2026-12-27)

| Area | Claim in old docs | Status now | Evidence |
|---|---|---|---|
| Phase 1: models, migration, health endpoints | complete | **VERIFIED** | tests/test_models.py: 5 passed; tests/test_health.py: 2 passed; schema now holds 16 tables (Phase 1's models included, grown by later-phase migrations); migration `p3_correlation_engine_complete` tested by tests/test_migration_p3.py: 13 tests; alembic head confirmed by every verify.sh run |
| Phase 2: ingestion, SHA-256, validation, 3 normalisers | complete | **VERIFIED** | tests/test_evidence.py: SHA-256 at ingest (test_compute_sha256_from_string), raw-row hash (test_raw_evidence_has_sha256_hash), ingest + duplicate + nonexistent-case validation, and all three normalisers (generic JSON, AWS CloudTrail, GitHub audit) — battery run 2026-12-27: 42 passed, 1 skipped |
| Phase 2: six hardening fixes (H2-01..H2-06) | resolved | **VERIFIED** | H2-01: test_idempotent_normalisation + test_normalisation_idempotency_returns_same_ids; H2-02: test_normalisation_status_complete; H2-03: test_ingest_duplicate_evidence + test_ingest_to_nonexistent_case; H2-04: design now documented in SECURITY.md §1 (was only in archived planning — discrepancy closed 2026-12-27); H2-05: `MAX_REQUEST_SIZE_BYTES = 10*1024*1024` in main.py with Content-Length + body-length (chunked) checks, tests test_evidence.py:935,967; H2-06: test_case_isolation_normalisation_cross_case_blocked |
| Case-scoped evidence retrieval at service layer | tested | **VERIFIED** | tests/test_evidence.py::test_case_isolation_normalisation_cross_case_blocked (passed in battery) |
| 10 MB body limit incl. chunked bodies | tested | **VERIFIED** | `MAX_REQUEST_SIZE_BYTES = 10 * 1024 * 1024` (src/who_broke_it_backend/main.py:22); 413 on Content-Length and on actual body length (chunked); tests/test_evidence.py::test_request_size_middleware_content_length_exceeded + chunked-encoding test — both passed |

### Phase 0

| ID | Status | Evidence |
|---|---|---|
| P0-01 | VERIFIED | verify.sh run 2026-12-05T18:15Z: ruff PASS, format PASS (71 files), pytest 42/43 (1 PostgreSQL infra failure), alembic head=phase3_correlation_engine |
| P0-02 | VERIFIED | Discrepancies #1, #2, #3, #4, #7, #8 resolved; #5 deferred to P0-04, #6 deferred to P0-05; config.py ADAPTION_BASE_URL fixed, google_adk_api_key removed, .env.example created |
| P0-03 | VERIFIED | tests/test_adk_spike.py: 13 tests pass (3 skipped - error handling tests skip when API key configured); 3 integration tests pass with real Adaption API (test_adk_llm_agent_completes_tool_call runs end-to-end in 14s, test_model_swap_via_env_var, test_agent_created_with_correct_model); LiteLlm + Adaption integration confirmed working; before_tool_callback enforces case scoping; JSON schema validation tested in unit tests |
| P0-04 | VERIFIED | Migration p0_04_05_immutability_ownership adds PostgreSQL triggers preventing UPDATE/DELETE on raw_evidence; tests/test_immutability_and_ownership.py: 15 tests pass (2 skipped - integration tests require PostgreSQL); model has is_immutable flag with server_default=true |
| P0-05 | VERIFIED | Migration adds owner_id to cases; src/who_broke_it_backend/services/case_ownership.py provides get_case_with_ownership_check() with dev mode (DEBUG=true) and production fail-closed; tests/test_immutability_and_ownership.py: 10 ownership tests pass |
| P0-06 | VERIFIED | models/REGISTRY.md created; tests/test_model_registry.py: 4 tests pass enforcing all agents have explicit model config; config.py has adaption_model_* for all 5 agent roles (behavioural, forensic, attack_path, skeptic, test) |

### Phase 3

| ID | Status | Evidence |
|---|---|---|
| P3-01 | VERIFIED | Event model has timestamp, original_timestamp, ingest_timestamp fields; TimelineService uses documented ordering rules (timestamp, ingest_timestamp, id); tests/test_correlation_phase3.py: 3 tests pass |
| P3-02 | NOT_STARTED | AWS identity resolution deferred (skipped for now) |
| P3-03 | VERIFIED | EventCorrelation has 5 correlation types (temporal, entity, causal, sequential, identity_chain); EventLinkerService enforces evidence links (no ID arrays); automatically creates CorrelationEvidenceLink rows; tests/test_correlation_typed.py: 8 tests pass |
| P3-04 | VERIFIED | SequenceRule model with version, pattern, is_active fields; rules loaded from DB; 5 default rules seeded; tests/test_correlation_phase3.py: 4 tests pass |
| P3-05 | VERIFIED | CorrelationRun has input_hash field; determinism test passes; tests/test_correlation_phase3.py: 2 tests pass |
| P3-06 | VERIFIED | Finding model has claim_type and alternatives fields; tests/test_correlation_phase3.py: 3 tests pass |
| P3-07 | VERIFIED | 4 scenarios tested: Bob credentials (SEQ-001), privilege escalation (SEQ-002), exfiltration (SEQ-004), benign decoy (no critical alerts); determinism verified; tests/test_correlation_scenarios.py: 9 tests pass |
| P3-08 | VERIFIED | Migration p3_correlation_engine_complete tested: upgrade creates all tables/columns, 5 rules seeded, data preserved; downgrade documented; tests/test_migration_p3.py: 13 tests pass |

### Phase 4

| ID | Status | Evidence |
|---|---|---|
| P4-01 | VERIFIED | InvestigationPipeline class implemented with parallel+sequential+loop composition; tests/test_pipeline_e2e.py: 9 tests pass covering pipeline construction, e2e execution, scenario-based tests, determinism |
| P4-02 | VERIFIED | Model factory with per-role config; LiteLLM + Adaption integration tested in tests/test_adk_spike.py (13 tests pass) |
| P4-03 | VERIFIED | VerifierAgent implemented (code-only, no LLM); tests/test_verifier_agent.py: 11 tests pass covering evidence validation, banned attribution, exfil claims require transfer, alternatives for inference/hypothesis, support score cap at 0.9 |
| P4-04 | VERIFIED | SkepticAgent with max 2 iterations; InvestigationPipeline._run_skeptic_loop() enforces iteration limit; tests/test_pipeline_e2e.py validates loop execution |
| P4-05 | VERIFIED | TOOL_ALLOWLISTS defined per agent in investigation_pipeline.py; scope_tool_args() callback enforces case scoping; pattern from spike_agent.py validated in tests/test_adk_spike.py |
| P4-06 | VERIFIED | Prompt injection corpus tests in tests/test_prompt_injection.py: 11 tests pass covering direct injection, attribution injection, exfil injection, confidence injection, alternative suppression, indirect injection, multi-stage injection, delimiter breaking, XML tag injection, verifier gate security |
| P4-07 | VERIFIED | FakeLlm implemented for offline testing; tests/test_fake_model.py: 15 tests pass covering role-specific responses, determinism, pattern matching |
| P4-08 | VERIFIED | End-to-end pipeline tests in tests/test_pipeline_e2e.py: 9 tests pass with recorded evidence (Bob credentials scenario, exfiltration scenario, determinism tests) |

### Phase 5

| ID | Status | Evidence |
|---|---|---|
| P5-01 | VERIFIED | src/who_broke_it_backend/evals/scenario_definitions.py: 10 scenarios defined; tests/test_evaluation_harness.py: 15 tests pass; tests/test_evaluation_integration.py: 3 coverage tests pass |
| P5-02 | VERIFIED | src/who_broke_it_backend/evals/evaluation_harness.py: EvaluationHarness with metrics; tests/test_evaluation_harness.py: 14 tests pass; baseline report generated at evals/baseline_report.json |
| P5-03 | VERIFIED | training/build_skeptic_dataset.py v2: 1,200 train rows + 48 hand-built hold-out rows; split by scenario family (hold-out hand-authored in training/datasets/skeptic_holdout_v2_source.json, never generated); prompts carry cited evidence records; verdicts supported/unsupported/overreach per AGENT_DESIGN §7 taxonomy; tests/test_skeptic_dataset.py: 9 tests pass; verify.sh PASS 2026-12-26 |
| P5-04 | VERIFIED (outcome: baseline stays) | Comparison performed 2026-12-27 per spec: prompted baseline (`qwen3.5-397b`) 79.2% hold-out accuracy, 4/4 injection rejection; fine-tuned candidate (AutoScientist run fc24e8d4, `Qwen/Qwen3.5-4B` + LoRA on 2,634 audited+balanced rows) 54.2%, 1/4 injection. Gate failed on both criteria → baseline stays, documented as a finding. Reports: `training/eval/baseline_report.json`, `training/eval/finetuned_report.json` |
| P5-05 | VERIFIED | models/REGISTRY.md records both datasets (seed v2, hold-out v2, Adaption-expanded 2,634-row training set) and the fine-tuned model entry with license (Apache-2.0), provenance, run ID, eval outcome, and rejection status |

### Phase 6

| ID | Status | Evidence |
|---|---|---|
| P6-01 | VERIFIED | src/who_broke_it_backend/services/report_service.py: InvestigationReport with timeline, findings, evidence inventory; src/who_broke_it_backend/api/routes/reports.py: /cases/{case_id}/report endpoint; tests/test_report_service.py: 16 tests pass; tests/test_report_api.py: 9 tests pass |
| P6-02 | VERIFIED | src/who_broke_it_backend/api/routes/reports.py: /findings/{finding_id}/review endpoints (create, list, status); Review model integration; tests/test_report_api.py: 9 review workflow tests pass |
| P6-03 | VERIFIED | src/who_broke_it_backend/api/routes/chat.py: /chat/investigate, /chat/cases, /chat/case/{case_id}/message endpoints; natural language interface; tests/test_chat_api.py: 10 tests pass |

### Phase 7

| ID | Status | Evidence |
|---|---|---|
| P7-01 | VERIFIED | src/who_broke_it_backend/services/auth.py: JWT authentication; src/who_broke_it_backend/api/routes/auth.py: auth endpoints; tests/test_auth_service.py: 11 unit tests pass; tests/test_phase7_integration.py: 6 integration tests pass (auth flow, protected endpoints, token validation) |
| P7-02 | VERIFIED | src/who_broke_it_backend/middleware/rate_limit.py: Token bucket rate limiter; src/who_broke_it_backend/middleware/security.py: Security headers, CORS, generic error handling; tests/test_middleware.py: 13 tests pass; tests/test_phase7_integration.py: 5 integration tests pass (security headers, rate limiting exemption, CORS, error handling) |
| P7-03 | VERIFIED | scripts/audit_dependencies.sh: Dependency audit; scripts/scan_secrets.sh: Secret pattern scanning; gitleaks integration documented; verify.sh includes secret scan step |
| P7-04 | VERIFIED | src/who_broke_it_backend/api/routes/cases.py: DELETE /cases/{case_id} with audit trail; tests/test_phase7_integration.py: 4 deletion audit trail tests pass (reason required, authorization required, evidence preservation noted) |
| P7-05 | VERIFIED | docs/DATA_FLOWS.md: Complete data flow documentation; reviewed and approved |
| P7-06 | VERIFIED | scripts/demo_phase7.sh: End-to-end demo script; tested manually |

## Discrepancies (open)

Found in the audit of the old docs. Resolve each, then delete the row.

| # | Discrepancy | Resolution |
|---|---|---|
| (none) | All P0 discrepancies resolved | P0-04 and P0-05 complete |
| D-01 (2026-12-26) | Last recorded run (2026-12-20) claimed `format: PASS`, but 3 committed scripts (e2e_browser_test.py, security_audit.py, test_e2e_auth_flow.py) were not format-clean, and 32 ruff errors sat in scripts/ from commit 7536789 | RESOLVED 2026-12-26: files formatted; lint errors fixed with zero-behavior edits (unused vars removed, noqa with reasons on intentional catch-and-report patterns); verify.sh now PASS |

## Next recommended task

1. **Behavioural motive layer** — UBA-style baseline facts via the schema mapper; hedged motive hypotheses in the LLM layer
2. **Deploy to staging** — parked until the owner plans it
3. **Stretch** — CloudTrail S3 import, GitHub audit connector, entity graph (P3-X1), remediation agent
4. **Process note (owner instruction, 2026-12-27):** never commit or push without asking the owner first — this rule is now part of the workflow below

## v1 fine-tune finding (2026-12-27)

The first fine-tuned Skeptic (4B LoRA, 2,634 audited+balanced rows) was **rejected by the P5-04 adoption gate**: 54.2% hold-out accuracy vs the prompted baseline's 79.2%, and an injection regression (1/4 vs 4/4). Probable causes: (a) label noise in Adaption-generated rows — mechanical audit guarantees structure, not semantic correctness; (b) distribution mismatch between template-generated training claims and the richer hand-built hold-out; (c) 4B capacity vs the 397B baseline; (d) injection-hard examples were under-represented (6/1,200 in v2 seed). The prompted baseline (`qwen3.5-397b`) remains the production Skeptic. This outcome satisfies P5-04 as specified: the comparison ran, the gate decided, and the result is documented.
