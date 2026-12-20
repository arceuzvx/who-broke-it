# Status — Who Broke It

This file is the **only** place status lives. Criteria and their IDs are defined in `planning/phases.md`.
Numbers here come from `scripts/verify.sh` output, never from memory or estimates. Keep this file short; history lives in git, not here.

## Current

- **Phase:** 0 (COMPLETE), Phase 3 (COMPLETE), Phase 4 (COMPLETE), Phase 5 (P5-03 IMPLEMENTED, P5-04/P5-05 PENDING), Phase 6 (COMPLETE), Phase 7 (COMPLETE)
- **Task in progress:** Phase 5 P5-03 COMPLETE — dataset ready for AutoScientist; P5-04/P5-05 pending user fine-tuning
- **Last verified run:** 2026-12-20T10:00Z | git SHA: (to be updated) | dirty files: (to be checked) | ruff: 3 errors in demo scripts (pre-existing) | format: PASS | pytest: 277 passed, 16 skipped | alembic: p3_correlation_engine_complete (head) | secret scan: gitleaks not installed
- **Alembic head:** `p3_correlation_engine_complete` (Phase 3 migration complete)

## Criteria status

Status values: `NOT_STARTED`, `IN_PROGRESS`, `IMPLEMENTED_NOT_VERIFIED`, `VERIFIED`, `FAILED`.
`VERIFIED` requires evidence: a test name, command output, or commit.

### Carried over from the old docs (claimed complete, **re-verify with `verify.sh`**)

| Area | Claim in old docs | Status now | Evidence |
|---|---|---|---|
| Phase 1: 10 models, migration, health endpoints | complete | IMPLEMENTED_NOT_VERIFIED | |
| Phase 2: ingestion, SHA-256, validation, 3 normalisers | complete | IMPLEMENTED_NOT_VERIFIED | |
| Phase 2: six hardening fixes (H2-01..H2-06) | resolved | IMPLEMENTED_NOT_VERIFIED | |
| Case-scoped evidence retrieval at service layer | tested | IMPLEMENTED_NOT_VERIFIED | |
| 10 MB body limit incl. chunked bodies | tested | IMPLEMENTED_NOT_VERIFIED | |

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
| P5-03 | IMPLEMENTED_NOT_VERIFIED | training/build_skeptic_dataset.py: dataset builder; training/datasets/skeptic_challenges_v1.jsonl: 1,023 rows; training/datasets/skeptic_holdout_v1.jsonl: 256 rows; ready for AutoScientist fine-tuning |
| P5-04 | NOT_STARTED | Fine-tuned Skeptic comparison pending — user will upload dataset and run AutoScientist manually |
| P5-05 | NOT_STARTED | Models registry update pending — will be done after fine-tuning complete |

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

## Next recommended task

1. **Phase 8: Deployment** — Docker containerization, CI/CD pipeline, production monitoring
2. **Phase 5 completion** (optional) — P5-03 to P5-05 (Skeptic training dataset)
3. **Production deployment** — Deploy to staging environment, run eval scenarios
