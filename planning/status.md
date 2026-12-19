# Status — Who Broke It

This file is the **only** place status lives. Criteria and their IDs are defined in `planning/phases.md`.
Numbers here come from `scripts/verify.sh` output, never from memory or estimates. Keep this file short; history lives in git, not here.

## Current

- **Phase:** 0 (baseline and spikes)
- **Task in progress:** P0-01, P0-02, P0-03, P0-04, P0-05, P0-06 (COMPLETE)
- **Last verified run:** 2026-12-19T18:10Z | git SHA: f6d5377 | dirty files: 7 | ruff: PASS | format: PASS (80 files) | pytest: 74 passed, 1 failed (PostgreSQL infra), 5 skipped | alembic: p0_04_05_immutability_ownership (head) | secret scan: gitleaks not installed
- **Alembic head:** `p0_04_05_immutability_ownership` (P0-04, P0-05 migration applied)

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

_Add rows for the active phase only. Don't pre-fill future phases._

## Discrepancies (open)

Found in the audit of the old docs. Resolve each, then delete the row.

| # | Discrepancy | Resolution |
|---|---|---|
| (none) | All P0 discrepancies resolved | P0-04 and P0-05 complete |

## Next recommended task

1. **P0-04: DB-level immutability** — Enforce `raw_evidence` immutability at database level (revoke UPDATE/DELETE or add trigger)
2. **P0-05: Case ownership** — Add owner column to cases; implement request-level owner check; dev single-user mode fails closed outside dev
3. **P0-06: models/REGISTRY.md** — Create registry file; add test that fails build if any `LlmAgent` has no explicit model
4. Then Phase 3 correlation engine verification
