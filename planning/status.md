# Status — Who Broke It

This file is the **only** place status lives. Criteria and their IDs are defined in `planning/phases.md`.
Numbers here come from `scripts/verify.sh` output, never from memory or estimates. Keep this file short; history lives in git, not here.

## Current

- **Phase:** 0 (baseline and spikes)
- **Task in progress:** P0-01, P0-02, P0-03 (COMPLETE)
- **Last verified run:** 2026-12-19T06:45Z | git SHA: n/a (dirty working tree) | dirty files: 8 | ruff: PASS | format: PASS (72 files) | pytest: 57 passed, 1 failed (PostgreSQL infra), 7 skipped | alembic: phase3_correlation_engine (head) | secret scan: gitleaks not installed
- **Alembic head:** `phase3_correlation_engine` (Phase 3 migration applied)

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
| P0-04 | NOT_STARTED | |
| P0-05 | NOT_STARTED | |
| P0-06 | NOT_STARTED | |

_Add rows for the active phase only. Don't pre-fill future phases._

## Discrepancies (open)

Found in the audit of the old docs. Resolve each, then delete the row.

| # | Discrepancy | Resolution |
|---|---|---|
| 5 | Old ledger marked SEC-EVD-02 (immutability) VERIFIED while noting "application-layer only; DB constraints needed" | Re-marked IMPLEMENTED_NOT_VERIFIED; deferred to P0-04 |
| 6 | Old ledger marked SEC-AUTH-03 "case-level access control" VERIFIED, but there is no authentication or owner concept | Split into case scoping (verified) and ownership/authz (not implemented); deferred to P0-05 |

## Next recommended task

1. **P0-04: DB-level immutability** — Enforce `raw_evidence` immutability at database level (revoke UPDATE/DELETE or add trigger)
2. **P0-05: Case ownership** — Add owner column to cases; implement request-level owner check; dev single-user mode fails closed outside dev
3. **P0-06: models/REGISTRY.md** — Create registry file; add test that fails build if any `LlmAgent` has no explicit model
4. Then Phase 3 correlation engine verification
