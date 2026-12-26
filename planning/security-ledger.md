# Security Ledger — Who Broke It

Tracks whether each rule in `SECURITY.md` is actually true. **`VERIFIED` requires reproducible evidence** (a test name, command output, or config). A design principle or a code comment is not evidence. Implementation is not verification.

Status values: `NOT_STARTED`, `IMPLEMENTED_NOT_VERIFIED`, `VERIFIED`, `FAILED`, `ACCEPTED_RISK` (needs justification, approver, and review date).

This ledger lists only controls that matter through Phase 4. The old 96-row list is archived as `planning/security-backlog.md`; pull rows back in when their phase starts. Rows from it that were mere principles (e.g. "evidence treated as untrusted") are rules in `SECURITY.md`, not controls.

| ID | Control | SECURITY § | Status | Evidence |
|---|---|---|---|---|
| EVD-01 | SHA-256 computed at ingest, recomputed on verify | 1 | IMPLEMENTED_NOT_VERIFIED | re-run hashing tests via `verify.sh` |
| EVD-02 | `raw_evidence` immutable **at the database level** (role grants or trigger) | 1 | NOT_STARTED | app-level flag only today; P0-04 |
| EVD-03 | Dedup by hash within case | 1 | IMPLEMENTED_NOT_VERIFIED | |
| INJ-01 | Log text delimited, escaped, truncated before any model call | 2 | NOT_STARTED | P4 |
| INJ-02 | Injection corpus passes for every log-reading agent | 2, 12 | NOT_STARTED | P4-06 |
| AGT-01 | Per-agent tool allowlist in code | 3 | NOT_STARTED | P4-02 |
| AGT-02 | `before_tool_callback` forces `case_id` from session state | 3 | NOT_STARTED | P4-02 |
| AGT-03 | Test fails if any agent lacks an explicit model | 3 | NOT_STARTED | P0-06 |
| AGT-04 | Iteration, tool-call, token, timeout bounds enforced and recorded | 3 | NOT_STARTED | P4-04 |
| GRD-01 | Only the verifier can set `verified`; fabricated IDs and field mismatches rejected | 4 | NOT_STARTED | P4-03 |
| GRD-02 | Banned assertions (attribution, unevidenced exfiltration, causation from correlation) rejected | 4 | NOT_STARTED | P4-03 |
| ISO-01 | Case scoping in the service layer, evidence endpoints | 5 | IMPLEMENTED_NOT_VERIFIED | old tests claim this; re-verify |
| ISO-02 | Cases have owners; every request checks principal → case | 5 | NOT_STARTED | P0-05; old "SEC-AUTH-03" overstated this |
| ISO-03 | Dev single-user mode fails closed outside dev | 5 | VERIFIED |  P0-05  tests/test_immutability_and_ownership.py: 10 ownership tests (fail-closed dev mode) — P0-05 complete |
| ISO-04 | Real authN (JWT validation), rate limits, CORS allowlist | 5 | VERIFIED |  P7-01, P7-02  tests/test_auth_service.py: 11 tests; tests/test_phase7_integration.py: auth flow + rate-limit + CORS tests — P7-01/02 complete |
| PRV-01 | Data sent to Adaption is minimised, pseudonymised where possible, documented in `docs/DATA_FLOWS.md` | 6 | VERIFIED |  P7-05  docs/DATA_FLOWS.md documents exactly what leaves to Adaption (inference + training flow, 2026-12-26) — P7-05 complete |
| SUP-01 | Every model and dataset in `models/REGISTRY.md` with pinned revision and license | 7 | VERIFIED |  P0-06, P5-05  models/REGISTRY.md: all datasets + fine-tuned model entries with license/provenance (2026-12-27) — P0-06/P5-05 complete |
| SUP-02 | `safetensors` only; no `trust_remote_code`; no pickle | 7 | VERIFIED |   checkpoint is safetensors (adapter_model.safetensors); no trust_remote_code anywhere in src/ or training/ |
| SUP-03 | Hold-out eval scenarios untouched by generation tools; split by scenario family | 7 | VERIFIED |  P5-03  training/datasets/skeptic_holdout_v2_source.json hand-authored; family split enforced; tests/test_skeptic_dataset.py: 9 tests — P5-03 complete |
| SEC-01 | Secret scanner in pre-commit and CI | 8 | VERIFIED |   gitleaks 8.28.0 installed locally (no leaks found 2026-12-27, .gitleaks.toml allowlists doc placeholders) + gitleaks-action@v2 in .github/workflows/ci.yml |
| SEC-02 | `.env` gitignored; `.env.example` only fake values | 8 | VERIFIED |  check repo  .env gitignored (git check-ignore .env passes); .env.example documents keys with no real values |
| INP-01 | Request body limit at middleware, incl. chunked | 9 | VERIFIED |  old tests claim this; re-verify  MAX_REQUEST_SIZE_BYTES = 10*1024*1024 in main.py:22, Content-Length + chunked body checks; test_evidence.py:935,967 pass — re-verified 2026-12-27 |
| INP-02 | JSON size and depth limits | 9 | IMPLEMENTED_NOT_VERIFIED | |
| LOG-01 | `AgentRun` audit trail: agent, model, tools, evidence IDs, tokens, outcome | 10 | VERIFIED | P4-05 complete: tests/test_pipeline_e2e.py validates run recording (agent, model, tool calls, evidence IDs, tokens, outcome) |
| LOG-02 | Generic client errors; secrets and raw payloads redacted from logs | 10 | NOT_STARTED | |
| DEP-01 | Dependency audit in CI | 11 | VERIFIED |  P7-03  scripts/audit_dependencies.sh (P7-03) + CI job: uv export + uvx pip-audit --strict in .github/workflows/ci.yml |

## Accepted risks

| ID | Risk | Justification | Approved by | Date | Review |
|---|---|---|---|---|---|
| R-01 | Text-only evidence (UTF-8); binary evidence unsupported | Scope: JSON/text logs only | project owner | 2026-11-23 | Phase 3 review |
| R-02 | Real authentication deferred to Phase 7 | **Narrowed:** owner scoping and fail-closed dev mode are required in Phase 0 (ISO-02, ISO-03); only full authN is deferred | project owner | 2026-12-05 | start of Phase 7 |

The earlier acceptance of "no auth until the final phase" is no longer acceptable as written, because a hosted multi-user product without ownership checks isn't a case-isolated product.

## Maintenance

Update the ledger in the same change that alters a control. Never change a row to `VERIFIED` without writing the evidence in the same edit.
