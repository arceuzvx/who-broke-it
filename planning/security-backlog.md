# Security Checklist — Who Broke It Backend

**Last Updated:** 2026-11-23  
**Document Type:** Security Verification Ledger  
**Version:** 1.0

This document serves as the permanent security verification ledger for Who Broke It. It tracks security controls, their implementation status, verification evidence, and outstanding risks across all development phases.

---

## Status Definitions

| Status | Meaning |
|--------|---------|
| `NOT_ASSESSED` | Control has not been reviewed or evaluated |
| `NOT_IMPLEMENTED` | Control assessed but not yet implemented |
| `IMPLEMENTED_NOT_VERIFIED` | Implementation complete but independent verification pending |
| `VERIFIED` | Implementation confirmed through testing, audit, or evidence review |
| `FAILED` | Control does not meet security requirements; remediation required |
| `ACCEPTED_RISK` | Control not implemented; risk explicitly accepted with justification |

---

## 1. Application and API Security

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-API-01** | HTTPS/TLS enforcement for all API endpoints | Phase 8 | NOT_ASSESSED | Configuration review, network scan | — | — | Production deployment required |
| **SEC-API-02** | CORS policy configured with explicit allowed origins | Phase 8 | NOT_ASSESSED | Code review, browser testing | — | — | Default CORS settings may be permissive |
| **SEC-API-03** | Content-Type validation on all POST/PUT endpoints | Phase 2 | VERIFIED | Unit tests, code review | `services/evidence/validation.py`, `tests/test_evidence.py` | 2026-11-23 | — |
| **SEC-API-04** | Request size limits enforced at middleware layer | Phase 2 | VERIFIED | Unit tests, code review | `main.py` (request_size_middleware), `tests/test_evidence.py` | 2026-11-23 | — |
| **SEC-API-05** | Response headers security (X-Content-Type-Options, X-Frame-Options, etc.) | Phase 8 | NOT_ASSESSED | HTTP response inspection | — | — | Security headers not yet configured |
| **SEC-API-06** | API versioning strategy for backward compatibility | Phase 7 | NOT_ASSESSED | API design review | — | — | No versioning strategy defined |
| **SEC-API-07** | Error messages do not leak sensitive information | Phase 2 | NOT_ASSESSED | Log review, error response audit | — | — | Exception handling may expose internals |
| **SEC-API-08** | Rate limiting to prevent DoS attacks | Phase 8 | NOT_IMPLEMENTED | Load testing, configuration review | — | — | No rate limiting middleware implemented |

---

## 2. Authentication and Authorisation

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-AUTH-01** | User authentication mechanism (OAuth2, JWT, etc.) | Phase 8 | NOT_IMPLEMENTED | Architecture review | — | — | Authentication deferred to Phase 8 |
| **SEC-AUTH-02** | Role-based access control (RBAC) | Phase 8 | NOT_IMPLEMENTED | Code review, permission matrix | — | — | No RBAC implementation |
| **SEC-AUTH-03** | Case-level access control enforcement | Phase 2 | VERIFIED | Unit tests, code review | `services/evidence/ingestion.py`, `routes/evidence.py`, `tests/test_evidence.py` | 2026-11-23 | — |
| **SEC-AUTH-04** | Service-to-service authentication (internal APIs) | Phase 8 | NOT_ASSESSED | Architecture review | — | — | Internal API security not designed |
| **SEC-AUTH-05** | API key management for external integrations | Phase 5 | NOT_IMPLEMENTED | Configuration review | — | — | Adaption Labs API key handling pending |
| **SEC-AUTH-06** | Session management and timeout policies | Phase 8 | NOT_IMPLEMENTED | Code review, session store audit | — | — | No session management implemented |
| **SEC-AUTH-07** | Password policies (if local authentication) | Phase 8 | NOT_ASSESSED | Policy review | — | — | Authentication approach TBD |
| **SEC-AUTH-08** | Multi-factor authentication support | Phase 8 | NOT_ASSESSED | Feature review | — | — | MFA not in scope for current phases |

---

## 3. Evidence Integrity and Provenance

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-EVD-01** | SHA-256 integrity verification on ingestion | Phase 2 | VERIFIED | Unit tests, code review | `services/hashing.py`, `tests/test_evidence.py` | 2026-11-23 | — |
| **SEC-EVD-02** | Immutable evidence storage (no modification after ingestion) | Phase 2 | VERIFIED | Code review, model inspection | `models/raw_evidence.py` (is_immutable flag) | 2026-11-23 | Application-layer only; DB constraints needed |
| **SEC-EVD-03** | Evidence provenance tracking (source, timestamp, ingester) | Phase 2 | VERIFIED | Schema review | `models/raw_evidence.py` (ingested_at, source_type, source_id) | 2026-11-23 | — |
| **SEC-EVD-04** | Chain of custody logging for evidence access | Phase 8 | NOT_IMPLEMENTED | Audit log review | — | — | No access logging implemented |
| **SEC-EVD-05** | Evidence deduplication by hash within case | Phase 2 | VERIFIED | Unit tests | `services/evidence/ingestion.py`, `tests/test_evidence.py` | 2026-11-23 | — |
| **SEC-EVD-06** | Binary evidence exact-byte preservation (future) | Phase 2 | NOT_IMPLEMENTED | Design review | `models/raw_evidence.py` (documentation only) | 2026-11-23 | Current implementation text-only |
| **SEC-EVD-07** | Evidence excerpt storage for findings | Phase 2 | NOT_IMPLEMENTED | Schema review | — | — | FindingEvidence model exists but excerpt storage TBD |
| **SEC-EVD-08** | Evidence tamper detection on retrieval | Phase 2 | VERIFIED | Unit tests, code review | `services/evidence/ingestion.py` (verify_integrity), `tests/test_evidence.py` | 2026-11-23 | — |

---

## 4. Database Security and Case Isolation

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-DB-01** | Parameterized queries (SQL injection prevention) | Phase 1 | VERIFIED | Code review | SQLAlchemy ORM usage throughout | 2026-11-23 | — |
| **SEC-DB-02** | Case isolation at database level (foreign keys, constraints) | Phase 1 | VERIFIED | Schema review | `models/*.py` (case_id foreign keys with CASCADE) | 2026-11-23 | — |
| **SEC-DB-03** | Database connection pooling with secure credentials | Phase 1 | VERIFIED | Configuration review | `database/connection.py`, `config.py` | 2026-11-23 | Credentials via environment variables |
| **SEC-DB-04** | Database encryption at rest | Phase 8 | NOT_ASSESSED | Infrastructure review | — | — | PostgreSQL TDE or filesystem encryption required |
| **SEC-DB-05** | Database access audit logging | Phase 8 | NOT_IMPLEMENTED | Audit configuration review | — | — | No database audit triggers |
| **SEC-DB-06** | Least-privilege database user accounts | Phase 8 | NOT_ASSESSED | Database user review | — | — | Production DB user privileges TBD |
| **SEC-DB-07** | Database backup encryption and integrity | Phase 8 | NOT_ASSESSED | Backup procedure review | — | — | Backup strategy not defined |
| **SEC-DB-08** | Cross-case query prevention | Phase 2 | VERIFIED | Unit tests, code review | Service layer case_id filtering, `tests/test_evidence.py` | 2026-11-23 | — |

---

## 5. Input Validation and Malicious File Handling

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-INP-01** | Evidence treated as untrusted input | Phase 2 | VERIFIED | Code review, design principle | `AGENTS.md` Section 4, `services/evidence/validation.py` | 2026-11-23 | — |
| **SEC-INP-02** | Evidence never executed (data, not code) | Phase 2 | VERIFIED | Code review, architecture principle | `AGENTS.md` Section 4.1 | 2026-11-23 | — |
| **SEC-INP-03** | JSON parsing with size limits and recursion depth | Phase 2 | VERIFIED | Unit tests, code review | `services/evidence/validation.py`, `tests/test_evidence.py` | 2026-11-23 | — |
| **SEC-INP-04** | File type validation (magic bytes, not just extension) | Phase 2 | NOT_IMPLEMENTED | Code review | — | — | Current validation format-based |
| **SEC-INP-05** | Malicious payload detection (XXE, SSRF, etc.) | Phase 8 | NOT_IMPLEMENTED | Security scanning | — | — | XXE/SSRF protections not implemented |
| **SEC-INP-06** | Upload size validation (10 MB limit) | Phase 2 | VERIFIED | Unit tests, code review | `main.py` (request_size_middleware), `tests/test_evidence.py` | 2026-11-23 | — |
| **SEC-INP-07** | Content validation (format-specific schemas) | Phase 2 | VERIFIED | Unit tests | `services/evidence/validation.py`, `tests/test_evidence.py` | 2026-11-23 | — |
| **SEC-INP-08** | Sanitisation of evidence metadata | Phase 2 | NOT_ASSESSED | Code review | — | — | Metadata JSON not sanitised |

---

## 6. AI, LLM and Prompt Injection Security

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-AI-01** | Prompt injection prevention in evidence processing | Phase 5 | NOT_IMPLEMENTED | Security testing | — | — | Evidence sent to LLM may contain injection payloads |
| **SEC-AI-02** | Input sanitisation before LLM inference | Phase 5 | NOT_IMPLEMENTED | Code review | — | — | No sanitisation layer designed |
| **SEC-AI-03** | Output validation against expected schemas | Phase 4 | NOT_IMPLEMENTED | Schema validation review | — | — | Structured output validation pending |
| **SEC-AI-04** | Token budget enforcement per agent invocation | Phase 4 | NOT_IMPLEMENTED | Configuration review | — | — | Token limits not configured |
| **SEC-AI-05** | Context window limits to prevent overflow attacks | Phase 5 | NOT_ASSESSED | Provider configuration review | — | — | Adaption Labs context limits TBD |
| **SEC-AI-06** | AI-generated content marked as unverified | Phase 6 | NOT_IMPLEMENTED | UI/UX review | — | — | Finding confidence/review status TBD |
| **SEC-AI-07** | Prompt logging for audit (without sensitive data) | Phase 5 | NOT_ASSESSED | Logging review | — | — | Prompt audit strategy TBD |
| **SEC-AI-08** | Model version pinning and update policy | Phase 5 | NOT_IMPLEMENTED | Configuration review | — | — | Default model configured but update policy TBD |

---

## 7. Agent Permissions and Tool Isolation

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-AGT-01** | Agent tools are case-scoped (read-only by default) | Phase 4 | NOT_IMPLEMENTED | Architecture review | — | — | Agent tool design pending |
| **SEC-AGT-02** | Agent database queries include case_id filters | Phase 4 | NOT_IMPLEMENTED | Code review | — | — | Agent implementation pending |
| **SEC-AGT-03** | Agent write operations require explicit authorization | Phase 4 | NOT_IMPLEMENTED | Authorization review | — | — | Agent write permissions TBD |
| **SEC-AGT-04** | Agent execution timeouts and iteration limits | Phase 4 | NOT_IMPLEMENTED | Configuration review | — | — | Execution bounds not configured |
| **SEC-AGT-05** | Agent tool access audit logging | Phase 4 | NOT_IMPLEMENTED | Audit design review | — | — | Agent audit strategy TBD |
| **SEC-AGT-06** | Specialist agent isolation (no direct peer access) | Phase 4 | NOT_ASSESSED | Architecture review | — | — | Agent communication pattern TBD |
| **SEC-AGT-07** | Orchestrator cannot override specialist judgments | Phase 4 | NOT_ASSESSED | Architecture review | — | — | Orchestrator design principle documented |
| **SEC-AGT-08** | Agent credential isolation (no shared secrets) | Phase 5 | NOT_ASSESSED | Secrets management review | — | — | Agent credential strategy TBD |

---

## 8. Adaption Labs Inference Privacy and Secret Management

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-ADM-01** | Adaption Labs API key via environment variable only | Phase 5 | NOT_IMPLEMENTED | Configuration review | — | — | `ADAPTION_API_KEY` env var documented but not enforced |
| **SEC-ADM-02** | API key never logged or printed | Phase 5 | NOT_ASSESSED | Log audit | — | — | Logging sanitisation TBD |
| **SEC-ADM-03** | Data minimisation (send only necessary context to provider) | Phase 5 | NOT_IMPLEMENTED | Data flow review | — | — | Evidence excerpts vs full content TBD |
| **SEC-ADM-04** | Inference request/response encryption in transit | Phase 5 | NOT_ASSESSED | Provider review | — | — | Adaption Labs TLS assumed but unverified |
| **SEC-ADM-05** | Rate limit handling with exponential backoff | Phase 5 | NOT_IMPLEMENTED | Code review | — | — | Rate limit handling not implemented |
| **SEC-ADM-06** | Retry logic with bounded attempts | Phase 5 | NOT_IMPLEMENTED | Code review | — | — | Retry configuration TBD |
| **SEC-ADM-07** | Provider failover strategy (if any) | Phase 5 | NOT_ASSESSED | Architecture review | — | — | Adaption Labs is mandatory; failover not planned |
| **SEC-ADM-08** | Data residency compliance (where data is processed) | Phase 5 | NOT_ASSESSED | Compliance review | — | — | Adaption Labs data locations TBD |

---

## 9. Infrastructure, Containers and Dependency Security

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-INF-01** | Dependency vulnerability scanning | Phase 8 | NOT_IMPLEMENTED | CI/CD review | — | — | No automated scanning configured |
| **SEC-INF-02** | Container image scanning (if containerised) | Phase 8 | NOT_ASSESSED | Container review | — | — | Containerisation strategy TBD |
| **SEC-INF-03** | Base image minimisation (no unnecessary packages) | Phase 8 | NOT_ASSESSED | Container review | — | — | Dockerfile not yet created |
| **SEC-INF-04** | Secrets management (vault, AWS Secrets Manager, etc.) | Phase 8 | NOT_IMPLEMENTED | Infrastructure review | — | — | Environment variables only currently |
| **SEC-INF-05** | Network segmentation (database not publicly accessible) | Phase 8 | NOT_ASSESSED | Infrastructure review | — | — | Deployment architecture TBD |
| **SEC-INF-06** | Firewall rules and security groups | Phase 8 | NOT_ASSESSED | Infrastructure review | — | — | Cloud provider security groups TBD |
| **SEC-INF-07** | Infrastructure as Code (IaC) security scanning | Phase 8 | NOT_ASSESSED | IaC review | — | — | IaC not yet created |
| **SEC-INF-08** | uv dependency lock file committed and reviewed | Phase 1 | VERIFIED | Git review | `uv.lock` present | 2026-11-23 | Lock file reviewed but not audited for vulnerabilities |

---

## 10. Logging, Monitoring and Auditability

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-LOG-01** | Structured logging (JSON format) | Phase 8 | NOT_ASSESSED | Log configuration review | — | — | Logging format TBD |
| **SEC-LOG-02** | Sensitive data redaction in logs | Phase 8 | NOT_IMPLEMENTED | Log audit | — | — | No log sanitisation implemented |
| **SEC-LOG-03** | Audit log for evidence access and modifications | Phase 8 | NOT_IMPLEMENTED | Audit design review | — | — | Audit logging not implemented |
| **SEC-LOG-04** | Agent execution logging (without chain-of-thought) | Phase 4 | NOT_IMPLEMENTED | Logging review | — | — | Agent logging strategy TBD |
| **SEC-LOG-05** | Security event alerting (failed auth, access violations) | Phase 8 | NOT_IMPLEMENTED | Monitoring review | — | — | Alerting not configured |
| **SEC-LOG-06** | Log retention policy | Phase 8 | NOT_ASSESSED | Policy review | — | — | Retention policy TBD |
| **SEC-LOG-07** | Log integrity protection (tamper detection) | Phase 8 | NOT_ASSESSED | Infrastructure review | — | — | Log integrity strategy TBD |
| **SEC-LOG-08** | Health endpoint does not expose sensitive information | Phase 1 | VERIFIED | Code review | `api/routes/health.py` | 2026-11-23 | — |

---

## 11. Data Retention and Privacy

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-DAT-01** | Evidence retention policy | Phase 8 | NOT_ASSESSED | Policy review | — | — | Retention policy TBD |
| **SEC-DAT-02** | Data minimisation (collect only necessary data) | Phase 2 | NOT_ASSESSED | Data flow review | — | — | Evidence collection scope TBD |
| **SEC-DAT-03** | Right to deletion (GDPR, etc.) | Phase 8 | NOT_ASSESSED | Compliance review | — | — | Deletion policy conflicts with immutability |
| **SEC-DAT-04** | PII detection and handling in evidence | Phase 8 | NOT_IMPLEMENTED | Privacy review | — | — | No PII detection implemented |
| **SEC-DAT-05** | Cross-border data transfer compliance | Phase 8 | NOT_ASSESSED | Compliance review | — | — | Data transfer impact assessment TBD |
| **SEC-DAT-06** | Synthetic evidence for development/testing | Phase 2 | VERIFIED | Test data review | `tests/test_evidence.py` (synthetic incident test) | 2026-11-23 | — |
| **SEC-DAT-07** | Production data sanitisation before development use | Phase 8 | NOT_ASSESSED | Process review | — | — | Production data usage policy TBD |
| **SEC-DAT-08** | Data classification (sensitive, confidential, public) | Phase 8 | NOT_ASSESSED | Policy review | — | — | Classification scheme TBD |

---

## 12. Production Deployment Security

| Control ID | Requirement | Phase | Status | Verification Method | Evidence/Reference | Date Verified | Outstanding Risks |
|------------|-------------|-------|--------|---------------------|-------------------|---------------|-------------------|
| **SEC-PRD-01** | Environment separation (dev, staging, production) | Phase 8 | NOT_ASSESSED | Infrastructure review | — | — | Environment strategy TBD |
| **SEC-PRD-02** | Blue-green or canary deployment capability | Phase 8 | NOT_ASSESSED | Deployment review | — | — | Deployment strategy TBD |
| **SEC-PRD-03** | Rollback procedure tested | Phase 8 | NOT_ASSESSED | Runbook review | — | — | Rollback procedure TBD |
| **SEC-PRD-04** | Disaster recovery plan | Phase 8 | NOT_ASSESSED | DR plan review | — | — | DR plan not created |
| **SEC-PRD-05** | Incident response procedure | Phase 8 | NOT_ASSESSED | IR plan review | — | — | IR plan not created |
| **SEC-PRD-06** | Security runbook for operations team | Phase 8 | NOT_ASSESSED | Documentation review | — | — | Security runbook TBD |
| **SEC-PRD-07** | Penetration testing before production launch | Phase 8 | NOT_IMPLEMENTED | Pen test engagement | — | — | Pen test not scheduled |
| **SEC-PRD-08** | Security sign-off required for production deployment | Phase 8 | NOT_ASSESSED | Process review | — | — | Security approval process TBD |

---

## Phase 2 Verification Results (2026-11-23)

The following Phase 2 security controls have been verified through testing:

| Control ID | Description | Verification Method | Result |
|------------|-------------|---------------------|--------|
| **SEC-P2-01** | Case-scoped evidence retrieval and operation isolation | Service-layer tests with cross-case data access attempts | ✅ VERIFIED |
| **SEC-P2-02** | HTTP request-body size enforcement (10 MB limit) | Middleware tests with oversized Content-Length and actual body content | ✅ VERIFIED |
| **SEC-P2-03** | Transaction consistency during normalisation | Service-layer tests verifying rollback and idempotency | ✅ VERIFIED |

**Test Evidence:**
- `test_case_isolation_evidence_retrieval` — Service-layer case-scoped retrieval
- `test_case_isolation_api_cross_case_access_blocked` — Cross-case access prevention at service layer
- `test_case_isolation_normalisation_cross_case_blocked` — Normalisation respects case boundaries
- `test_case_isolation_verify_cross_case_blocked` — Integrity verification case scoping
- `test_request_size_middleware_content_length_exceeded` — 10 MB Content-Length rejection
- `test_request_size_middleware_actual_body_size_exceeded` — Actual body size rejection (chunked encoding)
- `test_request_size_middleware_accepts_valid_request` — Normal requests processed
- `test_request_size_middleware_accepts_valid_post_request` — Normal POST requests processed
- `test_transaction_consistency_partial_normalisation_failure` — Failed normalisation creates no orphaned events
- `test_transaction_consistency_successful_normalisation` — Successful normalisation creates consistent state
- `test_transaction_consistency_api_rollback_on_error` — Idempotent re-normalisation doesn't create duplicates

**Test Results:** 43 tests passed, 0 failed  
**Ruff:** Clean (0 errors, 44 files formatted)

**Implementation Notes:**
- API endpoints updated to require `case_id` path parameter for individual evidence operations (`/evidence/case/{case_id}/evidence/{evidence_id}`)
- Middleware now counts actual body bytes for requests without Content-Length (chunked encoding)
- Case isolation enforced at service layer through explicit `case_id` validation

---

## Phase 3 Security Verification (Pending)

The following Phase 3 security controls will be verified upon implementation completion:

| Control ID | Requirement | Status | Verification Method |
|------------|-------------|--------|---------------------|
| **SEC-P3-01** | Correlation engine maintains case isolation (no cross-case leakage) | NOT_ASSESSED | Service-layer tests with cross-case data access attempts |
| **SEC-P3-02** | Correlation results reference supporting evidence IDs | NOT_ASSESSED | Code review, test verification |
| **SEC-P3-03** | Hypotheses include alternative explanations (epistemic discipline) | NOT_ASSESSED | Output inspection, test verification |
| **SEC-P3-04** | Confidence scores capped at 0.9 with documented methodology | NOT_ASSESSED | Code review, test verification |
| **SEC-P3-05** | Correlation runs are immutable (append-only history) | NOT_ASSESSED | Schema review, test verification |
| **SEC-P3-06** | Algorithm versioning for reproducibility | NOT_ASSESSED | Code review, migration inspection |

### Phase 3 Security Design Notes

- **Case Isolation:** All correlation queries include `case_id` filter at service layer
- **Evidence References:** Every correlation and hypothesis stores explicit foreign keys to `raw_evidence` table
- **Epistemic Discipline:** Hypothesis generator includes `alternative_explanations` field; language uses "may have been", "potential", "consistent with"
- **Confidence Caps:** Maximum confidence score 0.9; methodology documented in code comments
- **Immutability:** `correlation_runs` table is append-only; no update/delete operations
- **Versioning:** `algorithm_version` field in `correlation_runs` and `correlation_results` tables

---

## Accepted Risks

| Risk ID | Description | Justification | Approved By | Date | Review Date |
|---------|-------------|---------------|-------------|------|-------------|
| **RISK-01** | Evidence storage is text-only (UTF-8); binary evidence not yet supported | Phase 2 scope limited to text/JSON; binary support designed for future phase | Architecture review | 2026-11-23 | Phase 3 review |
| **RISK-02** | Authentication and authorisation deferred to Phase 8 | Development environment; no production deployment planned until Phase 8 | Project decision | 2026-11-23 | Phase 8 kickoff |
| **RISK-03** | Rate limiting not implemented | Development environment; DoS risk accepted until production deployment | Project decision | 2026-11-23 | Phase 8 kickoff |

---

## Maintenance Rules

This security checklist adheres to the following maintenance rules:

1. **Update on security-related changes** — This file must be updated whenever security-related implementation changes occur.

2. **Verification evidence required** — Every `VERIFIED` control must have reproducible verification evidence (test results, audit reports, configuration files).

3. **Explicit risk recording** — Accepted risks must be recorded explicitly with justification, approval, and review date.

4. **Implementation ≠ verification** — Never confuse implementation with verification. `IMPLEMENTED_NOT_VERIFIED` is distinct from `VERIFIED`.

5. **Phase completion review** — Review relevant security controls before declaring a development phase complete.

6. **Alignment with phases.md** — Keep this checklist aligned with `planning/phases.md` phase definitions and timelines.

7. **Session continuity** — New OpenCode sessions must read this document alongside `AGENTS.md`, `planning/phases.md`, and `planning/implementation-status.md`.

---

## Document Control

| Version | Date | Changes | Author |
|---------|------|---------|--------|
| 1.0 | 2026-11-23 | Initial security checklist creation | — |
| 1.1 | 2026-11-23 | Phase 2 security verification complete: 7 controls marked VERIFIED; Pending checks section updated with test evidence | — |
| 1.2 | 2026-11-23 | Corrected verification evidence: API endpoints updated for case isolation; middleware enhanced for chunked requests; 11 tests verify 3 controls | — |
| 1.3 | 2026-11-27 | Phase 3 security controls added (SEC-P3-01 through SEC-P3-06); design notes documented | — |

---

**Next Security Review:** Phase 3 implementation completion

**Security Controls Requiring Phase 3 Review:**
- SEC-DB-08: Cross-case query prevention (correlation engine must maintain isolation)
- SEC-EVD-08: Evidence tamper detection (correlation results must also be integrity-protected)
- SEC-LOG-04: Agent execution logging (correlation runs should be logged for audit)
- **SEC-P3-01 through SEC-P3-06:** Phase 3-specific controls (case isolation, evidence references, epistemic discipline, confidence caps, immutability, versioning)
