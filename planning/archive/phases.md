# Project Phases — Who Broke It Backend

This document is the **approved project roadmap and phase definitions**. It is the authoritative source for phase objectives, scope, dependencies, deliverables, and acceptance criteria.

---

## Phase 1 — Backend Foundation

**Status:** COMPLETED

### Objective

Establish the core backend infrastructure, database schema, and development tooling required for all subsequent phases.

### Scope

- Project structure and package layout
- FastAPI application setup
- PostgreSQL database configuration
- SQLAlchemy 2.x ORM models
- Alembic migration framework
- Environment-based configuration via Pydantic Settings
- Health check endpoints
- Initial test infrastructure

### Dependencies

- None (foundational phase)

### Deliverables

| Deliverable | Status |
|-------------|--------|
| `pyproject.toml` with uv configuration | ✅ Complete |
| FastAPI application (`main.py`) | ✅ Complete |
| SQLAlchemy models (10 models) | ✅ Complete |
| Alembic migration `ef9311aa05ad` | ✅ Complete |
| Configuration via `config.py` | ✅ Complete |
| Health endpoints (`/health`, `/health/full`) | ✅ Complete |
| Test infrastructure (`conftest.py`, fixtures) | ✅ Complete |
| Initial test suite (health, models) | ✅ Complete |

### Acceptance Criteria

- [x] Application starts successfully with `uv run uvicorn`
- [x] All models defined and imported in `models/__init__.py`
- [x] Alembic migration applies cleanly to fresh database
- [x] Health endpoints return valid responses
- [x] Tests pass with in-memory SQLite
- [x] Ruff linting passes with no errors

### Explicit Exclusions

- Evidence ingestion functionality
- Normalisation logic
- Agent orchestration
- LLM inference integration
- Frontend components

---

## Phase 2 — Evidence Ingestion & Normalisation

**Status:** IMPLEMENTED — HARDENING PENDING

### Objective

Implement secure evidence ingestion, immutable storage, and source-specific normalisation for structured event and entity extraction.

### Scope

- Evidence validation (format, size, structure)
- SHA-256 hashing and integrity verification
- Immutable raw evidence storage
- Generic JSON normalisation
- AWS CloudTrail normalisation
- GitHub audit log normalisation
- Entity extraction and deduplication
- Event-entity relationship mapping
- Evidence provenance tracking
- Ingestion and retrieval APIs
- Normalisation API

### Dependencies

- Phase 1: Backend Foundation (models, database, API framework)

### Deliverables

| Deliverable | Status |
|-------------|--------|
| `EvidenceValidator` service | ✅ Implemented |
| `EvidenceIngestionService` with duplicate detection | ✅ Implemented |
| SHA-256 hashing utilities | ✅ Implemented |
| `EvidenceNormalisationService` | ✅ Implemented |
| Generic JSON normalizer | ✅ Implemented |
| AWS CloudTrail normalizer | ✅ Implemented |
| GitHub audit normalizer | ✅ Implemented |
| Evidence ingestion API (`POST /evidence`) | ✅ Implemented |
| Evidence retrieval API (`GET /evidence/{id}`, `GET /evidence/case/{id}`) | ✅ Implemented |
| Normalisation API (`POST /evidence/{id}/normalise`) | ✅ Implemented |
| Evidence integrity verification API (`POST /evidence/{id}/verify`) | ✅ Implemented |
| Test suite for evidence services | ✅ Implemented |

### Acceptance Criteria

- [x] Evidence validation rejects invalid formats and oversized content
- [x] SHA-256 hashes computed and stored on ingestion
- [x] Duplicate evidence detected by hash within a case
- [x] Raw evidence marked immutable at application layer
- [x] AWS CloudTrail events normalised to structured events
- [x] GitHub audit events normalised to structured events
- [x] Generic JSON events normalised with entity extraction
- [x] Events reference originating raw evidence via foreign key
- [x] Entities deduplicated within a case
- [x] Event-entity relationships created with confidence scores
- [x] Normalisation is idempotent (re-running produces same results)
- [x] All tests pass
- [ ] **PENDING:** Idempotency response returns correct entity IDs and counts
- [ ] **PENDING:** Normalisation exposes explicit complete/partial/failed status
- [ ] **PENDING:** Duplicate detection and source_id validation have comprehensive tests
- [ ] **PENDING:** Exact-byte preservation design for future binary evidence
- [ ] **PENDING:** HTTP request-body size enforcement at middleware layer
- [ ] **PENDING:** Case-scoped evidence retrieval enforced at service layer

### Explicit Exclusions

- Deterministic event correlation (Phase 3)
- Timeline reconstruction (Phase 3)
- LLM-based analysis (Phases 4-5)
- Automated remediation (explicitly out of scope)

### Outstanding Hardening Issues

1. **Idempotency response correction** — Entity IDs and counts must be returned accurately on re-normalisation
2. **Explicit normalisation status** — API must expose `complete`, `partial`, `failed` states
3. **Duplicate detection tests** — Additional tests needed for `source_id` validation and edge cases
4. **Exact-byte preservation** — Design needed for future binary/large file evidence without modifying existing text-based approach
5. **Request-body size enforcement** — Middleware-level enforcement needed in addition to service-level validation
6. **Case isolation** — Evidence retrieval must enforce case ownership at service layer

---

## Phase 3 — Deterministic Correlation & Investigation Engine

**Status:** IN PROGRESS 🔵

### Objective

Build deterministic correlation foundation that agents will query:
- Timeline reconstruction (chronological ordering, gap detection)
- Event correlation (entity-based, temporal, contextual)
- Entity relationship graph (who interacted with what, when)
- Suspicious sequence detection (rule-based pattern matching)
- Hypothesis skeleton generation (evidence-backed, rule-based)

### Scope

- Timeline reconstruction (chronological event ordering)
- Event-to-event correlation (shared entities, temporal proximity, causal patterns)
- Entity relationship graph (interaction history, role tracking)
- Suspicious sequence detection (pattern matching, anomaly flagging)
- Evidence-backed hypothesis generation
- Correlation run history (reproducibility, audit trail)
- Algorithm and sequence-rule versioning
- Evidence-linked correlation results
- Correlation APIs

### Dependencies

- Phase 1: Backend Foundation ✅
- Phase 2: Evidence Ingestion & Normalisation ✅

### Correlation Rules (Industry Standard Patterns)

Based on MITRE ATT&CK, SIEM best practices, and cloud security research:

| Rule ID | Pattern | MITRE ATT&CK | Time Window | Severity |
|---------|---------|--------------|-------------|----------|
| **CORR-001** | `AUTH_FAILURE × N + AUTH_SUCCESS` → Compromised Credentials | T1078 (Valid Accounts) | 5 minutes | HIGH |
| **CORR-002** | `AUTH + PRIVILEGE_ESCALATION + RESOURCE_MODIFICATION` → Account Takeover | T1078 + T1098 | 10 minutes | CRITICAL |
| **CORR-003** | `EXTERNAL_IP + AUTH + SENSITIVE_ACCESS` → Unusual Source Access | T1078 | 15 minutes | HIGH |
| **CORR-004** | `IAM_CHANGE + SECURITY_GROUP_CHANGE + OUTBOUND_CONNECTION` → Data Exfiltration Path | T1098 + T1048 | 30 minutes | CRITICAL |
| **CORR-005** | `GIT_WORKFLOW_TRIGGER + INFRA_CHANGE` → Supply Chain Compromise | T1195 | 60 minutes | CRITICAL |
| **CORR-006** | `FAILED_AUTH × N` (same user, different IPs) → Credential Spraying | T1110 | 10 minutes | MEDIUM |
| **CORR-007** | `PRIVILEGE_GRANT + LARGE_DATA_TRANSFER` → Insider Threat / Exfiltration | T1048 | 24 hours | CRITICAL |

### Database Tables (5 new)

| Table | Purpose | Key Fields |
|-------|---------|------------|
| `correlation_runs` | Track correlation execution history | `case_id`, `algorithm_version`, `status`, `metrics_json` |
| `correlation_results` | Store correlation outputs | `result_type`, `result_data_json`, `confidence_score` |
| `event_correlations` | Event-to-event links | `event_id_1`, `event_id_2`, `correlation_type`, `reasoning_text` |
| `correlation_evidence_links` | Evidence references for correlations | `correlation_id`, `raw_evidence_id`, `excerpt_text` |
| `entity_relationships` | Entity interaction graph | `entity_id_1`, `entity_id_2`, `relationship_type`, `interaction_count` |

### Deliverables

| Deliverable | Status |
|-------------|--------|
| Timeline reconstruction service | 🔵 In Progress |
| Event correlation engine | 🔵 In Progress |
| Entity relationship graph builder | 🔵 In Progress |
| Suspicious sequence detector (CORR-001 through CORR-007) | 🔵 In Progress |
| Hypothesis generator (rule-based) | 🔵 In Progress |
| Correlation run tracking | 🔵 In Progress |
| Correlation APIs | 🔵 In Progress |
| Database migrations for correlation tables | 🔵 In Progress |
| Test suite for correlation logic (13 tests) | 🔵 In Progress |

### Acceptance Criteria

- [ ] All 5 database tables created via Alembic migration
- [ ] 7 correlation rules implemented (CORR-001 through CORR-007)
- [ ] Bob compromised-credentials scenario detected (6-event chain)
- [ ] All correlations reference supporting evidence IDs
- [ ] Hypotheses include alternative explanations
- [ ] Confidence scores capped at 0.9
- [ ] All 13 tests pass
- [ ] Ruff clean (0 errors)
- [ ] Case isolation enforced (no cross-case leakage)
- [ ] Events ordered chronologically with gap detection
- [ ] Event correlations include explicit correlation type (temporal, entity, causal)
- [ ] Entity relationship graph supports traversal queries
- [ ] Correlation runs are reproducible (same input → same output)
- [ ] Algorithm version recorded for audit purposes
- [ ] No LLM inference used in this phase

### Explicit Exclusions

- LLM-based correlation reasoning (Phase 4)
- Agent orchestration (Phase 4)
- Attribution analysis (Phase 4)
- Behavioural anomaly detection via ML (Phase 4)

---

## Phase 4 — Google ADK Multi-Agent Orchestration

**Status:** IMPLEMENTED ✅

### Objective

Build agent framework that queries Phase 3 deterministic outputs.

### Scope

- Google ADK framework integration
- Central Orchestrator agent (coordination, not investigation)
- Behavioural Agent (anomaly detection, pattern analysis)
- Forensic Agent (artifact examination, sequence reconstruction)
- Attack Path Agent (attack sequence mapping, MITRE ATT&CK)
- Skeptic Agent (dual-mode: rule-based validation + AI reasoning)
- Structured agent inputs/outputs (Pydantic schemas)
- Case-scoped investigation tools (read-only by default)
- Bounded execution (timeouts, token budgets, iteration limits)
- Mock inference for initial development

### Dependencies

- Phase 1: Backend Foundation ✅
- Phase 2: Evidence Ingestion & Normalisation ✅
- Phase 3: Deterministic Correlation & Investigation Engine ✅

### Agent Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Orchestrator Agent                       │
└─────────────────────────────────────────────────────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        ▼                     ▼                     ▼
┌───────────────┐   ┌─────────────────┐   ┌───────────────┐
│  Behavioral   │   │    Forensic     │   │   Attack Path │
│    Agent      │   │     Agent       │   │    Agent      │
└───────────────┘   └─────────────────┘   └───────────────┘
                              │
                              ▼
                    ┌─────────────────┐
                    │   Skeptic Agent │
                    │  • Rule-based   │
                    │  • AI reasoning │
                    └─────────────────┘
```

### Agent Tool Interfaces (Case-Scoped, Read-Only)

| Agent | Tools |
|-------|-------|
| **Orchestrator** | `assign_task()`, `aggregate_findings()`, `manage_investigation_state()` |
| **Behavioural** | `get_user_activity_timeline()`, `get_anomaly_scores()`, `compare_to_baseline()` |
| **Forensic** | `get_evidence_chain()`, `verify_evidence_integrity()`, `extract_technical_indicators()` |
| **Attack Path** | `get_correlated_events()`, `get_entity_relationships()`, `find_path_between_events()` |
| **Skeptic** | `find_contradictions()`, `check_evidence_count()`, `detect_temporal_impossibility()`, `find_contradictory_evidence()` |

### Deliverables

| Deliverable | Status |
|-------------|--------|
| Google ADK integration | ⚪ Not Started |
| Orchestrator agent | ⚪ Not Started |
| Behavioural Agent | ⚪ Not Started |
| Forensic Agent | ⚪ Not Started |
| Attack Path Agent | ⚪ Not Started |
| Skeptic Agent | ⚪ Not Started |
| Agent tool definitions (case-scoped, read-only) | ⚪ Not Started |
| Structured input/output schemas | ⚪ Not Started |
| Execution bounds (timeouts, budgets) | ⚪ Not Started |
| Agent run tracking integration | ⚪ Not Started |
| Mock inference provider | ⚪ Not Started |

### Acceptance Criteria

- [ ] Google ADK successfully orchestrates agent workflows
- [ ] Four specialist agents implemented as peers
- [ ] Orchestrator coordinates but does not override specialists
- [ ] All agent inputs/outputs use typed Pydantic schemas
- [ ] Agent tools are case-scoped and read-only by default
- [ ] Execution bounds prevent runaway costs and infinite loops
- [ ] Agent findings reference supporting evidence IDs
- [ ] Concise rationales stored (not chain-of-thought)
- [ ] Mock inference works without external provider
- [ ] All tests pass

### Explicit Exclusions

- Real inference provider integration (Phase 5)
- Automated remediation (explicitly out of scope)
- Cross-case investigations (future extension)

### Architectural Notes

- **The four specialist agents are peers.** No hierarchy among them.
- **The Orchestrator coordinates work distribution.** It is not another investigator.
- **Agents may challenge each other's conclusions.** The Skeptic's role is to test robustness.
- **Agents query Phase 3 outputs** (timelines, correlations, entity graphs), not raw evidence
- **Skeptic Agent has dual-mode**: rule-based tools for objective errors + AI reasoning for alternative explanations
- **Attack Path Agent avoids attribution** — maps techniques, not threat actors

---

## Phase 5 — Adaption Labs Inference Integration

**Status:** NOT STARTED ⚪

### Objective

Add AI reasoning layer for hypothesis generation, explanation, and report writing.

### Scope

- Adaption Labs provider integration
- Model configuration (`qwen3.5-397b` default)
- Structured output validation
- Rate-limit handling
- Retries and timeouts
- Execution budgets
- Data minimisation (send only necessary context)

### Dependencies

- Phase 1: Backend Foundation ✅
- Phase 2: Evidence Ingestion & Normalisation ✅
- Phase 3: Deterministic Correlation & Investigation Engine 🔵 In Progress
- Phase 4: Google ADK Multi-Agent Orchestration

### AI Responsibilities (vs Deterministic Phase 3)

| Task | Phase 3 (Deterministic) | Phase 5 (AI) |
|------|-------------------------|--------------|
| Timeline reconstruction | ✅ Sort events by timestamp | — |
| Event correlation | ✅ Rule-based matching | — |
| Entity graph | ✅ Graph construction | — |
| Sequence detection | ✅ Known patterns (CORR-001–007) | Novel pattern detection |
| Hypothesis generation | ✅ Structured skeleton | Explanation, confidence scoring |
| Report writing | — | ✅ Natural language narrative |
| Challenging findings | ✅ Rule-based contradiction detection | ✅ Alternative explanations |

### Data Privacy

- **No PII/logs sent externally** — sandboxed environment
- Context/Intelligence enrichment (future): threat intel feeds, MITRE mapping
- Data minimisation: send only necessary context to Adaption Labs

### Deliverables

| Deliverable | Status |
|-------------|--------|
| Adaption Labs provider configuration | ⚪ Not Started |
| API key management via environment variables | ⚪ Not Started |
| Structured output parsing and validation | ⚪ Not Started |
| Rate-limit handling with backoff | ⚪ Not Started |
| Retry logic with timeouts | ⚪ Not Started |
| Token budget enforcement | ⚪ Not Started |
| Data minimisation layer | ⚪ Not Started |

### Acceptance Criteria

- [ ] Adaption Labs successfully provides inference for all agents
- [ ] API key loaded from `ADAPTION_API_KEY` environment variable
- [ ] Base URL configurable via `ADAPTION_BASE_URL`
- [ ] Model configurable via `ADAPTION_MODEL`
- [ ] Structured outputs validated against schemas
- [ ] Rate limits handled gracefully with exponential backoff
- [ ] Retries bounded with maximum attempts
- [ ] Token budgets enforced per agent invocation
- [ ] Data sent to provider is minimised and documented
- [ ] No silent provider substitution

### Explicit Exclusions

- Alternative inference providers (Adaption Labs is mandatory)
- Local model deployment
- Multi-provider failover

### Provider Requirements

**Adaption Labs is the mandatory hosted inference provider.** Do not silently substitute another provider. Provider changes require explicit approval.

---

## Phase 6 — Investigation Reporting & Explainability

**Status:** FUTURE

### Objective

Generate comprehensive investigation reports with evidence-backed findings, timelines, and explicit uncertainty documentation.

### Scope

- Executive summaries
- Incident timelines (visual and textual)
- Evidence inventory (with integrity status)
- Entity relationship visualisation
- Correlation results (with evidence links)
- Agent findings compilation
- Alternative explanations documentation
- Missing evidence inventory
- Confidence and uncertainty reporting
- Investigation recommendations
- Human review status tracking

### Dependencies

- Phase 1: Backend Foundation ✅
- Phase 2: Evidence Ingestion & Normalisation
- Phase 3: Deterministic Correlation & Investigation Engine
- Phase 4: Google ADK Multi-Agent Orchestration
- Phase 5: Adaption Labs Inference Integration

### Deliverables

| Deliverable | Status |
|-------------|--------|
| Report generation service | ⚪ Not Started |
| Executive summary generator | ⚪ Not Started |
| Timeline visualisation (text-based initially) | ⚪ Not Started |
| Evidence inventory report | ⚪ Not Started |
| Entity graph report | ⚪ Not Started |
| Findings compilation with evidence links | ⚪ Not Started |
| Alternative explanations section | ⚪ Not Started |
| Missing evidence section | ⚪ Not Started |
| Confidence/uncertainty reporting | ⚪ Not Started |
| Report API endpoint | ⚪ Not Started |
| Human review integration (`Review` model) | ⚪ Not Started |

### Acceptance Criteria

- [ ] Reports include all required sections
- [ ] Every finding references supporting evidence
- [ ] Uncertainty and limitations explicitly documented
- [ ] Alternative explanations recorded
- [ ] Missing evidence identified
- [ ] Confidence scores justified by evidence quality
- [ ] Reports exportable (JSON initially, PDF later)
- [ ] Human review status tracked via `Review` model
- [ ] All tests pass

### Explicit Exclusions

- PDF generation (future extension)
- Interactive report UI (Phase 7)
- Automated report distribution

---

## Phase 7 — API & Frontend Integration

**Status:** FUTURE

### Objective

Integrate backend API with existing frontend and ensure end-to-end functionality.

### Scope

- Backend API integration validation
- Existing frontend integration
- API contract validation
- End-to-end testing
- Authentication integration (when available)
- Case management UI integration

### Dependencies

- Phase 1: Backend Foundation ✅
- Phase 2: Evidence Ingestion & Normalisation
- Phase 3: Deterministic Correlation & Investigation Engine
- Phase 4: Google ADK Multi-Agent Orchestration
- Phase 5: Adaption Labs Inference Integration
- Phase 6: Investigation Reporting & Explainability

### Deliverables

| Deliverable | Status |
|-------------|--------|
| API contract validation | ⚪ Not Started |
| Frontend integration tests | ⚪ Not Started |
| End-to-end test suite | ⚪ Not Started |
| Authentication UI integration | ⚪ Not Started |
| Case management UI | ⚪ Not Started |

### Acceptance Criteria

- [ ] All API endpoints documented and validated
- [ ] Frontend successfully consumes backend APIs
- [ ] End-to-end tests pass
- [ ] Authentication flow works end-to-end
- [ ] Case CRUD operations functional in UI
- [ ] Evidence upload works via UI
- [ ] Investigation results viewable in UI

### Explicit Exclusions

- Regenerating or replacing existing frontend unnecessarily
- Backend API changes without frontend coordination

---

## Phase 8 — Security Hardening & Production Readiness

**Status:** FUTURE

### Objective

Implement production-grade security controls, access management, and operational readiness.

### Scope

- Authentication (deferred to this phase)
- Authorisation and role-based access control
- Case-level access control enforcement
- Audit logging (who did what, when)
- Rate limiting (API protection)
- Secret management (production secrets)
- Evidence integrity audits
- Data retention policies
- API security (CORS, CSRF, input validation)
- Dependency scanning (vulnerability detection)
- Deployment readiness (monitoring, alerting)

### Dependencies

- All previous phases

### Deliverables

| Deliverable | Status |
|-------------|--------|
| Authentication system | ⚪ Not Started |
| Authorisation layer | ⚪ Not Started |
| Case-level access control | ⚪ Not Started |
| Audit logging | ⚪ Not Started |
| Rate limiting middleware | ⚪ Not Started |
| Secret management integration | ⚪ Not Started |
| Evidence integrity audit tool | ⚪ Not Started |
| Data retention enforcement | ⚪ Not Started |
| API security hardening | ⚪ Not Started |
| Dependency scanning CI integration | ⚪ Not Started |
| Monitoring and alerting | ⚪ Not Started |

### Acceptance Criteria

- [ ] Authentication required for all authenticated endpoints
- [ ] Authorisation enforced at service layer
- [ ] Case access validated on every request
- [ ] Audit logs capture all sensitive operations
- [ ] Rate limits prevent abuse
- [ ] Secrets managed via secure vault (not environment files in production)
- [ ] Evidence integrity auditable on demand
- [ ] Data retention policies enforced
- [ ] API security headers and protections in place
- [ ] Dependencies scanned for vulnerabilities
- [ ] Monitoring dashboards operational
- [ ] Alerting configured for critical events

### Explicit Exclusions

- Compliance certifications (future extension)
- Penetration testing (external engagement)

---

## Future Extensions

These are **separate from core phase commitments** and represent potential future work.

| Extension | Description | Priority |
|-----------|-------------|----------|
| AWS CloudTrail connectors | Automated evidence ingestion from AWS | Future |
| GitHub audit connectors | Automated evidence ingestion from GitHub | Future |
| Okta integration | Identity provider evidence ingestion | Future |
| Additional evidence formats | Support for more log/evidence types | Future |
| Recommendation-only remediation | Suggested responses without auto-execution | Future |
| Human-approved response workflows | Manual remediation approval process | Future |
| Cross-case investigations | Link related cases (with strict access control) | Future |

---

## Document Control

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-11-23 | Initial phase definitions |
| 1.1 | 2026-11-27 | Phase 3 detailed specification (7 correlation rules, 5 tables, 6 services); Phase 4/5 updated with agent architecture; AGENTS.md alignment |

**This document is the authoritative roadmap.** Do not represent future functionality as implemented. Verify implementation status in `planning/implementation-status.md` before making claims about feature completeness.
