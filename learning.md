# Learning Journal — Who Broke It Backend

**Started:** 2026-12-20  
**Project:** Cybersecurity incident investigation platform  
**Goal:** Build a defensible, explainable incident investigation system

---

## 📚 What I've Learned

### Phase 0: Foundation

**What was built:**
- Database models (Case, Evidence, Events, Correlations, Findings)
- Migrations with Alembic
- Health endpoints
- Immutability triggers for evidence

**Key learnings:**
- ✅ PostgreSQL triggers can enforce immutability at DB level
- ✅ SQLAlchemy ORM patterns for structured data
- ✅ Alembic migration best practices (never edit applied migrations)
- ✅ SHA-256 hashing for evidence integrity

**Files touched:**
- `src/who_broke_it_backend/models/`
- `alembic/versions/`

---

### Phase 3: Correlation Engine

**What was built:**
- Typed correlations (temporal, entity, causal, sequential, identity_chain)
- Sequence rules for detecting attack patterns
- Deterministic correlation runs with input hashing
- Claim types for findings (observation/correlation/inference/hypothesis)

**Key learnings:**
- ✅ Deterministic code = reproducible investigations
- ✅ Correlation ≠ causation (need explicit correlation types)
- ✅ Version control for correlation rules
- ✅ Input hashing proves determinism

**Files touched:**
- `src/who_broke_it_backend/services/correlation/`
- `src/who_broke_it_backend/models/correlation.py`

---

### Phase 4: Agent Pipeline

**What was built:**
- ADK integration with Adaption Labs
- Parallel Behavioural + Forensic agents
- Attack Path agent for technique mapping
- Skeptic agent for challenging inferences
- Verifier gate (code, not LLM) for claim validation
- Prompt injection tests (11 scenarios)

**Key learnings:**
- ✅ **Never trust LLM output blindly** — verifier gate is critical
- ✅ Prompt injection is real — test for it explicitly
- ✅ Tool allowlisting per agent prevents unauthorized actions
- ✅ Case scoping in service layer prevents data leakage
- ✅ LiteLLM + Adaption integration pattern

**Files touched:**
- `src/who_broke_it_backend/agents/`
- `src/who_broke_it_backend/services/agent_orchestration.py`
- `tests/test_prompt_injection.py`

**Security insights:**
- Logs can contain prompt injection
- Evidence is data, never instructions
- Verifier must run before any claim is "verified"

---

### Phase 5: Evaluation Harness

**What was built:**
- 10 evaluation scenarios with ground truth
- EvaluationHarness with metrics (precision, recall, F1)
- Baseline report generation
- Injection success rate tracking
- Determinism checks

**Key learnings:**
- ✅ Need ground truth to measure anything
- ✅ Precision vs recall tradeoff in security tools
- ✅ Hold-out sets prevent overfitting evaluation
- ✅ Metrics that matter:
  - Path recall (did we find the real attack?)
  - Unsupported claim rate (how much noise?)
  - Injection success (are we exploitable?)

**Files touched:**
- `src/who_broke_it_backend/evals/`
- `evals/baseline_report.json`

---

### Phase 6: Report & Entry Point

**What was built:**
- Structured JSON reports with timeline, findings, evidence
- Human review workflow (approve/reject/needs_revision)
- Chat interface for natural language queries
- Report integrity hash (SHA-256)

**Key learnings:**
- ✅ Reports must cite evidence IDs (not just claim)
- ✅ Review status → finding status mapping
- ✅ Integrity hashes detect tampering
- ✅ Chat needs context (case_id from session, not model)

**Files touched:**
- `src/who_broke_it_backend/services/report_service.py`
- `src/who_broke_it_backend/api/routes/reports.py`
- `src/who_broke_it_backend/api/routes/chat.py`

**API patterns learned:**
- POST /chat/investigate — start investigation
- GET /cases/{id}/report — get report JSON
- POST /findings/{id}/review — submit review

---

### Phase 7: Production Hardening

**What was built:**
- JWT authentication service
- Rate limiting middleware (token bucket)
- Security headers (CORS, HSTS, CSP, etc.)
- Generic error handling (no info leakage)
- Case deletion with audit trail
- Dependency audit + secret scan scripts
- Data flows documentation

**Key learnings:**
- ✅ **Auth is hard** — JWT expiration, validation, key management
- ✅ Rate limiting needs exemptions (health, docs)
- ✅ Security headers on EVERY response
- ✅ Error messages must not leak internals
- ✅ Deletion audit trail (who, why, when)
- ✅ Immutability exception: cases can be deleted, evidence cannot

**Files touched:**
- `src/who_broke_it_backend/services/auth.py`
- `src/who_broke_it_backend/middleware/`
- `src/who_broke_it_backend/api/routes/auth.py`
- `src/who_broke_it_backend/api/routes/cases.py`
- `docs/DATA_FLOWS.md`

**Security checklist learned:**
```
□ AUTH_SECRET_KEY from environment (32+ bytes)
□ ALLOWED_ORIGINS for CORS
□ Rate limits configured
□ No secrets in logs
□ Generic error responses
□ Audit trails for destructive actions
□ Evidence immutability preserved
```

---

### Phase 7: Integration Testing

**What was built:**
- 24 integration tests covering:
  - Auth endpoints (register, login, token validation)
  - Protected endpoints (case creation, deletion)
  - Security headers (all responses)
  - Rate limiting (exempt endpoints)
  - Error handling (generic messages)
  - CORS configuration
  - Deletion audit trail

**Key learnings:**
- ✅ Unit tests ≠ integration tests
- ✅ Test real flows (register → login → access)
- ✅ Security headers on EVERY endpoint
- ✅ Test error messages don't leak info
- ✅ 100% pass rate matters (277/277 tests)

**Files touched:**
- `tests/test_phase7_integration.py`
- `docs/PHASE7_INTEGRATION_REPORT.md`

---

## 🎯 Architecture Principles

### Evidence-First Design
```
Raw evidence (immutable) → Events → Correlations → Findings → Report
      ↑                           ↑            ↑           ↑
   SHA-256                    Deterministic  Verifier   Integrity
   hash                       code           gate       hash
```

### LLM Usage Rules
1. **LLMs interpret, code computes** — never LLM for deterministic logic
2. **Verifier gate is mandatory** — no claim without verification
3. **Evidence is data, never instructions** — log content can inject
4. **Tool allowlisting per agent** — no arbitrary tool access

### Security Boundaries
```
User → [Auth] → API → [Rate Limit] → Service → [Case Scope] → DB
                      ↓
                [Security Headers]
                      ↓
                [Generic Errors]
```

---

## 🛠️ Technical Skills Gained

### Backend Development
- [x] FastAPI routing and dependency injection
- [x] SQLAlchemy ORM patterns
- [x] Alembic migrations
- [x] Middleware (rate limiting, security headers)
- [x] JWT authentication
- [x] Error handling best practices

### Security Engineering
- [x] Prompt injection testing
- [x] Evidence immutability (DB triggers)
- [x] Audit trails
- [x] Data minimization
- [x] Security headers (HSTS, CSP, CORS)
- [x] Rate limiting algorithms

### Testing
- [x] Unit tests (pytest)
- [x] Integration tests (TestClient)
- [x] Security tests (injection corpus)
- [x] Evaluation harness design
- [x] Hold-out set methodology

### AI/ML Integration
- [x] ADK (Agent Development Kit)
- [x] LiteLLM provider abstraction
- [x] Prompt engineering for agents
- [x] Verifier gate pattern
- [x] AutoScientist fine-tuning workflow

---

## 📊 Project Statistics

| Metric | Value |
|---|---|
| **Total tests** | 277 passing |
| **Test files** | 20+ |
| **API endpoints** | 20+ |
| **Database models** | 10+ |
| **Evaluation scenarios** | 10 |
| **Security tests** | 11 (prompt injection) |
| **Integration tests** | 24 |
| **Lines of code** | ~5,000+ |

---

## 🚀 What's Next

### Phase 8: Deployment (Optional)
- Docker containerization
- CI/CD pipeline
- Production monitoring
- Deployment runbook

### Skills to Develop
- [ ] Docker & container orchestration
- [ ] Kubernetes basics
- [ ] Observability (metrics, logs, traces)
- [ ] Cloud deployment (AWS/GCP/Azure)
- [ ] Database replication & backups

---

## 💡 Key Insights

### What Worked Well
1. **Evidence-first approach** — immutable evidence prevents tampering
2. **Verifier gate** — catches LLM mistakes before they reach reports
3. **Typed correlations** — makes correlation logic explicit and testable
4. **Evaluation harness** — measurable metrics, not vibes
5. **Security headers + rate limiting** — production-ready from start

### What Was Hard
1. **JWT authentication** — key management, expiration, validation
2. **Prompt injection testing** — need to think like an attacker
3. **Integration tests** — mocking vs. real dependencies balance
4. **Error handling** — generic messages without losing debuggability

### What I'd Do Differently
1. Start with auth earlier (Phase 0 or 1)
2. More logging from the beginning
3. Document data flows as you build, not after
4. Test error messages for info leakage earlier

---

## 📖 Reference Materials

### Documentation Written
- `docs/AGENT_DESIGN.md` — Agent pipeline architecture
- `docs/DATA_FLOWS.md` — What data leaves the system
- `docs/PHASE6_COMPLETE.md` — Phase 6 summary
- `docs/PHASE7_INTEGRATION_REPORT.md` — Phase 7 test report
- `SECURITY.md` — Security guidelines
- `models/REGISTRY.md` — Models and datasets used

### Scripts Created
- `scripts/verify.sh` — Full verification pipeline
- `scripts/audit_dependencies.sh` — Dependency audit
- `scripts/scan_secrets.sh` — Secret scanning
- `scripts/demo_phase7.sh` — End-to-end demo

---

## 🎓 Lessons for Future Projects

### Architecture
1. **Deterministic code for facts, LLMs for interpretation**
2. **Verifier gate before any claim is "verified"**
3. **Immutability at DB level, not just application**
4. **Audit trails for all destructive actions**

### Security
1. **Test for prompt injection explicitly**
2. **Generic error messages in production**
3. **Rate limiting from day 1**
4. **Security headers on every response**

### Testing
1. **Hold-out sets for unbiased evaluation**
2. **Integration tests for real-world flows**
3. **Security tests as first-class citizens**
4. **100% pass rate or CI fails**

### Process
1. **AGENTS.md for agent instructions**
2. **Status tracking in planning/status.md**
3. **verify.sh as single source of truth**
4. **Discrepancies documented, not ignored**

---

## 📝 Notes

**Date:** 2026-12-20  
**Status:** Phase 7 COMPLETE, Phase 5 P5-03 COMPLETE

**Current focus:** Dataset ready for AutoScientist fine-tuning

---

### Phase 5 P5-03: Skeptic Training Dataset ✅

**What I built:**
- `training/build_skeptic_dataset.py` — Dataset builder script
- `training/datasets/skeptic_challenges_v1.jsonl` — 1,023 training rows
- `training/datasets/skeptic_holdout_v1.jsonl` — 256 hold-out rows

**Dataset structure:**
```json
{
  "prompt": "You are evaluating a security investigation finding...",
  "completion": "This finding is **unsupported**. [Reasoning with evidence citations]",
  "scenario_family": "credential_compromise",
  "finding_type": "hypothesis",
  "is_valid_challenge": true,
  "difficulty": "medium"
}
```

**Key learnings:**
- ✅ Synthetic data generation from scenario templates
- ✅ Balanced dataset (50% supported, 50% unsupported findings)
- ✅ Finding type distribution (observation, inference, hypothesis, correlation)
- ✅ Scenario family coverage (6 families represented)
- ✅ Hold-out set methodology (20% reserved for unbiased evaluation)

**Next step:** Upload to Adaption Labs and run AutoScientist for fine-tuning

---

*This file is intentionally untracked — it's a personal learning journal, not project documentation.*
