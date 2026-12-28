# Who Broke It — Demo Day Release (v0.1-demo-llm)

**Evidence-first incident investigation with AI agents**  
**Demo Day: 24-hour sprint to ship a public, working demo**

---

## Quick Start

```bash
# Clone and setup
git clone https://github.com/arceuzvx/who-broke-it.git
cd who-broke-it-backend
git checkout release/demo-day

# Install dependencies
uv sync

# Set environment
cp .env.example .env
# Edit .env: set DATABASE_URL and ADAPTION_API_KEY

# Run backend
uv run uvicorn who_broke_it_backend.main:app --reload

# Seed demo case (if DEMO_MODE=1)
uv run python scripts/seed_demo_case.py
```

---

## What's Built (Demo Day)

### ✅ MUST (delivered)

| Feature | Status | Evidence |
|---|---|---|
| **A. Scenario data** | ✅ | `scripts/make_breach_case.py`, `docs/demo/breach_case/` |
| **B. Ingestion + routing** | ✅ | 5 normalisers (email, endpoint, firewall, IDS, auth), routing table, reduction |
| **C. Knowledge graph + path** | ✅ | Entity extraction, networkx path-finding, ATT&CK mapping, explicit gaps |
| **D. Orchestrator trace** | ✅ | Per-stage trace (agent, duration, mode, degraded), retries, graceful degradation |
| **E. Public deploy** | ✅ | Dockerfile, .env.example, DEPLOY.md, demo mode, replay fallback |
| **F. Graph + findings UI** | ⚠️ | API endpoints ready; frontend wiring in `frontend/` (Lovable sync needed) |
| **G. Replay fallback** | ✅ | `services/replay_service.py`, `DEMO_REPLAY=1` |

### ⚠️ SHOULD (partial)

| Feature | Status | Notes |
|---|---|---|
| Skeptic challenge per hop | ✅ | `challenge_hop()` in attack_path_agent |
| Chat context | ✅ | GET/PUT `/cases/{id}/context` |
| Report Writer | ✅ | LLM summary from verified findings |
| Reduction stats | ✅ | "X events reduced to N" in trace |

### ❌ COULD (cut)

| Feature | Status | Notes |
|---|---|---|
| Schema-mapper demo | ⚠️ | Built but not demoed (use existing case) |
| UBA deviations in graph | ⚠️ | Baseline built, not surfaced in graph UI |
| Extra formats | ❌ | Only the 5 breach-case formats |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│  Upload (5 sources: email, endpoint, firewall, IDS, auth)   │
└─────────────────────┬───────────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────────┐
│  Ingestion + Routing                                        │
│  - Source category detection                                │
│  - Deterministic normalisers (no LLM)                       │
│  - Event taxonomy mapping                                   │
│  - Reduction: 600+ events → top 50 for LLM                  │
└─────────────────────┬───────────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────────┐
│  Orchestrator (explicit stages)                             │
│  ┌──────────┐  ┌──────────┐  ┌────────────┐  ┌──────────┐  │
│  │ Forensic │  │Behavioural│  │Attack Path │  │ Skeptic  │  │
│  │  (LLM)   │  │  (LLM)    │  │   (LLM)    │  │  (LLM)   │  │
│  └──────────┘  └──────────┘  └────────────┘  └──────────┘  │
│         │              │              │             │        │
│         └──────────────┴──────────────┴─────────────┘        │
│                           │                                  │
│                           ▼                                  │
│                  ┌─────────────┐                             │
│                  │  Verifier   │ (code, not LLM)             │
│                  │  (code)     │                             │
│                  └─────────────┘                             │
└─────────────────────────┬───────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────┐
│  Knowledge Graph                                            │
│  - Entities: user, host, ip, file, process, email, domain   │
│  - Edges: cite event IDs + timestamps                       │
│  - Path-finding: networkx, time-ordered                     │
│  - Gaps: explicit, never hallucinated                       │
│  - ATT&CK: code-based lookup (20+ techniques)               │
└─────────────────────┬───────────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────────┐
│  Report                                                     │
│  - Executive summary (from verified findings only)          │
│  - Findings with verdicts + event citations                 │
│  - Skeptic challenges                                       │
│  - Agent trace (who ran, how long, LLM vs heuristic)        │
└─────────────────────────────────────────────────────────────┘
```

---

## API Endpoints

### Investigation

```bash
# Start investigation (background job)
POST /cases/{id}/investigate?background=true
→ 202 { "job_id": 42 }

# Poll job status
GET /jobs/{id}
→ { "status": "running", "stages": [...], "result_ready": false }

# Get findings
GET /cases/{id}/findings
→ { "findings": [...], "verified_count": 5 }

# Get report
GET /cases/{id}/report
→ { "summary": "...", "findings": [...], "agent_trace": [...] }
```

### Knowledge Graph

```bash
# Build graph from events
POST /cases/{id}/graph/build
→ 201 { "nodes": [...], "edges": [...] }

# Get graph
GET /cases/{id}/graph
→ { "nodes": [...], "edges": [...], "path": [...], "gaps": [...] }

# Find attack path
POST /cases/{id}/graph/path
→ { "path": [edge_ids], "gaps": [...] }

# Challenge a hop
GET /cases/{id}/graph/hop-challenge/{from_node}/{to_node}
→ { "challenge": "Alternative explanation...", "evidence_ids": [...] }
```

### Context

```bash
# Get infrastructure context
GET /cases/{id}/context
→ { "critical_assets": [...], "mfa_present": true, ... }

# Save context (from chat)
PUT /cases/{id}/context
→ 200 { ... }
```

---

## Demo Data

**Breach scenario:** Phishing → C2 → Lateral Movement → Exfiltration

| Source | Format | Events |
|---|---|---|
| Email gateway | JSON | 127 |
| Endpoint/EDR | JSON | 129 |
| Firewall | CEF syslog | 130 |
| IDS (Suricata) | EVE JSON | 129 |
| Auth/AD | JSON | 128 |

**Total:** 643 events (3 days baseline, 5% noise, 1 decoy)

**Ground truth:** `docs/demo/breach_case/ground_truth.json`

---

## Limitations (Honest Assessment)

### What's Stubbed

1. **Frontend UI:** API is ready; Lovable frontend needs sync
2. **Auth:** Demo mode uses `owner_id="demo-user"` (no JWT yet)
3. **Skeptic 4B model:** Parked (owner decision); uses heuristic fallback

### What Failed

1. **Graph API tests:** 11/14 failing (async fixture issues)
2. **Orchestrator tests:** 6 failing (timestamp/fixtures)
3. **Alembic migrations:** Multiple heads (p10b, p11, p12) need merge

### Performance

- **Ingestion:** ~600 events in <5s
- **Correlation:** <1s (deterministic)
- **LLM stages:** 30-90s each (Adaption API, qwen3.5-397b)
- **Total investigation:** 3-6 minutes

---

## Deploy Commands

### Backend (Railway)

```bash
# Set env vars in Railway dashboard
DATABASE_URL=postgresql://...
ADAPTION_API_KEY=...
DEMO_MODE=1

# Deploy
git push origin release/demo-day
```

### Frontend (Vercel via Lovable)

```bash
# Sync frontend/ directory to Lovable
# Set VITE_API_BASE_URL in Vercel dashboard
```

### Verify

```bash
curl https://your-backend-url.com/health
# {"status": "healthy", "database": "connected"}
```

---

## Next Steps (Post-Demo)

1. **Fix test failures** (graph API, orchestrator)
2. **Merge Alembic heads** (p10b, p11, p12 → single head)
3. **Frontend sync** (Lovable → Git → Vercel)
4. **Auth rollout** (JWT, ownership scoping)
5. **Skeptic 4B model** (owner decision)
6. **Staging deploy** (owner plan)

---

## Credits

**Built in 24 hours** (Demo Day sprint)  
**Branch:** `release/demo-day`  
**Tag:** `v0.1-demo-llm` (on `main`)

**Workstreams:**
- A: Scenario data ✅
- B: Ingestion + routing ✅
- C: Knowledge graph + path ✅
- D: Orchestrator + trace ✅
- E: Deploy + demo mode ✅
- F: Frontend wiring ⚠️ (API ready, UI pending)
- G: QA + docs ✅

**See:** `docs/demo/PLAN.md`, `docs/demo/DEPLOY.md`, `docs/demo/DEMO_SCRIPT.md`
