# Demo Day Plan — Who Broke It (24-hour sprint)

**Branch:** `release/demo-day`  
**Tag:** `v0.1-demo-llm` (on `main`)  
**Goal:** Ship a public, working demo using LLM APIs only (Adaption). Product audience: companies uploading logs from many sources.

**Constraints:**
- No model training, dataset building, or Skeptic evals in this window
- Tests must be offline (no real LLM calls, no live DB)
- Never put API keys in the frontend or the repo
- Copy DB files to `.bak` before modifying
- Every checkpoint: run `scripts/verify.sh`, commit, print 5-line status

---

## CONTRACTS (API)

These are the exact API contracts the frontend will use. All responses are JSON unless noted.

### POST `/cases/{id}/investigate?background=true`

Start an investigation as a background job.

**Request:** no body (query param `background=true`)

**Response:** `202 Accepted`
```json
{
  "job_id": 42,
  "status": "pending",
  "message": "Investigation queued"
}
```

**Errors:**
- `403` — not the case owner
- `409` — investigation already in progress for this case

---

### GET `/jobs/{id}`

Poll job status and progress. Ownership-scoped through the case.

**Response:** `200 OK`
```json
{
  "id": 42,
  "case_id": 15,
  "status": "running",
  "stages": [
    {
      "agent": "forensic",
      "status": "completed",
      "duration_ms": 1234,
      "mode": "llm",
      "degraded": false
    },
    {
      "agent": "behavioural",
      "status": "running",
      "duration_ms": null,
      "mode": "heuristic",
      "degraded": false
    }
  ],
  "result_ready": false,
  "error": null
}
```

**Stage status:** `pending` | `running` | `completed` | `failed` | `degraded`  
**Mode:** `llm` | `heuristic` | `deterministic`

**Final state (`result_ready: true`):**
```json
{
  "id": 42,
  "case_id": 15,
  "status": "completed",
  "stages": [...],
  "result_ready": true,
  "findings_count": 7,
  "verified_count": 5,
  "contradicted_count": 2
}
```

---

### GET `/cases/{id}/graph`

Return the knowledge graph for the case (computed by the Attack Path agent).

**Response:** `200 OK`
```json
{
  "nodes": [
    {
      "id": "user:bob",
      "type": "user",
      "label": "bob",
      "stage": "initial_access",
      "suspicious": true
    },
    {
      "id": "host:WS-014",
      "type": "host",
      "label": "WS-014",
      "stage": "execution",
      "suspicious": true
    },
    {
      "id": "host:SRV-DB-01",
      "type": "host",
      "label": "SRV-DB-01",
      "stage": "lateral_movement",
      "suspicious": true
    }
  ],
  "edges": [
    {
      "id": "e-1",
      "source": "user:bob",
      "target": "host:WS-014",
      "action": "opened attachment",
      "event_ids": [101, 102],
      "technique": "T1566.001",
      "ts": "2026-12-20T09:15:00Z",
      "challenge": "Alternative: bob regularly opens attachments from this sender?"
    },
    {
      "id": "e-2",
      "source": "host:WS-014",
      "target": "ip:203.0.113.50",
      "action": "outbound C2 connection",
      "event_ids": [103],
      "technique": "T1071.001",
      "ts": "2026-12-20T09:17:00Z",
      "challenge": null
    }
  ],
  "path": ["e-1", "e-2", "e-3", "e-4"],
  "gaps": [
    {
      "between": ["host:WS-014", "host:SRV-DB-01"],
      "reason": "No SMB event linking WS-014 to SRV-DB-01 in evidence"
    }
  ]
}
```

---

### GET `/cases/{id}/report`

Return the final investigation report.

**Response:** `200 OK`
```json
{
  "case_id": 15,
  "findings": [
    {
      "id": 1,
      "claim_type": "inference",
      "statement": "Phishing email led to initial access",
      "verdict": "verified",
      "event_ids": [100, 101],
      "skeptic_challenge": "Alternative explanation: email could be legitimate",
      "probe": false
    }
  ],
  "summary": "Executive summary text from verified findings only...",
  "agent_trace": [
    {
      "agent": "forensic",
      "input_summary": "5 events, 3 entities",
      "duration_ms": 1234,
      "mode": "llm",
      "degraded": false,
      "parse_failures": 0
    }
  ],
  "degraded_stages": [],
  "synthetic": true,
  "replayed": false
}
```

**Verdict:** `verified` | `contradicted` | `unsupported`  
**Claim type:** `observation` | `correlation` | `inference` | `hypothesis`

---

### GET `/cases/{id}/context`

Return the infrastructure context collected via chat.

**Response:** `200 OK`
```json
{
  "case_id": 15,
  "critical_assets": ["SRV-DB-01", "SRV-APP-01"],
  "network_zones": ["prod-db", "prod-app", "corp"],
  "mfa_present": true,
  "edr_present": true,
  "known_admin_accounts": ["admin-backup", "svc-deploy"],
  "backup_schedule": "daily 02:00 UTC"
}
```

---

### PUT `/cases/{id}/context`

Save infrastructure context from chat.

**Request:**
```json
{
  "critical_assets": ["SRV-DB-01"],
  "network_zones": ["prod-db"],
  "mfa_present": true,
  "edr_present": true,
  "known_admin_accounts": ["admin-backup"],
  "backup_schedule": "daily 02:00 UTC"
}
```

**Response:** `200 OK` with the saved context.

---

## WORKSTREAMS

| Stream | Hours | Owner | Status |
|---|---|---|---|
| A. Scenario data | 0-3 | subagent-A | pending |
| B. Ingestion + routing | 2-6 | subagent-B | pending |
| C. Knowledge graph + attack path | 5-10 | subagent-C | pending |
| D. Orchestration + agents | 8-13 | subagent-D | pending |
| E. API, jobs, demo mode, deploy | 10-18 | subagent-E | pending |
| F. Frontend wiring | 12-20 | subagent-F | pending |
| G. QA, fallback, docs | 18-24 | subagent-G | pending |

---

## CUT LINE

**MUST:** A, B (five formats), graph + path (C), orchestrator trace (D), graph UI + findings UI (F), public deploy (E), replay fallback.

**SHOULD:** Skeptic challenge per hop, chat context, Report Writer, reduction stats.

**COULD:** schema-mapper demo, UBA deviations in graph, extra formats.

---

## DEFINITION OF DONE

1. `scripts/verify.sh` PASS
2. Breach case, run on deployed backend from Lovable frontend, produces a graph whose path matches ground truth, with verdicts and Skeptic challenges
3. A replay fallback works
4. `DEPLOY.md` and `DEMO_SCRIPT.md` exist
5. Final report listing: what is built, what is stubbed, what failed, exact commands to run

---

## FILE STRUCTURE

```
docs/demo/
  PLAN.md (this file)
  recorded_run.json (saved live run for replay)
  DEPLOY.md
  DEMO_SCRIPT.md
  FRONTEND_SYNC.md

scripts/
  make_breach_case.py (deterministic, synthetic)
  verify.sh (already exists)

src/who_broke_it_backend/
  services/
    ingestion/ (new: normalisers per source_category)
    graph/ (new: entity graph + path-finding)
    routing.py (new: source_category -> agents)
    reduction.py (new: event scorer + selector)
  agents/
    orchestrator.py (new: explicit stage runner)
    report_writer.py (new: LLM summary from verified findings)

frontend/
  (Lovable project — all changes stay here)
```

---

## GROUND TRUTH SCHEMA (`ground_truth.json`)

```json
{
  "case_name": "Phishing -> C2 -> Lateral -> Exfil",
  "synthetic": true,
  "path_event_ids": [101, 102, 103, 104, 105, 106, 107],
  "path_entities": ["user:bob", "host:WS-014", "ip:203.0.113.50", "host:SRV-DB-01", "user:admin-backup"],
  "techniques": ["T1566.001", "T1059.001", "T1071.001", "T1021.002", "T1078", "T1530"],
  "decoy_event_ids": [200, 201],
  "noise_ratio": 0.05
}
```
