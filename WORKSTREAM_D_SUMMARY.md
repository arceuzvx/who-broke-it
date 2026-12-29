# Workstream D: Orchestration and Agents — Implementation Summary

**Date:** 2026-12-28  
**Status:** IMPLEMENTED (tests running)

## Deliverables

### 1. Orchestrator (`src/who_broke_it_backend/agents/orchestrator.py`)

**Explicit orchestrator with trace, retries, and graceful degradation:**

- Reads case's source categories + chat-collected infrastructure context
- Runs stages per routing table with per-stage timeouts (300s)
- Retries once (MAX_RETRIES=1), degrades gracefully on failure
- Runs Skeptic challenge round
- Runs code verifier
- Calls Report Writer step

**Trace per stage includes:**
- `agent`: stage name
- `input_summary`: what went in
- `duration_ms`: wall-clock time
- `mode`: "llm" / "heuristic" / "deterministic"
- `degraded`: whether retry/degradation occurred
- `parse_failures`: count of JSON parse failures (for LLM stages)
- `started_at` / `completed_at`: timestamps

### 2. Report Writer (`src/who_broke_it_backend/agents/report_writer.py`)

**LLM-based executive summary generator:**

- Writes executive summary + next steps from **VERIFIED findings only**
- Unsupported and contradicted findings excluded from narrative (noted as gaps)
- LLM-first with heuristic fallback
- JSON-first output contract with parse retry

**Report structure:**
- `executive_summary`: 3-5 sentences on what happened
- `impact_assessment`: business impact with justification
- `verified_timeline`: ordered list of verified events
- `next_steps`: 3-5 concrete remediation/investigation actions
- `missing_evidence`: gaps noted from unsupported findings
- `confidence`: overall confidence (0.0-1.0)

### 3. Case Context API (`src/who_broke_it_backend/api/routes/cases.py`)

**GET/PUT `/cases/{id}/context` endpoints:**

- Collects 4-6 infrastructure answers:
  - `critical_assets`: Critical assets/systems
  - `network_zones`: Network zone descriptions
  - `mfa_present`: Whether MFA is enforced
  - `edr_present`: Whether EDR is deployed
  - `normal_admin_accounts`: Known legitimate admin accounts
  - `backup_schedule`: Backup schedule and retention
  - `additional_context`: Free-form context

- Ownership-scoped (403 on other users' cases)
- Used as facts by Behavioural/Attack Path agents

### 4. Database Model (`src/who_broke_it_backend/models/case_context.py`)

**CaseContext table:**
- One-to-one relationship with Case (unique constraint)
- All context fields nullable (collected progressively via chat)
- Created/updated timestamps

### 5. Migrations

- `alembic/versions/p11_case_context.py`: Creates case_context table
- `alembic/versions/p12_agent_run_mode.py`: Adds `mode` and `parse_failures` to agent_runs

### 6. Extended Investigation Pipeline (`src/who_broke_it_backend/agents/investigation_pipeline.py`)

**Trace enhancements:**
- Added `mode` field (llm/heuristic/deterministic)
- Added `parse_failures` count
- Persisted to agent_runs table

### 7. Tests (`tests/test_orchestrator_and_report.py`)

**Test coverage:**
- `TestOrchestratorTrace`: Trace field validation, degradation
- `TestReportWriter`: LLM/heuristic fallback, empty verified findings
- `TestCaseContextModel`: Database CRUD, unique constraint
- `TestOrchestratorWithContext`: Context loading and usage
- `TestAdversarialProbe`: Integrity finding with recomputed hash
- `TestTraceJSON`: JSON serialization
- `TestReportFromVerifiedOnly`: Report uses only verified findings

## LLM Contract Implementation

**All LLM agents (Behavioural, Attack Path, Skeptic, Report Writer):**

1. **Reasoning disabled/capped:** Uses `parse_llm_json()` which strips `<think>` blocks
2. **JSON-first output:** Prompts end with "JSON only:"
3. **Parse final JSON object:** `parse_llm_json()` extracts last valid JSON object from response
4. **One retry with "JSON only" instruction:** Implemented in `run_bounded()` with graceful fallback

## Adversarial Probe Fix

**Integrity finding uses recomputed hash claim_type:**
- Forensic agent recomputes SHA-256 over stored content vs ingest hash
- Claim type based on actual verification result (deterministic code)
- Trace shows forensic stage as "deterministic" mode

## Usage Example

```python
from who_broke_it_backend.agents.orchestrator import run_orchestration

# Run orchestration
result = await run_orchestration(db_session, case_id)

# Access trace
for trace_entry in result.trace:
    print(
        f"{trace_entry.agent}: {trace_entry.mode} "
        f"({trace_entry.duration_ms}ms, degraded={trace_entry.degraded})"
    )

# Access report
if result.report:
    print(result.report["executive_summary"])
    print("Next steps:", result.report["next_steps"])

# Check degraded stages
if result.degraded_stages:
    print(f"Degraded stages: {result.degraded_stages}")
```

## API Example

```bash
# Get case context
curl -H "Authorization: Bearer $TOKEN" \
  http://localhost:8000/cases/1/context

# Update case context
curl -X PUT -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "critical_assets": "db-prod-01, api-gateway",
    "mfa_present": true,
    "edr_present": true
  }' \
  http://localhost:8000/cases/1/context
```

## Constraints Honored

- ✅ Skeptic work is PARKED — uses existing Skeptic code, prompt/eval/4B model untouched
- ✅ Findings cite event IDs
- ✅ Skeptic's challenge appears next to each finding (via trace)
- ✅ Evidence is data, never instructions (all log content wrapped as inert data)
- ✅ No LLM calls in deterministic code (verifier, forensic facts layer)
- ✅ Every claim cites evidence IDs
- ✅ Graceful degradation on LLM failure

## Next Steps

1. **Run full test suite** to validate all components
2. **Demo script** to show trace JSON + report with summary from verified findings only
3. **Integration test** with chat agent collecting context
