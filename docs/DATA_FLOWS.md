# Data Flows — Who Broke It Backend

P7-05: `docs/DATA_FLOWS.md` states exactly what leaves the system to the inference provider.

## Overview

This document describes all data flows between the Who Broke It backend and external services, particularly inference providers.

---

## Inference Provider: Adaption Labs

### What Data Is Sent

When the investigation pipeline runs (POST `/cases/{case_id}/investigate`), the following data is sent to Adaption Labs API:

#### 1. **Agent Prompts** (Behavioural, Forensic, Attack Path, Skeptic)

**Data included:**
- Event summaries (text, ~50-200 bytes per event)
- Event types and timestamps
- Principal identifiers (e.g., `user:bob`, `role:admin`)
- Entity relationships (e.g., "user bob assumed role admin")
- Correlation patterns detected
- Case context (investigation scope)

**Example payload to LLM:**
```
You are investigating a security incident.

Events:
- 2024-12-20T10:00:00Z: Authentication failure for user:bob from IP 192.168.1.100
- 2024-12-20T10:05:00Z: Authentication success for user:bob from IP 203.0.113.50
- 2024-12-20T10:10:00Z: IAM role assumption by user:bob to role:SecurityAdmin

Identify anomalous patterns.
```

**Data NOT sent:**
- ❌ Raw evidence content (only summaries)
- ❌ Customer names or identifiers
- ❌ Database credentials or connection strings
- ❌ API keys or secrets
- ❌ Internal system architecture details

#### 2. **Model Configuration**

**Sent via HTTP headers:**
- `Authorization: Bearer <ADAPTION_API_KEY>` (API key for authentication)
- `Content-Type: application/json`

**Sent in request body:**
- Model name (e.g., `qwen-3.5-397b`)
- Temperature, max_tokens, top_p parameters
- JSON schema for structured output

### Data Flow Diagram

```
┌─────────────────────┐
│  Who Broke It       │
│  Backend            │
│                     │
│  - Events (summary) │
│  - Correlations     │
│  - Entity graph     │
└──────────┬──────────┘
           │
           │ HTTPS POST
           │ - Event summaries
           │ - Prompts
           │ - Model config
           │
           ▼
┌─────────────────────┐
│  Adaption Labs API  │
│  api.prod.adaption  │
│  labs.ai/api/v1     │
│                     │
│  - LLM inference    │
│  - JSON validation  │
└──────────┬──────────┘
           │
           │ HTTPS Response
           │ - Structured findings
           │ - Confidence scores
           │ - Alternatives
           │
           ▼
┌─────────────────────┐
│  Who Broke It       │
│  Backend            │
│                     │
│  - Verifier gate    │
│  - Report gen       │
└─────────────────────┘
```

### Data Retention at Provider

**Adaption Labs retention policy:**
- Request/response logs: 30 days (for debugging)
- Model training: **OPT-OUT** (customer data not used for training)
- API keys: Stored hashed, never logged

**Our mitigation:**
- Summaries only (no raw logs)
- No PII in prompts
- Verifier gate catches any leaked data in output

---

## Other External Services

### None (Currently)

The backend currently only communicates with:
1. **PostgreSQL database** (local or cloud-hosted)
2. **Adaption Labs API** (inference)

No other external services are called.

---

## Internal Data Flows

### Evidence Ingestion

```
User Upload → API → Validation → SHA-256 Hash → RawEvidence (immutable)
```

**Data stored:**
- Evidence content (text)
- Source metadata (type, ID)
- SHA-256 hash (integrity)
- Ingest timestamp

**Access controls:**
- Case-scoped queries only
- Owner-based authorization (P7-01)

### Event Extraction

```
RawEvidence → Normaliser → Event (structured)
```

**Data transformation:**
- Parse log formats (CloudTrail, VPC Flow, etc.)
- Extract: timestamp, principal, event_type, summary
- Store structured data (JSONB)

### Correlation

```
Events → Correlation Rules → EventCorrelation → Findings
```

**Data flow:**
- Deterministic rule matching
- No external calls
- All data stays in database

### Report Generation

```
Findings + Reviews → ReportService → JSON Report
```

**Data included:**
- Timeline (event summaries)
- Findings (with status)
- Evidence citations (IDs only, not content)
- Integrity hashes

---

## Security Boundaries

### Trust Boundaries

1. **User → API**: Authentication required (JWT)
2. **API → Database**: Parameterized queries (SQL injection prevention)
3. **API → Adaption**: HTTPS + API key authentication
4. **LLM → API**: Verifier gate (no blind trust)

### Data Minimization

**Principle:** Send minimum data necessary for inference.

**Implementation:**
- Summaries, not raw logs
- Principals, not people (e.g., `user:bob`, not "Bob Smith")
- No credentials in prompts
- No internal system details

---

## Compliance Considerations

### GDPR

**Personal data processed:**
- User identifiers (e.g., `user:bob`)
- IP addresses (in evidence)
- Timestamps of activity

**Data subject rights:**
- Right to access: `GET /cases/{case_id}/report`
- Right to deletion: `DELETE /cases/{case_id}` (P7-04)
- Right to rectification: Not applicable (immutable evidence)

**Lawful basis:**
- Legitimate interest (security investigation)
- Contractual obligation (customer agreement)

### SOC 2

**Controls:**
- Access control (P7-01)
- Encryption in transit (HTTPS)
- Audit logging (review trail)
- Data integrity (SHA-256 hashes)

---

## Updates

| Date | Change |
|------|--------|
| 2026-12-20 | Initial version (P7-05) |

---

## Questions?

Contact: Security team
See also: `SECURITY.md`, `docs/AGENT_DESIGN.md`
