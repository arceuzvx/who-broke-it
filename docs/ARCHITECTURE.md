# Architecture

> **Living document.** Updated whenever the system or the plan changes —
> "Architecture right now" vs "Architecture we're building toward". Last
> updated: **2026-12-27**.

---

## 1. Architecture right now (as-built, verified live)

```mermaid
flowchart TB
    subgraph Entry["Entry points"]
        CHAT["💬 Chat /chat/*<br/>(root chat agent, LLM)<br/>fallback: keyword router"]
        REST["🔌 REST API<br/>(auth, cases, evidence,<br/>reports, schema-mappings)"]
        SWAGGER["/docs (OpenAPI)"]
    end

    subgraph Evidence["Evidence layer (deterministic)"]
        UPLOAD["POST /cases/{id}/evidence<br/>(multipart file)"] --> SHA["SHA-256 at ingest"]
        SHA --> IMMUTABLE[("RawEvidence<br/>immutable: DB triggers")]
        IMMUTABLE --> NORM["Normalisation<br/>known: CloudTrail / GitHub / generic"]
        NORM -->|"unknown schema"| SM["🧩 Schema Mapper<br/>LLM proposes mapping artifact<br/>(structural sample only)"]
        SM --> APPROVE["human approval<br/>/schema-mappings/{id}/approve"]
        APPROVE --> EXEC["deterministic executor<br/>(MappedNormalizer)"]
        NORM --> EVENTS["Events + Entities"]
        EXEC --> EVENTS
    end

    subgraph Correlation["Correlation engine (deterministic, versioned)"]
        EVENTS --> TAX["Canonical event-type taxonomy<br/>aws:ConsoleLogin → authentication_success/failure<br/>raw type kept in structured_data"]
        TAX --> CORR["/cases/{id}/correlate<br/>timeline · typed correlations<br/>entity graph · sequence rules (SEQ-xxx persisted<br/>as sequence correlations) · hypotheses · input hash"]
    end

    subgraph Investigation["Agent pipeline (code-controlled, every stage traced + bounded)"]
        CORR --> INV["POST /cases/{id}/investigate<br/>InvestigationPipeline"]
        INV --> PAR["Parallel: Behavioural (stats+LLM) ⟂ Forensic (deterministic facts layer)<br/>forensic emits the sequence-match findings"]
        PAR --> AP["Attack Path (stats+LLM)<br/>chain from the sequence correlations + MITRE T####"]
        AP --> SKEP["Skeptic loop ×2 (LLM)<br/>challenges claims, alternatives"]
        SKEP --> VER["🛡️ Verifier gate (CODE only)<br/>verified / unsupported / contradicted"]
    end

    subgraph Persistence["Persistence + reporting"]
        VER --> FINDING[("Finding + FindingEvidence<br/>verdict in structured_data")]
        FINDING --> REPORT["GET /cases/{id}/report<br/>timeline · findings w/ citations<br/>evidence inventory w/ integrity<br/>agent trace + degraded stages"]
        CHAT --> TOOLS["ownership-scoped tools:<br/>create_case · list_my_cases<br/>get_case_findings · run_investigation"]
        TOOLS --> FINDING
    end

    subgraph Inference["Inference: Adaption Labs (LiteLLM)"]
        ROLES["per-role models:<br/>behavioural · attack_path · skeptic<br/>chat · schema_mapper<br/>(forensic: deterministic, no LLM)"]
    end

    LLM1["LLM interpretation<br/>facts → findings<br/>evidence-ID clamps"] -.-> PAR
    LLM1 -.-> AP
    LLM1 -.-> SKEP
    ROLES -.-> LLM1
    ROLES -.-> SM
    ROLES -.-> CHAT

        subgraph Platform["Platform"]
        PG[("Postgres 16")]
        AUTH["JWT auth + owner scoping"]
        MW["security headers · rate limiting<br/>generic errors · CORS"]
        JOBS["Background jobs: in-process worker<br/>polls the jobs table (run_investigation,<br/>correlate) · per-job timeout · stale reclaim"]
        DC["Docker compose (app + db)"]
        CI2["CI: ruff · pytest (Postgres)<br/>gitleaks · pip-audit · image build"]
    end
```

### Guarantees that hold today

| Guarantee | Enforced by |
|---|---|
| Evidence is immutable | DB triggers on `raw_evidence`; SHA-256 at ingest |
| Same input → same events/correlations | deterministic normalisers + versioned correlation rules (input hash) |
| LLM never self-approves | verifier gate is code; `verified` unreachable from any model output |
| Findings cite evidence | evidence-ID clamps in the LLM layer; `FindingEvidence` links persisted |
| No person/threat-actor attribution | verifier rules + prompt instructions in every role |
| No exfiltration claim without a transfer event | verifier rule + prompt instructions |
| Attackers inside logs can't steer agents | prompt-injection corpus tests; schema-mapper approval gate |
| Failures degrade, never hallucinate | heuristic fallback on any LLM failure (`llm_interpreted=False`) |
| One agent can't take the investigation down | per-stage timeout + catch in the pipeline; degraded stages are listed in the report (`degraded_stages`) |
| Every stage is auditable | the agent trace (per-agent input/output/duration/llm-or-heuristic) is persisted to `agent_runs` and shown in the report |

### Skeptic prompt contract (as-built)

The Skeptic sees two inert data blocks plus the return-shape rules:

- **FACTS (deterministic analysis)**: claim, heuristic contradictions /
  temporal issues / alternatives, evidence IDs, and `evidence_truncated` +
  `omitted_event_count` (evidence selection/cap accounting).
- **EVIDENCE (untrusted log content)**: for the supporting evidence, the
  actual event content — `event_type`, `timestamp`, `summary`,
  `structured_data` (≤1,500 chars each). Events are selected by claim
  relevance (principal / IP / action matches first, then events within a
  small time window of a match), capped at 20, and truncated by dropping
  whole events — never mid-JSON — under the 12,000-char combined cap.
- **Caveat rule**: truncation must produce a caveat (new `caveats` field),
  never a contradiction; omitted events must not be treated as absent.
- Clamps unchanged: citations restricted to the case's evidence set,
  confidence ≤ 0.9, and only the code verifier can set `verified`.

---

## 2. Architecture we're building toward (planned)

```mermaid
flowchart TB
    subgraph New["Planned additions"]
        UBA["📊 Behavioural motive layer<br/>UBA-style baseline facts via the<br/>schema mapper → hedged motive<br/>hypotheses (inference, never verdict)"]
        VIZ["🗺️ Visual attack-path layer<br/>graph visualisation: sources →<br/>steps → target, built from the<br/>entity graph + correlations<br/>(owner idea, future implementation)"]
        STAGE["🚀 Staging deploy + monitoring<br/>registry · uptime · metrics"]
        CONN["🔌 Connectors (read-only)<br/>CloudTrail S3 import · GitHub audit API"]
        GRAPH["🕸️ Entity relationship graph API (P3-X1)"]
        REM["🛠️ Remediation agent (recommendation-only,<br/>never executes)"]
        FE["🖥️ Frontend consumes chat + reports"]
    end

    UBA -. feeds .-> BEH["Behavioural agent"]
    AP2["Attack Path agent"] -. renders .-> VIZ
    GRAPH -. grounds .-> AP2
    CONN -. evidence .-> NORM2["Normalisation"]
    REM -. suggests .-> HUMAN["human approves"]
```

Notes on the future items:

- **Visual attack path**: the data layer already exists (entity graph,
  typed correlations, path events). The layer to build is a rendering
  contract — nodes = principals/assets, edges = evidenced steps — plus a
  graph API endpoint (P3-X1) to serve it. Recommendations only; the visual
  shows what the evidence supports.
- **UBA motive layer**: the deterministic baseline facts layer is BUILT
  (`services/uba/baseline.py`: per-principal known IPs / active hours /
  event-type history / resources, compared against the newest 24h window;
  wired into the behavioural agent's default path and its
  `baseline_comparison` analysis type). The deviations flow into the
  behavioural LLM facts block (`heuristic_deviations`), so hedged motive
  statements ride the existing interpretation path — the remaining design
  decision is whether motive statements should surface as
  `claim_type=hypothesis` findings of their own.
- **Connectors** remain read-only per SECURITY.md.

---

## 3. Flow: one investigation, end to end (as-built)

```mermaid
sequenceDiagram
    participant U as Analyst
    participant API as FastAPI
    participant SM as Schema Mapper (LLM)
    participant CE as Correlation engine
    participant AG as Agent pipeline
    participant V as Verifier (code)
    participant DB as Postgres

    U->>API: POST /cases (JWT)
    U->>API: POST /cases/{id}/evidence (file)
    API->>DB: SHA-256 + immutable RawEvidence
    U->>API: POST /evidence/case/{id}/evidence/{eid}/normalise
    alt known schema
        API->>DB: Events + Entities
    else unknown schema
        API->>SM: structural sample (no bulk content)
        SM-->>API: mapping artifact proposal
        API-->>U: schema_mapping_required
        U->>API: POST /schema-mappings/{id}/approve
        note over API: gate rejects mappings missing<br/>timestamp_field / event_type_field
        API->>DB: deterministic normalisation
    end
    U->>API: POST /cases/{id}/correlate
    API->>CE: timeline · correlations · graph · sequences
    CE->>DB: CorrelationRun (input hash, versioned)
    U->>API: POST /cases/{id}/investigate
    API->>AG: pipeline (behavioural ⟂ forensic → attack path → skeptic ×2)
    AG->>V: structured findings (claim_type, statement, evidence_ids, alternatives)
    V-->>AG: verified / unsupported / contradicted
    AG->>DB: Finding + FindingEvidence rows
    U->>API: GET /cases/{id}/report
    API-->>U: timeline · findings with verdicts + citations · evidence inventory
```

---

## 4. Maintenance

- Update `docs/ARCHITECTURE.md` **in the same change** that adds/removes a
  component, a gate, or a data flow (same rule as the security ledger).
- Keep "right now" strictly limited to things verified live or covered by
  tests; everything else belongs in the "building toward" section.
- Any scope addition goes through `planning/phases.md` (owner approval).
