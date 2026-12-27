# Who Broke It? 🔍

An evidence-first incident investigation platform. **Deterministic code computes facts** (events, timelines, correlations). **LLM agents interpret those facts.** **A verifier gate checks every claim against raw evidence** before it can appear in a report as supported.

## Architecture

```mermaid
flowchart LR
    A["Evidence upload<br/>(SHA-256, immutable)"] --> B["Normalisation<br/>(known formats + LLM schema-mapper<br/>for unknown schemas, human-approved)"]
    B --> C["Deterministic correlation<br/>(timeline · typed correlations ·<br/>entity graph · sequence rules)"]
    C --> D["Agent pipeline<br/>Behavioural (LLM) ⟂ Forensic (deterministic)<br/>→ Attack Path (LLM) → Skeptic ×2 (LLM)"]
    D --> E["🛡️ Verifier gate (code)<br/>verified / unsupported / contradicted"]
    E --> F["Report + persisted findings<br/>(evidence citations, review workflow)"]
    G["💬 Chat agent"] --> D
    G --> F
```

Full diagrams (as-built vs planned, incl. the future visual attack-path
layer): **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

**Principles:** deterministic code computes facts · LLM agents interpret
them · a code-only verifier gate decides what is `verified` · every finding
cites evidence IDs · no person/threat-actor attribution · no exfiltration
claims without a recorded transfer event · the LLM never self-approves.

## Status

- **Working end-to-end** (verified live): upload → normalise (incl. LLM
  schema-mapper for unknown schemas) → correlate → multi-agent
  investigation with LLM interpretation → verifier gate → persisted,
  evidence-cited findings → report; conversational chat entry point with
  ownership-scoped tools.
- **In progress / planned:** behavioural motive layer (UBA baselines via
  the schema mapper), visual attack-path layer, staging deploy + monitoring,
  read-only connectors (CloudTrail S3, GitHub audit).

## Monorepo Structure

```
who-broke-it/
├── frontend/          # React + TypeScript UI (Vite, Bun)
├── src/               # Backend: FastAPI + agents (this package)
│   └── who_broke_it_backend/
│       ├── agents/        # chat agent, pipeline, verifier gate, LLM support
│       ├── api/routes/    # auth, cases, evidence, reports, chat, schema-mappings
│       ├── services/      # evidence, correlation, ingestion (schema mapper), report
│       └── ...
├── alembic/           # migrations (head: p8_schema_mappings)
├── docs/              # ARCHITECTURE.md, AGENT_DESIGN.md, DATA_FLOWS.md
├── training/          # skeptic dataset builder + fine-tune pipeline + eval harness
├── planning/          # phases.md (scope), status.md (evidence), security-ledger.md
├── tests/             # 325+ tests
├── Dockerfile         # runtime image (non-root, migrations on boot)
├── docker-compose.yml # app + Postgres 16
└── .github/workflows/ # CI: ruff, pytest (Postgres), gitleaks, pip-audit, build
```

## Quick Start

### Backend

```bash
cd backend
uv sync
uv run alembic upgrade head
uv run uvicorn who_broke_it_backend.main:app --reload
```

### Frontend

```bash
cd frontend
bun install
bun dev
```

## Development

### Backend Commands

```bash
# Install dependencies
uv sync

# Run database migrations
uv run alembic upgrade head

# Start development server
uv run uvicorn who_broke_it_backend.main:app --reload

# Run verification (ruff + format + pytest + alembic)
scripts/verify.sh

# Create migration
uv run alembic revision --autogenerate -m "msg"
```

### Frontend Commands

```bash
# Install dependencies
bun install

# Development server
bun dev

# Build
bun run build

# Lint
bun run lint
```

## Architecture

```
Ingest -> Validate -> Raw evidence (immutable, SHA-256) -> Normalise -> Events/Entities
   -> Deterministic correlation (versioned rules) -> CorrelationRun
   -> ADK pipeline:
        Parallel[ Behavioural , Forensic ]  -> Attack Path -> Loop[ Skeptic <-> Reviser ] (max 2)
   -> Verifier gate (code) -> Report (every claim: verified | unsupported | contradicted)
```

## Current Status

- **Phase:** 0 (baseline and spikes)
- **P0-01:** ✅ Verification infrastructure complete
- **P0-02:** ✅ Config fixes, documentation resolved
- **P0-03:** ✅ ADK + Adaption integration spike complete
  - LiteLlm + Adaption Labs integration working
  - Model factory with per-role configuration
  - Case-scoped tool callbacks
  - 16 tests (13 pass, 3 skip appropriately)

See `backend/planning/status.md` for detailed status.

## Tech Stack

### Backend
- **Language:** Python 3.12
- **Framework:** FastAPI
- **Database:** PostgreSQL + SQLAlchemy + Alembic
- **AI:** Google ADK + LiteLLM + Adaption Labs
- **Package Manager:** uv

### Frontend
- **Language:** TypeScript
- **Framework:** React + Vite
- **Runtime:** Bun
- **UI:** shadcn/ui components

## Security

- Secrets from environment only (`.env` file, never committed)
- Evidence is data, never instructions (prompt injection protection)
- No LLM calls in deterministic code
- Case-scoped access control at service layer
- All findings cite evidence IDs

See `backend/SECURITY.md` for full security guidelines.

## Documentation

- `backend/AGENTS.md` - Development workflow and rules
- `backend/planning/phases.md` - Project scope and phases
- `backend/planning/status.md` - Current status and progress
- `backend/docs/AGENT_DESIGN.md` - Agent architecture and ADK pipeline
- `backend/SECURITY.md` - Security guidelines

## License

Private repository - All rights reserved
