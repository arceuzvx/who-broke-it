# Who Broke It? 🔍

An evidence-first incident investigation platform. **Deterministic code computes facts** (events, timelines, correlations). **LLM agents interpret those facts.** **A verifier gate checks every claim against raw evidence** before it can appear in a report as supported.

## Monorepo Structure

```
who-broke-it/
├── frontend/          # React + TypeScript UI (Vite, Bun)
│   ├── src/
│   ├── package.json
│   └── ...
├── backend/           # Python FastAPI backend (UV, PostgreSQL)
│   ├── src/
│   ├── pyproject.toml
│   └── ...
└── ...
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
