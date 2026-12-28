# Deploy — Who Broke It (Demo Day)

**Target:** Railway / Render / Fly (Docker-based host)  
**Backend:** Single instance, in-process job worker  
**Frontend:** Lovable project (deployed separately on Vercel/Netlify)

---

## Prerequisites

1. Adaption Labs API key: sign up at https://adaptionlabs.ai
2. A PostgreSQL 16 database (managed service or add-on)
3. Git repo access

---

## Environment Variables

Create a `.env` file (or set in your host's dashboard):

```bash
# Required
DATABASE_URL=postgresql://user:pass@host:5432/whobrokeit
ADAPTION_API_KEY=your_adaption_api_key_here

# Optional (defaults shown)
ADAPTION_BASE_URL=https://api.prod.adaptionlabs.ai/api/v1
ADAPTION_MODEL_FORENSIC=qwen/qwen3.5-397b
ADAPTION_MODEL_BEHAVIOURAL=qwen/qwen3.5-397b
ADAPTION_MODEL_ATTACK_PATH=qwen/qwen3.5-397b
ADAPTION_MODEL_SKEPTIC=qwen/qwen3.5-397b
ADAPTION_MODEL_REPORT_WRITER=qwen/qwen3.5-397b
ADAPTION_MODEL_CHAT=qwen/qwen3.5-397b

# Demo mode (set to 1 to enable)
DEMO_MODE=0
DEMO_REPLAY=0

# Rate limiting
RATE_LIMIT_PER_IP=10
RATE_LIMIT_WINDOW_SECONDS=60

# Upload caps
MAX_UPLOAD_SIZE_MB=50
MAX_UPLOAD_FILES=20

# CORS allowlist (comma-separated)
CORS_ALLOW_ORIGINS=https://whobrokeit.lovable.app,https://whobrokeit-preview.vercel.app

# Job worker
JOB_POLL_INTERVAL_SECONDS=2
JOB_TIMEOUT_SECONDS=600
JOB_STALE_SECONDS=120

# Security
JWT_SECRET=generate_a_random_secret_here
JWT_ALGORITHM=HS256
JWT_EXPIRATION_MINUTES=60
```

**Never commit `.env`** — it's in `.gitignore`.

---

## Docker Build

```bash
docker build -t whobrokeit-backend .
```

The `Dockerfile` is in the repo root.

---

## Deploy Steps (Railway example)

1. **Create a new project** on Railway
2. **Add PostgreSQL** service
3. **Add a new service** → "Deploy from GitHub repo"
4. **Connect your repo** (the `release/demo-day` branch)
5. **Set environment variables** in Railway dashboard (copy from `.env.example`)
6. **Deploy** — Railway builds and runs automatically

**PostgreSQL connection string:** Railway provides `DATABASE_URL` automatically.

---

## Deploy Steps (Render example)

1. **Create new Web Service** → "Deploy from Git repository"
2. **Connect repo** (the `release/demo-day` branch)
3. **Build command:** `docker build -t whobrokeit-backend .`
4. **Start command:** `uvicorn who_broke_it_backend.main:app --host 0.0.0.0 --port $PORT`
5. **Add PostgreSQL** database (Render provides `DATABASE_URL`)
6. **Set environment variables** in Render dashboard

---

## Deploy Steps (Fly.io example)

```bash
# Install flyctl if you haven't
curl -L https://fly.io/install.sh | sh

# Create app
flyctl apps create whobrokeit-backend

# Add PostgreSQL
flyctl postgres create --name whobrokeit-db
flyctl postgres attach --app whobrokeit-backend whobrokeit-db

# Set secrets
flyctl secrets set ADAPTION_API_KEY=your_key_here
flyctl secrets set JWT_SECRET=$(openssl rand -hex 32)

# Deploy
flyctl deploy --remote-only
```

---

## Migrations

Migrations run automatically on boot (via `main.py` lifespan). To run manually:

```bash
uv run alembic upgrade head
```

---

## Health Check

```bash
curl https://your-deployed-url.com/health
```

Response: `{"status": "healthy", "database": "connected"}`

---

## Frontend API Base URL

The frontend should use:

```
https://your-deployed-url.com
```

For example:
- Railway: `https://whobrokeit-backend.railway.app`
- Render: `https://whobrokeit-backend.onrender.com`
- Fly: `https://whobrokeit-backend.fly.dev`

Set this in the frontend's config (see `docs/demo/FRONTEND_SYNC.md`).

---

## Demo Mode

Set `DEMO_MODE=1` to enable:

- Pre-seeded demo user and breach case
- Registration limited/disabled
- Rate limiting per IP on investigate/chat
- Upload size and file-count caps
- Investigations only on built-in case or capped uploads

Set `DEMO_REPLAY=1` to serve a recorded run (see `docs/demo/recorded_run.json`) with a visible "replayed run" label.

---

## Logs

- Railway: `flyctl logs` or Railway dashboard
- Render: Dashboard → Logs
- Fly: `flyctl logs`

---

## Troubleshooting

**Database connection fails:**
- Check `DATABASE_URL` is set correctly
- Ensure PostgreSQL is running and accessible

**LLM calls fail:**
- Check `ADAPTION_API_KEY` is valid
- Check `ADAPTION_BASE_URL` is correct
- Verify model names exist in Adaption's catalog

**Jobs don't complete:**
- Check `JOB_TIMEOUT_SECONDS` is long enough (default 600s = 10 min)
- Check worker is running (logs should show "Job worker started")

**CORS errors from frontend:**
- Add your frontend's origin to `CORS_ALLOW_ORIGINS`

---

## Security Notes

- API key is backend-only (never in frontend)
- JWT secret must be random and secret
- Rate limiting is enabled by default
- Generic error messages (no stack traces in prod)
- Logs redact sensitive fields

See `SECURITY.md` for full details.
