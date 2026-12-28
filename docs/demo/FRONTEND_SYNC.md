# Frontend Sync — Who Broke It (Lovable)

**This repo's `frontend/` directory** is a Git-synced mirror of the Lovable project.

---

## How to Sync Changes

### From Lovable → Git (after editing in Lovable UI)

1. **Export from Lovable:**
   - In Lovable dashboard, click "Export" → "Download as ZIP"
   - Or use Git sync if Lovable supports it (Settings → Git)

2. **Copy to repo:**
   ```bash
   # From the repo root
   rm -rf frontend/*
   cp -r /path/to/exported-frontend/* frontend/
   git add frontend/
   git commit -m "feat(frontend): sync from Lovable"
   ```

3. **Keep these files intact:**
   - `frontend/.env.local` — never commit, has API base URL
   - `frontend/README.md` — Lovable's readme
   - Any config files Lovable manages

### From Git → Lovable (if you edit locally)

1. **Edit files in `frontend/`**
2. **Push to branch:**
   ```bash
   git add frontend/
   git commit -m "feat(frontend): description"
   git push origin release/demo-day
   ```
3. **In Lovable:** Connect repo → Import from Git (if supported)

---

## API Base URL Configuration

The frontend needs to know the backend's URL. Set this in `frontend/.env.local`:

```bash
# Development (local backend)
VITE_API_BASE_URL=http://localhost:8000

# Production (deployed backend)
VITE_API_BASE_URL=https://whobrokeit-backend.railway.app
```

**Never commit `.env.local`** — it's in `.gitignore`.

The API base constant is used in:
- `frontend/src/lib/api.ts` (or equivalent)
- All API calls use `import { api } from '@/lib/api'`

---

## Pages/Panels (required for demo)

1. **Case Upload** (`/upload`)
   - File picker (multi-file)
   - Detected `source_category` per file (shown after upload)
   - "Start Investigation" button

2. **Live Progress** (`/cases/[id]/progress`)
   - Poll `GET /jobs/{id}` every 2s
   - Timeline of agents (forensic → behavioural → attack_path → skeptic → verifier)
   - Status badges: pending → running → completed/degraded
   - Show "X events reduced to N" from reduction step

3. **Knowledge Graph** (`/cases/[id]/graph`)
   - Cytoscape.js or react-force-graph
   - Node colour by stage:
     - Initial access: red
     - Execution: orange
     - Lateral movement: yellow
     - Exfiltration: purple
   - Gap nodes: dashed outline
   - Click edge → show event IDs, ATT&CK technique, Skeptic challenge

4. **Findings List** (`/cases/[id]/findings`)
   - Verdict badges: verified (green), contradicted (red), unsupported (gray)
   - Event ID citations (clickable)
   - "Probe" label for adversarial test findings
   - Skeptic challenge text below each finding

5. **Executive Summary** (`/cases/[id]/report`)
   - Summary text (from verified findings only)
   - Agent trace table (agent, duration, mode, degraded?)
   - "Synthetic demo data" banner if applicable
   - "Replayed run" banner if DEMO_REPLAY=1

6. **Chat Panel** (sidebar or `/cases/[id]/chat`)
   - Infrastructure questions (4-6):
     - "What are your critical assets?"
     - "Network zones?"
     - "MFA present?"
     - "EDR present?"
     - "Known admin accounts?"
     - "Backup schedule?"
   - Answers saved to `PUT /cases/{id}/context`

7. **Banners**
   - "Synthetic demo data — NOT real breach" (if `synthetic: true` in report)
   - "Replayed run — demo mode" (if `replayed: true`)

---

## Error States

**Backend down:**
```
⚠️ Backend unavailable at {API_BASE_URL}
Check your connection or try again later.
```

**LLM degraded:**
```
⚠️ Some analysis stages ran in degraded mode (heuristic fallback)
Results may be less detailed than usual.
```

**Job failed:**
```
❌ Investigation failed: {error message}
You can retry or contact support.
```

---

## API Client (example)

```typescript
// frontend/src/lib/api.ts
const API_BASE = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';

export const api = {
  async investigate(caseId: number): Promise<{ job_id: number }> {
    const res = await fetch(`${API_BASE}/cases/${caseId}/investigate?background=true`, {
      method: 'POST',
    });
    if (!res.ok) throw new Error('Investigation failed');
    return res.json();
  },

  async getJob(jobId: number) {
    const res = await fetch(`${API_BASE}/jobs/${jobId}`);
    return res.json();
  },

  async getGraph(caseId: number) {
    const res = await fetch(`${API_BASE}/cases/${caseId}/graph`);
    return res.json();
  },

  async getReport(caseId: number) {
    const res = await fetch(`${API_BASE}/cases/${caseId}/report`);
    return res.json();
  },

  async getContext(caseId: number) {
    const res = await fetch(`${API_BASE}/cases/${caseId}/context`);
    return res.json();
  },

  async saveContext(caseId: number, context: any) {
    const res = await fetch(`${API_BASE}/cases/${caseId}/context`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(context),
    });
    return res.json();
  },
};
```

---

## Demo Flow (5 minutes)

1. **Upload** → 5 source files detected (email, endpoint, firewall, IDS, auth)
2. **Start Investigation** → 202 + job ID
3. **Watch Progress** → agents run in parallel, timeline updates
4. **View Graph** → path highlighted, gaps shown dashed
5. **Read Findings** → verdicts, citations, Skeptic challenges
6. **Summary** → executive summary + next steps

---

## Lovable Project Settings

- **Framework:** React + Vite (default)
- **Styling:** Tailwind CSS (default)
- **Graph lib:** Cytoscape.js or react-force-graph-2d
- **State:** Zustand or React Query (for polling)

---

## Troubleshooting

**CORS errors:**
- Add frontend origin to `CORS_ALLOW_ORIGINS` in backend `.env`

**API calls fail with 404:**
- Check `VITE_API_BASE_URL` is correct
- Verify backend is running (`curl {API_BASE_URL}/health`)

**Graph doesn't render:**
- Check graph API returns data (`curl {API_BASE_URL}/cases/1/graph`)
- Verify Cytoscape container has dimensions

---

## Files to Keep in Sync

| File/Dir | Purpose | Sync Direction |
|---|---|---|
| `frontend/src/` | App code | Lovable ↔ Git |
| `frontend/package.json` | Dependencies | Lovable → Git |
| `frontend/.env.local` | API URL | Git only (never commit) |
| `docs/demo/FRONTEND_SYNC.md` | This doc | Git only |
