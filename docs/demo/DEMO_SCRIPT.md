# Demo Script — Who Broke It (5 minutes)

**Audience:** Companies evaluating incident investigation capabilities  
**Scenario:** Synthetic breach (phishing → C2 → lateral movement → exfiltration)  
**Duration:** 5 minutes

---

## Pre-Setup (before demo)

1. **Deploy backend** (Railway/Render/Fly):
   ```bash
   # Set environment variables
   DATABASE_URL=...
   ADAPTION_API_KEY=...
   DEMO_MODE=1
   
   # Deploy
   git push origin release/demo-day
   ```

2. **Deploy frontend** (Lovable → Vercel):
   - Sync `frontend/` directory
   - Set `VITE_API_BASE_URL=https://your-backend-url.com`

3. **Verify health:**
   ```bash
   curl https://your-backend-url.com/health
   # {"status": "healthy", "database": "connected"}
   ```

---

## Demo Flow (5 minutes)

### Minute 0-1: Upload Evidence

**Narration:**
> "Let's investigate a suspected breach. We have logs from five sources: email gateway, endpoint/EDR, firewall, IDS, and Active Directory."

**Actions:**
1. Navigate to `/upload`
2. Upload the 5 breach case files:
   - `docs/demo/breach_case/email_gateway.json`
   - `docs/demo/breach_case/endpoint_edr.json`
   - `docs/demo/breach_case/firewall.syslog`
   - `docs/demo/breach_case/ids_suricata.json`
   - `docs/demo/breach_case/auth_ad.json`

**What to point out:**
- ✅ Source categories auto-detected (email, endpoint, firewall, ids, auth)
- ✅ 600+ events ingested in seconds
- ✅ "Synthetic demo data" banner visible

---

### Minute 1-2: Start Investigation

**Narration:**
> "Now we start the investigation. The system orchestrates multiple AI agents in parallel, each with a specific role."

**Actions:**
1. Click "Start Investigation"
2. Watch the progress timeline

**What to point out:**
- 📊 Stage timeline: forensic → behavioural → attack_path → skeptic → verifier
- ⏱️ Real-time duration per stage
- 🔄 Parallel execution (forensic + behavioural run together)
- 📉 "X events reduced to N" (reduction step for LLM facts)

---

### Minute 2-3: Knowledge Graph

**Narration:**
> "The system builds a knowledge graph of entities and their relationships. Watch how it identifies the attack path from initial access to impact."

**Actions:**
1. Navigate to `/cases/1/graph` (or click "View Graph")
2. Hover over nodes and edges

**What to point out:**
- 🔴 Red nodes: initial access (bob, attacker email)
- 🟠 Orange nodes: execution (WS-014, powershell.exe)
- 🟡 Yellow nodes: lateral movement (SRV-DB-01)
- 🟣 Purple nodes: exfiltration (large outbound transfer)
- ⚡ Dashed nodes: gaps (missing evidence)
- 🔗 Click an edge → see event IDs, ATT&CK technique, Skeptic challenge

**Example challenge:**
> "Alternative: bob regularly opens attachments from this sender?"

---

### Minute 3-4: Findings & Verdicts

**Narration:**
> "Every finding is backed by evidence and challenged by the Skeptic agent. Only verified findings make it to the report."

**Actions:**
1. Navigate to `/cases/1/findings`
2. Review findings list

**What to point out:**
- ✅ Green badges: verified findings
- ❌ Red badges: contradicted findings
- 📝 Each finding cites event IDs (clickable)
- 🤔 Skeptic challenge shown below each finding
- 🎯 "Probe" label for adversarial test findings

**Example finding:**
> "Phishing email led to initial access"  
> **Verdict:** verified  
> **Evidence:** EMAIL-000001, EDR-000100  
> **Skeptic:** "Alternative: email could be legitimate"

---

### Minute 4-5: Executive Summary

**Narration:**
> "The Report Writer produces an executive summary from verified findings only, with clear next steps."

**Actions:**
1. Navigate to `/cases/1/report`
2. Read the summary

**What to point out:**
- 📄 Summary text (from verified findings only)
- 📊 Agent trace table (who ran, how long, LLM vs heuristic)
- 🏷️ "Synthetic demo data" banner
- 📋 Next steps (containment, eradication, recovery)

**Example summary:**
> "Investigation identified 5 verified finding(s) indicating suspicious activity. The attack chain began with a phishing email to user bob..."

---

## Fallback Demo (if LLM unavailable)

**Narration:**
> "If the LLM API is unavailable, the system degrades gracefully and can replay a recorded run."

**Actions:**
1. Set `DEMO_REPLAY=1` in backend
2. Restart backend
3. Navigate to `/cases/1/report`

**What to point out:**
- 🎬 "Replayed run — demo mode" banner
- ✅ Same graph, findings, summary (from recorded run)
- ⚠️ Clear label that this is not live analysis

---

## Q&A Talking Points

### "How is this different from SIEM?"
> "SIEM alerts you to anomalies. We investigate after an alert, building an evidence-backed narrative with AI agents that challenge each other's conclusions."

### "Can I trust the AI?"
> "Every claim is verified by code against raw evidence. The Skeptic agent challenges every inference. Unverified findings are marked as 'unsupported' or 'contradicted'."

### "What if my logs are in a custom format?"
> "Unknown schemas go through a schema mapper: AI proposes a mapping, human approves, then deterministic normalisation applies it. The mapping is cached for future use."

### "Does this replace analysts?"
> "No — it amplifies them. Analysts focus on high-judgment decisions; the system handles evidence correlation, timeline building, and report drafting."

---

## Troubleshooting

**Backend returns 500:**
- Check logs: `flyctl logs` or Railway dashboard
- Verify `DATABASE_URL` and `ADAPTION_API_KEY`

**Graph doesn't render:**
- Check browser console for errors
- Verify backend `/cases/1/graph` returns data

**LLM stages timeout:**
- Increase `JOB_TIMEOUT_SECONDS` (default 600s)
- Check Adaption API key is valid

**CORS errors:**
- Add frontend origin to `CORS_ALLOW_ORIGINS`

---

## Post-Demo

1. **Reset demo case:**
   ```bash
   # Delete and reseed
   uv run python scripts/seed_demo_case.py
   ```

2. **Save a live run:**
   ```bash
   # After a good run, save to docs/demo/recorded_run.json
   # (for DEMO_REPLAY fallback)
   ```

3. **Collect feedback:**
   - What was most impressive?
   - What was unclear?
   - What would you want to see in production?
