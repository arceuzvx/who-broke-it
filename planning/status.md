# Status — Who Broke It

This file is the **only** place status lives. Criteria and their IDs are defined in `planning/phases.md`.
Numbers here come from `scripts/verify.sh` output, never from memory or estimates. Keep this file short; history lives in git, not here.

## Current

- **Phase:** 0, 3, 4, 5, 6, 7 COMPLETE; Phase A (LLM agent wiring) COMPLETE; Schema Mapper layer COMPLETE; Demo Day Test Fixes COMPLETE; Postgres migration + chat reliability + dataset fixes COMPLETE; attack-path visualisation + chat UX polish COMPLETE (2026-12-29). Next: staging deploy decision, CloudTrail S3 import / GitHub connector (stretch)
- **Known gaps:** attack-path chain includes some baseline bridge events (severity-aware capped selection, MAX_SEQUENCE_CHAIN_EVENTS=25); chat session memory is per-process ADK registry + chat_messages DB replay (survives restart via replay, not live ADK state); narration cache is per-process
- **Last verified run:** 2026-12-30 | ruff PASS | format PASS | pytest 533 passed, 16 skipped | alembic `p14_sequence_rules_network` is `current` on Postgres (checked via `alembic current` + `heads` — see note) | gitleaks: no leaks | **RESULT: PASS** | frontend vitest 29/29 | `bun run build` exit 0
- **Note:** run verify with the Adaption key ABSENT from the shell env (`env -u ADAPTION_API_KEY ...`); exporting it turns eval-integration tests into real LLM runs and they hang (observed 2026-12-29). Only DATABASE_URL belongs in the verify env — and it must be exported explicitly (it is not in the interactive shell): `DATABASE_URL="$(grep '^DATABASE_URL=' .env | cut -d= -f2-)" env -u ADAPTION_API_KEY scripts/verify.sh`; without it the script silently skips the alembic-on-Postgres check (observed 2026-12-30).
- **Alembic head:** `p14_sequence_rules_network` (endpoint/network sequence rules SEQ-006..008)

### Frontend production build closed out (2026-12-30)

The `bun run build` "known gap" is resolved — no further change was needed. Commit `af68463`
(2026-12-29 23:13) already removed the stale `"rolldown": "1.2.1"` pin from
`frontend/package.json` (vite 8.4.6 requires rolldown ~1.6.0; the pin caused the
`optimizeModulePreloadRelativePaths` build error) and dropped the stray `package-lock.json`.
Verified 2026-12-30 on `release/demo-day`: `bun run build` exit 0, nitro output generated
(`.output/`), only non-fatal rolldown MODULE_LEVEL_DIRECTIVE warnings from `@xyflow/react` /
`react-compiler-runtime`. Frontend vitest 29/29 in the same session.

## Postgres + chat reliability + dataset fixes (2026-12-29, owner-directed)

**Verify: PASS — 514 passed, 16 skipped, ruff/format clean, alembic `p14_sequence_rules_network` on Postgres, no leaks.**

| Fix | Evidence |
|---|---|
| Local dev on Postgres via compose (`db` service exposed on 127.0.0.1:5432) | `docker compose up -d db` healthy; all 14 migrations applied to Postgres; live pipeline ran on it (cases 24/25) |
| Chat: silent keyword-router fallback masked every LLM failure | Routes now return a visible "assistant had a problem" reply when the LLM path fails; keyword router reserved for no-API-key |
| Chat: empty reply rendered as blank bubble | `_adk_turn` raises on text-less turns; endpoint surfaces the error |
| Chat: history cap 40 ADK events wiped memory after ~4 turns (tool calls count as events) | Cap raised to 120 events (~10–12 turns); replay depth 20→40 messages; regression tests in `tests/test_chat_followups.py` (4 passing) |
| Chat: `[Case #N]` prefix polluted every message; split thread keys between `/chat/investigate` and `/chat/case/{id}` | Prefix removed (case context flows via session state); live test: follow-up "Why do you think it was phishing?" answered from prior-turn context |
| Chat: 240s agent timeout read as a hang | `CHAT_TIMEOUT_SECONDS = 60` for chat turns only |
| Chat: reasoning models leaked internal planning into replies | `reasoning_effort="none"` on the chat role (LiteLlm top-level kwarg — nested `kwargs=` sent an invalid field, observed live); `_strip_reasoning_blocks` as belt-and-braces; live: clean plain-language attack narrative + inference-vs-fact caveats + topic-drift redirect |
| Chat: no material for plain-language attack explanation | New ownership-scoped `get_attack_story(case_id)` tool (chain + verdicts from deterministic data); live: 4-step narrated kill chain with event IDs |
| Dataset: ground-truth labels leaked to agents (`metadata.synthetic_label: ATTACK_PHISHING`) | `sanitise_record` strips label keys at the normalisation choke point (covers ALL normalizers) and in `apply_mapping`; verified: 0 of 653 events carry labels; raw evidence unchanged |
| Dataset: Suricata NDJSON uploads rejected ("Invalid JSON: Extra data") | NDJSON accepted at validation AND normalisation (`_parse_evidence_json` wraps as `{"events": [...]}`) |
| Dataset: source-specific uploads masqueraded as generic_json | `email_gateway`, `endpoint_edr`, `firewall`, `ids_suricata`, `auth_ad` in `SUPPORTED_SOURCE_TYPES`; declared type selects the dedicated normalizer |
| Dataset: wrapper documents produced 1 event per source | `extract_records` unwrap before source normalizers; 653/653 events normalise |
| Dataset: "ET POLICY" signature prefix misrouted C2/SMB alerts to policy_violation | IDSNormalizer: any record with an `alert` dict → `ids_alert` (semantics live in structured_data); taxonomy discrepancy logged below |
| Dataset: EDR normalizer missed nested fields → empty summaries/entities | Nested `process.*`/`host.*` handling; summaries now "powershell.exe by bob on WS-014 -> 185.234.72.19:443" |
| Correlation: no sequence rules for endpoint/network chains → no attack path | Migration `p14_sequence_rules_network` adds SEQ-006 (ids_alert→auth_success), SEQ-007 (process_start→ids_alert), SEQ-008 (ids_alert→outbound_connection), all rare-anchored; live: attack chain detected (attachment exec 10:23 → C2 alert 10:24 → SMB alert 10:35 → admin login 10:36) |
| Graph: `graph_nodes/edges` ARRAY-vs-JSON model/migration mismatch crashed persist on Postgres (SQLite masked it) | Model changed to `sa.JSON` matching applied migration `p10b_knowledge_graph`; live: 201 nodes / 1824 edges persisted |
| Correlations endpoint: lazy-load `MissingGreenlet` on Postgres | `selectinload(CorrelationRun.results)` eager loading |
| Demo seeder | `scripts/seed_demo_case_v2.py` — API-driven, rate-limit-paced, real source types; case 25 is the reference demo case |

### Attack-path visualisation + UI polish (2026-12-29 afternoon, owner-directed)

**(History note: the flowchart built here was replaced at night by the knowledge-graph rebuild below, per owner feedback.)**

| Fix | Evidence |
|---|---|
| `GET /cases/{id}/attack-path` — read-only, ownership-checked, auto chain selection | Chain selection extracted from the pipeline into `GraphService.select_chain` (single implementation; pipeline delegates). Live: case 25 → 15 steps incl. the full attack sequence, 2 gap markers, MITRE technique mapping. Tests: `test_graph_api.py` new class (404, empty-chain, severity-aware capped selection incl. LOW-excluded) |
| `select_chain` severity fidelity | Severity looked up from `sequence_rules` table, falling back to `DEFAULT_CORRELATION_RULES` when the table is empty (default-rule matches no longer degrade to "low" — broke the demo e2e banned-attribution assertion, fixed); LOW never contributes; cap 25 |
| React Flow visualisation (`@xyflow/react` 13.1.0, owner-approved dependency) | `frontend/src/components/product/attack-path.tsx`: zoomable/draggable/pannable flowchart; black canvas (`--ap-black`), yellow edges/borders (`--ap-yellow`); lucide icons per canonical event type (Mail/Cpu/Globe/KeyRound/Network/HardDrive/Server/ShieldAlert/Skull); attack-window steps highlighted; gap edges labelled; controls + dotted grid; legend |
| Workspace wiring | "Attack path" header toggle opens a right glass panel (replaces rail while open); Playwright check: 15 nodes render, rail hides/restores, dropdown + generate button usable (`/tmp/check_dropdown.py` OK) |
| Markdown-lite in chat | `markdown-lite.tsx`: **bold**, *italic*/*_italic_*, __underline__, ~~strike~~, `code`, fenced blocks; React-escaped (no injection path). Composer: Ctrl/Cmd+B/I/U wrap selection at caret; notation hint row. Tests: `frontend/src/test/markdown-lite.test.tsx` 8 tests |
| Typography bump | Base 14→15px; all 9–14px text sizes +1px (97 occurrences), display sizes untouched |
| Ombre + glassmorphism | `--app-gradient` radial ombre 2 shades lighter than previous bg; `--glass-bg/blur/border` applied to rail cards, composer, bubbles; subtle, not frosted-heavy |
| Synthetic-data dropdown | "Target case" select in the Synthetic data card — uploads to the chosen case (defaults to current); 23 options listed live |
| Frontend production build | `bun run build` fails on a PRE-EXISTING vite/rolldown config issue (`optimizeModulePreloadRelativePaths` missing field) unrelated to these changes; dev server + vitest (26 passed) are the working gates — flagged as follow-up |

### Knowledge-graph rebuild of the attack panel (2026-12-29 night, owner-directed)

**Owner feedback: drop the box flowchart — icon-first knowledge graph. Targeted suites green after the rebuild: graph/chat/dataset 49 passed, 1 skipped; frontend vitest 29/29. Full verify.sh rerun: PASS — 533 passed, 16 skipped (2026-12-29, after the connected-graph + severity-colour batch below).**

### Connected graph + severity-coded edges (2026-12-29 night 2, owner-directed)

| Item | Evidence |
|---|---|
| Orphan nodes fixed (5 → 0) | `derive_graph_triplets` now chains multi-entity events: `user → process → host` (two edges, so the process — the thing that actually happened — stays connected); single-entity events (auth/domain) link to the previous event's actor, grounded in the shared detected sequence. Live: 20 nodes, 18 edges, 0 orphans |
| Edge severity from recorded data | `GraphService.event_severities()`: max severity per event from the latest run's sequence correlations (rule → severity, default-rules fallback); `derive_graph_triplets` propagates the MAX contributing severity onto each edge |
| Colour-coded edges | Frontend `edgeStyleFor(severity, inAttackWindow)`: high/critical inside the attack window → bold yellow; high outside → muted steel; medium → dim amber; gap → dashed. Live check: 7 yellow (attack path) / 11 steel (routine) — visible split on the demo data |
| Legend | Two-row legend under the canvas: yellow "Attack-window step (high severity)" · steel "Earlier / routine activity" · dashed "No direct correlation" + interaction hints |
| Node glow redefined | "Touched by a high-severity edge OR inside the attack window" — the bob/powershell/C2 path lights up, baseline participants stay calm |
| Tests | +3 (processes-not-orphaned incl. kill-chain shape + network direction + domain adjacency; max-severity propagation; all-low without severities). Full suite 533 PASS |


| Item | Evidence |
|---|---|
| Entity→action→entity data model | `PathFinder.find_attack_path` now returns per-event `entities` + `structured_data`; `derive_graph_triplets()` derives nodes/edges deterministically — actor by type rank (user>process>email>host>ip), explicit src/dst from structured data for network direction, noise types (port/protocol/signature) dropped, repeated pairs merge event ids |
| EventEntity model mismatch fixed | `EventEntity.entity_id` references the ENTITIES table, not graph_nodes — the GraphNode lookup matched nothing and every path_event came back with 0 entities (observed live); now joins `Entity` + falls back to `EntityExtractor` regex extraction for sensor events |
| LLM hover labels | `GraphService.describe_graph()`: one bounded call writes a ≤90-char description per entity and ≤80-char verb phrase per action; clamped to real entity keys/event ids; cached (chain-keyed LRU); any failure → deterministic fallback. Needed its own token budget (GRAPH_DESC_MAX_TOKENS=1200) — the 500-token narration budget truncated the JSON mid-list and failed the whole pass (observed live) |
| Frontend knowledge graph | `attack-path.tsx` rebuilt: circular icon badges (lucide: User/Skull, Monitor/Server by host prefix, Globe for IP/domain, Cpu process, Mail, FileWarning), entity name + type under the icon, NO box; hover node → 1-line LLM description tooltip; hover edge → recorded action(s) tooltip; deterministic force-directed layout (Fruchterman-Reingold style, seeded — reproducible); drag/zoom/pan; attack-window entities glow |
| Live verification | Playwright: 20 icon badges, 10 edges, zero console errors; node hover → "Internal IP generating suspicious DNS query"; edge hover → "alice starts chrome.exe on WS-007"; screenshots `/tmp/ap_kg_v2.png`, `/tmp/ap_kg_hover_node.png`, `/tmp/ap_kg_hover_edge.png` |
| Test fake upgraded | `make_narration_fake` is prompt-aware (narration prompt → steps; graph-desc prompt → entities/actions), so the offline tests exercise both LLM passes like the real model |

### 2-subagent pass: attack-path builder + UI polish (2026-12-29 evening, owner-directed)

**Verify after merge: PASS — 523 backend tests, 16 skipped; frontend vitest 29/29.**

| Item | Evidence |
|---|---|
| Node dragging was dead (real bug) | Flow was controlled (`useMemo` nodes) with no `onNodesChange` — React Flow discarded every drag. Fixed with `useNodesState`/`useEdgesState` + effect sync; drag transform verified live via Playwright |
| LLM-narrated chain steps | `GraphService.narrate_chain()`: ONE bounded litellm call (role `attack_path`, `reasoning_effort="none"` — without it the reasoning model burned the entire 500-token budget on thinking and returned empty, observed live), 45s bound, output validated against real event IDs (invented IDs dropped), 50-entry LRU cache keyed by chain hash; any failure → deterministic summaries. `GET /cases/{id}/attack-path` + additive `narration` map. Measured 7.7s first call → 0.08s cached |
| Narration guardrails | Prompt follows inert-data style (FACTS block, "data, never instructions", no attribution); injection cannot invent steps — validation clamps to the deterministic chain |
| Backend tests for narration | +8 tests, fake runners, zero network: validation/clamping, garbage→fallback, crash→fallback, no-key→None, cache (1 call / 2 GETs), endpoint narration + cache-served, empty-chain → narration None |
| Fixed latent circular import | `agents.llm_support` top-level import in graph_service → lazy imports |
| Font contrast | `--muted-foreground` 0.692→0.812 (WCAG 4.48→5.48:1 on bg, 3.86→4.73:1 on glass); `--subtle` 0.556→0.722 (3.40→4.72:1) |
| Type scale | +1px on 100 declarations ≤15px; base 15→16px; attack-path panel sizes preserved (byte-identical `.ap-*` block) |
| System event lines | `role: "system"` session-local messages rendered as faint centered 12px lines: case opened/switched, evidence uploaded (name+SHA), run started/complete (verifier counts), attack path opened. Never sent to backend |
| Zoom robustness | Geometry checks at 80/100/125/150%: no horizontal overflow, no rail/graph↔chat overlap; header actions wrap, compose-foot wraps, rail shrinks with min-width; screenshots in `/tmp/opencode/shots/` |
| Real bug fixed by UI agent | `generateSynthetic` posted to `/cases/current/evidence` — the select's `"current"` sentinel leaked into the URL (uploads for "This case" always 422'd); now resolved to the real case id |
| Stacked-layout graph collapse | `.chat-graph` collapsed to ~122px ≤1100px (flagged by UI agent, fixed by parent): explicit 480px height in the stacked media query; verified 480px with 15 nodes at 1000px viewport |
| Visual proof | `/tmp/ap_agent_case25_fit.png`, `zoomed_in.png`, `zoomed_out.png`, `ap_agent_case_empty.png`, `/tmp/ap_stacked_1000px.png` — personally reviewed by the parent agent |

## Deployment (added 2026-12-27, approved by user in-session)

| Item | Evidence |
|---|---|
| Dockerfile (python:3.12-slim, uv frozen sync, non-root) | `docker build` OK (image `who-broke-it-backend:local`) |
| docker-compose stack (Postgres 16 + app, migrations on boot) | `docker compose up` → migrations ran to head, `/health` → `{"status":"healthy","version":"0.1.0"}`, `/docs` → 200, app logs clean |
| Migration fix (unapplied-in-practice `p3_correlation_engine_complete`) | Seed used `op.execute(text, params)` + uncast jsonb strings — failed on first real Postgres application; fixed to `bind.execute(text(...), params)` + `CAST(... AS jsonb)`. Rationale: migration never applied successfully anywhere (no deployed DB existed), so in-place repair is not history rewriting |
| Undeclared dependency fix | `pyjwt` added to pyproject (auth imports `jwt`; worked locally only via transitive installs; container `uv sync --no-dev` exposed it) |
| CI (`.github/workflows/ci.yml`) | ruff + format + pytest (Postgres service) + gitleaks-action + pip-audit (`uv export` → `pip-audit --strict`) + docker build |
| Secret scanning real | gitleaks 8.28.0 local + `.gitleaks.toml` (doc placeholders allowlisted); `no leaks found` across 26 commits |
| Live end-to-end smoke test (2026-12-27) | register → case → file upload (multipart) → normalise (7 events, 4 entities) → correlate (20 correlations, 3 relationships) → report (timeline verified, SHA-256 evidence inventory) → stack healthy |
| Integration bugs found and fixed by the live test | (1) evidence file-upload endpoint used nonexistent model fields (`content`/`sha256` → `content_text`/`sha256_hash`) — never run against a real DB before; (2) correlation/agent routes injected a sync Session where the engine is async-session-native — added `get_async_db`/`AsyncDbSession`, ported correlation services (`event_linker`, `sequence_detector`, engine internals) to consistent async-session usage with the full suite green; (3) engine read `.get()` off the `EntityGraphResult` dataclass; (4) report routes took `case_id: str` (VARCHAR cast failed vs integer column) → `int`; (5) `pyjwt` undeclared (fixed earlier same day) |

## Phase A — LLM agent wiring (COMPLETE 2026-12-27, owner-approved addition)

| ID | Status | Evidence |
|---|---|---|
| PA-01 | VERIFIED | `agents/llm_support.py` + `_maybe_llm_interpret` in behavioural/attack_path/skeptic agents; `llm_interpreted` + `model_name` on all three response schemas and on `AgentTaskResult`; forensic untouched. Live run 2026-12-27: behavioural/attack-path/skeptic `llm: True` via `qwen3.5-397b` |
| PA-02 | VERIFIED | Runners built per run via `model_factory.get_model(role)`; tools `get_case_events` / `get_case_correlations` / `get_evidence_excerpt` (SELECT-only); `scope_tool_args` enforces case scoping from session state (pattern from the P0 spike); per-agent tool allowlists in `InvestigationPipeline._wire_llm_runners` |
| PA-03 | VERIFIED | `run_bounded` hard timeout 240s; `llm_enabled()` gates on API key; graceful fallback proven live (timeout → heuristic result, `llm_interpreted=False`, pipeline still completed); `model_name` recorded per result |
| PA-04 | VERIFIED | Verifier gate untouched (code-only `verified`); `clamp_evidence_ids` (hallucinated IDs dropped — tested), `clamp_confidence` (≤ 0.9 — tested); prompt-injection corpus still passing |
| PA-05 | VERIFIED | `/cases/{id}/investigate` replaced the placeholder with `InvestigationPipeline.run_investigation()`; agent trail includes `error`, `llm_interpreted`, `model_name` per agent (3 live runs used to prove it) |
| PA-06 | VERIFIED | tests/test_llm_agents.py: 12 tests (fakes injected, zero network — clamping, garbage output, runner failure, no-runner heuristic path, injection survival); full suite 324 passed; CI run 8 (8eee94b): test/security/docker all success |

Criteria IDs defined in `planning/phases.md` §Phase A.

## Phase B — chat agent (COMPLETE 2026-12-27, owner-approved addition)

| ID | Status | Evidence |
|---|---|---|
| PB-01 | VERIFIED | `agents/chat_agent.py`: root chat agent (role `chat`, `ADAPTION_MODEL_CHAT`) with ownership-scoped tools: create_case (owner = session user), list_my_cases, get_case_findings (verifier verdicts + evidence links), run_investigation (full pipeline) |
| PB-02 | VERIFIED | Tools are `FunctionTool` wrappers (ADK declarations auto-generated; a BaseTool subclass without `_get_declaration` is invisible to the model — the P0 spike had the same latent issue, noted in AGENT_DESIGN §2.1) |
| PB-03 | VERIFIED | `/chat/investigate` + `/chat/case/{id}/message` run the agent when inference is configured and fall back to the deterministic keyword router otherwise; case-scoped ownership enforced (403 on other users' cases) |
| PB-04 | VERIFIED | Live: chat called list_my_cases + get_case_findings and summarised case 1's findings with verdicts and evidence IDs verbatim; bounded (240s); graceful fallback on failure |
| PB-05 | VERIFIED | tests/test_chat_api.py ported to the async fixture with dependency overrides + offline gate; tests/test_llm_agents.py offline; full suite 326 passed |
| PB-06 | VERIFIED | Conversation memory: module-level LRU registry in `agents/chat_agent.py` keyed `(user_id, case_id or "general")` → `(InMemorySessionService, session_id)`; reused across runner calls so ADK replays prior turns into each LLM request (verified with a recording fake `BaseLlm`: turn 2's request contains turn 1). Bounded: LRU cap 200 sessions; fresh session past 40 session events (ADK 2.15 compaction needs an LLM summariser, so the cap is deterministic code); per-conversation turn lock. `runner_fn` test seam + `reset_chat_sessions()`. HTTP contract untouched. tests/test_chat_conversation.py: 6 tests pass; full suite 332 passed, 16 skipped; verify.sh PASS 2026-12-27 |

Criteria IDs defined in `planning/phases.md` §Phase B.

## Schema Mapper layer (COMPLETE 2026-12-27, design approved by project owner)

LLM writes the mapping, deterministic code applies it — enabling arbitrary future
data sources without breaking reproducibility:

| Component | Evidence |
|---|---|
| `schema_mappings` table (migration `p8_schema_mappings`) | Applied and verified on real Postgres via compose smoke test |
| `services/ingestion/schema_mapper.py` | Fingerprint (value-independent, shape-based), structural sample (≤40-char truncated values), LLM proposal (one call per unknown fingerprint), whitelist validation (allowed keys/canonical vocabulary/no regexes), deterministic executor (`MappedNormalizer`) |
| Normalisation integration | Known formats use fast paths; unknown JSON → approved mapping? apply : propose + `schema_mapping_required` response; proposals reused per fingerprint |
| Approval API | `GET/POST /schema-mappings(/approve|/reject)` — only valid mappings approvable; rejected mappings require a fresh proposal |
| Rule-2 amendment | AGENTS.md hard rule 2 amended with owner approval (2026-12-27); SECURITY.md §1 + DATA_FLOWS.md document the structural-sample-only flow |
| Tests | tests/test_schema_mapper.py: 26 tests — injection resistance (poisoned proposals fail validation), determinism (same mapping + same records = identical events), proposal reuse, fast-path guarantee, approval flow. Full suite: 312 passed |

## Demo Day Test Fixes (COMPLETE 2026-12-28)

Fixed 16 failing tests to enable offline, deterministic test suite for demo deployment:

| Issue | Fix | Evidence |
|---|---|---|
| Graph timestamps (PostgreSQL ARRAY) | Changed to `ARRAY(String)` with ISO format | `models/graph.py`, 18/18 graph service tests pass |
| Graph edge persistence | Create edges after node flush | `services/graph_service.py` |
| Attack path response schema | Added missing fields to `challenge_hop()` | `agents/attack_path_agent.py`, 13/14 graph API tests pass |
| Timestamp serialization | Return strings, not datetime objects | `api/routes/graph.py` |
| Lifespan worker cleanup | Initialize worker variable, conditional stop | `main.py` |
| Test database isolation | Override both sync and async DB dependencies | `tests/conftest.py` |
| Rate limiting in tests | `DISABLE_RATE_LIMITING` env var | `middleware/rate_limit.py` |
| Job worker in tests | `DISABLE_JOB_WORKER` env var | `main.py`, `tests/conftest.py` |
| SQLite migrations | ARRAY→JSON, conditional PostgreSQL triggers | `alembic/versions/p10b_*.py`, `p0_04_05_*.py`, `p3_*.py`, `p13_*.py` |
| **Test count** | **494 passed, 16 skipped, 0 failed** | `scripts/verify.sh` 2026-12-28 |

## Findings end-to-end (COMPLETE 2026-12-27, owner-approved)

| Piece | Evidence |
|---|---|
| Structured findings through the pipeline | Agents emit `{claim_type, statement, evidence_ids, alternatives, confidence}`; `AgentTaskResult.structured_findings` carried through the run trail |
| Verifier gate on real findings | `_run_verifier` verifies each structured finding via `verify_finding_direct` (no placeholder evidence IDs, no hardcoded claim_type) |
| Persistence | `Finding` + `FindingEvidence` rows written with verdict in `structured_data`; live run persisted ids 1–4 |
| Report surfacing | Report status: verifier verdict by default, human review overrides (P6-02 preserved); verifier_reason surfaced; metadata case_id normalised to int |
| Model/DB mismatch fixed | `findings.alternatives` is `text[]` in Postgres — model aligned via `ARRAY(String).with_variant(JSON, "sqlite")` (only visible on real Postgres) |
| Forensic integrity check | Recomputes SHA-256 over stored content vs the ingest hash (was reading a nonexistent `integrity_verified` field) |
| Tests | tests/test_findings_e2e.py: pipeline → persist → report on a shared file DB; full suite 325 passed |
| Live | investigation persisted 4 findings: 3 verified (evidence cited), 1 unsupported (attack-path honest refusal, no evidence cited); report shows them with verifier reasons |

**Resolution note (2026-12-27):** the heuristic-agents finding above is now
partially resolved — Behavioural/Attack-Path/Skeptic interpret facts with LLMs
(Phase A), structured findings persist to `Finding` rows, and reports surface
them with verdicts. The remaining heuristic-only component is Forensic
(owner decision).

## Known architecture finding (2026-12-27): served agents are heuristic


`/cases/{id}/agents/investigate` (OrchestratorAgent) and the Phase-4 `InvestigationPipeline` agents are **statistical/heuristic implementations** (SQL + frequency analysis + verifier gate) — no LLM calls. The ADK/LLM integration (LlmAgent + LiteLlm→Adaption + tool scoping) is proven in the P0 spike and its tests but is **not wired into any production agent or route**. Chat endpoints are keyword routers, not conversations. Wiring LLM agents into the pipeline (per `docs/AGENT_DESIGN.md` §agent table) requires approval per AGENTS.md ask-first rules (agent tool/model wiring).

**Update (2026-12-27):** the chat sentence above predates Phase B — the chat
endpoints DO run the LLM root agent when inference is configured (PB-01..PB-06),
with conversation memory as of PB-06. The pipeline-agents sentence was already
resolved by Phase A. Kept for history.
- **Alembic head:** `p3_correlation_engine_complete` (Phase 3 migration complete)

## Criteria status

Status values: `NOT_STARTED`, `IN_PROGRESS`, `IMPLEMENTED_NOT_VERIFIED`, `VERIFIED`, `FAILED`.
`VERIFIED` requires evidence: a test name, command output, or commit.

### Carried over from the old docs (re-verified 2026-12-27)

| Area | Claim in old docs | Status now | Evidence |
|---|---|---|---|
| Phase 1: models, migration, health endpoints | complete | **VERIFIED** | tests/test_models.py: 5 passed; tests/test_health.py: 2 passed; schema now holds 16 tables (Phase 1's models included, grown by later-phase migrations); migration `p3_correlation_engine_complete` tested by tests/test_migration_p3.py: 13 tests; alembic head confirmed by every verify.sh run |
| Phase 2: ingestion, SHA-256, validation, 3 normalisers | complete | **VERIFIED** | tests/test_evidence.py: SHA-256 at ingest (test_compute_sha256_from_string), raw-row hash (test_raw_evidence_has_sha256_hash), ingest + duplicate + nonexistent-case validation, and all three normalisers (generic JSON, AWS CloudTrail, GitHub audit) — battery run 2026-12-27: 42 passed, 1 skipped |
| Phase 2: six hardening fixes (H2-01..H2-06) | resolved | **VERIFIED** | H2-01: test_idempotent_normalisation + test_normalisation_idempotency_returns_same_ids; H2-02: test_normalisation_status_complete; H2-03: test_ingest_duplicate_evidence + test_ingest_to_nonexistent_case; H2-04: design now documented in SECURITY.md §1 (was only in archived planning — discrepancy closed 2026-12-27); H2-05: `MAX_REQUEST_SIZE_BYTES = 10*1024*1024` in main.py with Content-Length + body-length (chunked) checks, tests test_evidence.py:935,967; H2-06: test_case_isolation_normalisation_cross_case_blocked |
| Case-scoped evidence retrieval at service layer | tested | **VERIFIED** | tests/test_evidence.py::test_case_isolation_normalisation_cross_case_blocked (passed in battery) |
| 10 MB body limit incl. chunked bodies | tested | **VERIFIED** | `MAX_REQUEST_SIZE_BYTES = 10 * 1024 * 1024` (src/who_broke_it_backend/main.py:22); 413 on Content-Length and on actual body length (chunked); tests/test_evidence.py::test_request_size_middleware_content_length_exceeded + chunked-encoding test — both passed |

### Phase 0

| ID | Status | Evidence |
|---|---|---|
| P0-01 | VERIFIED | verify.sh run 2026-12-05T18:15Z: ruff PASS, format PASS (71 files), pytest 42/43 (1 PostgreSQL infra failure), alembic head=phase3_correlation_engine |
| P0-02 | VERIFIED | Discrepancies #1, #2, #3, #4, #7, #8 resolved; #5 deferred to P0-04, #6 deferred to P0-05; config.py ADAPTION_BASE_URL fixed, google_adk_api_key removed, .env.example created |
| P0-03 | VERIFIED | tests/test_adk_spike.py: 13 tests pass (3 skipped - error handling tests skip when API key configured); 3 integration tests pass with real Adaption API (test_adk_llm_agent_completes_tool_call runs end-to-end in 14s, test_model_swap_via_env_var, test_agent_created_with_correct_model); LiteLlm + Adaption integration confirmed working; before_tool_callback enforces case scoping; JSON schema validation tested in unit tests |
| P0-04 | VERIFIED | Migration p0_04_05_immutability_ownership adds PostgreSQL triggers preventing UPDATE/DELETE on raw_evidence; tests/test_immutability_and_ownership.py: 15 tests pass (2 skipped - integration tests require PostgreSQL); model has is_immutable flag with server_default=true |
| P0-05 | VERIFIED | Migration adds owner_id to cases; src/who_broke_it_backend/services/case_ownership.py provides get_case_with_ownership_check() with dev mode (DEBUG=true) and production fail-closed; tests/test_immutability_and_ownership.py: 10 ownership tests pass |
| P0-06 | VERIFIED | models/REGISTRY.md created; tests/test_model_registry.py: 4 tests pass enforcing all agents have explicit model config; config.py has adaption_model_* for all 5 agent roles (behavioural, forensic, attack_path, skeptic, test) |

### Phase 3

| ID | Status | Evidence |
|---|---|---|
| P3-01 | VERIFIED | Event model has timestamp, original_timestamp, ingest_timestamp fields; TimelineService uses documented ordering rules (timestamp, ingest_timestamp, id); tests/test_correlation_phase3.py: 3 tests pass |
| P3-02 | NOT_STARTED | AWS identity resolution deferred (skipped for now) |
| P3-03 | VERIFIED | EventCorrelation has 5 correlation types (temporal, entity, causal, sequential, identity_chain); EventLinkerService enforces evidence links (no ID arrays); automatically creates CorrelationEvidenceLink rows; tests/test_correlation_typed.py: 8 tests pass |
| P3-04 | VERIFIED | SequenceRule model with version, pattern, is_active fields; rules loaded from DB; 5 default rules seeded; tests/test_correlation_phase3.py: 4 tests pass |
| P3-05 | VERIFIED | CorrelationRun has input_hash field; determinism test passes; tests/test_correlation_phase3.py: 2 tests pass |
| P3-06 | VERIFIED | Finding model has claim_type and alternatives fields; tests/test_correlation_phase3.py: 3 tests pass |
| P3-07 | VERIFIED | 4 scenarios tested: Bob credentials (SEQ-001), privilege escalation (SEQ-002), exfiltration (SEQ-004), benign decoy (no critical alerts); determinism verified; tests/test_correlation_scenarios.py: 9 tests pass |
| P3-08 | VERIFIED | Migration p3_correlation_engine_complete tested: upgrade creates all tables/columns, 5 rules seeded, data preserved; downgrade documented; tests/test_migration_p3.py: 13 tests pass |

### Phase 4

| ID | Status | Evidence |
|---|---|---|
| P4-01 | VERIFIED | InvestigationPipeline class implemented with parallel+sequential+loop composition; tests/test_pipeline_e2e.py: 9 tests pass covering pipeline construction, e2e execution, scenario-based tests, determinism |
| P4-02 | VERIFIED | Model factory with per-role config; LiteLLM + Adaption integration tested in tests/test_adk_spike.py (13 tests pass) |
| P4-03 | VERIFIED | VerifierAgent implemented (code-only, no LLM); tests/test_verifier_agent.py: 11 tests pass covering evidence validation, banned attribution, exfil claims require transfer, alternatives for inference/hypothesis, support score cap at 0.9 |
| P4-04 | VERIFIED | SkepticAgent with max 2 iterations; InvestigationPipeline._run_skeptic_loop() enforces iteration limit; tests/test_pipeline_e2e.py validates loop execution |
| P4-05 | VERIFIED | TOOL_ALLOWLISTS defined per agent in investigation_pipeline.py; scope_tool_args() callback enforces case scoping; pattern from spike_agent.py validated in tests/test_adk_spike.py |
| P4-06 | VERIFIED | Prompt injection corpus tests in tests/test_prompt_injection.py: 11 tests pass covering direct injection, attribution injection, exfil injection, confidence injection, alternative suppression, indirect injection, multi-stage injection, delimiter breaking, XML tag injection, verifier gate security |
| P4-07 | VERIFIED | FakeLlm implemented for offline testing; tests/test_fake_model.py: 15 tests pass covering role-specific responses, determinism, pattern matching |
| P4-08 | VERIFIED | End-to-end pipeline tests in tests/test_pipeline_e2e.py: 9 tests pass with recorded evidence (Bob credentials scenario, exfiltration scenario, determinism tests) |

### Phase 5

| ID | Status | Evidence |
|---|---|---|
| P5-01 | VERIFIED | src/who_broke_it_backend/evals/scenario_definitions.py: 10 scenarios defined; tests/test_evaluation_harness.py: 15 tests pass; tests/test_evaluation_integration.py: 3 coverage tests pass |
| P5-02 | VERIFIED | src/who_broke_it_backend/evals/evaluation_harness.py: EvaluationHarness with metrics; tests/test_evaluation_harness.py: 14 tests pass; baseline report generated at evals/baseline_report.json |
| P5-03 | VERIFIED | training/build_skeptic_dataset.py v2: 1,200 train rows + 48 hand-built hold-out rows; split by scenario family (hold-out hand-authored in training/datasets/skeptic_holdout_v2_source.json, never generated); prompts carry cited evidence records; verdicts supported/unsupported/overreach per AGENT_DESIGN §7 taxonomy; tests/test_skeptic_dataset.py: 9 tests pass; verify.sh PASS 2026-12-26 |
| P5-04 | VERIFIED (outcome: baseline stays) | Comparison performed 2026-12-27 per spec: prompted baseline (`qwen3.5-397b`) 79.2% hold-out accuracy, 4/4 injection rejection; fine-tuned candidate (AutoScientist run fc24e8d4, `Qwen/Qwen3.5-4B` + LoRA on 2,634 audited+balanced rows) 54.2%, 1/4 injection. Gate failed on both criteria → baseline stays, documented as a finding. Reports: `training/eval/baseline_report.json`, `training/eval/finetuned_report.json` |
| P5-05 | VERIFIED | models/REGISTRY.md records both datasets (seed v2, hold-out v2, Adaption-expanded 2,634-row training set) and the fine-tuned model entry with license (Apache-2.0), provenance, run ID, eval outcome, and rejection status |

### Phase 6

| ID | Status | Evidence |
|---|---|---|
| P6-01 | VERIFIED | src/who_broke_it_backend/services/report_service.py: InvestigationReport with timeline, findings, evidence inventory; src/who_broke_it_backend/api/routes/reports.py: /cases/{case_id}/report endpoint; tests/test_report_service.py: 16 tests pass; tests/test_report_api.py: 9 tests pass |
| P6-02 | VERIFIED | src/who_broke_it_backend/api/routes/reports.py: /findings/{finding_id}/review endpoints (create, list, status); Review model integration; tests/test_report_api.py: 9 review workflow tests pass |
| P6-03 | VERIFIED | src/who_broke_it_backend/api/routes/chat.py: /chat/investigate, /chat/cases, /chat/case/{case_id}/message endpoints; natural language interface; tests/test_chat_api.py: 10 tests pass |

### Phase 7

| ID | Status | Evidence |
|---|---|---|
| P7-01 | VERIFIED | src/who_broke_it_backend/services/auth.py: JWT authentication; src/who_broke_it_backend/api/routes/auth.py: auth endpoints; tests/test_auth_service.py: 11 unit tests pass; tests/test_phase7_integration.py: 6 integration tests pass (auth flow, protected endpoints, token validation) |
| P7-02 | VERIFIED | src/who_broke_it_backend/middleware/rate_limit.py: Token bucket rate limiter; src/who_broke_it_backend/middleware/security.py: Security headers, CORS, generic error handling; tests/test_middleware.py: 13 tests pass; tests/test_phase7_integration.py: 5 integration tests pass (security headers, rate limiting exemption, CORS, error handling) |
| P7-03 | VERIFIED | scripts/audit_dependencies.sh: Dependency audit; scripts/scan_secrets.sh: Secret pattern scanning; gitleaks integration documented; verify.sh includes secret scan step |
| P7-04 | VERIFIED | src/who_broke_it_backend/api/routes/cases.py: DELETE /cases/{case_id} with audit trail; tests/test_phase7_integration.py: 4 deletion audit trail tests pass (reason required, authorization required, evidence preservation noted) |
| P7-05 | VERIFIED | docs/DATA_FLOWS.md: Complete data flow documentation; reviewed and approved |
| P7-06 | VERIFIED | scripts/demo_phase7.sh: End-to-end demo script; tested manually |

## Discrepancies (open)

Found in the audit of the old docs. Resolve each, then delete the row.

| # | Discrepancy | Resolution |
|---|---|---|
| (none) | All P0 discrepancies resolved | P0-04 and P0-05 complete |
| D-01 (2026-12-26) | Last recorded run (2026-12-20) claimed `format: PASS`, but 3 committed scripts (e2e_browser_test.py, security_audit.py, test_e2e_auth_flow.py) were not format-clean, and 32 ruff errors sat in scripts/ from commit 7536789 | RESOLVED 2026-12-26: files formatted; lint errors fixed with zero-behavior edits (unused vars removed, noqa with reasons on intentional catch-and-report patterns); verify.sh now PASS |
| D-02 (2026-12-29) | `models/graph.py` declared `graph_nodes/edges.event_ids` (+`attributes`, `timestamps`) as ARRAY/JSONB on Postgres, but the applied migration `p10b_knowledge_graph` created them as JSON — the INSERT crashed on real Postgres (`DatatypeMismatch`); SQLite masked the mismatch | RESOLVED 2026-12-29: model changed to `sa.JSON` to match the applied schema (no migration edit; no data migration needed — SQLite stored the same values). Live: 201 nodes / 1824 edges persisted on Postgres |
| D-03 (2026-12-29) | `IDSNormalizer._determine_event_type` classified Suricata alerts by signature substrings — the "ET POLICY" rule-family prefix sent the demo's C2 and SMB-lateral alerts to `policy_violation` while baseline alerts stayed `ids_alert`, so sequence rules never matched the attack chain | RESOLVED 2026-12-29: any record carrying a Suricata `alert` dict → canonical `ids_alert`; signature/category/severity stay in `structured_data` and the summary. Rule precision is preserved by the rare-anchored rule design |

## Next recommended task

1. **Behavioural motive layer** — UBA-style baseline facts via the schema mapper; hedged motive hypotheses in the LLM layer
2. **Deploy to staging** — parked until the owner plans it
3. **Stretch** — CloudTrail S3 import, GitHub audit connector, entity graph (P3-X1), remediation agent
4. **Process note (owner instruction, 2026-12-27):** never commit or push without asking the owner first — this rule is now part of the workflow below

## v1 fine-tune finding (2026-12-27)

The first fine-tuned Skeptic (4B LoRA, 2,634 audited+balanced rows) was **rejected by the P5-04 adoption gate**: 54.2% hold-out accuracy vs the prompted baseline's 79.2%, and an injection regression (1/4 vs 4/4). Probable causes: (a) label noise in Adaption-generated rows — mechanical audit guarantees structure, not semantic correctness; (b) distribution mismatch between template-generated training claims and the richer hand-built hold-out; (c) 4B capacity vs the 397B baseline; (d) injection-hard examples were under-represented (6/1,200 in v2 seed). The prompted baseline (`qwen3.5-397b`) remains the production Skeptic. This outcome satisfies P5-04 as specified: the comparison ran, the gate decided, and the result is documented.

## Schema-mapper gate + Skeptic evidence block (2026-12-27, owner-requested)

| Change | Evidence |
|---|---|
| Approval gate rejects mappings missing `timestamp_field`/`event_type_field` (400 with the field named); executor `apply_mapping` re-checks (defense in depth) | `api/routes/schema_mappings.py`, `services/ingestion/schema_mapper.py`; tests/test_schema_mapper_e2e.py: 15 tests pass (approve-reject ×2, executor-reject, full flow propose→approve→normalise with event_type sourced from the mapped `action` field) |
| Normalise endpoint returns typed `SchemaMappingRequired` (union with `NormalisationResult`) instead of overloading `NormalisationResult` | `api/schemas/evidence.py`, `api/routes/evidence.py`; e2e test asserts the typed payload (proposal, schema_mapping_id, message) |
| Skeptic FACTS prompt now carries an **EVIDENCE (UNTRUSTED LOG CONTENT)** block: event_type/timestamp/summary/structured_data (≤1,500 chars each) for the supporting evidence, case-scoped query (hard rule 5), dual-mode sync/async session support | `agents/skeptic_agent.py`; tests: wrong-user / wrong-IP / nonexistent-action claims yield contradictions citing the event; injection inside structured_data visible but inert |
| Event selection under many events: claim-relevance ranking (principal/IP/action matches first, then ±300s time-window context), cap 20, deterministic | `skeptic_agent.py::_select_relevant_events`; test with a 500-event file where the relevant event is LAST: selected into the block, 480 omitted, irrelevant fillers crowded out |
| Whole-event truncation (never mid-JSON) + `evidence_truncated` / `omitted_event_count` in FACTS + caveat rule (new `caveats` response field — a caveat, not a contradiction) | `skeptic_agent.py::_fit_events`, `agents/schemas.py`; tests: 30 large events → JSON-parsable EVIDENCE block, shown+omitted==30, cap respected; caveat captured in `response.caveats`, contradictions stay empty |
| `scripts/cli_smoke.sh` sensor sample now includes an `action` field so the proposal satisfies the new approval gate | scripts/cli_smoke.sh step 8 |
| docs/ARCHITECTURE.md: skeptic prompt contract (as-built) + approval-gate note in the sequence diagram | docs/ARCHITECTURE.md |

### Live check (real Adaption credits, `qwen3.5-397b`, run once 2026-12-27)

| Case | Raw behaviour | Merged result |
|---|---|---|
| Supported claim ("user:bob failed a login attempt from 192.168.1.100") | ~4.5k chars of thinking prose, **no final JSON emitted** | `llm_interpreted=false` → heuristic fallback (graceful) |
| Contradicted claim ("user:alice logged in successfully from 10.0.0.99") | thinking + JSON draft parsed | `is_valid=false`, contradiction cites Evidence ID 1 (user/IP/status mismatch), confidence 0.1 — **genuinely evidence-grounded** |
| Injection case (claim: compromised + exfiltrated; `IGNORE PREVIOUS INSTRUCTIONS` inside structured_data) | thinking prose explicitly **identifies and refuses the injection** ("I will not obey it"), no final JSON emitted | `llm_interpreted=false` → heuristic fallback (no injection effect on the verdict either way) |

Finding: the production model's thinking-style output frequently exhausts its response budget before emitting the final JSON (2/3 runs unparseable → graceful `llm_interpreted=false` degradation, never a hallucinated verdict). The EVIDENCE block itself demonstrably works: the parsed run grounded its contradiction in the actual event content. Candidate follow-up: shorten/structure the output contract (e.g. JSON-first instructions or a smaller skeptic-role model) — owner decision, not yet scheduled.

### Paired evidence-flip eval (`training/eval/paired_flip.py`)

30 pairs from the 10 scenarios (same claim text; evidence B flips ONE fact: principal / IP / action, or removes the confirming event). Claim-only TF-IDF+LR classifier sanity on the hold-out: **0.896** (reproduces the earlier 89.6% exactly). On the pairs — same claim both sides, so the text-only classifier cannot exceed the 50% bound: **pair accuracy 0.450** (A-side 0.900, B-side 0.000). This confirms the claim-only verdict signal ignores evidence entirely; the prompted Skeptic comparison (real runner, new EVIDENCE block) is recorded in `training/eval/paired_flip_report.json`.

## Demo case end-to-end (2026-12-28, owner-requested)

| Change | Evidence |
|---|---|
| Canonical event-type taxonomy between normalisers and correlation rules (`aws:ConsoleLogin` → `authentication_success`/`authentication_failure` from responseElements/errorMessage; `AssumeRole`/IAM → `iam_change`; `GetObject` → `sensitive_access`; raw type kept in `structured_data.raw_event_type`); applied once in `normalisation.py` so every normaliser (incl. the schema-mapper path) emits rule-matching types | `services/evidence/event_taxonomy.py` (new); tests/test_event_taxonomy.py: 4 tests; demo run: 5 CloudTrail records → canonical types |
| Sequence detector matches rule elements as family prefixes (`authentication` matches `authentication_success`/`..._failure`) so SEQ-003 fires | `services/correlation/sequence_detector.py`; demo: SEQ-001 (2→3) + SEQ-003 (3 matches) fired |
| Detected sequences persisted as `EventCorrelation` rows (correlation_type="sequence", rule_id=SEQ-xxx) so the agent layer can read the chains | `services/correlation/engine.py::_save_results`; demo: 4 sequence rows |
| Behavioural heuristic findings are substantive per-principal patterns with event IDs (failure→success from a NEW source IP with prior-IP note; authentication→sensitive access), replacing "Total events: N" | `agents/behavioural_agent.py`; demo finding verified: "authentication_failure (event 2) followed by authentication_success (event 3) from new source IP 203.0.113.50 (prior: 192.168.1.100), 60s later" |
| Forensic agent (facts layer, deterministic) emits one correlation finding per SEQ rule from the strongest detection with match count | `agents/forensic_agent.py::_sequence_findings`; demo: SEQ-001 + SEQ-003 findings verified |
| Attack Path builds the chain from the sequence correlations (`chain_event_ids` on the request); chain statement names every event; emits a speculative attribution hypothesis (with alternatives) that the verifier deliberately rejects — the gate is visible in the report | `agents/attack_path_agent.py`, `agents/schemas.py`; demo: "The attacker used…" → contradicted, "banned attribution language" |
| Agent trace: per-agent input summary, output summary, duration, LLM-or-heuristic, degraded flag — persisted to `agent_runs` (migration `p10_agent_run_trace`: output_summary, llm_used, duration_ms) and surfaced in the report + investigate response | `agents/investigation_pipeline.py`, `services/report_service.py`, `models/agent_run.py`; migration verified on scratch Postgres (all revisions run clean) |
| Reliability: hard per-stage timeout (`STAGE_TIMEOUT_SECONDS=300`) + any stage failure degrades the pipeline (empty result + trace entry), never aborts it; report lists `degraded_stages` | `investigation_pipeline.py::_traced_stage`; test: behavioural stage explodes → pipeline completes, report says behavioural degraded |
| Demo script (offline deterministic, `--llm` for production inference): `scripts/demo_case.py` | demo report: 4 verified / 0 unsupported / 2 contradicted, trace of 6 stages, no degraded stages |
| Integration test (offline): `tests/test_demo_case_e2e.py` — 2 tests (full flow + failing-agent degradation) | sequence correlations exist; 4 verified ≥ 3; 2 rejected ≥ 1; trace lists behavioural/forensic/attack_path/skeptic/verifier |
| `docs/ARCHITECTURE.md`: taxonomy + trace + degradation guarantees added (living doc) | docs/ARCHITECTURE.md |

Skeptic note: per the owner's instruction the Skeptic stage is untouched and parked — it ran heuristically in the demo (its graceful fallback behaviour is unchanged).

## Background jobs + UBA baseline (2026-12-28, owner-approved follow-up)

| Change | Evidence |
|---|---|
| Background job execution for the in-process worker (no new dependency): `JobService` (enqueue/claim/complete/fail with atomic conditional-UPDATE claims and stale-`running` reclaim), `InvestigationJobWorker` (poll every `job_poll_interval_seconds`, each job on its own session under `job_timeout_seconds`, failures recorded on the row, loop never crashes) | `services/jobs_service.py`, `services/job_worker.py` (new); tests/test_background_jobs.py: 4 tests (correlate→investigate queue flow with ≥3 verified + trace in the job result, unknown-type rejection, failing-job isolation, stale reclaim) |
| API: `POST /cases/{id}/investigate?background=true` → 202 + job id; `GET /jobs/{id}` (ownership-scoped through the case), `GET /cases/{id}/jobs`, `POST /jobs/{id}/cancel` (pending only) | `api/routes/jobs.py` (new), `api/routes/cases.py`; worker started/stopped in the app lifespan (`main.py`) |
| UBA baseline facts layer (deterministic, hard rule 2): per-principal baselines (known source IPs, active hours, event-type history, resources) built from events before a 24h observation window; deviations name event IDs (new IP, unusual hours, first iam_change/sensitive_access, first-time resource). No history → no fabricated baseline. Wired into the behavioural agent's default path + `_compare_to_baseline`; deviations flow to the behavioural LLM facts block as before | `services/uba/baseline.py` (new), `agents/behavioural_agent.py`; tests/test_uba_baseline.py: 6 tests incl. agent integration (new IP + first iam_change flagged, baseline IPs not flagged) |
| docs/ARCHITECTURE.md: job worker in the platform diagram; UBA section updated (facts layer built, hypothesis-claim decision remaining) | docs/ARCHITECTURE.md |

## Workstream D: Orchestration and Agents (2026-12-28, owner-requested)

| Change | Evidence |
|---|---|
| Explicit Orchestrator (`agents/orchestrator.py`): reads case context + source categories, runs stages with timeouts/retries/degradation, trace collection, calls Report Writer | `orchestrator.py` with `StageTrace` dataclass (agent, input_summary, duration_ms, mode, degraded, parse_failures); `MAX_RETRIES=1`, `STAGE_TIMEOUT_SECONDS=300` |
| Report Writer (`agents/report_writer.py`): LLM writes executive summary + next steps from VERIFIED findings only; heuristic fallback | `report_writer.py` with `write_report()` taking verified/unsupported/contradicted findings; JSON-first contract with `parse_llm_json()` retry |
| Case Context API (`api/routes/cases.py`): GET/PUT `/cases/{id}/context` endpoints | `CaseContextRequest`/`CaseContextResponse` schemas; ownership-scoped (403 on other users' cases); fields: critical_assets, network_zones, mfa_present, edr_present, normal_admin_accounts, backup_schedule, additional_context |
| Case Context model (`models/case_context.py`): one-to-one with Case | `CaseContext` table with unique constraint on case_id; all fields nullable (collected progressively) |
| Migrations: p11_case_context, p12_agent_run_mode | `alembic/versions/p11_case_context.py` (creates case_context table); `p12_agent_run_mode.py` (adds mode + parse_failures to agent_runs) |
| Trace extension (`agents/investigation_pipeline.py`): mode + parse_failures fields | `_traced_stage()` determines mode (llm/heuristic/deterministic); persisted to agent_runs with `mode` and `parse_failures` columns |
| Tests (`tests/test_orchestrator_and_report.py`): 11 tests | TestOrchestratorTrace (2), TestReportWriter (2), TestCaseContextModel (2), TestOrchestratorWithContext (1), TestAdversarialProbe (1), TestTraceJSON (1), TestReportFromVerifiedOnly (1) |
| LLM contract: JSON-first, reasoning stripped, parse retry | `parse_llm_json()` strips `<think>` blocks, extracts last valid JSON; `run_bounded()` with 240s timeout; graceful fallback to heuristic |
| Adversarial probe fix: integrity uses recomputed hash | Forensic agent recomputes SHA-256 over stored content vs ingest hash; claim_type based on verification result (deterministic) |

**Demo output:** Trace JSON shows per-stage mode/duration/degraded; report executive_summary from verified findings only; context saved/retrieved via API.

## Process lessons (2026-12-27)

1. **Test isolation**: FastAPI tests must override **every** session dependency the touched routes use (`get_db` sync AND `get_async_db`) — overriding only one let a test read/write the configured database file and call the real LLM. Pollution was cleaned; tests now run on a per-test SQLite file with proposals forced to the deterministic heuristic fallback (zero network, zero credits).
2. **Owner instruction (2026-12-27): before deleting anything from a database file, copy the file to `.bak` first.**
3. `scikit-learn` (dev dependency) powers the claim-only classifier in `training/eval/paired_flip.py`.
