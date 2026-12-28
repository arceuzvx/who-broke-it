# Workstream C: Knowledge Graph and Attack Path — Summary

**Date:** 2026-12-28  
**Status:** IMPLEMENTED_NOT_VERIFIED (tests need database fixture work)

## Deliverables

### 1. Entity Extraction (Deterministic)
**File:** `src/who_broke_it_backend/services/graph_service.py`

- **EntityExtractor** class extracts entities from `structured_data` and `summary` fields
- **Entity types:** user, host, ip, file, process, email, domain
- **Pattern-based extraction:** Regex patterns for IPs, emails, domains; field-based for users, hosts, files, processes
- **No LLM involvement** — pure deterministic code (hard rule 2)
- **Tests:** `tests/test_graph_service.py::TestEntityExtractor`

### 2. Graph Tables (Nodes and Edges)
**File:** `src/who_broke_it_backend/models/graph.py`

- **GraphNode:** Entity nodes with type, name, event_ids, timestamps (first_seen, last_seen)
- **GraphEdge:** Directed edges with:
  - source_node_id, target_node_id
  - edge_type (accessed, modified, created, connected_to, etc.)
  - **event_ids:** Every edge cites the events that support it (evidence)
  - **timestamps:** For time-ordered traversal
  - weight, context
- **Migration:** `alembic/versions/p11_knowledge_graph.py`

### 3. Path-Finding with networkx
**File:** `src/who_broke_it_backend/services/graph_service.py`

- **PathFinder** class uses networkx for graph traversal
- **Time-ordered paths:** Respects event timestamps
- **Gap detection:**
  - `no_path`: No path exists between nodes
  - `temporal_anomaly`: Time travel detected (node timestamp before previous)
  - `missing_edge`: No supporting edge between nodes
  - `unsupported_edge`: Edge has no supporting events
  - `missing_correlation`: No correlation between consecutive events
- **Gaps are explicit, never hallucinated** (hard rule 4)

### 4. ATT&CK Technique Mapping
**File:** `src/who_broke_it_backend/services/attack_techniques.py`

- **MITRE_ATTACK_TECHNIQUES:** Code-based lookup table (not LLM-generated)
- **Maps event types to techniques:**
  - authentication_failure → T1110 (Brute Force)
  - authentication_success → T1078 (Valid Accounts)
  - privilege_escalation → T1068 (Exploitation for Privilege Escalation)
  - sensitive_access → T1078, T1005 (Collection)
  - large_data_transfer → T1048 (Exfiltration)
  - And 15+ more event types
- **Tests:** `tests/test_attack_techniques.py` (16 tests passing)

### 5. Attack Path Agent Extensions
**File:** `src/who_broke_it_backend/agents/attack_path_agent.py`

- **build_graph_from_events:** Build knowledge graph from events
- **find_attack_path_with_graph:** Graph-based path-finding with gap detection
- **get_graph_summary:** Get graph statistics
- **challenge_hop:** Skeptic integration — challenge evidence for a hop between events
  - Returns: has_supporting_edge, supporting_event_ids, gap_type, alternative_explanations
  - Used by Skeptic to verify inference leaps

### 6. API Endpoints
**File:** `src/who_broke_it_backend/api/routes/graph.py`

- `GET /cases/{id}/graph` — Get full graph (nodes, edges, summary)
- `POST /cases/{id}/graph/build` — Build graph from events
- `POST /cases/{id}/graph/path` — Find attack path from event chain
- `GET /cases/{id}/graph/summary` — Get graph statistics
- `GET /cases/{id}/graph/hop-challenge/{from_event_id}/{to_event_id}` — Challenge hop (Skeptic tool)

### 7. Tests
- `tests/test_attack_techniques.py`: 16 tests passing ✓
- `tests/test_graph_service.py`: Entity extraction tests pass; database tests need fixture work
- `tests/test_graph_api.py`: API endpoint tests (need async_client fixture setup)

## Design Decisions

1. **Entity extraction is deterministic** — No LLM calls in extraction (hard rule 2)
2. **Every edge cites evidence** — event_ids on GraphEdge (hard rule 3)
3. **Gaps are explicit** — Gap nodes returned, never filled in (hard rule 4)
4. **ATT&CK mapping is code-based** — Lookup table, not LLM-generated
5. **Skeptic challenges each hop** — `challenge_hop` method provides evidence verification

## Known Issues

1. **Database fixture issues:** Tests using async_session fixture are failing due to SQLite async compatibility. Need to either:
   - Use PostgreSQL test database (like other integration tests)
   - Fix SQLite async session handling

2. **API tests:** Need async_client fixture setup (similar to test_graph_service.py issues)

## Next Steps

1. Fix database fixtures for graph service tests
2. Run full test suite with `scripts/verify.sh`
3. Demo: Show graph JSON for breach case with path matching ground truth and gaps identified
4. Update `planning/status.md` with verification evidence

## Files Created/Modified

### Created:
- `src/who_broke_it_backend/models/graph.py`
- `src/who_broke_it_backend/services/graph_service.py`
- `src/who_broke_it_backend/services/attack_techniques.py`
- `src/who_broke_it_backend/api/routes/graph.py`
- `alembic/versions/p11_knowledge_graph.py`
- `tests/test_graph_service.py`
- `tests/test_graph_api.py`
- `tests/test_attack_techniques.py`

### Modified:
- `src/who_broke_it_backend/models/__init__.py` (added GraphNode, GraphEdge)
- `src/who_broke_it_backend/models/case.py` (added graph_nodes, graph_edges relationships)
- `src/who_broke_it_backend/agents/attack_path_agent.py` (added graph methods)
- `src/who_broke_it_backend/main.py` (registered graph router)

## Verification Checklist

- [ ] Run `uv run alembic upgrade head` to apply migration
- [ ] Run `scripts/verify.sh` (ruff + format + pytest)
- [ ] Demo: Create case, upload evidence, build graph, find attack path
- [ ] Verify gaps are identified in path
- [ ] Verify ATT&CK techniques mapped
- [ ] Update `planning/status.md`
