"""Tests for Graph API endpoints (Workstream C)."""

import json

import pytest
from fastapi import status

from who_broke_it_backend.models.event import Event


@pytest.fixture(autouse=True)
def _clear_narration_cache():
    """Narration cache is module-level; tests must not see each other's chains."""
    from who_broke_it_backend.services import graph_service as graph_service_module

    graph_service_module._narration_cache.clear()
    yield
    graph_service_module._narration_cache.clear()


def make_narration_fake(calls=None, payload=None, fail=False):
    """Fake narration runner (zero network).

    Prompt-aware like the real model: the narration prompt gets a headline
    per chain event; the knowledge-graph description prompt gets entity
    descriptions and action labels derived from the FACTS nodes/edges.
    """

    async def run(prompt: str) -> str:
        if calls is not None:
            calls.append(prompt)
        if fail:
            raise RuntimeError("network down")
        if payload is not None:
            return payload if isinstance(payload, str) else json.dumps(payload)
        import re

        match = re.search(r"FACTS:\n(.*?)\n\nReturn", prompt, re.DOTALL)
        facts = json.loads(match.group(1))
        if "Label this knowledge graph" in prompt:
            return json.dumps(
                {
                    "entities": [
                        {
                            "key": node["key"],
                            "description": f"{node['node_type']} {node['name']}",
                        }
                        for node in facts["nodes"]
                    ],
                    "actions": [
                        {
                            "event_id": edge["event_id"],
                            "action": f"acted as recorded in event {edge['event_id']}",
                        }
                        for edge in facts["edges"]
                    ],
                }
            )
        return json.dumps(
            {
                "steps": [
                    {
                        "event_id": event["event_id"],
                        "headline": (
                            f"Step {event['event_id']}: recorded {event['event_type']}"
                        ),
                    }
                    for event in facts["path_events"]
                ]
            }
        )

    return run


@pytest.fixture
async def case_with_events(async_session):
    """Create a case with events for graph testing."""
    from datetime import UTC, datetime, timedelta

    from who_broke_it_backend.models.case import Case

    base_time = datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC)

    case = Case(
        name="Test Case",
        description="Test case for graph",
        status="open",
        # Matches get_current_user_optional under pytest (dev-test-user), so
        # ownership-checked endpoints accept requests in tests.
        owner_id="dev-test-user",
    )
    async_session.add(case)
    await async_session.flush()

    events = [
        Event(
            case_id=case.id,
            raw_evidence_id=1,
            timestamp=base_time,
            ingest_timestamp=base_time,
            event_type="authentication_failure",
            summary="Failed login attempt for user bob from 192.168.1.100",
            structured_data={
                "user": "bob",
                "source_ip": "192.168.1.100",
                "status": "failure",
            },
        ),
        Event(
            case_id=case.id,
            raw_evidence_id=1,
            timestamp=base_time + timedelta(minutes=5),
            ingest_timestamp=base_time,
            event_type="authentication_success",
            summary="Successful login for user bob from 192.168.1.100",
            structured_data={
                "user": "bob",
                "source_ip": "192.168.1.100",
                "status": "success",
            },
        ),
        Event(
            case_id=case.id,
            raw_evidence_id=1,
            timestamp=base_time + timedelta(minutes=10),
            ingest_timestamp=base_time,
            event_type="sensitive_access",
            summary="User bob accessed sensitive file /data/secrets.txt",
            structured_data={
                "user": "bob",
                "file": "/data/secrets.txt",
                "action": "read",
            },
        ),
    ]

    for event in events:
        async_session.add(event)
    await async_session.commit()

    return case, events


class TestGetCaseGraph:
    """Test GET /cases/{id}/graph endpoint."""

    @pytest.mark.asyncio
    async def test_get_graph_returns_nodes_and_edges(
        self, async_client, case_with_events
    ):
        """Test that get graph returns nodes and edges."""
        case, _events = case_with_events

        # First build the graph
        build_response = await async_client.post(f"/cases/{case.id}/graph/build")
        assert build_response.status_code == status.HTTP_201_CREATED

        # Get the graph
        response = await async_client.get(f"/cases/{case.id}/graph")

        assert response.status_code == status.HTTP_200_OK
        data = response.json()

        assert "case_id" in data
        assert data["case_id"] == case.id
        assert "summary" in data
        assert "nodes" in data
        assert "edges" in data

    @pytest.mark.asyncio
    async def test_get_graph_case_not_found(self, async_client):
        """Test that get graph returns 404 for nonexistent case."""
        response = await async_client.get("/cases/99999/graph")

        assert response.status_code == status.HTTP_404_NOT_FOUND

    @pytest.mark.asyncio
    async def test_get_graph_empty_case(self, async_client, case_factory):
        """Test that get graph works for case with no graph data."""
        case = await case_factory()

        response = await async_client.get(f"/cases/{case.id}/graph")

        assert response.status_code == status.HTTP_200_OK
        data = response.json()

        assert data["case_id"] == case.id
        assert data["summary"]["total_nodes"] == 0
        assert data["summary"]["total_edges"] == 0


class TestBuildCaseGraph:
    """Test POST /cases/{id}/graph/build endpoint."""

    @pytest.mark.asyncio
    async def test_build_graph_creates_nodes_and_edges(
        self, async_client, case_with_events
    ):
        """Test that build graph creates nodes and edges."""
        case, _events = case_with_events

        response = await async_client.post(f"/cases/{case.id}/graph/build")

        assert response.status_code == status.HTTP_201_CREATED
        data = response.json()

        assert data["case_id"] == case.id
        assert data["node_count"] > 0
        assert "edge_count" in data
        assert "entity_types" in data
        assert len(data["entity_types"]) > 0

    @pytest.mark.asyncio
    async def test_build_graph_case_not_found(self, async_client):
        """Test that build graph returns 404 for nonexistent case."""
        response = await async_client.post("/cases/99999/graph/build")

        assert response.status_code == status.HTTP_404_NOT_FOUND

    @pytest.mark.asyncio
    async def test_build_graph_no_events(self, async_client, case_factory):
        """Test that build graph returns 400 for case with no events."""
        case = await case_factory()

        response = await async_client.post(f"/cases/{case.id}/graph/build")

        assert response.status_code == status.HTTP_400_BAD_REQUEST


class TestFindAttackPath:
    """Test POST /cases/{id}/graph/path endpoint."""

    @pytest.mark.asyncio
    async def test_find_path_returns_path_and_gaps(
        self, async_client, case_with_events
    ):
        """Test that find path returns path with gaps."""
        case, events = case_with_events

        # Build graph first
        await async_client.post(f"/cases/{case.id}/graph/build")

        event_ids = [e.id for e in events]
        response = await async_client.post(
            f"/cases/{case.id}/graph/path",
            json={"chain_event_ids": event_ids},
        )

        assert response.status_code == status.HTTP_200_OK
        data = response.json()

        assert data["case_id"] == case.id
        assert "path_events" in data
        assert len(data["path_events"]) > 0
        assert "gaps" in data
        assert isinstance(data["gaps"], list)
        assert "techniques" in data
        assert "chain_length" in data
        assert data["chain_length"] == len(event_ids)

    @pytest.mark.asyncio
    async def test_find_path_maps_techniques(self, async_client, case_with_events):
        """Test that find path maps to ATT&CK techniques."""
        case, events = case_with_events

        await async_client.post(f"/cases/{case.id}/graph/build")

        event_ids = [e.id for e in events]
        response = await async_client.post(
            f"/cases/{case.id}/graph/path",
            json={"chain_event_ids": event_ids},
        )

        assert response.status_code == status.HTTP_200_OK
        data = response.json()

        # Should have techniques mapped
        if data["techniques"]:
            technique = data["techniques"][0]
            assert "technique_id" in technique
            assert technique["technique_id"].startswith("T")

    @pytest.mark.asyncio
    async def test_find_path_invalid_event_ids(self, async_client, case_with_events):
        """Test that find path returns 400 for invalid event IDs."""
        case, _events = case_with_events

        response = await async_client.post(
            f"/cases/{case.id}/graph/path",
            json={"chain_event_ids": [99999]},
        )

        assert response.status_code == status.HTTP_400_BAD_REQUEST


class TestGetGraphSummary:
    """Test GET /cases/{id}/graph/summary endpoint."""

    @pytest.mark.asyncio
    async def test_get_summary_returns_stats(self, async_client, case_with_events):
        """Test that get summary returns statistics."""
        case, _events = case_with_events

        # Build graph first
        await async_client.post(f"/cases/{case.id}/graph/build")

        response = await async_client.get(f"/cases/{case.id}/graph/summary")

        assert response.status_code == status.HTTP_200_OK
        data = response.json()

        assert data["case_id"] == case.id
        assert "total_nodes" in data
        assert "total_edges" in data
        assert "nodes_by_type" in data
        assert "edges_by_type" in data

    @pytest.mark.asyncio
    async def test_get_summary_case_not_found(self, async_client):
        """Test that get summary returns 404 for nonexistent case."""
        response = await async_client.get("/cases/99999/graph/summary")

        assert response.status_code == status.HTTP_404_NOT_FOUND


class TestChallengeHop:
    """Test GET /cases/{id}/graph/hop-challenge/{from}/{to} endpoint."""

    @pytest.mark.asyncio
    async def test_challenge_hop_returns_challenge_result(
        self, async_client, case_with_events
    ):
        """Test that challenge hop returns challenge result."""
        case, events = case_with_events

        # Build graph first
        await async_client.post(f"/cases/{case.id}/graph/build")

        if len(events) >= 2:
            response = await async_client.get(
                f"/cases/{case.id}/graph/hop-challenge/{events[0].id}/{events[1].id}"
            )

            assert response.status_code == status.HTTP_200_OK
            data = response.json()

            assert "has_supporting_edge" in data
            assert "supporting_event_ids" in data
            assert "gap_type" in data
            assert "alternative_explanations" in data

    @pytest.mark.asyncio
    async def test_challenge_hop_case_not_found(self, async_client):
        """Test that challenge hop returns 404 for nonexistent case."""
        response = await async_client.get("/cases/99999/graph/hop-challenge/1/2")

        assert response.status_code == status.HTTP_404_NOT_FOUND


class TestGraphOwnershipEnforcement:
    """Test that graph endpoints enforce ownership."""

    @pytest.mark.asyncio
    async def test_graph_endpoints_respect_ownership(self, async_client, case_factory):
        """Test that graph endpoints enforce case ownership."""
        # TODO: Implement once auth is fully configured
        # For now, skip this test
        pytest.skip("Auth not fully configured for ownership tests")


class TestGetAttackPathEndpoint:
    """Test GET /cases/{id}/attack-path (auto chain selection)."""

    @pytest.mark.asyncio
    async def test_attack_path_case_not_found(self, async_client):
        response = await async_client.get("/cases/99999/attack-path")
        assert response.status_code == status.HTTP_404_NOT_FOUND

    @pytest.mark.asyncio
    async def test_attack_path_no_correlations_returns_empty_chain(
        self, async_client, case_with_events
    ):
        """No correlation run -> empty chain, not an error."""
        case, _ = case_with_events
        response = await async_client.get(f"/cases/{case.id}/attack-path")
        assert response.status_code == status.HTTP_200_OK
        body = response.json()
        assert body["case_id"] == case.id
        assert body["path_events"] == []
        assert body["chain_length"] == 0

    @pytest.mark.asyncio
    async def test_select_chain_prefers_high_severity_and_caps(
        self, async_session, case_with_events
    ):
        """select_chain is severity-aware and bounded (mirrors pipeline)."""
        from datetime import UTC, datetime

        from who_broke_it_backend.models.correlation_result import CorrelationResult
        from who_broke_it_backend.models.correlation_run import CorrelationRun
        from who_broke_it_backend.models.event_correlation import EventCorrelation
        from who_broke_it_backend.models.sequence_rule import SequenceRule
        from who_broke_it_backend.services.graph_service import (
            MAX_SEQUENCE_CHAIN_EVENTS,
            GraphService,
        )

        case, events = case_with_events

        run = CorrelationRun(
            case_id=case.id,
            algorithm_version="test",
            input_hash="test-hash",
            started_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
            status="completed",
        )
        async_session.add(run)
        await async_session.flush()

        result = CorrelationResult(
            correlation_run_id=run.id,
            result_type="sequences",
            result_data_json={"sequence_count": 1},
            confidence_score=0.9,
            evidence_count=3,
            summary="test sequences",
        )
        async_session.add(result)
        await async_session.flush()

        high_rule = SequenceRule(
            rule_id="SEQ-TEST-HIGH",
            version="1.0.0",
            name="High test rule",
            description="high severity rule",
            pattern=["authentication_failure", "authentication_success"],
            time_window_seconds=600,
            min_events=2,
            severity="high",
            mitre_attack=[],
            is_active=True,
            config_json={},
        )
        low_rule = SequenceRule(
            rule_id="SEQ-TEST-LOW",
            version="1.0.0",
            name="Low test rule",
            description="low severity rule",
            pattern=["authentication_success", "sensitive_access"],
            time_window_seconds=600,
            min_events=2,
            severity="low",
            mitre_attack=[],
            is_active=True,
            config_json={},
        )
        async_session.add_all([high_rule, low_rule])
        await async_session.flush()

        # One HIGH correlation between events 0-1, one LOW between 1-2.
        async_session.add_all(
            [
                EventCorrelation(
                    case_id=case.id,
                    correlation_result_id=result.id,
                    event_id_1=events[0].id,
                    event_id_2=events[1].id,
                    correlation_type="sequence",
                    correlation_strength=0.9,
                    reasoning_text="high",
                    rule_id="SEQ-TEST-HIGH",
                ),
                EventCorrelation(
                    case_id=case.id,
                    correlation_result_id=result.id,
                    event_id_1=events[1].id,
                    event_id_2=events[2].id,
                    correlation_type="sequence",
                    correlation_strength=0.5,
                    reasoning_text="low",
                    rule_id="SEQ-TEST-LOW",
                ),
            ]
        )
        await async_session.commit()

        chain = await GraphService(async_session).select_chain(case.id)
        # HIGH events included; LOW never contributes; bounded by the cap.
        assert events[0].id in chain
        assert events[1].id in chain
        assert events[2].id not in chain
        assert len(chain) <= MAX_SEQUENCE_CHAIN_EVENTS


# ------------------------------------------------------------------ narration


@pytest.fixture
async def case_with_chain(async_session, case_with_events):
    """case_with_events seeded with a HIGH-severity sequence correlation.

    Makes GET /cases/{id}/attack-path select a non-empty chain: a run +
    sequences result + active HIGH rule + one sequence correlation between
    the first two events.
    """
    from datetime import UTC, datetime

    from who_broke_it_backend.models.correlation_result import CorrelationResult
    from who_broke_it_backend.models.correlation_run import CorrelationRun
    from who_broke_it_backend.models.event_correlation import EventCorrelation
    from who_broke_it_backend.models.sequence_rule import SequenceRule

    case, events = case_with_events

    run = CorrelationRun(
        case_id=case.id,
        algorithm_version="test",
        input_hash="test-hash",
        started_at=datetime.now(UTC),
        completed_at=datetime.now(UTC),
        status="completed",
    )
    async_session.add(run)
    await async_session.flush()

    result = CorrelationResult(
        correlation_run_id=run.id,
        result_type="sequences",
        result_data_json={"sequence_count": 1},
        confidence_score=0.9,
        evidence_count=2,
        summary="test sequences",
    )
    async_session.add(result)
    await async_session.flush()

    rule = SequenceRule(
        rule_id="SEQ-TEST-NARRATE",
        version="1.0.0",
        name="Narration test rule",
        description="high severity rule",
        pattern=["authentication_failure", "authentication_success"],
        time_window_seconds=600,
        min_events=2,
        severity="high",
        mitre_attack=[],
        is_active=True,
        config_json={},
    )
    async_session.add(rule)
    await async_session.flush()

    async_session.add(
        EventCorrelation(
            case_id=case.id,
            correlation_result_id=result.id,
            event_id_1=events[0].id,
            event_id_2=events[1].id,
            correlation_type="sequence",
            correlation_strength=0.9,
            reasoning_text="narration test",
            rule_id=rule.rule_id,
        )
    )
    await async_session.commit()
    return case, events


class TestNarrateChainService:
    """GraphService.narrate_chain: fake runners, zero network."""

    @pytest.mark.asyncio
    async def test_narration_validated_against_chain_ids(
        self, async_session, case_with_events
    ):
        """Headlines kept only for real chain ids; invented/empty dropped."""
        from who_broke_it_backend.services.graph_service import GraphService

        case, events = case_with_events
        service = GraphService(async_session)
        service.narration_runner = make_narration_fake(
            payload={
                "steps": [
                    {
                        "event_id": events[0].id,
                        "headline": "Bob mistyped a password three times",
                    },
                    {
                        "event_id": events[1].id,
                        "headline": "  The   login   then   succeeded  ",
                    },
                    {"event_id": 99999, "headline": "invented step"},  # dropped
                    {"event_id": events[2].id, "headline": "   "},  # dropped
                    {"event_id": "not-a-number", "headline": "junk"},  # dropped
                ]
            }
        )
        path_result = await service.find_attack_path(case.id, [e.id for e in events])

        narration = await service.narrate_chain(path_result["path_events"])

        assert narration == {
            str(events[0].id): "Bob mistyped a password three times",
            str(events[1].id): "The login then succeeded",
        }

    @pytest.mark.asyncio
    async def test_narration_falls_back_on_garbage(
        self, async_session, case_with_events
    ):
        """Unparseable LLM output -> None (deterministic summaries stand)."""
        from who_broke_it_backend.services.graph_service import GraphService

        case, events = case_with_events
        service = GraphService(async_session)
        service.narration_runner = make_narration_fake(payload="not json at all")
        path_result = await service.find_attack_path(case.id, [e.id for e in events])

        narration = await service.narrate_chain(path_result["path_events"])

        assert narration is None

    @pytest.mark.asyncio
    async def test_narration_falls_back_on_runner_failure(
        self, async_session, case_with_events
    ):
        """A crashing runner must never break the endpoint path."""
        from who_broke_it_backend.services.graph_service import GraphService

        case, events = case_with_events
        service = GraphService(async_session)
        service.narration_runner = make_narration_fake(fail=True)
        path_result = await service.find_attack_path(case.id, [e.id for e in events])

        narration = await service.narrate_chain(path_result["path_events"])

        assert narration is None

    @pytest.mark.asyncio
    async def test_narration_without_runner_and_without_key_is_none(
        self, async_session, case_with_events, monkeypatch
    ):
        """No injected runner + no API key -> None, no LLM machinery touched."""
        from who_broke_it_backend.config import settings
        from who_broke_it_backend.services.graph_service import GraphService

        case, events = case_with_events
        monkeypatch.setattr(settings, "adaption_api_key", "", raising=False)
        service = GraphService(async_session)
        path_result = await service.find_attack_path(case.id, [e.id for e in events])

        narration = await service.narrate_chain(path_result["path_events"])

        assert narration is None

    @pytest.mark.asyncio
    async def test_narration_cache_second_call_skips_runner(
        self, async_session, case_with_events
    ):
        """Same chain twice -> one LLM call; the cache serves the repeat."""
        from who_broke_it_backend.services.graph_service import GraphService

        case, events = case_with_events
        calls: list[str] = []
        service = GraphService(async_session)
        service.narration_runner = make_narration_fake(calls)
        path_result = await service.find_attack_path(case.id, [e.id for e in events])

        first = await service.narrate_chain(path_result["path_events"])
        second = await service.narrate_chain(path_result["path_events"])

        assert len(calls) == 1
        assert first == second
        assert first is not None


class TestAttackPathNarrationEndpoint:
    """GET /cases/{id}/attack-path carries optional narration (additive)."""

    @pytest.mark.asyncio
    async def test_narration_present_and_cached_across_calls(
        self, async_client, case_with_chain, monkeypatch
    ):
        """Valid narration appears in the response; the 2nd GET uses the cache."""
        from who_broke_it_backend.services import graph_service as graph_service_module

        case, _events = case_with_chain
        calls: list[str] = []
        monkeypatch.setattr(
            graph_service_module,
            "_default_narration_runner",
            lambda: make_narration_fake(calls),
        )

        first = await async_client.get(f"/cases/{case.id}/attack-path")
        assert first.status_code == status.HTTP_200_OK
        body = first.json()
        assert body["chain_length"] >= 2
        assert body["path_events"], "chain must be non-empty"
        assert body["narration"], "narration map must be present"
        assert set(body["narration"]) <= {
            str(e["event_id"]) for e in body["path_events"]
        }
        assert all(isinstance(h, str) and h for h in body["narration"].values())

        second = await async_client.get(f"/cases/{case.id}/attack-path")
        assert second.status_code == status.HTTP_200_OK
        assert second.json()["narration"] == body["narration"]
        # The endpoint now also runs the knowledge-graph description pass on
        # the same runner; the cache guarantee is about the NARRATION pass:
        # exactly one narration prompt for two GETs (the rest is served from
        # the cache).
        narration_calls = [c for c in calls if "headline per step" in c]
        assert len(narration_calls) == 1, (
            "second GET must be served from the narration cache"
        )

    @pytest.mark.asyncio
    async def test_narration_none_on_garbage_endpoint_still_ok(
        self, async_client, case_with_chain, monkeypatch
    ):
        """Garbage LLM output -> narration None, chain still fully returned."""
        from who_broke_it_backend.services import graph_service as graph_service_module

        case, _events = case_with_chain
        monkeypatch.setattr(
            graph_service_module,
            "_default_narration_runner",
            lambda: make_narration_fake(payload="complete nonsense"),
        )

        response = await async_client.get(f"/cases/{case.id}/attack-path")
        assert response.status_code == status.HTTP_200_OK
        body = response.json()
        assert body["narration"] is None
        assert body["path_events"], "deterministic chain unaffected"
        assert body["chain_length"] == len(body["path_events"])

    @pytest.mark.asyncio
    async def test_narration_none_when_no_runner_available(
        self, async_client, case_with_chain, monkeypatch
    ):
        """No key configured -> narration None, endpoint unchanged otherwise."""
        from who_broke_it_backend.services import graph_service as graph_service_module

        case, _events = case_with_chain
        monkeypatch.setattr(
            graph_service_module,
            "_default_narration_runner",
            lambda max_tokens=None: None,
        )

        response = await async_client.get(f"/cases/{case.id}/attack-path")
        assert response.status_code == status.HTTP_200_OK
        body = response.json()
        assert body["narration"] is None
        assert body["chain_length"] >= 2

    @pytest.mark.asyncio
    async def test_empty_chain_has_no_narration(self, async_client, case_with_events):
        """No correlations -> empty chain and narration None (not an error)."""
        case, _events = case_with_events
        response = await async_client.get(f"/cases/{case.id}/attack-path")
        assert response.status_code == status.HTTP_200_OK
        body = response.json()
        assert body["path_events"] == []
        assert body["narration"] is None


class TestGraphTriplets:
    """Deterministic actor→action→target derivation for the knowledge graph."""

    def _events(self, *entity_sets):
        return [
            {"event_id": i + 1, "event_type": "t", "entities": list(es)}
            for i, es in enumerate(entity_sets)
        ]

    def test_actor_target_ranking(self):
        from who_broke_it_backend.services.graph_service import derive_graph_triplets

        events = self._events(
            [
                {"node_type": "host", "name": "WS-014"},
                {"node_type": "user", "name": "bob"},
            ]
        )
        nodes, edges = derive_graph_triplets(events)
        assert len(nodes) == 2
        assert len(edges) == 1
        # user outranks host as the actor
        assert edges[0]["source"] == "user:bob"
        assert edges[0]["target"] == "host:WS-014"
        assert edges[0]["event_ids"] == [1]

    def test_repeated_pair_merges_events(self):
        from who_broke_it_backend.services.graph_service import derive_graph_triplets

        user = {"node_type": "user", "name": "bob"}
        host = {"node_type": "host", "name": "WS-014"}
        events = self._events([user, host], [user, host], [user, host])
        nodes, edges = derive_graph_triplets(events)
        assert len(nodes) == 2
        assert len(edges) == 1
        assert edges[0]["event_ids"] == [1, 2, 3]

    def test_single_entity_node_no_edge(self):
        from who_broke_it_backend.services.graph_service import derive_graph_triplets

        nodes, edges = derive_graph_triplets(
            self._events([{"node_type": "ip", "name": "10.0.0.1"}])
        )
        assert len(nodes) == 1
        assert edges == []


class TestDescribeGraph:
    """LLM hover labels: validation, fallback, caching (fake runner, offline)."""

    def _events(self):
        return [
            {
                "event_id": 1,
                "event_type": "email_received",
                "entities": [
                    {"node_type": "user", "name": "bob"},
                    {"node_type": "email", "name": "attacker@evil.xyz"},
                ],
            },
            {
                "event_id": 2,
                "event_type": "process_start",
                "entities": [
                    {"node_type": "user", "name": "bob"},
                    {"node_type": "host", "name": "WS-014"},
                ],
            },
        ]

    @pytest.fixture
    def graph_service(self):
        from who_broke_it_backend.services.graph_service import GraphService

        service = GraphService.__new__(GraphService)
        service.narration_runner = None
        return service

    def _reset_cache(self):
        from who_broke_it_backend.services.graph_service import _graph_desc_cache

        _graph_desc_cache.clear()

    @pytest.mark.asyncio
    async def test_valid_labels_accepted_and_clamped(self, graph_service):
        self._reset_cache()

        async def runner(prompt):
            return (
                '{"entities": [{"key": "user:bob", "description": "Finance principal, '
                'owner of workstation WS-014"}], '
                '"actions": [{"event_id": 1, "action": "received a message"}, '
                '{"event_id": 99, "action": "invented step"}]}'
            )

        graph_service.narration_runner = runner
        result = await graph_service.describe_graph(self._events())
        assert result is not None
        assert result["entity_descriptions"]["user:bob"].startswith("Finance principal")
        # invented event id dropped
        assert result["actions"] == {"1": "received a message"}

    @pytest.mark.asyncio
    async def test_garbage_returns_none(self, graph_service):
        self._reset_cache()

        async def runner(prompt):
            return "not json at all"

        graph_service.narration_runner = runner
        assert await graph_service.describe_graph(self._events()) is None

    @pytest.mark.asyncio
    async def test_runner_crash_returns_none(self, graph_service):
        self._reset_cache()

        async def runner(prompt):
            raise RuntimeError("llm down")

        graph_service.narration_runner = runner
        assert await graph_service.describe_graph(self._events()) is None

    @pytest.mark.asyncio
    async def test_cached_second_call_does_not_reinvoke(self, graph_service):
        self._reset_cache()
        calls = []

        async def runner(prompt):
            calls.append(1)
            return (
                '{"entities": [{"key": "user:bob", "description": "Principal"}], '
                '"actions": [{"event_id": 1, "action": "received a message"}]}'
            )

        graph_service.narration_runner = runner
        first = await graph_service.describe_graph(self._events())
        second = await graph_service.describe_graph(self._events())
        assert first == second
        assert len(calls) == 1


class TestSeverityAwareGraph:
    """Edge severity + chained triplets (orphan-process fix)."""

    def _events(self, severities=None):
        base = [
            {
                "event_id": 1,
                "event_type": "process_start",
                "entities": [
                    {"node_type": "user", "name": "bob"},
                    {"node_type": "process", "name": "AcroRd32.exe"},
                    {"node_type": "host", "name": "WS-014"},
                ],
            },
            {
                "event_id": 2,
                "event_type": "process_start",
                "entities": [
                    {"node_type": "user", "name": "bob"},
                    {"node_type": "process", "name": "powershell.exe"},
                    {"node_type": "host", "name": "WS-014"},
                ],
            },
            {
                "event_id": 3,
                "event_type": "ids_alert",
                "entities": [
                    {"node_type": "ip_address", "name": "10.1.14.52"},
                    {"node_type": "ip_address", "name": "185.234.72.19"},
                ],
                "structured_data": {"src_ip": "10.1.14.52", "dst_ip": "185.234.72.19"},
            },
            {
                "event_id": 4,
                "event_type": "authentication_success",
                "entities": [{"node_type": "domain", "name": "ACME-CORP.LOCAL"}],
            },
        ]
        if severities:
            for event in base:
                event["severity_by_event"] = {
                    str(event["event_id"]): severities.get(event["event_id"], "low")
                    for event in base
                }
        return base

    def test_processes_no_longer_orphaned(self):
        from who_broke_it_backend.services.graph_service import derive_graph_triplets

        nodes, edges = derive_graph_triplets(self._events())
        keys = {n["key"] for n in nodes}
        connected = {e["source"] for e in edges} | {e["target"] for e in edges}
        orphans = keys - connected
        # EVERY node participates in at least one edge now.
        assert not orphans, orphans
        # The kill chain is explicit: bob -> AcroRd32.exe -> WS-014.
        pair_set = {(e["source"], e["target"]) for e in edges}
        assert ("user:bob", "process:AcroRd32.exe") in pair_set
        assert ("process:AcroRd32.exe", "host:WS-014") in pair_set
        # Network direction from structured data: src IP -> C2 IP.
        assert ("ip_address:10.1.14.52", "ip_address:185.234.72.19") in pair_set
        # Single-entity auth event links to the previous actor.
        assert ("ip_address:10.1.14.52", "domain:ACME-CORP.LOCAL") in pair_set or (
            ("host:WS-014", "domain:ACME-CORP.LOCAL") in pair_set
        )

    def test_edge_severity_is_max_of_contributing_events(self):
        from who_broke_it_backend.services.graph_service import derive_graph_triplets

        severities = {1: "high", 2: "critical", 3: "high", 4: "medium"}
        _nodes, edges = derive_graph_triplets(self._events(severities))
        by_pair = {(e["source"], e["target"]): e for e in edges}
        bob_acro = by_pair.get(("user:bob", "process:AcroRd32.exe"))
        assert bob_acro is not None and bob_acro["severity"] == "high"
        # event 2 is critical -> edges fed by it are critical
        bob_ps = by_pair.get(("user:bob", "process:powershell.exe"))
        assert bob_ps is not None and bob_ps["severity"] == "critical"
        # event 4 (medium) feeds the domain link
        domain_edges = [e for e in edges if e["target"] == "domain:ACME-CORP.LOCAL"]
        assert domain_edges and domain_edges[0]["severity"] == "medium"

    def test_without_severities_everything_is_low(self):
        from who_broke_it_backend.services.graph_service import derive_graph_triplets

        _nodes, edges = derive_graph_triplets(self._events())
        assert all(e["severity"] == "low" for e in edges)
