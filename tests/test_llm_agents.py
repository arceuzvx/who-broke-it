"""Tests for Phase A: LLM interpretation layered on the heuristic agents.

Behavioural / Attack Path / Skeptic get an optional LLM runner that interprets
the deterministic facts. The verifier gate stays code-only. All tests inject a
fake runner — zero network, zero API cost.
"""

import json

import pytest

from who_broke_it_backend.agents.attack_path_agent import AttackPathAgent
from who_broke_it_backend.agents.behavioural_agent import BehaviouralAgent
from who_broke_it_backend.agents.llm_support import (
    clamp_confidence,
    clamp_evidence_ids,
    llm_enabled,
    parse_llm_json,
    serialise_facts,
)
from who_broke_it_backend.agents.schemas import (
    AgentTask,
    SkepticValidationRequest,
)
from who_broke_it_backend.agents.skeptic_agent import SkepticAgent
from who_broke_it_backend.models.case import Case
from who_broke_it_backend.models.raw_evidence import RawEvidence


@pytest.fixture
def case_with_evidence(db_session):
    """A case with one piece of evidence (sync fixture for heuristic agents)."""
    case = Case(name="LLM agent test case")
    db_session.add(case)
    db_session.flush()
    evidence = RawEvidence(
        case_id=case.id,
        source_type="test",
        source_id="llm-test",
        content_text="synthetic log content",
        sha256_hash="llm-test-digest",
        is_immutable=True,
    )
    db_session.add(evidence)
    db_session.commit()
    db_session.refresh(evidence)
    return case, evidence


def fake_runner(payload: dict | str, calls: list | None = None):
    text = payload if isinstance(payload, str) else json.dumps(payload)

    async def run(prompt: str) -> str:
        if calls is not None:
            calls.append(prompt)
        return text

    return run


def make_task(case_id: int, params: dict) -> AgentTask:
    return AgentTask(
        task_id="t-1",
        agent_type="test",
        case_id=case_id,
        description="test",
        parameters=params,
    )


def seeded_behavioural_agent(
    db_session, case_id: int, evidence_id: int
) -> BehaviouralAgent:
    """Agent pre-seeded with a deterministic heuristic response to interpret."""
    agent = BehaviouralAgent(db_session)
    canned = {
        "entity_id": None,
        "anomaly_count": 1,
        "anomaly_scores": [{"event_type": "rare_op", "score": 0.9, "count": 1}],
        "behavioural_patterns": ["heuristic pattern"],
        "deviations_from_baseline": ["heuristic deviation"],
        "evidence_ids": [evidence_id],
        "confidence_score": 0.4,
    }
    agent._deterministic_response = canned
    return agent


# ------------------------------------------------------------------- clamps


def test_clamp_evidence_ids_drops_hallucinations():
    assert clamp_evidence_ids([1, 2, "3", 999, "abc", 1], {1, 2, 3}) == [1, 2, 3]


def test_clamp_confidence_caps_at_schema_max():
    assert clamp_confidence(0.99) == 0.9
    assert clamp_confidence("junk") == 0.5
    assert clamp_confidence(-1) == 0.0


def test_serialise_facts_truncates_large_blocks():
    facts = {"blob": "x" * 50_000}
    assert len(serialise_facts(facts)) < 13_000


def test_parse_llm_json_tolerates_fences_and_think():
    text = '<think\nhidden reasoning\n/think\n```json\n{"a": 1}\n```'
    assert parse_llm_json(text) == {"a": 1}


def test_parse_llm_json_prefers_last_balanced_object():
    """Reasoning models emit thinking-with-braces before the final answer."""
    text = (
        "Thinking Process:\n"
        '1. Analyse the request: {"constraint": "exact"}\n'
        '2. The counts are {"count": 1, "nested": {"x": 2}}\n'
        'Final answer: {"behavioural_patterns": ["final"], "confidence_score": 0.7}\n'
    )
    assert parse_llm_json(text) == {
        "behavioural_patterns": ["final"],
        "confidence_score": 0.7,
    }


# --------------------------------------------------------------- behavioural


@pytest.mark.asyncio
async def test_behavioural_llm_interprets_and_clamps(db_session, case_with_evidence):
    case, evidence = case_with_evidence
    agent = BehaviouralAgent(db_session)
    agent.llm_runner = fake_runner(
        {
            "behavioural_patterns": [
                "LLM-authored pattern citing evt evidence",
            ],
            "deviations_from_baseline": ["Off-hours principal activity"],
            "confidence_score": 0.99,  # must clamp to 0.9
            "evidence_ids": [evidence.id, 9999],  # 9999 must be dropped
        }
    )
    agent.model_name = "test-model"

    response = await agent._maybe_llm_interpret(
        BehaviouralAnalysisResponseStub(agent, case, evidence)
    )
    assert response.llm_interpreted is True
    assert response.model_name == "test-model"
    assert response.behavioural_patterns == ["LLM-authored pattern citing evt evidence"]
    assert response.confidence_score == 0.9
    assert response.evidence_ids == [evidence.id]


def BehaviouralAnalysisResponseStub(agent, case, evidence):
    """Build the deterministic response the heuristic stage would produce."""
    from who_broke_it_backend.agents.schemas import BehaviouralAnalysisResponse

    return BehaviouralAnalysisResponse(
        anomaly_count=1,
        anomaly_scores=[{"event_type": "rare_op", "score": 0.9, "count": 1}],
        behavioural_patterns=["heuristic pattern"],
        deviations_from_baseline=["heuristic deviation"],
        evidence_ids=[evidence.id],
        confidence_score=0.4,
    )


@pytest.mark.asyncio
async def test_behavioural_falls_back_on_garbage_llm_output(
    db_session, case_with_evidence
):
    _, evidence = case_with_evidence
    agent = BehaviouralAgent(db_session)
    agent.llm_runner = fake_runner("this is not json at all")

    response = await agent._maybe_llm_interpret(
        BehaviouralAnalysisResponseStub(agent, None, evidence)
    )
    assert response.llm_interpreted is False
    assert response.behavioural_patterns == ["heuristic pattern"]


@pytest.mark.asyncio
async def test_behavioural_falls_back_on_runner_failure(db_session, case_with_evidence):
    _, evidence = case_with_evidence

    async def failing_runner(prompt: str) -> str:
        raise RuntimeError("network down")

    agent = BehaviouralAgent(db_session)
    agent.llm_runner = failing_runner

    response = await agent._maybe_llm_interpret(
        BehaviouralAnalysisResponseStub(agent, None, evidence)
    )
    assert response.llm_interpreted is False
    assert response.confidence_score == 0.4


@pytest.mark.asyncio
async def test_behavioural_without_runner_stays_heuristic(
    db_session, case_with_evidence
):
    _, evidence = case_with_evidence
    agent = BehaviouralAgent(db_session)  # no llm_runner

    response = await agent._maybe_llm_interpret(
        BehaviouralAnalysisResponseStub(agent, None, evidence)
    )
    assert response.llm_interpreted is False


# ----------------------------------------------------------------- skeptic


@pytest.mark.asyncio
async def test_skeptic_llm_challenges_claim(db_session, case_with_evidence):
    case, evidence = case_with_evidence
    agent = SkepticAgent(db_session)
    agent.llm_runner = fake_runner(
        {
            "is_valid": False,
            "contradictions": [
                (
                    "Claim asserts compromise but the evidence shows a single "
                    "failed login; overreach."
                )
            ],
            "alternative_explanations": ["Benign retry after typo"],
            "confidence_score": 0.7,
            "rationale": "Evidence covers only authentication events.",
            "contradictory_evidence_ids": [evidence.id, 12345],
        }
    )
    request = SkepticValidationRequest(
        case_id=case.id,
        claim="bob was compromised and data was exfiltrated",
        supporting_evidence_ids=[evidence.id],
    )
    response = await agent._maybe_llm_interpret(
        request, SkepticValidationResponseStub(request)
    )
    assert response.llm_interpreted is True
    assert response.is_valid is False
    assert any("overreach" in c for c in response.contradictions)
    assert response.contradictory_evidence_ids == [evidence.id]
    assert response.confidence_score == 0.7


def SkepticValidationResponseStub(request):
    from who_broke_it_backend.agents.schemas import SkepticValidationResponse

    return SkepticValidationResponse(
        claim=request.claim,
        is_valid=True,
        evidence_count=len(request.supporting_evidence_ids),
    )


# --------------------------------------------------------------- attack path


@pytest.mark.asyncio
async def test_attack_path_llm_filters_invalid_techniques(
    db_session, case_with_evidence
):
    _case, evidence = case_with_evidence
    agent = AttackPathAgent(db_session)
    agent.llm_runner = fake_runner(
        {
            "mitre_techniques": [
                {
                    "technique_id": "T1078",
                    "name": "Valid Accounts",
                    "rationale": "login events",
                },
                {"technique_id": "NOT-MITRE", "name": "bad", "rationale": "drop me"},
            ],
            "narrative": "Chain: failed logins then privileged access.",
            "confidence_score": 0.6,
            "evidence_ids": [evidence.id],
        }
    )
    response = await agent._maybe_llm_interpret(AttackPathResponseStub(evidence))
    assert response.llm_interpreted is True
    assert [t["technique_id"] for t in response.mitre_techniques] == ["T1078"]
    assert response.rationale.startswith("Chain:")


def AttackPathResponseStub(evidence):
    from who_broke_it_backend.agents.schemas import AttackPathAnalysisResponse

    return AttackPathAnalysisResponse(
        path_events=[{"event_id": 1, "summary": "login"}],
        correlations=[],
        entity_relationships=[],
        evidence_ids=[evidence.id],
        confidence_score=0.3,
    )


# ------------------------------------------------------------- configuration


def test_llm_disabled_without_api_key(monkeypatch):
    monkeypatch.delenv("ADAPTION_API_KEY", raising=False)
    from who_broke_it_backend.config import settings

    with pytest.MonkeyPatch.context() as m:
        m.setattr(settings, "adaption_api_key", "", raising=False)
        assert llm_enabled() is False
