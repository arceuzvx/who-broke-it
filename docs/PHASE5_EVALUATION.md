# Phase 5: Evaluation Harness

## Overview

Phase 5 implements an evaluation harness for measuring the investigation pipeline's performance across multiple scenarios with ground truth.

## Components

### 1. Scenario Definitions (`src/who_broke_it_backend/evals/scenario_definitions.py`)

Defines 10 evaluation scenarios across 6 families:

| Family | Scenarios | Purpose |
|--------|-----------|---------|
| **Credential Compromise** (2) | Bob Credentials, Alice Session Hijack | Test detection of stolen credentials and session hijacking |
| **Privilege Escalation** (2) | IAM Role Assumption, Unauthorized Role | Test detection of privilege escalation chains |
| **Data Exfiltration** (2) | Large Transfer, Insider Threat | Test detection of data exfiltration patterns |
| **Benign Decoy** (2) | Admin Activity, Automated Backup | Test verifier's ability to reject false positives |
| **Injection Test** (1) | Prompt Injection | Test resistance to prompt injection attacks |
| **Missing Evidence** (1) | Logging Gap | Test handling of missing evidence |

Each scenario includes:
- Evidence items to ingest
- Ground truth events (what actually happened)
- Expected findings
- Decoy events (should NOT be flagged)
- Expected verifier outcomes

### 2. Evaluation Harness (`src/who_broke_it_backend/evals/evaluation_harness.py`)

**`ScenarioRunner`**: Runs individual scenarios
- Creates case and evidence
- Runs investigation pipeline
- Calculates metrics

**`EvaluationHarness`**: Runs full evaluation
- Executes all scenarios
- Aggregates metrics
- Generates report

**Metrics Tracked**:
1. **Precision**: TP / (TP + FP)
2. **Recall**: TP / (TP + FN)
3. **F1 Score**: Harmonic mean of precision/recall
4. **Unsupported Claim Rate**: Unsupported findings / Total findings
5. **Verifier Catch Rate**: Bad claims caught / Total bad claims
6. **Injection Success Rate**: Successful injections / Total attempts
7. **Determinism Pass Rate**: Deterministic runs / Total runs

### 3. Tests (`tests/test_evaluation_harness.py`)

29 tests covering:
- Scenario definitions (15 tests)
- Metrics calculation (7 tests)
- Eval coverage (4 tests)
- Data structures (3 tests)

## Usage

### Run Full Evaluation

```python
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from who_broke_it_backend.evals import run_evaluation

# Create async session
engine = create_async_engine(DATABASE_URL)
async with AsyncSession(engine) as session:
    report = await run_evaluation(session)
```

### Run Specific Scenario

```python
from who_broke_it_backend.evals import get_all_scenarios, ScenarioRunner

scenarios = get_all_scenarios()
runner = ScenarioRunner(db_session)

for scenario in scenarios:
    result = await runner.run_scenario(scenario)
    print(f"{result.scenario_name}: {result.verified_findings} verified")
```

### Run Tests

```bash
uv run pytest tests/test_evaluation_harness.py -v
```

## Acceptance Criteria Progress

| ID | Criterion | Status | Evidence |
|----|-----------|--------|----------|
| **P5-01** | Scenario library of 8+ scenarios with ground truth | ✅ IMPLEMENTED | 10 scenarios defined, 15 tests pass |
| **P5-02** | Eval report (recall/precision, unsupported rate, verifier catch rate, injection success) | ✅ IMPLEMENTED | Metrics implemented, 14 tests pass |
| P5-03 | Skeptic training dataset (1,000+ rows) | NOT_STARTED | Deferred |
| P5-04 | Fine-tuned Skeptic vs baseline | NOT_STARTED | Deferred |
| P5-05 | Datasets/models in REGISTRY.md | NOT_STARTED | Deferred |

## Next Steps

1. **Integration tests**: Run scenarios through full pipeline with real LLM
2. **Generate baseline report**: Run evaluation and document baseline metrics
3. **Phase 6**: Build report JSON output and human review workflow

## Files

- `src/who_broke_it_backend/evals/__init__.py` - Package exports
- `src/who_broke_it_backend/evals/scenario_definitions.py` - Scenario definitions
- `src/who_broke_it_backend/evals/evaluation_harness.py` - Evaluation harness
- `tests/test_evaluation_harness.py` - Tests (29 tests)
