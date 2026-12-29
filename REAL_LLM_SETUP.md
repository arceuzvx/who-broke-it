# Real LLM Setup — Who Broke It Backend

## Quick Start

Your system is **already configured** to use real LLMs (Qwen 3.5 397B) via Adaption Labs!

## Current Configuration ✅

```bash
# .env file (already configured)
ADAPTION_API_KEY=sk-...xxxxx (masked - see .env)
ADAPTION_BASE_URL=https://api.prod.adaptionlabs.ai/api/v1
```

## Model Configuration

All agents use **Qwen 3.5 397B** by default (configured in `config.py`):

```python
adaption_model_default: str = "qwen3.5-397b"
adaption_model_behavioural: str = "qwen3.5-397b"
adaption_model_forensic: str = "qwen3.5-397b"
adaption_model_attack_path: str = "qwen3.5-397b"
adaption_model_skeptic: str = "qwen3.5-397b"
```

## LiteLLM Integration ✅

The system uses **LiteLLM** as the adapter layer:

```python
# src/who_broke_it_backend/agents/model_factory.py
from google.adk.models.lite_llm import LiteLlm


def get_model(role: str) -> LiteLlm:
    model_name = settings.adaption_model_for(role)

    return LiteLlm(
        model=f"openai/{model_name}",  # LiteLLM's OpenAI-compatible adapter
        api_base=settings.adaption_base_url,
        api_key=settings.adaption_api_key,
    )
```

The `f"openai/{model_name}"` prefix is LiteLLM's syntax for using their OpenAI-compatible adapter to call Adaption's API.

## Test Scripts

### 1. Simple Connectivity Test

```bash
uv run scripts/demo_real_llm_with_tools.py
```

This demonstrates:
- Real Qwen 3.5 397B model connectivity
- ADK agent execution
- Tool calling framework

### 2. Full Pipeline Test

```bash
uv run scripts/test_real_llm_pipeline.py
```

This runs the complete investigation pipeline with real LLM calls.

## Test Results

```
✓ API Key: Configured (***bca9)
✓ Base URL: https://api.prod.adaptionlabs.ai/api/v1
✓ Model: qwen3.5-397b
✓ Model loaded: openai/qwen3.5-397b
✓ Real LLM (Qwen 3.5 397B) successfully called tools!
✓ Adaption API integration working!
```

## FakeLlm vs Real LLM

| Component | FakeLlm | Real LLM (LiteLLM + Adaption) |
|-----------|---------|-------------------------------|
| **Purpose** | Unit tests only | Production use |
| **Location** | `tests/test_fake_model.py` | `agents/model_factory.py` |
| **API Key** | Not required | Required (from `.env`) |
| **Network** | Offline | Calls Adaption API |
| **Model** | Canned responses | Qwen 3.5 397B |
| **Cost** | Free | Adaption API credits |
| **Usage** | `FakeLlm()` | `get_model(role)` |

## When is FakeLlm Used?

**Only in unit tests** that need offline execution:
- `tests/test_fake_model.py` — Tests FakeLlm itself
- `tests/test_pipeline_e2e.py` — Some determinism tests

**Production code always uses real models** via `get_model()` from `model_factory.py`.

## Changing Models

To use a different Adaption model, update `.env`:

```bash
# Override default model
ADAPTION_MODEL_BEHAVIOURAL=qwen3.5-397b
ADAPTION_MODEL_FORENSIC=qwen3.5-397b
# etc.
```

Or update `config.py` defaults.

## Verification

Run the spike tests to verify real API integration:

```bash
# Integration tests (require API key)
uv run pytest tests/test_adk_spike.py::TestAdkAdaptionIntegration::test_adk_llm_agent_completes_tool_call -v

# Should show:
# ✓ Model created: openai/qwen3.5-397b
# ✓ Agent response: [real response from Qwen]
```

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│  Agent Code (behavioural_agent.py, etc.)                │
│  - Uses get_model(role) from model_factory.py          │
└────────────────┬────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────┐
│  Model Factory (model_factory.py)                       │
│  - Returns LiteLlm instance                             │
│  - Configures Adaption API key + base URL               │
└────────────────┬────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────┐
│  LiteLLM (google.adk.models.lite_llm.LiteLlm)          │
│  - OpenAI-compatible adapter                            │
│  - Translates ADK calls to OpenAI format                │
└────────────────┬────────────────────────────────────────┘
                 │
                 ▼
┌─────────────────────────────────────────────────────────┐
│  Adaption Labs API (api.prod.adaptionlabs.ai)          │
│  - Qwen 3.5 397B model                                  │
│  - OpenAI-compatible endpoint                           │
└─────────────────────────────────────────────────────────┘
```

## Troubleshooting

### "ADAPTION_API_KEY not configured"

```bash
# Check .env file exists
cat .env | grep ADAPTION_API_KEY

# Or export directly
export ADAPTION_API_KEY=sk-your-key-here
```

### Model not loading

```bash
# Verify config
uv run python -c "from who_broke_it_backend.config import settings; print(settings.adaption_model_default)"

# Should output: qwen3.5-397b
```

### API errors

Check Adaption API status and your API key credits at:
https://api.prod.adaptionlabs.ai

## Summary

✅ **You're all set!** Your system uses:
- **LiteLLM** as the adapter layer
- **Qwen 3.5 397B** as the model
- **Adaption Labs API** as the inference provider
- **FakeLlm** only for offline unit tests

No changes needed — real LLMs are already configured and working!
