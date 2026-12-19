# Model Registry — Who Broke It

This file documents all AI models used in the system. Every agent must have an explicit model configuration.

## Policy

- **No default models:** Every `LlmAgent` must have an explicit model configured via environment variables
- **No silent provider substitution:** Models are explicitly bound to Adaption Labs via LiteLLM
- **Build enforcement:** A test fails the build if any agent lacks explicit model configuration

## Inference Provider

**Provider:** Adaption Labs  
**Base URL:** `https://api.prod.adaptionlabs.ai/api/v1`  
**Adapter:** LiteLLM (OpenAI-compatible)

## Model Configuration

Models are configured per-agent role via environment variables:

| Env Variable | Agent Role | Default Model | Purpose |
|---|---|---|---|
| `ADAPTION_MODEL_DEFAULT` | Fallback | `qwen3.5-397b` | Default for any unspecified role |
| `ADAPTION_MODEL_BEHAVIOURAL` | Behavioural | `qwen3.5-397b` | Interprets baseline deviations |
| `ADAPTION_MODEL_FORENSIC` | Forensic | `qwen3.5-397b` | Builds evidenced timeline |
| `ADAPTION_MODEL_ATTACK_PATH` | Attack Path | `qwen3.5-397b` | Maps principal/credential chain |
| `ADAPTION_MODEL_SKEPTIC` | Skeptic | `qwen3.5-397b` | Challenges inferences |
| `ADAPTION_MODEL_TEST` | Test | `qwen3.5-397b` | Integration tests |

## Configuration Location

- **Runtime:** Environment variables (see `.env.example`)
- **Code:** `src/who_broke_it_backend/config.py` — `Settings` class
- **Factory:** `src/who_broke_it_backend/agents/model_factory.py` — `get_model()` function

## Adding a New Agent

1. Add new env variable: `ADAPTION_MODEL_<ROLE>` in `.env.example`
2. Add to `Settings` class in `config.py`
3. Update this registry table
4. Run `scripts/verify.sh` — the model enforcement test will validate

## Model Swapping

To change a model for an agent role:

```bash
# In .env (do not commit)
ADAPTION_MODEL_FORENSIC=<new-model-name>
```

Restart the application. No code changes required.

## Enforcement

Test: `tests/test_model_registry.py`

This test:
- Scans all agent classes in `src/who_broke_it_backend/agents/`
- Verifies each has a corresponding `ADAPTION_MODEL_*` env var
- Fails the build if any agent lacks configuration

Run: `uv run pytest tests/test_model_registry.py -v`
