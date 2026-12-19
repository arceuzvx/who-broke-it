"""Model factory for Adaption Labs inference provider."""

from google.adk.models.lite_llm import LiteLlm

from who_broke_it_backend.config import settings


def get_model(role: str) -> LiteLlm:
    """Get an Adaption-backed model for a specific agent role.

    Uses LiteLLM's OpenAI-compatible adapter to connect to Adaption's API.

    Args:
        role: Agent role name (e.g., 'behavioural', 'forensic', 'test')

    Returns:
        LiteLlm instance configured for Adaption

    Raises:
        ValueError: If API key is not configured
    """
    if not settings.adaption_api_key:
        raise ValueError(
            "ADAPTION_API_KEY is not configured. "
            "Set it in .env or ADAPTION_API_KEY environment variable."
        )

    model_name = settings.adaption_model_for(role)

    return LiteLlm(
        model=f"openai/{model_name}",  # LiteLLM's OpenAI-compatible adapter
        api_base=settings.adaption_base_url,
        api_key=settings.adaption_api_key,
    )


def get_model_or_none(role: str) -> LiteLlm | None:
    """Get an Adaption-backed model, or None if not configured.

    Useful for tests that should skip when API key is unavailable.

    Args:
        role: Agent role name

    Returns:
        LiteLlm instance or None if API key not configured
    """
    if not settings.adaption_api_key:
        return None

    return get_model(role)
