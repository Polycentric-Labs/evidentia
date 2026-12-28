"""LLM-status router: provider configuration state **without** key values.

This endpoint never returns key values, only presence booleans and source
identifiers. Users configure keys as environment variables of the server;
the browser never sees them.
"""

from __future__ import annotations

import os

from evidentia_core.network_guard import LOCAL_LLM_PREFIXES, is_local_endpoint, llm_endpoint_from_env
from fastapi import APIRouter

from evidentia_api.config_file import UNREADABLE_CONFIG_500, server_llm_settings
from evidentia_api.errors import error_responses
from evidentia_api.schemas import LlmProviderState, LlmStatusResponse

router = APIRouter()

# Provider label -> env-var-name pairs. Ollama is special-cased in
# _local_provider, since local deployments don't need a key.
_CLOUD_PROVIDERS: dict[str, str] = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "google": "GOOGLE_API_KEY",
    "azure_openai": "AZURE_OPENAI_API_KEY",
}


def _local_provider(model: str) -> LlmProviderState:
    """Look for a model server that the operator runs: by the model, then by the address of a server."""
    if model.lower().startswith(LOCAL_LLM_PREFIXES):
        return LlmProviderState(configured=True, source=f"model:{model}")
    for provider in ("ollama", "hosted_vllm", "openai"):
        variable, address = llm_endpoint_from_env(provider)
        if not os.environ.get(variable):
            continue  # Ollama has a default address, which nobody configured.
        # The OpenAI variables can also name a gateway to hosted models.
        if provider != "openai" or is_local_endpoint(address):
            return LlmProviderState(configured=True, source=f"env:{variable}")
    return LlmProviderState(configured=False, source=None)


@router.get(
    "/llm-status",
    response_model=LlmStatusResponse,
    responses=error_responses({500: UNREADABLE_CONFIG_500}),
)
async def llm_status() -> LlmStatusResponse:
    """Report which LLM providers are configured and where keys come from.

    Returns structured state for each provider; the UI renders per-provider
    badges in the Settings page.

    ``ollama`` stands for every model server that the operator runs. It is
    configured if the model has the prefix of such a server, if
    ``OLLAMA_API_BASE`` or ``HOSTED_VLLM_API_BASE`` is set, or if
    ``OPENAI_API_BASE`` or ``OPENAI_BASE_URL`` holds a local address.
    """
    providers: dict[str, LlmProviderState] = {}
    for provider, env_var in _CLOUD_PROVIDERS.items():
        configured = bool(os.environ.get(env_var))
        providers[provider] = LlmProviderState(
            configured=configured,
            source=f"env:{env_var}" if configured else None,
        )

    model, _ = server_llm_settings()
    providers["ollama"] = _local_provider(model)

    return LlmStatusResponse(providers=providers, configured_model=model)
