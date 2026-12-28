"""The configuration file of this server, and the model that its routes take from it.

``evidentia --config FILE serve`` starts the server in a process of its own, which knows the command line
only through its environment.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import yaml
from evidentia_ai.config import get_default_model
from evidentia_core.config import EvidentiaConfig, find_config_file, llm_settings, load_config_raw
from evidentia_core.schema_version import NewerFormatError

logger = logging.getLogger(__name__)

CONFIG_FILE_ENV = "EVIDENTIA_API_CONFIG_FILE"

UNREADABLE_CONFIG_500 = "The configuration file cannot be read (``error: internal_error``)."
"""Shared ``responses`` description of the routes that call :func:`read_config_file`."""


def config_file() -> Path | None:
    """Return the file that the operator named, else the first evidentia.yaml in the working directory or above it."""
    name = os.environ.get(CONFIG_FILE_ENV, "").strip()
    return Path(name) if name else find_config_file()


def read_config_file(path: Path) -> EvidentiaConfig:
    """Read the file as written. A ``${VAR}`` in it is not expanded, because the answers would disclose its value."""
    try:
        return load_config_raw(path)
    except NewerFormatError:
        raise
    except (OSError, ValueError, yaml.YAMLError) as exc:
        # Imported here, because the launcher reads this module too and needs no FastAPI.
        from evidentia_api.errors import api_error

        logger.error("Config file %s cannot be read: %s", path, exc)
        raise api_error(
            500,
            "internal_error",
            "The configuration file could not be read; see the server log.",
        ) from exc


def server_llm_settings(model: str | None = None) -> tuple[str, float | None]:
    """Return the model and the temperature for a request that asks for ``model``, or for none.

    Every route that calls, shows or judges a model gets it here. Otherwise the air-gap page could pass a
    model that the server does not use.
    """
    path = config_file()
    config = EvidentiaConfig() if path is None else read_config_file(path)
    chosen, temperature = llm_settings(config, model)
    return chosen or get_default_model(), temperature
