"""What a command takes from evidentia.yaml.

The root command reads the file once, and only it knows ``--config``. A
command that calls ``load_config()`` itself gets the file of the working
directory, whatever the user named.
"""

from __future__ import annotations

import typer
from evidentia_core.config import EvidentiaConfig


def loaded_config(ctx: typer.Context) -> EvidentiaConfig:
    """Return what the root command loaded, or an empty configuration for a group that runs without it."""
    config = ctx.obj.get("config") if ctx.obj else None
    return config if config is not None else EvidentiaConfig()
