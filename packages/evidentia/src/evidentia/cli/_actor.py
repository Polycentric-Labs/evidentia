"""Which name a governance record gets from a command.

The rule is in :func:`evidentia_core.governance.attribute`, the same as for the REST API. The identity is the
one that ``--rbac-identity`` or ``EVIDENTIA_RBAC_IDENTITY`` names, with the tenant if there is one.
"""

from __future__ import annotations

import typer
from evidentia_core.exit_codes import ExitCode
from evidentia_core.governance import (
    ActorMismatchError,
    ActorMissingError,
    ActorNameError,
    Attribution,
    CallerType,
    attribute,
)

from evidentia.cli._console_text import plain
from evidentia.cli._rbac_lifecycle import ENV_RBAC_IDENTITY, get_rbac_caller, rbac_identity_source


def attribute_to_operator(claimed: str | None, *, source: str) -> tuple[str, Attribution]:
    """Return the name for the record and how Evidentia knows it, or exit 2.

    ``source`` is what names the person: an option or a key of the template.
    """
    identity = get_rbac_caller()
    try:
        return attribute(claimed, CallerType.COMMAND_LINE, identity)
    except ActorMismatchError as error:
        known = plain(identity or "")
        typer.echo(f"Error: your identity is {known}, so {plain(source)} cannot name somebody else.", err=True)
        raise typer.Exit(code=ExitCode.USAGE) from error
    except ActorMissingError as error:
        typer.echo(
            f"Error: {plain(source)} is missing, and there is no --rbac-identity or {ENV_RBAC_IDENTITY} "
            "to take its place.",
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE) from error
    except ActorNameError as error:
        # An identity takes the place of the name, so then the name is not what has to be corrected.
        wrong = rbac_identity_source() if identity else source
        typer.echo(f"Error: {plain(wrong)} cannot go into a record: {plain(error)}.", err=True)
        raise typer.Exit(code=ExitCode.USAGE) from error
