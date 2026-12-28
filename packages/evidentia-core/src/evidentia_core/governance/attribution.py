"""Who did something, and how Evidentia knows it.

A governance record names a person: who started a workflow, who approved a step,
who raised a challenge. The name comes from one of two places. Either Evidentia
worked out who was calling, or the caller wrote a name and nobody checked it.
:func:`attribute` decides between them, and the :class:`Attribution` that it
returns stays in the record beside the name.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Any

from pydantic import Field

from evidentia_core.audit.operation import MAX_TEXT
from evidentia_core.governance._markdown import CONTROL_CHARACTERS
from evidentia_core.models.common import EvidentiaModel
from evidentia_core.rbac.multi_tenant import resolve_tenant_from_identity

MAX_ACTOR_NAME = 320
"""Room for the longest e-mail address: 64 characters, the at sign and 255 more."""

_CONTROL = re.compile(f"[{CONTROL_CHARACTERS}]")
_BLANK = r"\xa0\u1680\u2000-\u200a\u202f\u205f\u3000"

ACTOR_NAME_SCHEMA: dict[str, Any] = {
    "maxLength": MAX_ACTOR_NAME,
    "pattern": rf"^[ {_BLANK}]*[^\s{CONTROL_CHARACTERS}{_BLANK}][^{CONTROL_CHARACTERS}]*$",
}
"""The rule for names as JSON Schema, for ``json_schema_extra``.

:func:`attribute` applies the rule. A model only publishes it, because a record from before v0.14.0 has to
load whatever the name in it looks like.
"""


class CallerType(str, Enum):
    """What Evidentia knows about whoever sent the request or ran the command."""

    AUTHENTICATED = "authenticated"
    """Signed in to the API under a name of their own."""

    SHARED_TOKEN = "shared_token"
    """Sent the API token, which proves that they may come in and not who they are."""

    LOCAL = "local"
    """A program on the server's own machine, without a credential."""

    COMMAND_LINE = "command_line"
    """Ran a command. The name, if there is one, is the configured one, and nobody checked it."""


class Attribution(EvidentiaModel):
    """How Evidentia knows the name in a record."""

    caller: CallerType = Field(description="What kind of caller wrote the record.")
    identity: str | None = Field(
        default=None,
        description=(
            "The identity of the caller: who signed in, the principal of the shared token, or the identity "
            "that is configured on the command line. None if there is none."
        ),
    )
    claimed: bool = Field(
        description="True if the name in the record is only what the caller wrote, and no identity stands behind it."
    )

    def describe(self) -> str:
        """Say in a few words how far to trust the name."""
        if not self.claimed:
            return "signed in" if self.caller == CallerType.AUTHENTICATED.value else "configured identity"
        return {
            CallerType.SHARED_TOKEN.value: "claimed, shared token",
            CallerType.LOCAL.value: "claimed, local caller",
            CallerType.AUTHENTICATED.value: "claimed, signed in without a name",
        }.get(self.caller, "claimed, command line")


class ActorMismatchError(ValueError):
    """The request names somebody else than the person who sent it."""


class ActorMissingError(ValueError):
    """The request names nobody, and the caller has no identity that could stand in."""


class ActorNameError(ValueError):
    """The name does not fit on one line of a record."""


def caller_fields(kind: str, identity: str | None = None) -> dict[str, Any]:
    """Return the fields that name the caller in an audit event, for ``EvidentiaLogger.scope()``."""
    fields: dict[str, Any] = {"evidentia": {"caller": {"kind": kind, "identity": identity}}}
    if identity is not None:
        fields["user"] = {"id": identity}
    return fields


def actor_fields(name: str, attribution: Attribution | None) -> dict[str, Any]:
    """Return the fields that name the actor of a governance record in its audit event."""
    return {"actor": name[:MAX_TEXT], "actor_claimed": attribution is None or attribution.claimed}


def attribute(claimed: str | None, caller: CallerType, identity: str | None) -> tuple[str, Attribution]:
    """Return the name for the record, and how Evidentia knows it.

    A caller with an identity of their own is the actor. ``claimed`` may repeat
    that name, in any case and without the tenant, or be ``None``. Every other
    caller is believed, and the record says so. That includes a caller whose
    identity is blank or only a tenant, because it names nobody.

    Raises:
        ActorMismatchError: ``claimed`` is not the caller.
        ActorMissingError: There is neither an identity nor a name.
        ActorNameError: The name is too long, or has a line break or another control character in it.
    """
    claimed = (claimed or "").strip() or None
    identity = (identity or "").strip() or None
    # The tenant says where the person may act and is no part of the name.
    name = (resolve_tenant_from_identity(identity)[0] or "").strip()
    if identity and name and caller in {CallerType.AUTHENTICATED, CallerType.COMMAND_LINE}:
        if claimed is not None and claimed.casefold() not in {name.casefold(), identity.casefold()}:
            raise ActorMismatchError(f"the request names {claimed!r}, but the caller is {name!r}")
        return _checked(name), Attribution(caller=caller, identity=identity, claimed=False)
    if claimed is None:
        raise ActorMissingError("the request names nobody, and the caller has no identity")
    return _checked(claimed), Attribution(caller=caller, identity=identity, claimed=True)


def _checked(name: str) -> str:
    if _CONTROL.search(name):
        raise ActorNameError("the name has a line break or another control character in it")
    if len(name) > MAX_ACTOR_NAME:
        raise ActorNameError(f"the name has more than {MAX_ACTOR_NAME} characters")
    return name
