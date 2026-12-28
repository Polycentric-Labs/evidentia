"""Which name a governance record gets from a request.

The rule is in :func:`evidentia_core.governance.attribute`. This module tells it who is calling.
"""

from __future__ import annotations

from typing import Any

from evidentia_core.governance import (
    ActorMismatchError,
    ActorMissingError,
    ActorNameError,
    Attribution,
    CallerType,
    attribute,
    caller_fields,
)
from fastapi import Request

from evidentia_api.caller import CallerKind, get_caller
from evidentia_api.errors import api_error
from evidentia_api.rbac_dependency import _get_request_identity


def caller_type(request: Request) -> tuple[CallerType, str | None]:
    """Return what kind of caller sent the request, and under which identity."""
    identity = _get_request_identity(request)
    caller = get_caller(request)
    if caller.shared:
        return CallerType.SHARED_TOKEN, identity
    if identity is not None or caller.kind is CallerKind.AUTHENTICATED:
        return CallerType.AUTHENTICATED, identity
    return CallerType.LOCAL, None


def audit_fields(request: Request) -> dict[str, Any]:
    """Return the fields that name the caller in an audit event, for ``EvidentiaLogger.scope()``."""
    if get_caller(request).kind is CallerKind.UNAUTHENTICATED:
        return caller_fields(CallerKind.UNAUTHENTICATED.value)
    kind, identity = caller_type(request)
    return caller_fields(kind.value, identity)


def attribute_to_caller(request: Request, claimed: str | None, *, field: str) -> tuple[str, Attribution]:
    """Return the name for the record and how the server knows it.

    ``field`` is the part of the request body that names the person. If it names somebody else than the
    person who signed in, the answer is a 403 ``actor_mismatch``. If nobody signed in and it is missing, the
    answer is a 400 ``missing_field``. A name that does not fit on a line gets a 400 ``invalid_field``.
    """
    kind, identity = caller_type(request)
    try:
        return attribute(claimed, kind, identity)
    except ActorMismatchError as error:
        raise api_error(
            403,
            "actor_mismatch",
            f"You are signed in as {identity!r}, so {field!r} cannot name somebody else.",
            field=field,
            identity=identity,
        ) from error
    except ActorMissingError as error:
        raise api_error(
            400,
            "missing_field",
            f"{field!r} is required, because the server does not know who you are.",
            field=field,
        ) from error
    except ActorNameError as error:
        raise api_error(400, "invalid_field", f"{field!r} cannot go into a record: {error}.", field=field) from error
