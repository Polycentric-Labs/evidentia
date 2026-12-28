"""Checks of the request fields that decide where a credential of the server goes, or which one is used.

A route calls one of these before it reads a credential or opens a connection, and passes on what the check
returns instead of the text from the request. The settings behind them belong to the operator.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from string import ascii_letters, ascii_lowercase, digits

from evidentia_core.security.egress import (
    ALLOWED_HOSTS_ENV,
    EgressAllowlist,
    EgressTarget,
    HostNotAllowedError,
    UnclearTargetError,
)
from evidentia_core.security.paths import PathTraversalError, validate_within
from fastapi import HTTPException

from evidentia_api.config_file import server_llm_settings
from evidentia_api.errors import api_error

KEY_DIR_ENV = "EVIDENTIA_COLLECTOR_KEY_DIR"
AWS_PROFILES_ENV = "EVIDENTIA_COLLECTOR_ALLOWED_AWS_PROFILES"
MODEL_ENV = "EVIDENTIA_LLM_MODEL"

HOST_403 = (
    "Read permission denied (``error: rbac_denied``), or the operator of the server has not allowed this host "
    "(``error: not_allowed_by_operator``). ``detail`` then carries ``field``, ``setting`` and ``example``."
)
"""Shared ``responses`` description for the 403 of a collect route that takes a host."""

MODEL_403 = (
    "Write permission denied (``error: rbac_denied``), or ``model`` could hold an address and is not the model "
    "that the operator of the server set (``error: not_allowed_by_operator``)."
)
"""``responses`` description for the 403 of a route that takes the name of a model."""

# LiteLLM sends the key of a provider to an address that it finds in the name: to a URL, and to the host that it
# builds from the text after the third colon. So a colon can stand only in the last part of a name, where no
# slash follows it, or in an ARN. The text after the third colon has to fit into one label of a host name.
_LABEL = frozenset(ascii_letters + digits + "_-")
_PLAIN = _LABEL | frozenset(".@+~")
_LOWER = frozenset(ascii_lowercase + "-")


def _is_plain(name: str) -> bool:
    folders = name.partition(":")[0].rpartition("/")[0]
    last = name[len(folders) :].removeprefix("/")
    if not _PLAIN.issuperset(folders.replace("/", "")):
        return False
    first, *others = last.split(":")
    if first and _PLAIN.issuperset(first + "".join(others[:2])) and _LABEL.issuperset("".join(others[2:])):
        return True
    match last.split(":", 5):
        case ["arn", partition, service, region, account, resource] if service and resource:
            return (
                partition.startswith("aws")
                and _LOWER.issuperset(partition)
                and (_LOWER | frozenset(digits)).issuperset(service + region)
                and frozenset(digits).issuperset(account)
                and (_LABEL | frozenset(".:/")).issuperset(resource)
            )
    return False


def check_settings() -> None:
    """Raise ValueError for a setting of this module that cannot be right.

    A server that starts with one would refuse requests that the operator meant to allow, and say so only
    to the caller.
    """
    EgressAllowlist.from_environment()
    folder = os.environ.get(KEY_DIR_ENV, "").strip()
    if folder and not (Path(folder).is_absolute() and Path(folder).is_dir()):
        raise ValueError(f"{KEY_DIR_ENV} must be the full path of an existing folder, and {folder!r} is not.")


def not_allowed(message: str, *, field: str, setting: str, example: str) -> HTTPException:
    """Build the 403 for a value that only the operator can allow."""
    return api_error(403, "not_allowed_by_operator", message, field=field, setting=setting, example=example)


def _checked(check: Callable[[EgressAllowlist], EgressTarget], field: str) -> EgressTarget:
    try:
        return check(EgressAllowlist.from_environment())
    except UnclearTargetError as error:
        raise api_error(400, "invalid_field", f"{field}: {error}", field=field) from None
    except HostNotAllowedError as error:
        raise not_allowed(str(error), field=field, setting=error.setting, example=error.example) from None


def http_target(integration: str, url: str, field: str) -> EgressTarget:
    """Check the URL of an HTTP integration."""
    return _checked(lambda allowlist: allowlist.http_target(integration, url), field)


def account_target(integration: str, account: str, field: str) -> EgressTarget:
    """Check an account identifier from which a driver builds the host."""
    return _checked(lambda allowlist: allowlist.account_target(integration, account), field)


def sql_target(integration: str, uri: str, field: str) -> EgressTarget:
    """Check the connection string of a database, with the files that it names."""
    return _checked(
        lambda allowlist: allowlist.sql_target(integration, uri, key_file=lambda _, path: key_file(path, field)),
        field,
    )


def require_listed(target: EgressTarget, field: str) -> None:
    """Refuse ``block_private_ips: false`` unless the operator listed the host.

    A default host is public. Its name can still point to a private address on this network, and only the
    operator knows whether that is meant.
    """
    if target.operator_listed:
        return
    host = f"[{target.host}]" if ":" in target.host else target.host
    example = f"{target.integration}={host}" + ("" if target.port == 443 else f":{target.port}")
    raise not_allowed(
        "A request can set block_private_ips to false only for a host that the operator of this server lists "
        f"with the environment variable {ALLOWED_HOSTS_ENV}, for example {ALLOWED_HOSTS_ENV}={example}",
        field=field,
        setting=ALLOWED_HOSTS_ENV,
        example=example,
    )


def key_file(path: str, field: str) -> str:
    """Return the full path of a key or certificate that a request names, if it lies in the operator's folder.

    A relative path starts in that folder.
    """
    folder = os.environ.get(KEY_DIR_ENV, "").strip()
    example = "/etc/evidentia/keys"
    if not folder:
        raise not_allowed(
            "A request cannot name a key or certificate file on this server. The operator allows the files of one "
            f"folder with the environment variable {KEY_DIR_ENV}, for example {KEY_DIR_ENV}={example}",
            field=field,
            setting=KEY_DIR_ENV,
            example=example,
        )
    try:
        return str(validate_within(Path(folder) / path, Path(folder)))
    except (PathTraversalError, OSError, ValueError):
        raise not_allowed(
            "The file must be in the folder that the operator of this server names with the environment variable "
            f"{KEY_DIR_ENV}.",
            field=field,
            setting=KEY_DIR_ENV,
            example=example,
        ) from None


def aws_profile(name: str | None, field: str) -> str | None:
    """Return the AWS profile to use. Without a name in the request the server uses its own credentials."""
    if name is None:
        return None
    allowed = {profile.strip() for profile in os.environ.get(AWS_PROFILES_ENV, "").split(",")} - {""}
    if name not in allowed:
        raise not_allowed(
            "A request can choose only an AWS profile that the operator of this server lists with the environment "
            f"variable {AWS_PROFILES_ENV}. Leave 'profile' out to use the credentials of the server.",
            field=field,
            setting=AWS_PROFILES_ENV,
            example=name,
        )
    return name


def model_name(name: str | None) -> str | None:
    """Return the model to ask for. Without a name in the request it is the one of the server.

    The operator can set any name with ``EVIDENTIA_LLM_MODEL`` or in ``evidentia.yaml``, and a request may
    repeat the one that the server uses. Only an admin can change that file through the API.
    """
    if not name:
        return None
    if not _is_plain(name) and name != server_llm_settings()[0]:
        raise not_allowed(
            "A request can choose a model only by a plain name, such as gpt-4o or ollama/llama3.1:8b, because the key "
            "of the provider would go to an address in the name. The operator of this server sets any other model with "
            f"the environment variable {MODEL_ENV} or with llm.model in evidentia.yaml.",
            field="model",
            setting=MODEL_ENV,
            example="ollama/llama3.1:8b",
        )
    return name
