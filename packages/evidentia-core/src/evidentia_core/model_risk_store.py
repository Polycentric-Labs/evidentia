"""Persistent Model Risk Management inventory store (v0.7.10 P0.6.1).

Mirrors the v0.7.9 :mod:`evidentia_core.vendor_store` pattern adapted
for the :class:`evidentia_core.models.model_risk.ModelInventory` model:

- One JSON file per model, named ``<model_id>.json`` where
  ``model_id`` is the model's UUID-v4 string identifier (defined by
  :func:`evidentia_core.models.common.new_id`).
- Storage location follows the standard ``platformdirs``-backed
  precedence used elsewhere in the codebase:
    1. Explicit ``override`` argument (CLI flag or test fixture)
    2. ``EVIDENTIA_MODEL_STORE_DIR`` environment variable
    3. Platform default via ``platformdirs.user_data_dir`` —
       Windows: ``%LOCALAPPDATA%\\Evidentia\\evidentia\\model_store\\``;
       macOS:   ``~/Library/Application Support/evidentia/model_store/``;
       Linux:   ``~/.local/share/evidentia/model_store/``.

CRUD surface (mirrors vendor_store):

  - :func:`save_model` — write or overwrite a single model record;
    refreshes ``model.updated_at`` to the current UTC time before
    persisting (the model's auto-stamping handles ``created_at``).
    The file is replaced in one step.
  - :func:`load_model_by_id` — read a single model by ID; returns
    ``None`` for well-formed-but-unknown IDs;
    :class:`InvalidModelIdError` on shape violations.
  - :func:`list_models` — return every model in the store, sorted by
    ``(tier, name)`` for ergonomic CLI output (Tier 1 → Tier 3).
  - :func:`delete_model` — remove a model file; returns ``True`` if a
    record was actually removed, ``False`` if the well-formed ID had
    no record on disk.

Path-traversal protection mirrors vendor_store via
:func:`evidentia_core.security.paths.validate_within`. UUID-shape
gate rejects path-traversal segments / empty strings / raw integers
before the path resolver, belt-and-suspenders style.

This module ships in v0.7.10 P0.6.1 alongside the
:mod:`evidentia_core.models.model_risk` Pydantic models. The CLI
surface (P0.6 CLI work) and REST router (P0.6.5) build on top of
these primitives.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from uuid import UUID

from platformdirs import user_data_dir

from evidentia_core.models.common import utc_now
from evidentia_core.models.model_risk import ModelInventory, Tier
from evidentia_core.record_files import RecordFiles, StoreListing
from evidentia_core.security.paths import PathTraversalError

logger = logging.getLogger(__name__)

MODEL_STORE_ENV_VAR = "EVIDENTIA_MODEL_STORE_DIR"


class InvalidModelIdError(ValueError):
    """Raised when a candidate model ID isn't a valid UUID-v4 string.

    Subclasses :class:`ValueError` so existing ``except ValueError``
    handlers continue to work.
    """


def _validate_id_shape(model_id: str) -> str:
    """Return the canonical form of an ID, or refuse text that is no UUID.

    Accepts any UUID variant (v1/v3/v4/v5) — the v0.7.10 P0.6.1
    ModelInventory model stamps v4 via :func:`new_id`, but any
    record imported from an external system might carry a different
    variant, and that's fine. What we reject is anything that isn't
    UUID-shaped at all (path-traversal segments, empty strings, raw
    integers, etc.) so the resolved file path can never escape the
    store directory.
    """
    try:
        return str(UUID(model_id))
    except (ValueError, AttributeError, TypeError) as exc:
        raise InvalidModelIdError(f"Invalid model ID format (expected UUID string): {model_id!r}") from exc


def get_model_store_dir(override: Path | None = None) -> Path:
    """Resolve the model-risk store directory.

    Precedence:
      1. Explicit ``override`` argument (CLI flag or test fixture)
      2. ``EVIDENTIA_MODEL_STORE_DIR`` environment variable
      3. Platform default via ``platformdirs.user_data_dir``
    """
    if override is not None:
        return Path(override).expanduser().resolve()
    env = os.environ.get(MODEL_STORE_ENV_VAR)
    if env:
        return Path(env).expanduser().resolve()
    return Path(user_data_dir("evidentia", "Evidentia")) / "model_store"


def _files(model_store_dir: Path | None) -> RecordFiles[ModelInventory]:
    return RecordFiles(get_model_store_dir(model_store_dir), ModelInventory, "model record", old_names=True)


def save_model(
    model: ModelInventory,
    model_store_dir: Path | None = None,
) -> Path:
    """Persist a model record to the user-dir store atomically.

    Refreshes ``model.updated_at`` to the current UTC time before
    writing. A new record gets the canonical form of its ID, in
    ``model`` as well. Returns the absolute path of the written JSON
    file. The file is a plain ``model_dump_json(indent=2)`` of the
    record, so an operator can edit it by hand if needed (and reload
    via :func:`load_model_by_id`).

    The save holds the lock of the store and replaces the file in one
    step, so a crash leaves the old record or the new one and never
    half of one. A caller that loads a record, changes it and saves it
    holds :func:`evidentia_core.record_files.locked_store` from the
    load to the save.
    """
    model_id = _validate_id_shape(model.id)
    model.updated_at = utc_now()
    path = _files(model_store_dir).write(model_id, model)
    logger.debug("Saved model record (atomic): %s", path)
    return path


def load_model_by_id(
    model_id: str,
    model_store_dir: Path | None = None,
) -> ModelInventory | None:
    """Load a saved model by its UUID.

    Validates the ID shape and confirms the resolved path lies
    within the store directory before reading. Returns ``None`` if
    the well-formed ID does not correspond to a stored record.
    Raises :class:`InvalidModelIdError` on shape violation and
    :class:`evidentia_core.security.paths.PathTraversalError` on
    resolved-path violation (which the shape check should already
    have rejected — the path check is belt-and-suspenders).
    """
    return _files(model_store_dir).load(_validate_id_shape(model_id))


# Numeric ranks used to order Tier values in :func:`list_models`.
# Lower number = "more important" — Tier 1 first, then Tier 2, Tier 3.
_TIER_RANK = {
    Tier.TIER_1.value: 0,
    Tier.TIER_2.value: 1,
    Tier.TIER_3.value: 2,
}


def read_models(model_store_dir: Path | None = None) -> StoreListing[ModelInventory]:
    """Read the whole store in the order of :func:`list_models`, and say which files could not be read."""
    listing = _files(model_store_dir).read_all()
    listing.records.sort(key=lambda m: (_TIER_RANK.get(m.tier, 99), m.name.lower()))
    return listing


def list_models(
    model_store_dir: Path | None = None,
) -> list[ModelInventory]:
    """Return every model in the store, sorted (tier, name).

    Sort key:
      1. Tier rank (Tier 1 → Tier 2 → Tier 3)
      2. Name (case-insensitive)

    This is the canonical ordering for CLI output and the default
    REST listing. Empty list if the store directory doesn't exist
    or contains no records.
    """
    return read_models(model_store_dir).records


def delete_model(
    model_id: str,
    model_store_dir: Path | None = None,
) -> bool:
    """Delete a model record by ID.

    Returns ``True`` if a file was actually removed, ``False`` if
    the well-formed ID had no file on disk. Raises
    :class:`InvalidModelIdError` on shape violation.
    """
    return _files(model_store_dir).delete(_validate_id_shape(model_id))


__all__ = [
    "MODEL_STORE_ENV_VAR",
    "InvalidModelIdError",
    "PathTraversalError",
    "delete_model",
    "get_model_store_dir",
    "list_models",
    "load_model_by_id",
    "read_models",
    "save_model",
]
