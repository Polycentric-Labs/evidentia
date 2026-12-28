"""Persistent retention-metadata store (v0.7.11 P0).

JSON-file-per-record persistence following the harmonized v0.7.11
store pattern. Stores RetentionMetadata records (not the underlying
evidence — that lives in a WORM backend per
:mod:`evidentia_core.retention.worm`).

Storage location precedence:

    1. Explicit ``override`` argument
    2. ``EVIDENTIA_RETENTION_STORE_DIR`` environment variable
    3. Platform default via ``platformdirs.user_data_dir``
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from uuid import UUID

from platformdirs import user_data_dir

from evidentia_core.models.common import utc_now
from evidentia_core.record_files import RecordFiles, StoreListing
from evidentia_core.retention.metadata import RetentionMetadata

logger = logging.getLogger(__name__)

RETENTION_STORE_ENV_VAR = "EVIDENTIA_RETENTION_STORE_DIR"


class InvalidRetentionIdError(ValueError):
    """Raised when a candidate retention metadata ID isn't a valid UUID."""


def _validate_id_shape(retention_id: str) -> str:
    """Return the canonical form of an ID, or refuse text that is no UUID."""
    if not isinstance(retention_id, str) or not retention_id:
        raise InvalidRetentionIdError(f"Invalid retention ID: empty or non-string: {retention_id!r}")
    try:
        return str(UUID(retention_id))
    except (ValueError, AttributeError, TypeError) as e:
        raise InvalidRetentionIdError(
            f"Invalid retention ID: not a UUID-shaped string: {retention_id!r} ({type(e).__name__}: {e})"
        ) from e


def get_retention_store_dir(override: Path | None = None) -> Path:
    """Resolve the retention metadata store directory."""
    if override is not None:
        return Path(override).expanduser().resolve()
    env = os.environ.get(RETENTION_STORE_ENV_VAR)
    if env:
        # v0.7.12 P3 cosmetic harmonization: match vendor_store +
        # model_risk_store pattern.
        return Path(env).expanduser().resolve()
    return Path(user_data_dir("evidentia", appauthor=False)) / "retention_store"


def _files(override: Path | None) -> RecordFiles[RetentionMetadata]:
    return RecordFiles(
        get_retention_store_dir(override),
        RetentionMetadata,
        "retention file",
        old_names=True,
        outside=InvalidRetentionIdError,
    )


def save_retention(metadata: RetentionMetadata, *, override: Path | None = None) -> Path:
    """Save a retention metadata record in one step, under the lock of the store.

    A new record gets the canonical form of its ID, in ``metadata`` as well. The
    file has the time of the save in ``updated_at``, and ``metadata`` does not.
    """
    refreshed = metadata.model_copy(update={"updated_at": utc_now()})
    path = _files(override).write(_validate_id_shape(metadata.id), refreshed)
    metadata.id = refreshed.id
    logger.debug("saved retention metadata %s to %s", metadata.id, path)
    return path


def load_retention_by_id(retention_id: str, *, override: Path | None = None) -> RetentionMetadata | None:
    """Load a retention metadata record by ID. Returns None for well-formed-unknown IDs."""
    return _files(override).load(_validate_id_shape(retention_id))


def read_retention(*, override: Path | None = None) -> StoreListing[RetentionMetadata]:
    """Read the whole store, and say which files could not be read."""
    listing = _files(override).read_all()
    listing.records.sort(key=lambda m: (m.classification, m.created_at))
    return listing


def list_retention(*, override: Path | None = None) -> list[RetentionMetadata]:
    """List all retention records sorted by classification then created_at."""
    return read_retention(override=override).records


def delete_retention(retention_id: str, *, override: Path | None = None) -> bool:
    """Delete a retention metadata record by ID. Returns True if removed."""
    return _files(override).delete(_validate_id_shape(retention_id))
