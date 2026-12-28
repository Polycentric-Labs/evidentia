"""JSON file-backed AI acquisition store (v0.11 Wave 2).

Mirrors :mod:`evidentia_core.ai_governance.registry_store` (itself the
v0.7.9 vendor_store + v0.9.0 poam_store pattern):

- One JSON file per tracked acquisition, named
  ``<acquisition_id>.json`` where ``acquisition_id`` is the UUID v4
  stamp.
- Storage location precedence:
    1. Explicit ``override`` argument (CLI flag or test fixture)
    2. ``EVIDENTIA_AI_ACQUISITION_DIR`` environment variable
    3. Platform default via ``platformdirs.user_data_dir`` →
       ``ai_acquisitions/``

The files follow :class:`evidentia_core.record_files.RecordFiles`. A
caller that loads a record, changes it and saves it holds the lock of
the store the whole time.

**Trust boundary**: the directory named by
``EVIDENTIA_AI_ACQUISITION_DIR`` is a **trusted boundary** — files
within are treated as authoritative records Evidentia itself wrote
(same posture, mitigations, and operator guidance as the AI registry:
UUID-shaped filenames only; Pydantic validation skips malformed files
with a logged warning; deploy ``chmod 0700`` + a dedicated service
user).
"""

from __future__ import annotations

import os
from pathlib import Path
from uuid import UUID

from platformdirs import user_data_dir

from evidentia_core.ai_governance.omb_m_25_22 import AIAcquisition
from evidentia_core.models.common import utc_now
from evidentia_core.record_files import RecordFiles, StoreListing

AI_ACQUISITION_ENV_VAR = "EVIDENTIA_AI_ACQUISITION_DIR"


class InvalidAcquisitionIdError(ValueError):
    """Raised when a candidate acquisition ID isn't a valid UUID string."""


def _validate_id_shape(acquisition_id: str) -> str:
    """Canonicalize an acquisition ID via :class:`UUID`."""
    try:
        return str(UUID(acquisition_id))
    except (ValueError, AttributeError, TypeError) as exc:
        raise InvalidAcquisitionIdError(f"Invalid acquisition ID format (expected UUID): {acquisition_id!r}") from exc


def get_ai_acquisition_dir(override: Path | None = None) -> Path:
    """Resolve the acquisition-store directory.

    Precedence: override → env → platformdirs default.
    """
    if override is not None:
        return Path(override).expanduser().resolve()
    env = os.environ.get(AI_ACQUISITION_ENV_VAR)
    if env:
        return Path(env).expanduser().resolve()
    return Path(user_data_dir("evidentia", "Evidentia")) / "ai_acquisitions"


class AIAcquisitionStore:
    """CRUD over the JSON file-backed AI acquisition store.

    Operators pass an explicit ``store_dir`` for test isolation; omit
    it in production to use the platformdirs default.
    """

    def __init__(self, store_dir: Path | None = None) -> None:
        self._dir = get_ai_acquisition_dir(store_dir)
        self._files = RecordFiles(self._dir, AIAcquisition, "AI acquisition file")

    @property
    def directory(self) -> Path:
        return self._dir

    def save(self, acquisition: AIAcquisition) -> Path:
        """Persist an acquisition in one step, under the lock of the store.

        Bumps ``updated_at`` to now() in-place on the supplied record.
        Returns the absolute path of the written file.
        """
        # In place: model_copy would corrupt the UUID type of the ID under use_enum_values.
        acquisition.updated_at = utc_now()
        return self._files.write(_validate_id_shape(str(acquisition.acquisition_id)), acquisition)

    def load(self, acquisition_id: str) -> AIAcquisition | None:
        """Read a single record by ID; returns None for well-formed-but-
        unknown IDs. Raises :class:`InvalidAcquisitionIdError` on shape
        violations."""
        return self._files.load(_validate_id_shape(str(acquisition_id)))

    def read_all(self) -> StoreListing[AIAcquisition]:
        """Read the whole store in the order of :meth:`list_all`, and
        say which files could not be read."""
        listing = self._files.read_all()
        listing.records.sort(key=lambda record: record.created_at)
        return listing

    def list_all(self) -> list[AIAcquisition]:
        """Return every record, sorted by ``created_at`` ascending
        (oldest first). Leaves out files that fail validation (logged
        as warnings); :meth:`read_all` names them."""
        return self.read_all().records

    def delete(self, acquisition_id: str) -> bool:
        """Remove a record. Returns True if a file was actually removed,
        False if the well-formed ID had no record."""
        return self._files.delete(_validate_id_shape(str(acquisition_id)))


__all__ = [
    "AI_ACQUISITION_ENV_VAR",
    "AIAcquisitionStore",
    "InvalidAcquisitionIdError",
    "get_ai_acquisition_dir",
]
