"""JSON file-backed AI system registry store (v0.9.3 P2.4).

Mirrors the v0.7.9 vendor_store + v0.9.0 poam_store pattern:

- One JSON file per registered AI system, named
  ``<system_id>.json`` where ``system_id`` is the UUID v4 stamp.
- Storage location precedence:
    1. Explicit ``override`` argument (CLI flag or test fixture)
    2. ``EVIDENTIA_AI_REGISTRY_DIR`` environment variable
    3. Platform default via ``platformdirs.user_data_dir`` →
       ``ai_registry/``

The files follow :class:`evidentia_core.record_files.RecordFiles`. A
caller that loads an entry, changes it and saves it holds the lock of
the store the whole time.

**Trust boundary** (v0.9.5 F-V93-S5 documentation): the directory
named by ``EVIDENTIA_AI_REGISTRY_DIR`` is a **trusted boundary** —
files within are treated as authoritative entries Evidentia
itself wrote. Operators MUST NOT point this env var at a directory
where untrusted writers can drop files (e.g., a world-writable
``/tmp`` subdir, a shared NFS export with promiscuous ACLs).
Untrusted JSON files in this directory would be loaded by
:meth:`AIRegistryStore.load_all` as if they were valid registry
entries, allowing an attacker who can write to the directory to
forge registry membership. Mitigations baked in:

- Filenames MUST match the canonical UUID shape (rejecting
  ``../../etc/passwd`` style payloads).
- Pydantic validation rejects schema-mismatched JSON at load time
  (errors are logged + the file is skipped rather than treated as
  authoritative).

Operator guidance: deploy with ``chmod 0700`` on the registry
directory + a dedicated service user; treat the directory like
the database it represents.
"""

from __future__ import annotations

import os
from pathlib import Path
from uuid import UUID

from platformdirs import user_data_dir

from evidentia_core.ai_governance.registry import AISystemRegistryEntry
from evidentia_core.models.common import utc_now
from evidentia_core.record_files import RecordFiles, StoreListing

AI_REGISTRY_ENV_VAR = "EVIDENTIA_AI_REGISTRY_DIR"


class InvalidAISystemIdError(ValueError):
    """Raised when a candidate system ID isn't a valid UUID string."""


def _validate_id_shape(system_id: str) -> str:
    """Canonicalize an AI system ID via :class:`UUID`. Mirrors
    poam_store + vendor_store invariants."""
    try:
        return str(UUID(system_id))
    except (ValueError, AttributeError, TypeError) as exc:
        raise InvalidAISystemIdError(f"Invalid AI system ID format (expected UUID): {system_id!r}") from exc


def get_ai_registry_dir(override: Path | None = None) -> Path:
    """Resolve the AI registry directory.

    Precedence: override → env → platformdirs default.
    """
    if override is not None:
        return Path(override).expanduser().resolve()
    env = os.environ.get(AI_REGISTRY_ENV_VAR)
    if env:
        return Path(env).expanduser().resolve()
    return Path(user_data_dir("evidentia", "Evidentia")) / "ai_registry"


class AIRegistryStore:
    """CRUD over the JSON file-backed AI system registry.

    Operators pass an explicit ``registry_dir`` for test isolation;
    omit it in production to use the platformdirs default.
    """

    def __init__(self, registry_dir: Path | None = None) -> None:
        self._dir = get_ai_registry_dir(registry_dir)
        # The REST API keeps its idempotency keys in this folder, in a file with a leading underscore.
        self._files = RecordFiles(self._dir, AISystemRegistryEntry, "AI registry file", pattern="[!_]*.json")

    @property
    def directory(self) -> Path:
        return self._dir

    def save(self, entry: AISystemRegistryEntry) -> Path:
        """Persist a registry entry in one step, under the lock of the store.

        Bumps ``updated_at`` to now() in-place on the supplied entry.
        Returns the absolute path of the written file.
        """
        # In place: model_copy would corrupt the UUID type of the ID under use_enum_values.
        entry.updated_at = utc_now()
        return self._files.write(_validate_id_shape(str(entry.system_id)), entry)

    def load(self, system_id: str) -> AISystemRegistryEntry | None:
        """Read a single entry by system ID; returns None for
        well-formed-but-unknown IDs. Raises
        :class:`InvalidAISystemIdError` on shape violations."""
        return self._files.load(_validate_id_shape(str(system_id)))

    def read_all(self) -> StoreListing[AISystemRegistryEntry]:
        """Read the whole store in the order of :meth:`list_all`, and
        say which files could not be read."""
        listing = self._files.read_all()
        listing.records.sort(key=lambda record: record.created_at)
        return listing

    def list_all(self) -> list[AISystemRegistryEntry]:
        """Return every record, sorted by ``created_at`` ascending
        (oldest first). Leaves out files that fail validation (logged
        as warnings); :meth:`read_all` names them."""
        return self.read_all().records

    def delete(self, system_id: str) -> bool:
        """Remove an entry. Returns True if a file was actually
        removed, False if the well-formed ID had no record."""
        return self._files.delete(_validate_id_shape(str(system_id)))


def get_default_registry_store() -> AIRegistryStore:
    """Factory for the env/platformdirs-resolved registry store."""
    return AIRegistryStore()
