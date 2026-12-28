"""Persistent vendor inventory store (v0.7.9 P0.1.2).

Mirrors the :mod:`evidentia_core.gap_store` pattern adapted for the
TPRM Vendor model:

- One JSON file per vendor, named ``<vendor_id>.json`` where
  ``vendor_id`` is the model's UUID-v4 string identifier (defined by
  :func:`evidentia_core.models.common.new_id`).
- Storage location follows the standard ``platformdirs``-backed
  precedence used elsewhere in the codebase:
    1. Explicit ``override`` argument (CLI flag or test fixture)
    2. ``EVIDENTIA_VENDOR_STORE_DIR`` environment variable
    3. Platform default via ``platformdirs.user_data_dir`` —
       Windows: ``%LOCALAPPDATA%\\Evidentia\\evidentia\\vendor_store\\``;
       macOS:   ``~/Library/Application Support/evidentia/vendor_store/``;
       Linux:   ``~/.local/share/evidentia/vendor_store/``.

CRUD surface (mirrors gap_store except where a vendor-specific verb
makes more sense):

  - :func:`save_vendor` — write or overwrite a single vendor record;
    refreshes ``vendor.updated_at`` to the current UTC time before
    persisting (the model's auto-stamping handles ``created_at``)
  - :func:`load_vendor_by_id` — read a single vendor by ID; returns
    ``None`` for well-formed-but-unknown IDs;
    :class:`InvalidVendorIdError` on shape violations
  - :func:`list_vendors` — return every vendor in the store, sorted
    by ``(criticality_tier, name)`` for ergonomic CLI output
  - :func:`delete_vendor` — remove a vendor file; returns ``True``
    if a record was actually removed, ``False`` if the well-formed
    ID had no record on disk

Path-traversal protection mirrors gap_store via
:func:`evidentia_core.security.paths.validate_within`. The shape
check on the ID rejects anything that isn't a canonical UUID-v4 hex
form (``hex8-hex4-hex4-hex4-hex12``), so a malicious ``../../etc``
input fails the shape gate before reaching the path resolver.
Belt-and-suspenders.

This module ships in v0.7.9 P0.1.2; the CLI surface (P0.1.3) and
REST router (P0.1.4) build on top of these primitives.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from uuid import UUID

from platformdirs import user_data_dir

from evidentia_core.models.common import utc_now
from evidentia_core.models.tprm import CriticalityTier, Vendor
from evidentia_core.record_files import RecordFiles, StoreListing
from evidentia_core.security.paths import PathTraversalError

logger = logging.getLogger(__name__)

VENDOR_STORE_ENV_VAR = "EVIDENTIA_VENDOR_STORE_DIR"


class InvalidVendorIdError(ValueError):
    """Raised when a candidate vendor ID isn't a valid UUID-v4 string.

    Subclasses :class:`ValueError` so existing ``except ValueError``
    handlers continue to work.
    """


def _validate_id_shape(vendor_id: str) -> str:
    """Validate a candidate vendor ID and return its canonical form.

    Accepts any UUID variant (v1/v3/v4/v5) — the v0.7.9 P0.1.1
    Vendor model stamps v4 via :func:`new_id`, but any record
    imported from an external system might carry a different
    variant, and that's fine. What we reject is anything that
    isn't UUID-shaped at all (path-traversal segments, empty
    strings, raw integers, etc.) so the resolved file path can
    never escape the store directory.

    **Canonicalization (v0.9.0 P5 F-V90-15)**: Python's :class:`UUID`
    parser accepts four lexical forms of the same semantic UUID:
    canonical hyphenated, brace-wrapped, URN-prefixed, and hex-
    without-hyphens. Without canonicalization, the same logical
    UUID can produce distinct filenames in the store + non-
    conformant emit downstream. This function returns
    ``str(UUID(vendor_id))`` — the canonical lowercase hyphenated
    form. Callers MUST use the returned value for filename
    composition + persisted-id rewriting, not the raw input.
    """
    try:
        return str(UUID(vendor_id))
    except (ValueError, AttributeError, TypeError) as exc:
        raise InvalidVendorIdError(f"Invalid vendor ID format (expected UUID string): {vendor_id!r}") from exc


def get_vendor_store_dir(override: Path | None = None) -> Path:
    """Resolve the vendor store directory.

    Precedence:
      1. Explicit ``override`` argument (CLI flag or test fixture)
      2. ``EVIDENTIA_VENDOR_STORE_DIR`` environment variable
      3. Platform default via ``platformdirs.user_data_dir``
    """
    if override is not None:
        return Path(override).expanduser().resolve()
    env = os.environ.get(VENDOR_STORE_ENV_VAR)
    if env:
        return Path(env).expanduser().resolve()
    return Path(user_data_dir("evidentia", "Evidentia")) / "vendor_store"


def _files(vendor_store_dir: Path | None) -> RecordFiles[Vendor]:
    return RecordFiles(get_vendor_store_dir(vendor_store_dir), Vendor, "vendor record", old_names=True)


def save_vendor(
    vendor: Vendor,
    vendor_store_dir: Path | None = None,
) -> Path:
    """Persist a vendor record to the user-dir store atomically.

    Refreshes ``vendor.updated_at`` to the current UTC time before
    writing. A new record gets the canonical form of its ID, in
    ``vendor`` as well. Returns the absolute path of the written JSON
    file. The file is a plain ``model_dump_json(indent=2)`` of the
    record, so an operator can edit it by hand if needed (and reload
    via :func:`load_vendor_by_id`).

    The save holds the lock of the store and replaces the file in one
    step, so a crash leaves the old record or the new one and never
    half of one. A caller that loads a record, changes it and saves it
    holds :func:`evidentia_core.record_files.locked_store` from the
    load to the save.
    """
    vendor_id = _validate_id_shape(vendor.id)
    vendor.updated_at = utc_now()
    path = _files(vendor_store_dir).write(vendor_id, vendor)
    logger.debug("Saved vendor record (atomic): %s", path)
    return path


def load_vendor_by_id(
    vendor_id: str,
    vendor_store_dir: Path | None = None,
) -> Vendor | None:
    """Load a saved vendor by its UUID.

    Validates the ID shape and confirms the resolved path lies
    within the store directory before reading. Returns ``None`` if
    the well-formed ID does not correspond to a stored record.
    Raises :class:`InvalidVendorIdError` on shape violation and
    :class:`evidentia_core.security.paths.PathTraversalError` on
    resolved-path violation (which the shape check should already
    have rejected — the path check is belt-and-suspenders).
    """
    return _files(vendor_store_dir).load(_validate_id_shape(vendor_id))


# Numeric ranks used to order CriticalityTier values in
# :func:`list_vendors`. Lower number = "more important" — critical
# first, then high, medium, low. Defined as a module constant so
# the order is stable across Python sessions (Enum iteration order
# is deterministic per the Python language spec but explicit is
# better than implicit here).
_TIER_RANK = {
    CriticalityTier.CRITICAL.value: 0,
    CriticalityTier.HIGH.value: 1,
    CriticalityTier.MEDIUM.value: 2,
    CriticalityTier.LOW.value: 3,
}


def read_vendors(vendor_store_dir: Path | None = None) -> StoreListing[Vendor]:
    """Read the whole store in the order of :func:`list_vendors`, and say which files could not be read."""
    listing = _files(vendor_store_dir).read_all()
    listing.records.sort(key=lambda v: (_TIER_RANK.get(v.criticality_tier, 99), v.name.lower()))
    return listing


def list_vendors(
    vendor_store_dir: Path | None = None,
) -> list[Vendor]:
    """Return every vendor in the store, sorted (criticality, name).

    Sort key:
      1. Criticality tier rank (critical → high → medium → low)
      2. Name (case-insensitive)

    This is the canonical ordering for CLI output and the default
    REST listing. Empty list if the store directory doesn't exist
    or contains no records.
    """
    return read_vendors(vendor_store_dir).records


def delete_vendor(
    vendor_id: str,
    vendor_store_dir: Path | None = None,
) -> bool:
    """Delete a vendor record by ID.

    Returns ``True`` if a file was actually removed, ``False`` if
    the well-formed ID had no file on disk. Raises
    :class:`InvalidVendorIdError` on shape violation.
    """
    return _files(vendor_store_dir).delete(_validate_id_shape(vendor_id))


__all__ = [
    "VENDOR_STORE_ENV_VAR",
    "InvalidVendorIdError",
    "PathTraversalError",
    "delete_vendor",
    "get_vendor_store_dir",
    "list_vendors",
    "load_vendor_by_id",
    "read_vendors",
    "save_vendor",
]
