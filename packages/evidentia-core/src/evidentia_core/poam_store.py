"""Persistent Plan-of-Action-and-Milestones (POA&M) store (v0.9.0 P1).

Mirrors the v0.7.9 P0.1.2 :mod:`evidentia_core.vendor_store` pattern
adapted for tracked POA&M items. Each POA&M item is a
:class:`evidentia_core.models.gap.ControlGap` record — the gap is
"promoted" from a one-off finding into a tracked remediation entry by
landing in this store + accumulating
:class:`evidentia_core.models.gap.Milestone` records on its
``poam_milestones`` field over time.

Storage layout:

- One JSON file per POA&M item, named ``<gap_id>.json`` where
  ``gap_id`` is the ``ControlGap.id`` UUID stamp (UUID v4 by default
  via :func:`evidentia_core.models.common.new_id`; UUID v1/v3/v5 also
  accepted for records imported from external systems).
- Storage location follows the standard ``platformdirs``-backed
  precedence used elsewhere in the codebase:
    1. Explicit ``override`` argument (CLI flag or test fixture)
    2. ``EVIDENTIA_POAM_STORE_DIR`` environment variable
    3. Platform default via ``platformdirs.user_data_dir`` —
       Windows: ``%LOCALAPPDATA%\\Evidentia\\evidentia\\poam_store\\``;
       macOS:   ``~/Library/Application Support/evidentia/poam_store/``;
       Linux:   ``~/.local/share/evidentia/poam_store/``.

CRUD surface:

  - :func:`create_poam`: write a new item and refuse to replace one
  - :func:`update_poam`: replace a stored item by the rules of
    :mod:`evidentia_core.poam.rules`
  - :func:`save_poam`: write or overwrite an item without a check;
    refreshes any stale ``Milestone.updated_at`` on milestones whose
    state changed vs the on-disk version
  - :func:`load_poam_by_id`: read a single POA&M by ID; returns
    ``None`` for well-formed-but-unknown IDs;
    :class:`InvalidPoamIdError` on shape violations
  - :func:`list_poams`: return every POA&M in the store, sorted by
    ``(gap_severity, target_date_of_next_open_milestone, control_id)``
    for ergonomic CLI output (high severity + earliest deadline first)
  - :func:`delete_poam`: remove a POA&M file; returns ``True`` if a
    record was actually removed, ``False`` if the well-formed ID had
    no record on disk

Operational constraints:

- **Two writers**: every function here that changes a file holds the
  lock of the store (:func:`evidentia_core.record_files.locked_store`).
  A caller that loads an item, changes it and saves it holds the same
  lock from the load to the save, or the change of another caller in
  between is lost.
- **Indicative scale ceiling**: tested cleanly through O(10^3)
  POA&M items. For larger registers, consider migrating to a
  SQLite-backed store via the v0.8.0 P0.4 ``StorageBackend``
  plugin contract. ``list_poams`` reads every JSON file on every
  call (no caching layer); at scale this becomes the hot path.

Path-traversal protection mirrors gap_store + vendor_store via
:func:`evidentia_core.security.paths.validate_within`. The shape
check on the ID rejects anything that isn't a canonical UUID hex
form, so a malicious ``../../etc`` input fails the shape gate before
reaching the path resolver. Belt-and-suspenders.

This module ships in v0.9.0 P1; the CLI surface (P2) and REST router
(P2) build on top of these primitives.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Final
from uuid import UUID

from platformdirs import user_data_dir
from pydantic import BaseModel

from evidentia_core.models.common import utc_now
from evidentia_core.models.gap import ControlGap, GapSeverity, POAMState
from evidentia_core.poam.rules import check_poam_change, pair_milestones
from evidentia_core.record_files import RecordFiles, StoreListing, locked_store
from evidentia_core.security.paths import (
    PathTraversalError,
)

logger = logging.getLogger(__name__)

POAM_STORE_ENV_VAR = "EVIDENTIA_POAM_STORE_DIR"


class InvalidPoamIdError(ValueError):
    """Raised when a candidate POA&M ID isn't a valid UUID string.

    Subclasses :class:`ValueError` so existing ``except ValueError``
    handlers continue to work.
    """


class PoamExistsError(RuntimeError):
    """The store has another item with this ID. The text names the ID."""


class PoamUnreadableError(PoamExistsError):
    """The store has a file for this ID, and nobody can read it. The text names the ID."""


class PoamNotFoundError(LookupError):
    """The store has no item with this ID, so there is nothing to update."""


def _validate_id_shape(poam_id: str) -> str:
    """Validate a candidate POA&M ID and return its canonical form.

    Accepts any UUID variant (v1/v3/v4/v5) — :func:`new_id` stamps
    v4 by default, but a record imported from an external POA&M
    system might carry a different variant, and that's fine. What
    we reject is anything that isn't UUID-shaped at all (path-
    traversal segments, empty strings, raw integers, etc.) so the
    resolved file path can never escape the store directory.

    **Canonicalization (v0.9.0 P5 F-V90-15)**: Python's :class:`UUID`
    parser accepts four lexical forms of the same semantic UUID:
    canonical hyphenated, brace-wrapped ``{...}``, URN-prefixed
    ``urn:uuid:...``, and hex-without-hyphens (32-char). Without
    canonicalization, the same logical UUID can produce distinct
    filenames in the store + non-conformant OSCAL ``uuid`` emit.
    This function returns ``str(UUID(poam_id))`` — the canonical
    lowercase hyphenated form. Callers MUST use the returned value
    for filename composition + persisted-id rewriting, not the raw
    input string.
    """
    try:
        return str(UUID(poam_id))
    except (ValueError, AttributeError, TypeError) as exc:
        raise InvalidPoamIdError(f"Invalid POA&M ID format (expected UUID string): {poam_id!r}") from exc


def get_poam_store_dir(
    override: Path | None = None,
    *,
    tenant: str | None = None,
) -> Path:
    """Resolve the POA&M store directory.

    Precedence (for the base path):
      1. Explicit ``override`` argument (CLI flag or test fixture)
      2. ``EVIDENTIA_POAM_STORE_DIR`` environment variable
      3. Platform default via ``platformdirs.user_data_dir``

    With a ``tenant``, the base is extended with ``tenants/<tenant>/``,
    as in :func:`evidentia_core.evidence_store.get_evidence_store_dir`.
    The tenant id is validated via
    :func:`evidentia_core.rbac.validate_tenant_id`; invalid ids raise
    :class:`InvalidTenantIdError`.

    No command or route of Evidentia passes a tenant here, so all
    tenants of a role policy share the base. The argument is for an
    application that embeds this library and keeps its tenants apart
    itself.

    Args:
        override: Optional explicit path that wins over env vars.
        tenant: Optional tenant id. When supplied, appended as
            ``tenants/<tenant>/`` to the resolved base.

    Returns:
        The resolved store-root path.

    Raises:
        InvalidTenantIdError: When ``tenant`` is non-None but fails
            the slug-format check.
    """
    if override is not None:
        base = Path(override).expanduser().resolve()
    else:
        env = os.environ.get(POAM_STORE_ENV_VAR)
        base = Path(env).expanduser().resolve() if env else Path(user_data_dir("evidentia", "Evidentia")) / "poam_store"
    if tenant is None:
        return base
    from evidentia_core.rbac import validate_tenant_id

    return base / "tenants" / validate_tenant_id(tenant)


def _files(poam_store_dir: Path | None) -> RecordFiles[ControlGap]:
    return RecordFiles(get_poam_store_dir(poam_store_dir), ControlGap, "POA&M record")


def save_poam(
    poam: ControlGap,
    poam_store_dir: Path | None = None,
) -> Path:
    """Persist a POA&M record to the user-dir store atomically.

    Refreshes ``Milestone.updated_at`` for each milestone whose
    state differs from the on-disk version (if any). Returns the
    absolute path of the written JSON file. The file is a plain
    ``model_dump_json(indent=2)`` of the ControlGap — no special
    framing, so an operator can edit it by hand if needed (and
    reload via :func:`load_poam_by_id`).

    The file is replaced in one step
    (:func:`evidentia_core.security.atomic_write.atomic_write_text`), so a
    crash leaves the old record or the new one and never half of one.

    This function checks no rule. A change that somebody asked for goes
    through :func:`create_poam` or :func:`update_poam`.
    """
    # Canonicalize before path composition + rewrite poam.id so
    # the persisted record, OSCAL emit, and audit-event payloads
    # all agree on the canonical lowercase hyphenated form
    # (v0.9.0 P5 F-V90-15).
    poam.id = _validate_id_shape(poam.id)
    files = _files(poam_store_dir)
    with locked_store(files.directory):
        try:
            prior = files.load(poam.id)
        except (OSError, ValueError) as exc:
            logger.warning("Could not parse prior POA&M record for milestone-timestamp refresh: %s", exc)
            prior = None
        return _write_poam(poam, files, prior)


def _write_poam(poam: ControlGap, files: RecordFiles[ControlGap], prior: ControlGap | None) -> Path:
    """Write an item with a canonical ID over ``prior``, the stored one. The caller holds the lock."""
    # Refresh milestone timestamps for any whose state changed vs
    # the on-disk version. A milestone that was edited (status
    # transition) gets a fresh updated_at; one that's unchanged
    # keeps its prior timestamp. This is opportunistic: if there's
    # no on-disk version, we don't refresh (the milestone's
    # default_factory already stamped utc_now at construction).
    if prior is not None:
        for before, milestone in pair_milestones(prior.poam_milestones, poam.poam_milestones):
            if before is not None and milestone is not None and before.status != milestone.status:
                milestone.updated_at = utc_now()

    path = files.write(poam.id, poam)
    logger.debug("Saved POA&M record (atomic): %s", path)
    return path


# What Evidentia fills in when the sender leaves it out.
_STAMPS: Final = frozenset({"id", "created_at", "updated_at", "evidentia_version"})


def _is_same(stored: BaseModel, sent: BaseModel) -> bool:
    """Whether ``sent`` asks for what is stored. A stamp that the sender left out does not count."""
    for name in type(sent).model_fields:
        if name in _STAMPS and name not in sent.model_fields_set:
            continue
        ours, theirs = getattr(stored, name), getattr(sent, name)
        if name == "poam_milestones":
            if len(ours) != len(theirs) or not all(map(_is_same, ours, theirs)):
                return False
        elif ours != theirs:
            return False
    return True


def create_poam(poam: ControlGap, poam_store_dir: Path | None = None) -> tuple[ControlGap, bool]:
    """Write a new item, and never replace one.

    Sending the same item twice is a retry and no conflict. The second call
    writes nothing. A field that the sender leaves out has its default, and a
    time or a version that Evidentia fills in is not compared.

    Returns:
        The stored item, and whether this call created it.

    Raises:
        PoamExistsError: The store has a different item with this ID.
        PoamUnreadableError: The store has a file for it that cannot be read.
        evidentia_core.poam.rules.PoamRuleError: The item breaks a rule.
        InvalidPoamIdError: The ID is no UUID.
    """
    poam.id = _validate_id_shape(poam.id)
    files = _files(poam_store_dir)
    with locked_store(files.directory):
        try:
            stored = files.load(poam.id)
        except (OSError, ValueError) as error:
            files.refuse_newer(poam.id)
            raise PoamUnreadableError(f"POA&M {poam.id} exists already and its file cannot be read.") from error
        if stored is None:
            check_poam_change(None, poam)
            _write_poam(poam, files, None)
            return poam, True
    if not _is_same(stored, poam):
        raise PoamExistsError(f"POA&M {poam.id} exists already and is different. An update can change it.")
    return stored, False


def update_poam(poam: ControlGap, poam_store_dir: Path | None = None) -> ControlGap:
    """Replace a stored item if the rules allow the change.

    The rules compare ``poam`` with what is on disk at this moment. The dates
    of creation, of the item and of each milestone, stay as they are stored.

    Returns:
        The item as it was before.

    Raises:
        PoamNotFoundError: The store has no such item.
        evidentia_core.poam.rules.PoamRuleError: The change breaks a rule.
        InvalidPoamIdError: The ID is no UUID.
    """
    poam.id = _validate_id_shape(poam.id)
    files = _files(poam_store_dir)
    with locked_store(files.directory):
        stored = files.load(poam.id)
        if stored is None:
            raise PoamNotFoundError(f"POA&M {poam.id} is not in the store.")
        check_poam_change(stored, poam)
        poam.created_at = stored.created_at
        for before, milestone in pair_milestones(stored.poam_milestones, poam.poam_milestones):
            if before is not None and milestone is not None:
                milestone.created_at = before.created_at
        _write_poam(poam, files, stored)
    return stored


def load_poam_by_id(
    poam_id: str,
    poam_store_dir: Path | None = None,
) -> ControlGap | None:
    """Load a saved POA&M by its UUID.

    Validates the ID shape and confirms the resolved path lies
    within the store directory before reading. Returns ``None`` if
    the well-formed ID does not correspond to a stored record.
    Raises :class:`InvalidPoamIdError` on shape violation and
    :class:`evidentia_core.security.paths.PathTraversalError` on
    resolved-path violation (which the shape check should already
    have rejected — the path check is belt-and-suspenders).
    """
    return _files(poam_store_dir).load(_validate_id_shape(poam_id))


# Numeric ranks used to order GapSeverity values in
# :func:`list_poams`. Lower number = "more important" — critical
# first, then high, medium, low, informational. Defined as a
# module constant so the order is stable across Python sessions.
_SEVERITY_RANK = {
    GapSeverity.CRITICAL.value: 0,
    GapSeverity.HIGH.value: 1,
    GapSeverity.MEDIUM.value: 2,
    GapSeverity.LOW.value: 3,
    GapSeverity.INFORMATIONAL.value: 4,
}


def _next_open_milestone_date(poam: ControlGap) -> tuple[int, str]:
    """Return a sort key for the earliest open milestone's date.

    Returns ``(0, iso_date)`` if at least one milestone is open
    (PLANNED, IN_PROGRESS, or OVERDUE), where ``iso_date`` is the
    earliest such milestone's ``target_date.isoformat()``. Returns
    ``(1, "")`` if all milestones are closed (COMPLETED or
    VERIFIED) OR if the POA&M has no milestones at all — those go
    AFTER POA&Ms with open work in the canonical sort.
    """
    open_states = {
        POAMState.PLANNED.value,
        POAMState.IN_PROGRESS.value,
        POAMState.OVERDUE.value,
    }
    open_dates = [m.target_date.isoformat() for m in poam.poam_milestones if m.status in open_states]
    if open_dates:
        return (0, min(open_dates))
    return (1, "")


def read_poams(poam_store_dir: Path | None = None) -> StoreListing[ControlGap]:
    """Read the whole store in the order of :func:`list_poams`, and say which files could not be read."""

    def _sort_key(poam: ControlGap) -> tuple[int, int, str, str]:
        severity_rank = _SEVERITY_RANK.get(poam.gap_severity, 99)
        open_flag, next_date = _next_open_milestone_date(poam)
        return (severity_rank, open_flag, next_date, poam.control_id)

    listing = _files(poam_store_dir).read_all()
    listing.records.sort(key=_sort_key)
    return listing


def list_poams(
    poam_store_dir: Path | None = None,
) -> list[ControlGap]:
    """Return every POA&M in the store, sorted by canonical order.

    Sort key:
      1. Gap severity rank (critical → high → medium → low → info)
      2. Has-open-milestones flag (POA&Ms with open work first)
      3. Earliest-open-milestone target date (ascending)
      4. Control ID (lexicographic)

    This is the canonical ordering for CLI output and the default
    REST listing. Empty list if the store directory doesn't exist
    or contains no records.
    """
    return read_poams(poam_store_dir).records


def delete_poam(
    poam_id: str,
    poam_store_dir: Path | None = None,
) -> bool:
    """Delete a POA&M record by ID.

    Returns ``True`` if a file was actually removed, ``False`` if
    the well-formed ID had no file on disk. Raises
    :class:`InvalidPoamIdError` on shape violation.
    """
    return _files(poam_store_dir).delete(_validate_id_shape(poam_id))


__all__ = [
    "POAM_STORE_ENV_VAR",
    "InvalidPoamIdError",
    "PathTraversalError",
    "PoamExistsError",
    "PoamNotFoundError",
    "PoamUnreadableError",
    "create_poam",
    "delete_poam",
    "get_poam_store_dir",
    "list_poams",
    "load_poam_by_id",
    "read_poams",
    "save_poam",
    "update_poam",
]
