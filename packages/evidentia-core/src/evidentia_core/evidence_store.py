"""Append-only evidence-artifact store (v0.9.6 P2).

Closes the v0.9.5 P3.2 deferral: the v0.9.5 cycle shipped the
:class:`EvidenceArtifact.version` / ``lineage_id`` / ``predecessor_id``
data model + :meth:`EvidenceArtifact.new_version` helper but
delegated WORM (Write-Once-Read-Many) store-side enforcement to
v0.9.6. This module ships the enforcement layer.

Storage layout: one directory per lineage chain, one JSON file
per version within the chain::

    <store_root>/
      <lineage_id_A>/
        v1.json
        v2.json
        v3.json
      <lineage_id_B>/
        v1.json

The layout serves three properties simultaneously:

1. **Versions are discoverable by directory listing** — operators
   can ``ls`` the lineage directory and see the chain length
   without reading any JSON.
2. **Append-only enforcement is per-file** — :func:`save_evidence`
   refuses to write ``v<N>.json`` if it already exists. The
   :meth:`EvidenceArtifact.new_version` helper produces v<N+1>
   so a normal-path "edit" is automatically a fresh file.
3. **The directory IS the lineage** — there's no separate
   manifest file to keep in sync. The directory's existence
   implies the lineage exists; the largest version present is
   the chain head.

Path resolution mirrors :mod:`evidentia_core.poam_store`:

  1. Explicit ``override`` argument (CLI flag or test fixture)
  2. ``EVIDENTIA_EVIDENCE_STORE_DIR`` environment variable
  3. ``platformdirs.user_data_dir("evidentia") / "evidence_store"``

UUID-shape validation + ``validate_within`` path-traversal protection
mirror the v0.9.0 poam_store + v0.7.9 vendor_store pattern.

**Backward-compat with v0.9.5 artifacts**: artifacts saved before
v0.9.6 (pre-WORM) live under the legacy single-file
``<store>/<id>.json`` layout. This store does NOT migrate them
automatically; operators can re-save legacy artifacts via the
``v1`` path or simply leave them as historical records. The
v0.9.6 CLI verbs (``evidence save / history / show``) operate
solely on the new lineage-directory layout.

**Who can read it**: only the account that saved a version (mode
0600 on POSIX). An operator whose store is used by several accounts
sets :data:`EVIDENCE_STORE_MODE_ENV_VAR` to ``group``. New versions
then have mode 0640, new folders 0750, and both have the group of the
store folder. What is in the store already stays as it is.

**Threat-model boundary**: WORM enforcement here is *application-
layer*. A privileged operator can delete the JSON files via OS
tools. For regulator-grade WORM (hardware enforcement), operators
ALSO wire :mod:`evidentia_core.evidence_store_worm` against a
cloud-WORM backend (S3 Object Lock / Azure Immutable Blob / GCS
Bucket Lock).
"""

from __future__ import annotations

import logging
import os
import stat
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import UUID

from platformdirs import user_data_dir

from evidentia_core.models.evidence import EvidenceArtifact
from evidentia_core.security.paths import (
    PathTraversalError,
    validate_within,
)

logger = logging.getLogger(__name__)

EVIDENCE_STORE_ENV_VAR = "EVIDENTIA_EVIDENCE_STORE_DIR"
EVIDENCE_STORE_MODE_ENV_VAR = "EVIDENTIA_EVIDENCE_STORE_MODE"
"""Who can read new evidence: ``owner`` (the default) or ``group``.
Windows ignores it, because a new file there has the access rules of its folder."""

EVIDENCE_AUTO_MIRROR_WORM_ENV_VAR = "EVIDENTIA_EVIDENCE_AUTO_MIRROR_WORM"
"""v0.9.7 P1.1: closes F-V96-worm-app-layer. When set to a
non-empty value, :func:`save_evidence` calls
:func:`evidentia_core.evidence_store_worm.mirror_to_worm` AFTER
the local-store write succeeds. The mirror backend is provided
by the caller via a dotted-path module reference (e.g.,
``my_project.worm_backend:make_backend``) — see
:func:`_resolve_auto_mirror_backend` for the import + retention-
metadata resolution. Default unset → no auto-mirror (preserves
v0.9.6 behavior).
"""

EVIDENCE_AUTO_MIRROR_BACKEND_ENV_VAR = "EVIDENTIA_EVIDENCE_WORM_BACKEND_FACTORY"
"""v0.9.7 P1.1: dotted-path reference to a callable returning a
``(backend, retention_metadata)`` tuple. Format:
``module.submodule:callable_name``. Required when
:data:`EVIDENCE_AUTO_MIRROR_WORM_ENV_VAR` is set; otherwise the
auto-mirror raises a configuration error at first save.

The callable signature::

    def make_backend() -> tuple[WORMBackend, RetentionMetadata]: ...

Operators wire this to their site-specific cloud-WORM backend +
the retention policy classification appropriate for their
evidence (SOX 7yr / HIPAA 6yr / FedRAMP 5yr / etc.).
"""


class InvalidEvidenceIdError(ValueError):
    """Raised when a candidate evidence/lineage ID isn't a valid UUID.

    Subclasses :class:`ValueError` so existing ``except ValueError``
    handlers continue to work. Mirrors :class:`evidentia_core.
    poam_store.InvalidPoamIdError`.
    """


class EvidenceStoreModeError(RuntimeError):
    """The access that :data:`EVIDENCE_STORE_MODE_ENV_VAR` asks for cannot be set, so nothing was saved.

    The text can name the folder of the store. ``public`` is for an answer to
    somebody who does not own the machine.
    """

    public = "The evidence store is not set up correctly. Nothing was saved. The log of the server has the reason."


class EvidenceWORMViolation(RuntimeError):
    """Raised when a save would overwrite a persisted version.

    The WORM (Write-Once-Read-Many) contract: once
    ``<lineage_id>/v<N>.json`` is written, it cannot be replaced.
    Callers MUST construct v<N+1> via :meth:`EvidenceArtifact.
    new_version` and save that instead.

    The exception message names both the lineage_id and the
    conflicting version so operators can diagnose the collision
    directly (most commonly: re-saving without bumping ``version``,
    or two writers racing on the same artifact). The
    ``next_version`` attribute provides the canonical recovery
    suggestion (the lineage head + 1) so wrapping CLI/API code
    can surface it directly.
    """

    def __init__(
        self,
        lineage_id: str,
        attempted_version: int,
        next_version: int,
    ) -> None:
        self.lineage_id = lineage_id
        self.attempted_version = attempted_version
        self.next_version = next_version
        super().__init__(
            f"WORM violation: lineage {lineage_id!r} already has "
            f"v{attempted_version}.json on disk; cannot overwrite. "
            f"Call EvidenceArtifact.new_version() to construct "
            f"v{next_version} and save that instead."
        )


def _validate_id_shape(candidate: str) -> str:
    """Validate a candidate UUID and return its canonical form.

    Accepts any UUID variant (v1/v3/v4/v5). Returns the canonical
    lowercase hyphenated form (``str(UUID(...))``) so filenames are
    stable across the four lexical UUID forms Python accepts
    (canonical / brace-wrapped / urn-prefixed / hex-without-hyphens).
    Mirrors the v0.9.0 F-V90-15 canonicalization rule applied in
    poam_store + vendor_store.
    """
    try:
        return str(UUID(candidate))
    except (ValueError, AttributeError, TypeError) as exc:
        raise InvalidEvidenceIdError(
            f"Invalid evidence/lineage ID format (expected UUID string): {candidate!r}"
        ) from exc


def get_evidence_store_dir(
    override: Path | None = None,
    *,
    tenant: str | None = None,
) -> Path:
    """Resolve the evidence store root directory.

    Precedence (for the base path):
      1. Explicit ``override`` argument (CLI flag or test fixture)
      2. :data:`EVIDENCE_STORE_ENV_VAR` environment variable
      3. ``platformdirs.user_data_dir("evidentia") / "evidence_store"``

    With a ``tenant``, the base is extended with ``tenants/<tenant>/``.
    The tenant id is validated against
    :func:`evidentia_core.rbac.validate_tenant_id` to gate any
    path-traversal attempt via a maliciously-crafted id (slashes,
    dots, etc. would otherwise climb out of the base).

    No command, route or MCP tool of Evidentia passes a tenant here,
    so all tenants of a role policy share the base. The argument is
    for an application that embeds this library and keeps its tenants
    apart itself. Release cadence, which does have a store per tenant,
    builds the same path on its own.

    Args:
        override: Optional explicit path that wins over env vars.
        tenant: Optional tenant id. When supplied, appended as
            ``tenants/<tenant>/`` to the resolved base. Validated
            via :func:`evidentia_core.rbac.validate_tenant_id`.

    Returns:
        The resolved store-root path (tenant-scoped when ``tenant``
        is non-None).

    Raises:
        InvalidTenantIdError: When ``tenant`` is non-None but fails
            the slug-format check.
    """
    if override is not None:
        base = Path(override).expanduser().resolve()
    else:
        env = os.environ.get(EVIDENCE_STORE_ENV_VAR)
        if env:
            base = Path(env).expanduser().resolve()
        else:
            base = Path(user_data_dir("evidentia", "Evidentia")) / "evidence_store"
    if tenant is None:
        return base
    from evidentia_core.rbac import validate_tenant_id

    return base / "tenants" / validate_tenant_id(tenant)


def _lineage_dir(
    lineage_id: str,
    store_root: Path,
) -> Path:
    """Resolve + validate the per-lineage subdirectory path.

    Belt-and-suspenders: the UUID-shape check on ``lineage_id``
    should already prevent path-traversal, but
    :func:`validate_within` confirms the resolved path lies under
    ``store_root``. A malicious ``../../etc`` input fails the shape
    gate FIRST; this is the second wall.
    """
    canonical = _validate_id_shape(lineage_id)
    candidate = store_root / canonical
    try:
        return validate_within(candidate, store_root)
    except PathTraversalError as exc:
        raise InvalidEvidenceIdError(f"Lineage id {lineage_id!r} would escape store root") from exc


def _version_path(
    lineage_id: str,
    version: int,
    store_root: Path,
) -> Path:
    """Resolve the file path for one version within a lineage chain."""
    if version < 1:
        raise ValueError(f"version must be >= 1 (per EvidenceArtifact.version invariant); got {version}")
    lineage = _lineage_dir(lineage_id, store_root)
    candidate = lineage / f"v{version}.json"
    return validate_within(candidate, store_root)


def check_evidence_store_mode() -> None:
    """Raise :class:`EvidenceStoreModeError` if the mode is unknown.

    Every save checks it. A server also does so at its start, before somebody
    sends evidence that it cannot save.
    """
    mode = os.environ.get(EVIDENCE_STORE_MODE_ENV_VAR, "")
    if mode not in ("", "owner", "group"):
        raise EvidenceStoreModeError(f'{EVIDENCE_STORE_MODE_ENV_VAR} must be "owner" or "group", not {mode!r}.')


def _is_shared() -> bool:
    """Whether new evidence opens to a group."""
    try:
        check_evidence_store_mode()
    except EvidenceStoreModeError as error:
        raise EvidenceStoreModeError(f"{error} Nothing was saved.") from None
    return os.environ.get(EVIDENCE_STORE_MODE_ENV_VAR) == "group" and sys.platform != "win32"


def _open_to_group(target: int | Path, mode: int, store: Path) -> None:
    """Give a new file or folder to the group of the store folder, and to nobody else."""
    if sys.platform == "win32":
        return
    try:
        group = store.stat().st_gid
        if os.stat(target).st_gid != group:
            os.chown(target, -1, group)
        # On Linux, a store folder that passes its group on (setgid) made this folder one that does so too.
        # macOS always passes the group on, and gives a new folder no such bit.
        passes_on = os.stat(target).st_mode & stat.S_ISGID
        os.chmod(target, mode | passes_on)
        if passes_on and not os.stat(target).st_mode & stat.S_ISGID:
            # The system drops the bit without an error when the account is not a member of the group.
            raise PermissionError("not a member of the group")
    except OSError as error:
        raise EvidenceStoreModeError(
            f'{EVIDENCE_STORE_MODE_ENV_VAR} is "group", but new evidence cannot be opened to the group of {store} '
            f"({type(error).__name__}). Nothing was saved. The account that saves evidence has to be a member of it."
        ) from error


def make_evidence_folder(folder: Path, store: Path) -> None:
    """Create ``folder``, which is the folder of the store or lies in it, with the access that the operator chose.

    Raises:
        FileExistsError: The folder is there already.
        EvidenceStoreModeError: The mode is unknown, or the group cannot be set.
    """
    if not _is_shared():
        folder.mkdir()
        return
    folder.mkdir(mode=0o750)
    try:
        _open_to_group(folder, 0o750, store)
    except EvidenceStoreModeError:
        with suppress(OSError):
            folder.rmdir()
        raise


def _make_lineage_dir(lineage_id: str, store: Path) -> Path:
    """Create the directory of a lineage for a writer, with the access that the operator chose.

    The store itself comes first. On Windows, a path can resolve to another spelling
    while another writer is creating the directory above it. The check would then take
    the lineage for one outside the store.
    """
    _is_shared()  # An unknown mode is refused before there is a folder.
    store.parent.mkdir(parents=True, exist_ok=True)
    _make_if_missing(store, store)
    lineage_dir = _lineage_dir(lineage_id, store)
    _make_if_missing(lineage_dir, store)
    return lineage_dir


def _make_if_missing(folder: Path, store: Path) -> None:
    if not folder.is_dir():
        with suppress(FileExistsError):  # Another writer was faster.
            make_evidence_folder(folder, store)


def _resolve_auto_mirror_backend() -> tuple[object, object] | None:
    """Resolve the auto-mirror backend factory from env vars (v0.9.7 P1.1; v0.9.8 P2.2 delegates to factory_resolver).

    Returns ``None`` when :data:`EVIDENCE_AUTO_MIRROR_WORM_ENV_VAR`
    is unset / empty → no auto-mirror should run. Returns
    ``(backend, retention_metadata)`` otherwise.

    v0.9.8 P2.2 (CR-V97-3 + CR-V97-1): delegates the dotted-path
    resolution to :func:`evidentia_core.factory_resolver.resolve_factory`,
    which adds (a) deduplication with the parallel MCP signer-factory
    resolver in :mod:`evidentia_mcp.signatures` and (b) caching keyed
    on the env-var values so the factory only runs once per process
    lifetime (was: once per ``save_evidence`` call).

    Raises:
        RuntimeError: If the auto-mirror env var is set but the
            factory env var is unset / unresolvable / returns the
            wrong shape. The error surfaces at first save (not
            server-start) so that operators who never save evidence
            don't hit a spurious config error.
    """
    from evidentia_core.factory_resolver import resolve_factory

    result = resolve_factory(
        EVIDENCE_AUTO_MIRROR_WORM_ENV_VAR,
        EVIDENCE_AUTO_MIRROR_BACKEND_ENV_VAR,
        purpose="WORM auto-mirror backend",
    )
    if result is None:
        return None
    if not isinstance(result, tuple) or len(result) != 2:
        raise RuntimeError(
            f"WORM auto-mirror factory must return a (backend, retention_metadata) tuple; got {type(result).__name__}"
        )
    typed_result: tuple[object, object] = result
    return typed_result


def _note_evidence_cleanup_failure(primary: BaseException, message: str) -> None:
    """Keep cleanup diagnostics from replacing the original failure."""
    try:
        BaseException.add_note(primary, message)
    except BaseException:
        return


@contextmanager
def _atomic_evidence_publication(
    payload: str,
    lineage_dir: Path,
    out_path: Path,
) -> Iterator[Literal["created", "collided"]]:
    """Keep the unique temporary owned until the caller handles the link result."""
    descriptor, temporary_name = tempfile.mkstemp(dir=lineage_dir, prefix=f".{out_path.name}.", suffix=".tmp")
    try:
        try:
            tmp_path = Path(temporary_name)
            if _is_shared():
                _open_to_group(descriptor, 0o640, lineage_dir.parent)
            stream = os.fdopen(descriptor, "w", encoding="utf-8")
        except BaseException as primary:
            try:
                os.close(descriptor)
            except BaseException:
                _note_evidence_cleanup_failure(primary, "Closing the owned evidence descriptor also failed.")
            raise
        try:
            stream.write(payload)
        except BaseException as primary:
            try:
                stream.close()
            except BaseException:
                _note_evidence_cleanup_failure(primary, "Closing the temporary evidence stream also failed.")
            raise
        else:
            stream.close()
        try:
            os.link(tmp_path, out_path)
        except FileExistsError:
            state: Literal["created", "collided"] = "collided"
        else:
            state = "created"
        yield state
    except BaseException as primary:
        try:
            os.unlink(temporary_name)
        except BaseException:
            _note_evidence_cleanup_failure(primary, "Removing the owned temporary evidence file also failed.")
        raise
    else:
        os.unlink(temporary_name)


def save_evidence(
    artifact: EvidenceArtifact,
    evidence_store_dir: Path | None = None,
) -> Path:
    """Persist an evidence artifact to the WORM-enforced store.

    Append-only enforcement: refuses to write
    ``<lineage>/v<N>.json`` if the file already exists, raising
    :class:`EvidenceWORMViolation`. The recovery path is to call
    :meth:`EvidenceArtifact.new_version` on the conflicting
    artifact and save the resulting v<N+1> version.

    v0.9.7 P1.1 auto-mirror: when
    :data:`EVIDENCE_AUTO_MIRROR_WORM_ENV_VAR` is set + a backend
    factory is configured via
    :data:`EVIDENCE_AUTO_MIRROR_BACKEND_ENV_VAR`, this function
    also pushes the persisted version to the cloud-WORM backend
    via :func:`evidentia_core.evidence_store_worm.mirror_to_worm`.
    The mirror runs AFTER the local-store write succeeds; mirror
    failure surfaces as a non-fatal warning by default (the local
    file is already in place + WORM-protected at the application
    layer). Operators wanting fail-fast on mirror failure raise
    the exception in their factory.

    Write a unique temporary file and close it before publishing
    with an atomic hard link that refuses an existing destination.
    Readers see either no version or the complete JSON. Unsupported
    storage fails without an overwrite fallback. Cleanup or mirror
    failures after publication leave the committed version in place;
    a raised exception does not always mean that nothing was saved.

    Args:
        artifact: The evidence artifact to persist. Its
            ``effective_lineage_id`` (the explicit ``lineage_id``
            field or, for chain roots, ``id``) determines the
            directory; ``version`` determines the filename.
        evidence_store_dir: Optional override for the store
            root. Defaults to :func:`get_evidence_store_dir`.

    Returns:
        Absolute path of the written ``v<N>.json`` file.

    Raises:
        EvidenceWORMViolation: If ``<lineage>/v<artifact.version>.
            json`` already exists on disk.
        InvalidEvidenceIdError: If ``effective_lineage_id`` is
            not a valid UUID string.
        EvidenceStoreModeError: If the access that
            :data:`EVIDENCE_STORE_MODE_ENV_VAR` asks for is unknown
            or cannot be set.
    """
    lineage_id = artifact.effective_lineage_id
    canonical_lineage = _validate_id_shape(lineage_id)
    # Persist the canonical form back on the artifact so future
    # callers see the stable identifier (mirrors poam_store
    # F-V90-15 canonicalization).
    if artifact.lineage_id is not None and artifact.lineage_id != canonical_lineage:
        artifact.lineage_id = canonical_lineage

    store = get_evidence_store_dir(evidence_store_dir)
    lineage_dir = _make_lineage_dir(canonical_lineage, store)

    out_path = _version_path(canonical_lineage, artifact.version, store)
    if out_path.exists():
        # Find the chain head so the violation message can point at
        # the canonical recovery (call new_version on the head).
        head = _chain_head_version(canonical_lineage, store)
        raise EvidenceWORMViolation(
            lineage_id=canonical_lineage,
            attempted_version=artifact.version,
            next_version=head + 1,
        )

    payload = artifact.model_dump_json(indent=2)
    with _atomic_evidence_publication(payload, lineage_dir, out_path) as state:
        if state == "collided":
            head = _chain_head_version(canonical_lineage, store)
            raise EvidenceWORMViolation(
                lineage_id=canonical_lineage,
                attempted_version=artifact.version,
                next_version=head + 1,
            ) from None
    logger.debug(
        "Saved evidence v%d for lineage %s: %s",
        artifact.version,
        canonical_lineage,
        out_path,
    )

    # v0.9.7 P1.1: auto-mirror to cloud-WORM backend if configured.
    # Runs AFTER the local write succeeds, so a mirror failure
    # never leaves the local store in an inconsistent state. The
    # local-store version is the source-of-truth; the mirror is
    # a regulator-grade durability layer composed on top.
    mirror_config = _resolve_auto_mirror_backend()
    if mirror_config is not None:
        backend, retention_metadata = mirror_config
        try:
            from evidentia_core.evidence_store_worm import mirror_to_worm

            mirror_to_worm(artifact, backend, retention_metadata)  # type: ignore[arg-type]
            logger.debug(
                "Auto-mirrored evidence v%d for lineage %s to WORM backend",
                artifact.version,
                canonical_lineage,
            )
        except Exception:
            # Non-fatal: the local-store write already succeeded
            # + the WORM record is the optional durability layer.
            # Operators wanting fail-fast on mirror failure raise
            # the exception in their factory function rather than
            # catching it here.
            logger.warning(
                "Auto-mirror to WORM backend failed for lineage %s v%d; local-store write succeeded.",
                canonical_lineage,
                artifact.version,
                exc_info=True,
            )

    return out_path


@dataclass(frozen=True)
class EvidenceVersionOneSaveResult:
    """Local link disposition; this does not assert readback or mirror success."""

    state: Literal["created", "collided"]
    path: Path


def save_evidence_version_one(
    artifact: EvidenceArtifact,
    evidence_store_dir: Path | None = None,
) -> EvidenceVersionOneSaveResult:
    """Create a canonical version-one root without reading lineage history.

    The caller separately verifies stored content. A collision never mirrors.
    Cleanup or mirror failure can raise after the complete local file exists.
    """
    if type(artifact) is not EvidenceArtifact:
        raise ValueError("Version-one storage requires an exact EvidenceArtifact.")
    data = object.__getattribute__(artifact, "__dict__")
    if type(data) is not dict or set(data) != set(EvidenceArtifact.model_fields):
        raise ValueError("Version-one storage requires complete model fields.")
    identifier = data["id"]
    lineage = data["lineage_id"]
    if (
        type(identifier) is not str
        or type(lineage) is not str
        or identifier != lineage
        or type(data["version"]) is not int
        or data["version"] != 1
        or data["predecessor_id"] is not None
        or _validate_id_shape(identifier) != identifier
    ):
        raise ValueError("Version-one storage requires a canonical root identity.")
    canonical_lineage = identifier
    store = get_evidence_store_dir(evidence_store_dir)
    lineage_dir = _make_lineage_dir(canonical_lineage, store)
    out_path = _version_path(canonical_lineage, 1, store)
    if out_path.exists():
        return EvidenceVersionOneSaveResult("collided", out_path)
    payload = EvidenceArtifact.model_dump_json(artifact, indent=2)
    with _atomic_evidence_publication(payload, lineage_dir, out_path) as state:
        if state == "collided":
            return EvidenceVersionOneSaveResult("collided", out_path)
    mirror_config = _resolve_auto_mirror_backend()
    if mirror_config is not None:
        backend, retention_metadata = mirror_config
        try:
            from evidentia_core.evidence_store_worm import mirror_to_worm

            mirror_to_worm(artifact, backend, retention_metadata)  # type: ignore[arg-type]
            logger.debug(
                "Auto-mirrored evidence v%d for lineage %s to WORM backend",
                artifact.version,
                canonical_lineage,
            )
        except Exception:
            # Non-fatal: the local-store write already succeeded
            # + the WORM record is the optional durability layer.
            # Operators wanting fail-fast on mirror failure raise
            # the exception in their factory function rather than
            # catching it here.
            logger.warning(
                "Auto-mirror to WORM backend failed for lineage %s v%d; local-store write succeeded.",
                canonical_lineage,
                artifact.version,
                exc_info=True,
            )

    return EvidenceVersionOneSaveResult("created", out_path)


def _version_number(path: Path) -> int:
    """Return N for ``v<N>.json``, and 0 for a name without a number, like ``vfoo.json``."""
    try:
        return int(path.stem[1:])
    except ValueError:
        return 0


def _chain_head_version(
    lineage_id: str,
    store_root: Path,
) -> int:
    """Return the largest version number currently on disk for a lineage.

    Returns 0 if the lineage directory doesn't exist OR contains
    no ``v<N>.json`` files. Used by :class:`EvidenceWORMViolation`
    to suggest the canonical next version + by :func:`list_lineage`
    to know how many entries to expect.
    """
    lineage_dir = _lineage_dir(lineage_id, store_root)
    if not lineage_dir.exists():
        return 0
    return max((_version_number(path) for path in lineage_dir.glob("v*.json")), default=0)


def load_evidence_version(
    lineage_id: str,
    version: int,
    evidence_store_dir: Path | None = None,
) -> EvidenceArtifact | None:
    """Load one specific version of a lineage chain.

    Args:
        lineage_id: The lineage identifier (UUID string).
        version: Sequence number within the chain (1-based).
        evidence_store_dir: Optional store-root override.

    Returns:
        The :class:`EvidenceArtifact` at that version, or ``None``
        if the well-formed ID + version has no record on disk.

    Raises:
        InvalidEvidenceIdError: If ``lineage_id`` is not a valid
            UUID string.
        ValueError: If ``version`` is < 1.
    """
    canonical_lineage = _validate_id_shape(lineage_id)
    store = get_evidence_store_dir(evidence_store_dir)
    path = _version_path(canonical_lineage, version, store)
    if not path.is_file():
        return None
    return EvidenceArtifact.model_validate_json(path.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class EvidenceLineage:
    """One lineage chain as it is on disk."""

    versions: list[EvidenceArtifact]
    """The versions that load, ascending."""

    unreadable_head: str | None = None
    """``<lineage_id>/v<N>.json`` of the current version, when that file does not load."""

    unreadable_versions: list[str] = field(default_factory=list)
    """``<lineage_id>/v<N>.json`` of every version that does not load, ascending."""

    @property
    def unreadable(self) -> list[str]:
        """What a reader has to name as missing: the versions that do not load, or the folder if nobody can list it."""
        return self.unreadable_versions or ([self.unreadable_head] if self.unreadable_head else [])


def read_lineage(
    lineage_id: str,
    evidence_store_dir: Path | None = None,
) -> EvidenceLineage:
    """Read a lineage chain, and say which of its versions do not load.

    A file that does not load is logged and left out of ``versions``, so an
    older version can end up last. ``unreadable_versions`` names every such
    file, and ``unreadable_head`` the current version if it is one of them.
    If the lineage directory cannot be listed, ``unreadable_head`` is
    ``<lineage_id>/`` and no version is named.

    Args:
        lineage_id: The lineage identifier (UUID string).
        evidence_store_dir: Optional store-root override.

    Raises:
        InvalidEvidenceIdError: If ``lineage_id`` is not a valid
            UUID string.
    """
    canonical_lineage = _validate_id_shape(lineage_id)
    store = get_evidence_store_dir(evidence_store_dir)
    lineage_dir = _lineage_dir(canonical_lineage, store)
    try:
        # Path.glob and Path.exists would hide the error and report an empty lineage.
        paths = [path for path in lineage_dir.iterdir() if path.match("v*.json")]
    except FileNotFoundError:
        return EvidenceLineage(versions=[])
    except OSError as exc:
        logger.warning("Skipping evidence lineage %s, which cannot be listed: %s", lineage_dir, exc)
        return EvidenceLineage(versions=[], unreadable_head=f"{canonical_lineage}/")
    versions: list[EvidenceArtifact] = []
    unreadable_versions: list[str] = []
    unreadable_head: str | None = None
    for path in sorted(paths, key=lambda path: (_version_number(path), path.name)):
        try:
            versions.append(EvidenceArtifact.model_validate_json(path.read_text(encoding="utf-8")))
        except Exception as exc:
            logger.warning("Skipping malformed evidence record %s: %s", path, exc)
            unreadable_head = f"{canonical_lineage}/{path.name}"
            unreadable_versions.append(unreadable_head)
        else:
            unreadable_head = None
    versions.sort(key=lambda a: a.version)
    return EvidenceLineage(
        versions=versions,
        unreadable_head=unreadable_head,
        unreadable_versions=unreadable_versions,
    )


def list_lineage(
    lineage_id: str,
    evidence_store_dir: Path | None = None,
) -> list[EvidenceArtifact]:
    """Return all versions of a lineage chain, sorted ascending.

    Returns an empty list if the lineage has no records on disk
    (well-formed but unknown lineage_id). Skips malformed JSON
    files with a logger warning rather than crashing; use
    :func:`read_lineage` where the caller has to know about them.

    Args:
        lineage_id: The lineage identifier (UUID string).
        evidence_store_dir: Optional store-root override.

    Returns:
        ``[v1, v2, ..., vN]`` sorted by ``version`` ascending.

    Raises:
        InvalidEvidenceIdError: If ``lineage_id`` is not a valid
            UUID string.
    """
    return read_lineage(lineage_id, evidence_store_dir).versions


def list_lineages(
    evidence_store_dir: Path | None = None,
) -> list[str]:
    """Return every lineage ID currently in the store.

    A "lineage" is any directory directly under the store root
    whose name parses as a UUID. Non-UUID directories are silently
    skipped (a defensive choice — operators may stage backups in
    the same parent directory).

    Returns:
        Sorted list of canonical UUID strings.
    """
    store = get_evidence_store_dir(evidence_store_dir)
    if not store.exists():
        return []
    lineages = []
    for entry in store.iterdir():
        if not entry.is_dir():
            continue
        try:
            lineages.append(_validate_id_shape(entry.name))
        except InvalidEvidenceIdError:
            continue
    lineages.sort()
    return lineages


__all__ = [
    "EVIDENCE_STORE_ENV_VAR",
    "EVIDENCE_STORE_MODE_ENV_VAR",
    "EvidenceLineage",
    "EvidenceStoreModeError",
    "EvidenceVersionOneSaveResult",
    "EvidenceWORMViolation",
    "InvalidEvidenceIdError",
    "PathTraversalError",
    "check_evidence_store_mode",
    "get_evidence_store_dir",
    "list_lineage",
    "list_lineages",
    "load_evidence_version",
    "make_evidence_folder",
    "read_lineage",
    "save_evidence",
    "save_evidence_version_one",
]


def _as_utc(value: datetime | None) -> datetime | None:
    """Normalise a bound to aware UTC; a naive value is read as UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def iter_artifacts(
    evidence_store_dir: Path | None = None,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    source_system: str | None = None,
    metadata: dict[str, object] | None = None,
) -> Iterator[EvidenceArtifact]:
    """Yield every artifact version in the store that matches the filters.

    A linear walk over :func:`list_lineages` and :func:`list_lineage`: the
    store has no index, v0.13 store sizes make the walk acceptable, and an
    index sidecar is a documented follow-up (V13-01 design, section 2.2).
    Filters: ``collected_at`` within ``[since, until]`` inclusive (naive bounds
    are read as UTC), ``source_system`` equality, and equality on every
    ``metadata`` key given. Results come in lineage-id then version order, not
    time order; callers that need a series sort on ``collected_at``.

    A record that does not load is left out with a logger warning. Use
    :func:`read_lineage` where the caller has to know about it.
    """
    store_root = get_evidence_store_dir(evidence_store_dir)
    lower = _as_utc(since)
    upper = _as_utc(until)
    for lineage_id in list_lineages(store_root):
        for artifact in list_lineage(lineage_id, store_root):
            collected = _as_utc(artifact.collected_at)
            if collected is None:
                continue
            if lower is not None and collected < lower:
                continue
            if upper is not None and collected > upper:
                continue
            if source_system is not None and artifact.source_system != source_system:
                continue
            if metadata and any(artifact.metadata.get(key) != value for key, value in metadata.items()):
                continue
            yield artifact
