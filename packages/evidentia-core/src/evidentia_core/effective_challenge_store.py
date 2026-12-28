"""Persistent Effective Challenge log store (v0.7.10 P1.5 G2).

JSON-file-per-record persistence mirroring the v0.7.10 P0.6.1
:mod:`evidentia_core.model_risk_store` pattern adapted for the
:class:`evidentia_core.governance.effective_challenge.EffectiveChallenge`
schema.

Storage location precedence:
    1. Explicit ``override`` argument
    2. ``EVIDENTIA_CHALLENGE_STORE_DIR`` environment variable
    3. Platform default via ``platformdirs.user_data_dir``
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from uuid import UUID

from platformdirs import user_data_dir

from evidentia_core.governance.effective_challenge import EffectiveChallenge
from evidentia_core.models.common import utc_now
from evidentia_core.record_files import RecordExistsError, RecordFiles, StoreListing

logger = logging.getLogger(__name__)

CHALLENGE_STORE_ENV_VAR = "EVIDENTIA_CHALLENGE_STORE_DIR"


class InvalidChallengeIdError(ValueError):
    """Raised when a candidate challenge ID isn't a valid UUID string."""


class ChallengeExistsError(ValueError):
    """Raised when a new challenge has the ID of a stored one."""


def _validate_id_shape(challenge_id: str) -> str:
    """Return the canonical form of an ID, or refuse text that is no UUID."""
    if not isinstance(challenge_id, str) or not challenge_id:
        raise InvalidChallengeIdError(f"Invalid challenge ID: empty or non-string: {challenge_id!r}")
    try:
        return str(UUID(challenge_id))
    except (ValueError, AttributeError, TypeError) as e:
        raise InvalidChallengeIdError(
            f"Invalid challenge ID: not a UUID-shaped string: {challenge_id!r} ({type(e).__name__}: {e})"
        ) from e


def get_challenge_store_dir(override: Path | None = None) -> Path:
    """Resolve the effective-challenge store directory."""
    if override is not None:
        return Path(override).expanduser().resolve()
    env = os.environ.get(CHALLENGE_STORE_ENV_VAR)
    if env:
        # v0.7.12 P3 cosmetic harmonization: match vendor_store +
        # model_risk_store pattern. expanduser() resolves ``~/`` in
        # operator-supplied paths; resolve() collapses ``..`` segments
        # before any downstream validate_within() call sees them.
        return Path(env).expanduser().resolve()
    return Path(user_data_dir("evidentia", appauthor=False)) / "challenge_store"


def _files(override: Path | None) -> RecordFiles[EffectiveChallenge]:
    return RecordFiles(
        get_challenge_store_dir(override),
        EffectiveChallenge,
        "challenge file",
        old_names=True,
        outside=InvalidChallengeIdError,
    )


def save_challenge(challenge: EffectiveChallenge, *, override: Path | None = None, new: bool = False) -> Path:
    """Save a challenge record in one step, under the lock of the store.

    A new record gets the canonical form of its ID, in ``challenge`` as well. The
    file has the time of the save in ``updated_at``, and ``challenge`` does not.
    With ``new``, a stored challenge with the same ID is not replaced:
    that raises :class:`ChallengeExistsError`.
    """
    refreshed = challenge.model_copy(update={"updated_at": utc_now()})
    record_id = _validate_id_shape(challenge.id)
    try:
        path = _files(override).write(record_id, refreshed, new=new)
    except RecordExistsError as error:
        raise ChallengeExistsError(f"There is already a challenge with the ID {challenge.id!r}.") from error
    challenge.id = refreshed.id
    logger.debug("saved challenge %s to %s", challenge.id, path)
    return path


def load_challenge_by_id(challenge_id: str, *, override: Path | None = None) -> EffectiveChallenge | None:
    """Load a challenge record by ID. Returns None for well-formed-unknown IDs."""
    return _files(override).load(_validate_id_shape(challenge_id))


def read_challenges(*, override: Path | None = None) -> StoreListing[EffectiveChallenge]:
    """Read the whole store, and say which files could not be read."""
    listing = _files(override).read_all()
    # Sort by challenge_date DESC (newest first), then id for stability
    listing.records.sort(key=lambda c: (-c.challenge_date.toordinal(), c.id))
    return listing


def list_challenges(*, override: Path | None = None) -> list[EffectiveChallenge]:
    """List all challenges sorted by challenge_date DESC then id."""
    return read_challenges(override=override).records


def delete_challenge(challenge_id: str, *, override: Path | None = None) -> bool:
    """Delete a challenge record by ID. Returns True if removed."""
    return _files(override).delete(_validate_id_shape(challenge_id))
