"""Persistent KRI/KPI/KGI metric store (v0.7.11 P1.5 G3).

JSON-file-per-record persistence mirroring the v0.7.10 P0.6.1
:mod:`evidentia_core.model_risk_store` + v0.7.10 P1.5 G2
:mod:`evidentia_core.effective_challenge_store` patterns adapted
for the :class:`evidentia_core.governance.metrics.Metric` schema.

Storage location precedence:
    1. Explicit ``override`` argument
    2. ``EVIDENTIA_METRIC_STORE_DIR`` environment variable
    3. Platform default via ``platformdirs.user_data_dir``

The files follow :class:`evidentia_core.record_files.RecordFiles`.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from uuid import UUID

from platformdirs import user_data_dir

from evidentia_core.governance.metrics import Metric
from evidentia_core.models.common import utc_now
from evidentia_core.record_files import RecordFiles, StoreListing

logger = logging.getLogger(__name__)

METRIC_STORE_ENV_VAR = "EVIDENTIA_METRIC_STORE_DIR"


class InvalidMetricIdError(ValueError):
    """Raised when a candidate metric ID isn't a valid UUID string."""


def _validate_id_shape(metric_id: str) -> str:
    """Return the canonical form of an ID, or refuse text that is no UUID."""
    if not isinstance(metric_id, str) or not metric_id:
        raise InvalidMetricIdError(f"Invalid metric ID: empty or non-string: {metric_id!r}")
    try:
        return str(UUID(metric_id))
    except (ValueError, AttributeError, TypeError) as e:
        raise InvalidMetricIdError(
            f"Invalid metric ID: not a UUID-shaped string: {metric_id!r} ({type(e).__name__}: {e})"
        ) from e


def get_metric_store_dir(override: Path | None = None) -> Path:
    """Resolve the metric store directory."""
    if override is not None:
        return Path(override).expanduser().resolve()
    env = os.environ.get(METRIC_STORE_ENV_VAR)
    if env:
        # v0.7.12 P3 cosmetic harmonization: match vendor_store +
        # model_risk_store pattern.
        return Path(env).expanduser().resolve()
    return Path(user_data_dir("evidentia", appauthor=False)) / "metric_store"


def _files(override: Path | None) -> RecordFiles[Metric]:
    return RecordFiles(
        get_metric_store_dir(override), Metric, "metric file", old_names=True, outside=InvalidMetricIdError
    )


def save_metric(metric: Metric, *, override: Path | None = None) -> Path:
    """Save a metric record in one step, under the lock of the store.

    A new record gets the canonical form of its ID, in ``metric`` as well. The
    file has the time of the save in ``updated_at``, and ``metric`` does not.
    """
    refreshed = metric.model_copy(update={"updated_at": utc_now()})
    path = _files(override).write(_validate_id_shape(metric.id), refreshed)
    metric.id = refreshed.id
    logger.debug("saved metric %s to %s", metric.id, path)
    return path


def load_metric_by_id(metric_id: str, *, override: Path | None = None) -> Metric | None:
    """Load a metric record by ID. Returns None for well-formed-unknown IDs."""
    return _files(override).load(_validate_id_shape(metric_id))


def read_metrics(*, override: Path | None = None) -> StoreListing[Metric]:
    """Read the whole store, and say which files could not be read."""
    listing = _files(override).read_all()
    # Sort by kind (KRI/KPI/KGI alphabetical) then name (case-insensitive)
    listing.records.sort(key=lambda m: (m.kind, m.name.lower()))
    return listing


def list_metrics(*, override: Path | None = None) -> list[Metric]:
    """List all metrics sorted by kind (KRI → KPI → KGI) then name."""
    return read_metrics(override=override).records


def delete_metric(metric_id: str, *, override: Path | None = None) -> bool:
    """Delete a metric record by ID. Returns True if removed."""
    return _files(override).delete(_validate_id_shape(metric_id))
