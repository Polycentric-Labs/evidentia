"""Persistent governance-workflow store (v0.7.11 P1.5 G5).

One JSON file per record, by the rules of
:class:`evidentia_core.record_files.RecordFiles`. Storage location
precedence:

    1. Explicit ``override`` argument
    2. ``EVIDENTIA_WORKFLOW_STORE_DIR`` environment variable
    3. Platform default via ``platformdirs.user_data_dir``
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from uuid import UUID

from platformdirs import user_data_dir

from evidentia_core.governance.workflows import Workflow
from evidentia_core.models.common import utc_now
from evidentia_core.record_files import RecordExistsError, RecordFiles, StoreListing

logger = logging.getLogger(__name__)

WORKFLOW_STORE_ENV_VAR = "EVIDENTIA_WORKFLOW_STORE_DIR"


class InvalidWorkflowIdError(ValueError):
    """Raised when a candidate workflow ID isn't a valid UUID string."""


class WorkflowExistsError(ValueError):
    """Raised when a new workflow has the ID of a stored one."""


def _validate_id_shape(workflow_id: str) -> str:
    """Return the canonical form of an ID, or refuse text that is no UUID."""
    if not isinstance(workflow_id, str) or not workflow_id:
        raise InvalidWorkflowIdError(f"Invalid workflow ID: empty or non-string: {workflow_id!r}")
    try:
        return str(UUID(workflow_id))
    except (ValueError, AttributeError, TypeError) as e:
        raise InvalidWorkflowIdError(
            f"Invalid workflow ID: not a UUID-shaped string: {workflow_id!r} ({type(e).__name__}: {e})"
        ) from e


def get_workflow_store_dir(override: Path | None = None) -> Path:
    """Resolve the workflow store directory."""
    if override is not None:
        return Path(override).expanduser().resolve()
    env = os.environ.get(WORKFLOW_STORE_ENV_VAR)
    if env:
        # v0.7.12 P3 cosmetic harmonization: match vendor_store +
        # model_risk_store pattern.
        return Path(env).expanduser().resolve()
    return Path(user_data_dir("evidentia", appauthor=False)) / "workflow_store"


def _files(override: Path | None) -> RecordFiles[Workflow]:
    return RecordFiles(
        get_workflow_store_dir(override), Workflow, "workflow file", old_names=True, outside=InvalidWorkflowIdError
    )


def save_workflow(workflow: Workflow, *, override: Path | None = None, new: bool = False) -> Path:
    """Save a workflow record in one step, under the lock of the store.

    A new record gets the canonical form of its ID, in ``workflow`` as well. The
    file has the time of the save in ``updated_at``, and ``workflow`` does not.
    With ``new``, a stored workflow with the same ID is not replaced:
    that raises :class:`WorkflowExistsError`.
    """
    refreshed = workflow.model_copy(update={"updated_at": utc_now()})
    record_id = _validate_id_shape(workflow.id)
    try:
        path = _files(override).write(record_id, refreshed, new=new)
    except RecordExistsError as error:
        raise WorkflowExistsError(f"There is already a workflow with the ID {workflow.id!r}.") from error
    workflow.id = refreshed.id
    logger.debug("saved workflow %s to %s", workflow.id, path)
    return path


def load_workflow_by_id(workflow_id: str, *, override: Path | None = None) -> Workflow | None:
    """Load a workflow record by ID. Returns None for well-formed-unknown IDs."""
    return _files(override).load(_validate_id_shape(workflow_id))


def read_workflows(*, override: Path | None = None) -> StoreListing[Workflow]:
    """Read the whole store, and say which files could not be read."""
    listing = _files(override).read_all()
    # Newest first
    listing.records.sort(key=lambda w: (-w.created_at.timestamp(), w.id))
    return listing


def list_workflows(*, override: Path | None = None) -> list[Workflow]:
    """List all workflows sorted by created_at DESC then id."""
    return read_workflows(override=override).records


def delete_workflow(workflow_id: str, *, override: Path | None = None) -> bool:
    """Delete a workflow record by ID. Returns True if removed."""
    return _files(override).delete(_validate_id_shape(workflow_id))
