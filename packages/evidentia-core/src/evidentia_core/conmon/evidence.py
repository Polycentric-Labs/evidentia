"""Date the tracked cadences from the evidence store.

``evidentia conmon check`` and ``evidentia conmon health``, and the REST
endpoints behind the same names, take the date of a cadence from its latest
stored evidence when the state file has none. Evidence that cannot be used
must not make a cadence disappear from the answer, so
:func:`read_cadence_evidence` returns what it left out next to what it found.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

from evidentia_core.conmon.series import (
    CADENCE_SLUG_METADATA_KEY,
    latest_observations,
    latest_versions,
    merge_evidence_anchors,
)
from evidentia_core.evidence_store import list_lineages, read_lineage
from evidentia_core.models.evidence import EvidenceArtifact


@dataclass(frozen=True)
class CadenceEvidence:
    """What the evidence store adds to a cycle check, and what it could not add."""

    anchors: dict[str, date]
    """Last completion per cadence: the recorded date, else the latest stored observation."""

    artifacts: list[EvidenceArtifact]
    """The stored records that are linked to a cadence."""

    left_out_slugs: list[str]
    """Cadences that have stored evidence, none of which counts, and no recorded date."""

    unreadable_files: list[str]
    """``<lineage_id>/v<N>.json`` of each current record that does not load."""


def _named_cadence(path: Path) -> str | None:
    """Return the cadence that an unreadable record names, if its JSON is intact.

    A record of a later release can have a field that this one refuses. It may
    say which cadence it belongs to; nothing else in it is taken on trust.
    """
    try:
        slug = json.loads(path.read_text(encoding="utf-8"))["metadata"][CADENCE_SLUG_METADATA_KEY]
    except Exception:
        return None
    return slug if isinstance(slug, str) else None


def read_cadence_evidence(
    evidence_store_dir: Path,
    recorded: dict[str, date],
    *,
    as_of: date | None = None,
) -> CadenceEvidence:
    """Fill the gaps in ``recorded`` with the latest evidence that counts.

    ``as_of`` is the day of the check; evidence with a later date does not
    count. The default is today in UTC, because evidence is dated in UTC:
    west of it, a scan of this evening already carries tomorrow's date.
    """
    artifacts: list[EvidenceArtifact] = []
    unreadable_files: list[str] = []
    named: set[str | None] = set()
    for lineage_id in list_lineages(evidence_store_dir):
        lineage = read_lineage(lineage_id, evidence_store_dir)
        artifacts.extend(a for a in lineage.versions if CADENCE_SLUG_METADATA_KEY in a.metadata)
        if lineage.unreadable_head is not None:
            unreadable_files.append(lineage.unreadable_head)
            named.add(_named_cadence(evidence_store_dir / lineage.unreadable_head))
    for artifact in latest_versions(artifacts):
        link = artifact.metadata[CADENCE_SLUG_METADATA_KEY]
        # A link that is not text matches no cadence, so name it as it stands.
        named.add(str(link) if link else None)
    day = as_of if as_of is not None else datetime.now(UTC).date()
    anchors = merge_evidence_anchors(recorded, latest_observations(artifacts, as_of=day))
    return CadenceEvidence(
        anchors=anchors,
        artifacts=artifacts,
        left_out_slugs=sorted(slug for slug in named if slug and slug not in anchors),
        unreadable_files=unreadable_files,
    )


__all__ = [
    "CadenceEvidence",
    "read_cadence_evidence",
]
