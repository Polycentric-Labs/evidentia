"""Read what the evidence store holds about the tracked cadences.

``evidentia conmon check`` and ``evidentia conmon health``, and the REST
endpoints behind the same names, take the date of a cadence from its latest
stored evidence when the state file has none (:func:`read_cadence_evidence`).
``evidentia conmon series``, its REST endpoint and its MCP tool ask for the
dated evidence of one cadence (:func:`read_series_evidence`). Evidence that
cannot be used must not go missing without a word, so both return what they
left out next to what they found.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from evidentia_core.conmon.series import (
    CADENCE_SLUG_METADATA_KEY,
    _utc,
    latest_observations,
    merge_evidence_anchors,
)
from evidentia_core.evidence_store import EvidenceLineage, list_lineages, read_lineage
from evidentia_core.models.evidence import EvidenceArtifact


@dataclass(frozen=True)
class CadenceEvidence:
    """What the evidence store adds to a cycle check, and what it could not add."""

    anchors: dict[str, date]
    """Last completion per cadence: the recorded date, else the latest stored observation."""

    artifacts: list[EvidenceArtifact]
    """The stored records that are linked to a cadence, each at its current version."""

    left_out_slugs: list[str]
    """Cadences that have stored evidence, none of which counts, and no recorded date."""

    unreadable_files: list[str]
    """``<lineage_id>/v<N>.json`` of each current record that does not load."""


@dataclass(frozen=True)
class SeriesEvidence:
    """What the evidence store holds for the series of one cadence, and what could not be read."""

    artifacts: list[EvidenceArtifact]
    """The stored records whose current version is linked to the cadence and dated inside the window."""

    unreadable_files: list[str]
    """``<lineage_id>/v<N>.json`` of each current record that does not load and may belong to the cadence."""


def _link(metadata: Any) -> str | None:
    """Return the cadence that ``metadata`` names: "" if there is no link, None if the link is not text."""
    slug = metadata.get(CADENCE_SLUG_METADATA_KEY) or ""
    return slug if isinstance(slug, str) else None


def _named_cadence(path: Path) -> str | None:
    """Return the cadence that an unreadable record names: "" if it names none, None if nobody can tell.

    A record of a later release can have a field that this one refuses. Its
    JSON may still say which cadence it belongs to; nothing else in it is
    taken on trust.
    """
    try:
        return _link(json.loads(path.read_text(encoding="utf-8"))["metadata"])
    except Exception:
        return None


def _links(lineage: EvidenceLineage, evidence_store_dir: Path) -> set[str | None]:
    """Return what every version of ``lineage`` names as its cadence, except an unreadable current one.

    Versions count whether they load or not, because one that does not load
    can still show its link.
    """
    older = [name for name in lineage.unreadable_versions if name != lineage.unreadable_head]
    return {_link(version.metadata) for version in lineage.versions} | {
        _named_cadence(evidence_store_dir / name) for name in older
    }


def _may_belong_to(slug: str, lineage: EvidenceLineage, head: str, evidence_store_dir: Path) -> bool:
    """Say whether ``head``, the unreadable current version of ``lineage``, may be evidence of ``slug``.

    It may if an older version or its own JSON names the cadence. It also may
    if nothing says where it belongs: its own JSON cannot tell, and no older
    version names a cadence.
    """
    older = _links(lineage, evidence_store_dir)
    current = _named_cadence(evidence_store_dir / head)
    if slug in older or current == slug:
        return True
    return current is None and not any(older)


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

    A record counts by the newest version that loads. If that one no longer
    names a cadence, the record dates none, and ``left_out_slugs`` gets the
    cadences that its older versions name. If it names another cadence, the
    record belongs to that one, and the one before is not listed. Otherwise a
    wrong link that somebody corrected would stay in every later check.
    """
    artifacts: list[EvidenceArtifact] = []
    unreadable_files: list[str] = []
    named: set[str | None] = set()
    for lineage_id in list_lineages(evidence_store_dir):
        lineage = read_lineage(lineage_id, evidence_store_dir)
        if lineage.unreadable_head is not None:
            unreadable_files.append(lineage.unreadable_head)
            named.add(_named_cadence(evidence_store_dir / lineage.unreadable_head))
        if not lineage.versions:
            continue
        current = lineage.versions[-1]
        if link := current.metadata.get(CADENCE_SLUG_METADATA_KEY):
            artifacts.append(current)
            # A link that is not text matches no cadence, so name it as it stands.
            named.add(str(link))
        else:
            named |= _links(lineage, evidence_store_dir)
    day = as_of if as_of is not None else datetime.now(UTC).date()
    anchors = merge_evidence_anchors(recorded, latest_observations(artifacts, as_of=day))
    return CadenceEvidence(
        anchors=anchors,
        artifacts=artifacts,
        left_out_slugs=sorted(slug for slug in named if slug and slug not in anchors),
        unreadable_files=unreadable_files,
    )


def read_series_evidence(
    evidence_store_dir: Path,
    slug: str,
    *,
    window_start: datetime,
    window_end: datetime,
) -> SeriesEvidence:
    """Return the evidence of the cadence ``slug`` that is dated inside the window.

    The link and the date of a record are those of the newest version that
    loads. If a newer one does not load, its name is in ``unreadable_files``.
    The window does not narrow that list, because the date in a file that does
    not load proves nothing.
    """
    start, end = _utc(window_start), _utc(window_end)
    artifacts: list[EvidenceArtifact] = []
    unreadable_files: list[str] = []
    for lineage_id in list_lineages(evidence_store_dir):
        lineage = read_lineage(lineage_id, evidence_store_dir)
        artifacts.extend(
            version
            for version in lineage.versions[-1:]
            if version.metadata.get(CADENCE_SLUG_METADATA_KEY) == slug and start <= _utc(version.collected_at) <= end
        )
        head = lineage.unreadable_head
        if head is not None and _may_belong_to(slug, lineage, head, evidence_store_dir):
            unreadable_files.append(head)
    return SeriesEvidence(artifacts=artifacts, unreadable_files=unreadable_files)


__all__ = [
    "CadenceEvidence",
    "SeriesEvidence",
    "read_cadence_evidence",
    "read_series_evidence",
]
