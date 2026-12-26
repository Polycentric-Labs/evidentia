"""Say, for each collection run, whether a document holds all of its evidence.

The Assessment Results exporter embeds findings together with the run records
(:class:`~evidentia_core.audit.provenance.CollectionManifest`) of the
collections they came from. This module joins the two on ``run_id``, refuses a
record that does not belong to the findings, and decides whether anything
speaks against calling a run, or the whole result, complete.

:mod:`evidentia_core.oscal.completeness` applies the same rule to a finished
document and compares. If the rule gives another answer than before, documents
exported earlier no longer verify.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING, NamedTuple

from evidentia_core.oscal.digest import canonical_json_bytes, digest_model

if TYPE_CHECKING:
    from evidentia_core.audit.provenance import CollectionManifest
    from evidentia_core.models.finding import SecurityFinding


COMPLETE = "complete"
INCOMPLETE = "incomplete"
NOT_RECORDED = "not-recorded"
"""What a document says when no record settles whether the evidence is all there."""

# Closed results, whose records have no place for ``truncated``. A limit makes
# these runs incomplete, or refuses them, so their silence hides nothing.
_SILENT_ABOUT_LIMITS = frozenset({"incident-clock", "public-registry", "scap", "storage-retention-scan"})


class CollectionManifestError(ValueError):
    """A run record does not belong to the findings it was given with."""


class EmbeddedFinding(NamedTuple):
    """What identifies a finding in a document.

    The id alone does not. A collector builds it from parts such as host, plugin
    and port, and a source can report two different things under the same parts.
    """

    id: str
    digest: str


@dataclass(frozen=True)
class CollectionRun:
    """One run record, and the findings of that run in the document.

    Every finding names its run and states the answer for it, so whatever takes
    longer in a larger document is worked out once and kept.
    """

    manifest: CollectionManifest
    findings: tuple[EmbeddedFinding, ...]

    @cached_property
    def stated_run_id(self) -> str:
        """The run id as a property value, which cannot hold a line break."""
        return " ".join(self.manifest.run_id.split())

    @cached_property
    def embedded_findings(self) -> int:
        """Counts different findings, because a copy must not stand in for a lost one."""
        return len(set(self.findings))

    @cached_property
    def shortfall(self) -> str | None:
        """What is missing, or None when the document holds the whole run.

        ``is_complete`` alone does not decide it. A record can carry it next to
        errors that skipped part of the source or next to a reason against it,
        and a findings file can lose entries after the run.
        """
        manifest = self.manifest
        reasons: list[str] = []
        if manifest.errors or manifest.incomplete_reason or not manifest.is_complete:
            reasons.append(manifest.incomplete_reason or "; ".join(manifest.errors) or "the run record gives no reason")
        if manifest.collection_finished_at is None:
            reasons.append("the run had not finished when its record was written")
        if self.embedded_findings != manifest.total_findings:
            reasons.append(
                f"the run reported {manifest.total_findings} finding(s), this document embeds {self.embedded_findings}"
                + _repeated(self.findings)
            )
        return "; ".join(reasons) or None

    @property
    def open_question(self) -> str | None:
        """What the record leaves open, or None when it settles whether the run read everything."""
        if self.manifest.truncated is None and self.manifest.collector_id not in _SILENT_ABOUT_LIMITS:
            return "the run record does not say whether a limit stopped the run"
        return None

    @property
    def completeness(self) -> str:
        if self.shortfall:
            return INCOMPLETE
        return NOT_RECORDED if self.open_question else COMPLETE

    @property
    def canonical_json(self) -> bytes:
        """The bytes that are embedded and hashed."""
        return canonical_json_bytes(self.manifest.model_dump(mode="json"))


def _repeated(findings: Sequence[EmbeddedFinding]) -> str:
    repeated = [finding.id for finding, count in Counter(findings).items() if count > 1]
    if not repeated:
        return ""
    more = f" and {len(repeated) - 3} more" if len(repeated) > 3 else ""
    return f" (given more than once: {', '.join(repeated[:3])}{more})"


def match_collection_runs(
    findings: Iterable[SecurityFinding], manifests: Iterable[CollectionManifest]
) -> dict[str, CollectionRun]:
    """Join run records to findings and return the runs by ``run_id``.

    The same record given twice counts once.

    Raises
    ------
    CollectionManifestError
        When a record names no run, does not say whether the run was complete,
        contradicts another record of the same run, or reports findings of which
        none is here. The record of a run that reported none needs no match. It
        may be all that shows that a source was looked at, or that it refused.
    """
    embedded: defaultdict[str, list[EmbeddedFinding]] = defaultdict(list)
    for finding in findings:
        embedded[finding.collection_context.run_id].append(EmbeddedFinding(finding.id, digest_model(finding)))
    runs: dict[str, CollectionRun] = {}
    for manifest in manifests:
        run_id = manifest.run_id
        if not run_id:
            raise CollectionManifestError("a run record names no run_id")
        # The model defaults to true, and silence must not become that claim.
        if "is_complete" not in manifest.model_fields_set:
            raise CollectionManifestError(
                f"run record {run_id} has no is_complete, so it does not say whether the run read everything"
            )
        run = CollectionRun(manifest, tuple(embedded.get(run_id, ())))
        if run_id in runs:
            if run.canonical_json != runs[run_id].canonical_json:
                raise CollectionManifestError(f"two different run records for run {run_id}")
            continue
        if manifest.total_findings and not run.embedded_findings:
            raise CollectionManifestError(
                f"run record {run_id} ({manifest.collector_id}) matches none of the findings, "
                f"although the run reported {manifest.total_findings}"
            )
        runs[run_id] = run
    return runs


def whole_result_completeness(runs: Sequence[CollectionRun], unrecorded_findings: int) -> tuple[str, str]:
    """Return what the whole result says about its collector evidence, and why.

    A known gap outranks an open question, and that outranks complete.
    """
    states = [run.completeness for run in runs]
    remarks = [
        f"Incomplete: {run.manifest.collector_id} run {run.manifest.run_id} ({run.shortfall})."
        for run in runs
        if run.completeness == INCOMPLETE
    ]
    remarks += [
        f"Not recorded: {run.manifest.collector_id} run {run.manifest.run_id} ({run.open_question})."
        for run in runs
        if run.completeness == NOT_RECORDED
    ]
    if unrecorded_findings:
        remarks.append(
            f"Not recorded: {unrecorded_findings} embedded finding(s) came without a run record, "
            "so this document cannot say whether their collection read everything."
        )
    if COMPLETE in states:
        remarks.append(f"Complete: {states.count(COMPLETE)} collection run(s) read everything they set out to read.")
    if INCOMPLETE in states:
        value = INCOMPLETE
    elif unrecorded_findings or NOT_RECORDED in states:
        value = NOT_RECORDED
    else:
        value = COMPLETE
    return value, " ".join(remarks)
