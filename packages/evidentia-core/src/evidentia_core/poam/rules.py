"""The rules for a change of a POA&M item.

:func:`check_poam_change` decides for every caller, so the API and the command
line cannot disagree. :func:`evidentia_core.poam_store.create_poam` and
:func:`evidentia_core.poam_store.update_poam` apply it before they write.

The rules protect the history that an auditor reads:

- The status of an item moves forward only: ``open``, then ``in_progress``,
  then ``accepted``, then ``remediated`` or ``not_applicable``, with any step
  left out. The last two are final. Work that starts again is a new item.
- The status of a milestone moves as
  :func:`evidentia_core.poam.state.is_valid_transition` allows.
- A milestone that is ``completed`` or ``verified`` stays in the item, and its
  ``evidence_ref`` can be replaced but not cleared.
- A milestone that is ``completed`` or ``verified`` when it first appears has
  no history here, which is normal for work that was finished in another tool.
  It must say what proves it, in ``evidence_ref``.
- Each milestone of an item has an ID of its own.

A milestone that is not finished can be left out. :func:`removed_milestones`
names those for the audit event, so that the removal leaves a trace.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator
from itertools import zip_longest
from typing import Final

from evidentia_core.models.gap import ControlGap, GapStatus, Milestone, POAMState
from evidentia_core.poam.state import valid_next_states

_LATER_STATUS: Final[dict[GapStatus, frozenset[GapStatus]]] = {
    GapStatus.OPEN: frozenset(
        {GapStatus.IN_PROGRESS, GapStatus.ACCEPTED, GapStatus.REMEDIATED, GapStatus.NOT_APPLICABLE}
    ),
    GapStatus.IN_PROGRESS: frozenset({GapStatus.ACCEPTED, GapStatus.REMEDIATED, GapStatus.NOT_APPLICABLE}),
    GapStatus.ACCEPTED: frozenset({GapStatus.REMEDIATED, GapStatus.NOT_APPLICABLE}),
    GapStatus.REMEDIATED: frozenset(),
    GapStatus.NOT_APPLICABLE: frozenset(),
}

_FINISHED: Final = frozenset({POAMState.COMPLETED, POAMState.VERIFIED})

# How far a milestone is. An overdue one can go on, so it is as far as one in progress.
_PROGRESS: Final = {
    POAMState.PLANNED: 0,
    POAMState.IN_PROGRESS: 1,
    POAMState.OVERDUE: 1,
    POAMState.COMPLETED: 2,
    POAMState.VERIFIED: 3,
}

# A stored milestone and what becomes of it. None stands for one that is new or left out.
type _Pair = tuple[Milestone | None, Milestone | None]


class PoamRuleError(ValueError):
    """The change would break the history of a POA&M item. The text says how, for the person who asked for it."""


def _has_evidence(milestone: Milestone) -> bool:
    return bool((milestone.evidence_ref or "").strip())


def _by_id(milestones: Iterable[Milestone]) -> dict[str, list[Milestone]]:
    found: dict[str, list[Milestone]] = {}
    for milestone in milestones:
        found.setdefault(milestone.id, []).append(milestone)
    return found


def _rank(milestone: Milestone | None) -> int:
    return -1 if milestone is None else _PROGRESS[POAMState(milestone.status)]


def _fit(prior: Milestone, milestone: Milestone | None) -> tuple[bool, int, bool]:
    """The higher, the better ``milestone`` suits as the next step of ``prior``.

    A step that the rules allow comes first, then the furthest one. Of two that
    are equally far, ``prior`` takes the one that has evidence only if it has some
    itself, and leaves it to its twin otherwise.
    """
    evidence = milestone is not None and _has_evidence(milestone)
    return _refusal(prior, milestone) is None, _rank(milestone), evidence == _has_evidence(prior)


def _pair_twins(before: list[Milestone], after: list[Milestone]) -> list[_Pair]:
    """Pair the milestones that share an ID so that the rules allow every step, if that is possible.

    Each one belongs to the one in its place, unless only another order is allowed.
    If none is, the places count again, because the refusal is then about the
    milestone that the sender changed.
    """
    in_place: list[_Pair] = list(zip_longest(before, after))
    if len(before) == len(after) and _is_allowed(in_place):
        return in_place

    # The furthest one has the fewest steps open to it, and so has one with evidence. They choose first.
    left: list[Milestone | None] = [*after, *[None] * (len(before) - len(after))]
    pairs: list[_Pair] = []
    for prior in sorted(before, key=lambda twin: (_rank(twin), _has_evidence(twin)), reverse=True):
        pairs.append((prior, left.pop(max(range(len(left)), key=lambda place: _fit(prior, left[place])))))
    pairs += [(None, milestone) for milestone in left]
    return pairs if len(before) != len(after) or _is_allowed(pairs) else in_place


def pair_milestones(stored: Iterable[Milestone], proposed: Iterable[Milestone]) -> Iterator[_Pair]:
    """Put each stored milestone next to what becomes of it.

    ``None`` stands for a milestone that is left out or new. A stored item can
    hold an ID twice, from a time when nothing refused that. Then the ID does not
    say which of the two is which, and they are paired in a way that the rules
    allow. If there is no such way, the change breaks a rule.
    """
    before, after = _by_id(stored), _by_id(proposed)
    for milestone_id in {**before, **after}:
        yield from _pair_twins(before.get(milestone_id, []), after.get(milestone_id, []))


def removed_milestones(stored: ControlGap, saved: ControlGap) -> list[dict[str, str]]:
    """The ID and the state of each milestone that ``saved`` leaves out, for the audit event."""
    return [
        {"milestone_id": before.id, "state": POAMState(before.status).value}
        for before, after in pair_milestones(stored.poam_milestones, saved.poam_milestones)
        if before is not None and after is None
    ]


def _refused_step[StatusT: (GapStatus, POAMState)](
    before: StatusT, after: StatusT, possible: frozenset[StatusT], what: str
) -> str:
    refusal = f"Invalid state transition {before.value} → {after.value} of {what}."
    if not possible:
        return f"{refusal} {before.value} is the final status."
    *others, last = [status.value for status in type(before) if status in possible]
    steps = f"{', '.join(others)} or {last}" if others else last
    return f"{refusal} The next status after {before.value} can be {steps}."


def check_poam_change(stored: ControlGap | None, proposed: ControlGap) -> None:
    """Refuse an item that breaks the rules.

    Args:
        stored: The item as it is on disk, or ``None`` for a new one.
        proposed: The item that is about to be written.

    Raises:
        PoamRuleError: The first rule that ``proposed`` breaks.
    """
    known = stored.poam_milestones if stored is not None else []
    if stored is not None:
        before, after = GapStatus(stored.status), GapStatus(proposed.status)
        if after != before and after not in _LATER_STATUS[before]:
            raise PoamRuleError(
                f"{_refused_step(before, after, _LATER_STATUS[before], 'the item')} "
                "To re-open work, file a new POA&M item."
            )

    stored_ids = Counter(milestone.id for milestone in known)
    for milestone_id, count in Counter(milestone.id for milestone in proposed.poam_milestones).items():
        if count > max(1, stored_ids[milestone_id]):
            raise PoamRuleError(
                f"{count} milestones have the ID {milestone_id}. Give each one an ID of its own, or leave the ID out."
            )

    for prior, milestone in pair_milestones(known, proposed.poam_milestones):
        if (refusal := _refusal(prior, milestone)) is not None:
            raise PoamRuleError(refusal)


def _refusal(prior: Milestone | None, milestone: Milestone | None) -> str | None:
    """Why ``prior`` cannot become ``milestone``, or ``None`` if it can."""
    if milestone is None:
        if prior is not None and (state := POAMState(prior.status)) in _FINISHED:
            return f"Milestone {prior.id} is {state.value} and cannot be removed."
        return None
    state = POAMState(milestone.status)
    if prior is None:
        if state in _FINISHED and not _has_evidence(milestone):
            return (
                f"Milestone {milestone.id} is new here and already {state.value}, so it must name what "
                f"proves it in evidence_ref. Without that, add it as planned or in_progress."
            )
        return None
    prior_state = POAMState(prior.status)
    if state != prior_state and state not in (possible := valid_next_states(prior_state)):
        refusal = _refused_step(prior_state, state, possible, f"milestone {milestone.id}")
        if state is not POAMState.VERIFIED:
            refusal += " To re-open work, file a new milestone with a fresh target_date."
        return refusal
    if prior_state in _FINISHED and _has_evidence(prior) and not _has_evidence(milestone):
        return (
            f"Milestone {milestone.id} is {prior_state.value}, so its evidence_ref can be replaced but "
            f"cannot be cleared."
        )
    return None


def _is_allowed(pairs: Iterable[_Pair]) -> bool:
    return all(_refusal(prior, milestone) is None for prior, milestone in pairs)


__all__ = ["PoamRuleError", "check_poam_change", "pair_milestones", "removed_milestones"]
