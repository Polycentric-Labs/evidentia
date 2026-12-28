"""One set of rules for every change of a POA&M item, and the store functions that apply it."""

from __future__ import annotations

import itertools
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.models.gap import ControlGap, GapStatus, Milestone, POAMState
from evidentia_core.poam import PoamRuleError, check_poam_change, is_valid_transition, removed_milestones
from evidentia_core.poam_store import (
    PoamExistsError,
    PoamNotFoundError,
    create_poam,
    load_poam_by_id,
    save_poam,
    update_poam,
)

FINISHED = (POAMState.COMPLETED, POAMState.VERIFIED)
EARLIER = datetime(2026, 1, 2, 3, 4, tzinfo=UTC)

# From each status of an item to the ones it may take next.
ITEM_STEPS = {
    GapStatus.OPEN: {GapStatus.IN_PROGRESS, GapStatus.REMEDIATED, GapStatus.ACCEPTED, GapStatus.NOT_APPLICABLE},
    GapStatus.IN_PROGRESS: {GapStatus.REMEDIATED, GapStatus.ACCEPTED, GapStatus.NOT_APPLICABLE},
    GapStatus.ACCEPTED: {GapStatus.REMEDIATED, GapStatus.NOT_APPLICABLE},
    GapStatus.REMEDIATED: set(),
    GapStatus.NOT_APPLICABLE: set(),
}


def _step(status: POAMState = POAMState.PLANNED, **fields: Any) -> Milestone:
    return Milestone(**{"target_date": date(2027, 1, 1), "description": "A step", "status": status} | fields)


def _poam(*milestones: Milestone, **fields: Any) -> ControlGap:
    return ControlGap(
        **{
            "framework": "example",
            "control_id": "EX-1",
            "control_title": "Title",
            "control_description": "Text",
            "gap_severity": "high",
            "implementation_status": "missing",
            "gap_description": "Text",
            "remediation_guidance": "Text",
            "implementation_effort": "medium",
            "poam_milestones": list(milestones),
        }
        | fields
    )


def _changed(poam: ControlGap, **fields: Any) -> ControlGap:
    """The item as a client sends it back, with other values in some fields."""
    return ControlGap.model_validate({**poam.model_dump(mode="json"), **fields})


# ── the rules ─────────────────────────────────────────────────────


@pytest.mark.parametrize(("before", "after"), list(itertools.product(GapStatus, GapStatus)))
def test_the_status_of_an_item_only_moves_forward(before: GapStatus, after: GapStatus) -> None:
    stored = _poam(status=before)
    proposed = _changed(stored, status=after.value)
    if before is after or after in ITEM_STEPS[before]:
        check_poam_change(stored, proposed)
        return
    with pytest.raises(PoamRuleError, match=f"{before.value} → {after.value}"):
        check_poam_change(stored, proposed)


@pytest.mark.parametrize(("before", "after"), list(itertools.product(POAMState, POAMState)))
def test_a_milestone_follows_the_state_machine(before: POAMState, after: POAMState) -> None:
    step = _step(before)
    stored = _poam(step)
    proposed = _poam(step.model_copy(update={"status": after.value}), id=stored.id)
    if before is after or is_valid_transition(before, after):
        check_poam_change(stored, proposed)
        return
    with pytest.raises(PoamRuleError, match=f"Invalid state transition {before.value} → {after.value}"):
        check_poam_change(stored, proposed)


@pytest.mark.parametrize("status", POAMState)
def test_only_an_unfinished_milestone_can_be_removed(status: POAMState) -> None:
    stored = _poam(_step(status), _step())
    proposed = _changed(stored, poam_milestones=[stored.poam_milestones[1].model_dump(mode="json")])
    if status not in FINISHED:
        check_poam_change(stored, proposed)
        return
    with pytest.raises(PoamRuleError, match=f"{status.value} and cannot be removed"):
        check_poam_change(stored, proposed)


def test_a_finished_milestone_cannot_be_replaced_under_another_id() -> None:
    stored = _poam(_step(POAMState.VERIFIED, evidence_ref="CHG-1"))
    proposed = _poam(_step(POAMState.VERIFIED, evidence_ref="CHG-1"), id=stored.id)
    with pytest.raises(PoamRuleError, match="cannot be removed"):
        check_poam_change(stored, proposed)


@pytest.mark.parametrize("known", [True, False], ids=["added to an item", "with a new item"])
@pytest.mark.parametrize("evidence", [None, "", "  ", "CHG-1"])
@pytest.mark.parametrize("status", POAMState)
def test_a_new_milestone_that_is_finished_names_its_evidence(
    status: POAMState, evidence: str | None, known: bool
) -> None:
    stored = _poam() if known else None
    proposed = _poam(_step(status, evidence_ref=evidence))
    if status not in FINISHED or (evidence and evidence.strip()):
        check_poam_change(stored, proposed)
        return
    with pytest.raises(PoamRuleError, match="evidence_ref"):
        check_poam_change(stored, proposed)


@pytest.mark.parametrize(
    ("before", "after", "text"),
    [
        ("planned", "verified", "The next status after planned can be in_progress, overdue or completed."),
        ("completed", "planned", "The next status after completed can be verified."),
        ("verified", "planned", "verified is the final status."),
    ],
)
def test_a_refused_step_names_the_steps_that_are_possible(before: str, after: str, text: str) -> None:
    step = _step(POAMState(before))
    with pytest.raises(PoamRuleError) as caught:
        check_poam_change(_poam(step), _poam(step.model_copy(update={"status": after})))
    message = str(caught.value)
    assert message.startswith(f"Invalid state transition {before} → {after} of milestone {step.id}. {text}")
    # A step that skips ahead is no attempt to take up the work again.
    assert message.endswith("To re-open work, file a new milestone with a fresh target_date.") == (after != "verified")


@pytest.mark.parametrize(
    ("before", "after", "text"),
    [
        ("accepted", "open", "The next status after accepted can be remediated or not_applicable."),
        ("remediated", "open", "remediated is the final status."),
    ],
)
def test_a_refused_step_of_the_item_names_the_steps_that_are_possible(before: str, after: str, text: str) -> None:
    stored = _poam(status=before)
    with pytest.raises(PoamRuleError) as caught:
        check_poam_change(stored, _changed(stored, status=after))
    assert str(caught.value) == (
        f"Invalid state transition {before} → {after} of the item. {text} To re-open work, file a new POA&M item."
    )


# ── the evidence of a finished milestone ──────────────────────────


@pytest.mark.parametrize("cleared", [None, "", "  "])
@pytest.mark.parametrize(
    ("before", "after"),
    [("completed", "completed"), ("completed", "verified"), ("verified", "verified")],
)
def test_the_evidence_of_a_finished_milestone_is_not_cleared(before: str, after: str, cleared: str | None) -> None:
    step = _step(POAMState(before), evidence_ref="CHG-1")
    stored = _poam(step)
    with pytest.raises(PoamRuleError, match=f"{step.id} is {before}.*evidence_ref.*cannot be cleared"):
        check_poam_change(stored, _poam(step.model_copy(update={"status": after, "evidence_ref": cleared})))
    check_poam_change(stored, _poam(step.model_copy(update={"status": after, "evidence_ref": "CHG-2"})))


@pytest.mark.parametrize("status", ["planned", "in_progress", "overdue"])
def test_the_evidence_of_an_unfinished_milestone_can_be_cleared(status: str) -> None:
    step = _step(POAMState(status), evidence_ref="CHG-1")
    check_poam_change(_poam(step), _poam(step.model_copy(update={"evidence_ref": None})))


# ── two milestones with one ID ────────────────────────────────────


@pytest.mark.parametrize("stored", [None, _poam(), _poam(_step(id="step-1"))], ids=["new item", "empty", "has one"])
def test_two_milestones_cannot_share_an_id(stored: ControlGap | None) -> None:
    proposed = _poam(_step(id="step-1"), _step(id="step-1", description="Another step"))
    with pytest.raises(PoamRuleError, match="2 milestones have the ID step-1"):
        check_poam_change(stored, proposed)


def _allowed(before: Milestone, after: Milestone | None) -> bool:
    """Whether one milestone can become the other, with ``None`` for one that is left out."""
    old = POAMState(before.status)
    if after is None:
        return old not in FINISHED
    new = POAMState(after.status)
    keeps_evidence = old not in FINISHED or not before.evidence_ref or bool(after.evidence_ref)
    return keeps_evidence and (old is new or is_valid_transition(old, new))


@pytest.mark.parametrize("kept", [1, 2])
def test_twins_can_take_every_step_that_each_can_take_alone_and_no_other(kept: int) -> None:
    """An item from before the rule can hold an ID twice, and the ID does not say which of the two is which."""
    kinds = [_step(state, id="step-1", evidence_ref=ref) for state in POAMState for ref in (None, "CHG-1")]
    sent = [(after, _poam(*after)) for after in itertools.product(kinds, repeat=kept)]
    for before in itertools.product(kinds, repeat=2):
        stored = _poam(*before)
        for after, proposed in sent:
            padded = [*after, *[None] * (2 - kept)]
            possible = any(all(map(_allowed, before, order)) for order in itertools.permutations(padded))
            try:
                check_poam_change(stored, proposed)
            except PoamRuleError:
                accepted = False
            else:
                accepted = True
            assert accepted == possible, (before, after)


@pytest.mark.parametrize(
    ("twins", "changed", "status"),
    [
        ([("completed", None), ("completed", "CHG-1")], 0, "verified"),
        ([("completed", "CHG-1"), ("verified", None)], 0, "verified"),
        ([("completed", "CHG-1"), ("completed", "CHG-2")], 1, "verified"),
        ([("planned", None), ("in_progress", None)], 0, "overdue"),
    ],
)
def test_a_step_of_one_twin_leaves_the_other_alone(
    twins: list[tuple[str, str | None]], changed: int, status: str, tmp_path: Path
) -> None:
    dates = [EARLIER, EARLIER.replace(year=2025)]
    poam = _poam(
        *(
            _step(POAMState(state), id="step-1", evidence_ref=ref, created_at=day, updated_at=day)
            for (state, ref), day in zip(twins, dates, strict=True)
        )
    )
    save_poam(poam, tmp_path)
    poam.poam_milestones[changed].status = POAMState(status)
    update_poam(poam, tmp_path)

    stored = load_poam_by_id(poam.id, tmp_path)
    assert stored is not None
    saved = stored.poam_milestones
    assert [(step.status, step.evidence_ref) for step in saved] == [
        (status if place == changed else state, ref) for place, (state, ref) in enumerate(twins)
    ]
    assert [step.created_at for step in saved] == dates
    assert [step.updated_at == day for step, day in zip(saved, dates, strict=True)] == [
        place != changed for place in range(2)
    ]


@pytest.mark.parametrize(
    ("twins", "changed", "fields", "reason"),
    [
        ([("in_progress", None), ("completed", "CHG-1")], 1, {"status": "planned"}, "completed → planned"),
        ([("completed", None), ("verified", "CHG-1")], 1, {"evidence_ref": None}, "is verified.*cannot be cleared"),
        ([("in_progress", None), ("verified", "CHG-1")], 1, {"status": "overdue"}, "verified → overdue"),
    ],
)
def test_a_refusal_names_the_step_that_was_asked_for(
    twins: list[tuple[str, str | None]], changed: int, fields: dict[str, Any], reason: str
) -> None:
    stored = _poam(*(_step(POAMState(state), id="step-1", evidence_ref=ref) for state, ref in twins))
    sent = [milestone.model_dump(mode="json") for milestone in stored.poam_milestones]
    sent[changed] |= fields
    with pytest.raises(PoamRuleError, match=reason):
        check_poam_change(stored, _changed(stored, poam_milestones=sent))


def test_an_item_with_twins_can_still_be_changed() -> None:
    stored = _poam(_step(POAMState.COMPLETED, id="step-1", evidence_ref="CHG-1"), _step(id="step-1"))
    first, second = (milestone.model_dump(mode="json") for milestone in stored.poam_milestones)

    check_poam_change(stored, _changed(stored, assigned_to="me"))
    check_poam_change(stored, _changed(stored, poam_milestones=[second, first]))
    check_poam_change(stored, _changed(stored, poam_milestones=[first]))
    check_poam_change(stored, _changed(stored, poam_milestones=[first, second | {"id": "step-2"}]))
    with pytest.raises(PoamRuleError, match="cannot be cleared"):
        check_poam_change(stored, _changed(stored, poam_milestones=[first | {"evidence_ref": None}, second]))
    with pytest.raises(PoamRuleError, match="3 milestones have the ID step-1"):
        check_poam_change(stored, _changed(stored, poam_milestones=[first, second, second]))


def test_the_milestones_that_a_change_leaves_out_are_named() -> None:
    stored = _poam(_step(POAMState.OVERDUE, id="late"), _step(id="kept"), _step(id="twin"), _step(id="twin"))
    kept = [milestone for milestone in stored.poam_milestones if milestone.id != "late"][:2]

    assert removed_milestones(stored, _poam(*kept, _step(id="added"))) == [
        {"milestone_id": "late", "state": "overdue"},
        {"milestone_id": "twin", "state": "planned"},
    ]
    assert removed_milestones(stored, stored) == []


def test_the_twin_that_a_change_leaves_out_is_the_one_that_is_named() -> None:
    stored = _poam(_step(POAMState.IN_PROGRESS, id="twin"), _step(id="twin"))
    first, second = stored.poam_milestones
    for left_out, kept in ((first, second), (second, first)):
        proposed = _poam(kept)
        check_poam_change(stored, proposed)
        assert removed_milestones(stored, proposed) == [{"milestone_id": "twin", "state": left_out.status}]


def test_a_stored_milestone_without_evidence_stays_valid() -> None:
    """Items from before the rule can still be changed."""
    stored = _poam(_step(POAMState.COMPLETED))
    check_poam_change(stored, _changed(stored, assigned_to="me"))


def test_a_new_item_can_have_any_status() -> None:
    for status in GapStatus:
        check_poam_change(None, _poam(status=status))


# ── creating an item ──────────────────────────────────────────────


def test_create_writes_a_new_item(tmp_path: Path) -> None:
    poam = _poam(_step())
    assert create_poam(poam, tmp_path) == (poam, True)
    assert load_poam_by_id(poam.id, tmp_path) == poam


def test_create_applies_the_rules(tmp_path: Path) -> None:
    with pytest.raises(PoamRuleError):
        create_poam(_poam(_step(POAMState.COMPLETED)), tmp_path)
    assert not list(tmp_path.glob("*.json"))


@pytest.mark.parametrize(
    "change",
    [
        {"control_title": "Other"},
        {"created_at": "2020-01-01T00:00:00Z"},
        {"poam_milestones": []},
        {"status": "in_progress"},
    ],
)
def test_create_does_not_replace_an_item(change: dict[str, Any], tmp_path: Path) -> None:
    poam = _poam(_step())
    path = save_poam(poam, tmp_path)
    before = path.read_bytes()

    with pytest.raises(PoamExistsError, match=poam.id):
        create_poam(_changed(poam, **change), tmp_path)
    assert path.read_bytes() == before


def test_create_takes_the_same_item_for_a_retry(tmp_path: Path) -> None:
    poam = _poam(_step(created_at=EARLIER), created_at=EARLIER)
    path = save_poam(poam, tmp_path)
    before = path.read_bytes()

    # A client that names the id and leaves the time to the server sends no time at all.
    sent = poam.model_dump(
        mode="json", exclude={"created_at": True, "poam_milestones": {0: {"id", "created_at", "updated_at"}}}
    )
    for retry in (_changed(poam), ControlGap.model_validate(sent), _changed(poam, id=poam.id.upper())):
        stored, created = create_poam(retry, tmp_path)
        assert not created
        assert stored == poam
    assert path.read_bytes() == before


def test_create_after_the_item_moved_on_is_no_retry(tmp_path: Path) -> None:
    poam = _poam()
    first = _changed(poam)
    save_poam(poam, tmp_path)
    poam.assigned_to = "somebody"
    save_poam(poam, tmp_path)
    with pytest.raises(PoamExistsError):
        create_poam(first, tmp_path)


@pytest.mark.parametrize("content", ["{", "[]", ""])
def test_create_does_not_replace_a_file_that_it_cannot_read(content: str, tmp_path: Path) -> None:
    poam = _poam()
    path = save_poam(poam, tmp_path)
    path.write_text(content, encoding="utf-8")

    with pytest.raises(PoamExistsError, match="cannot be read"):
        create_poam(poam, tmp_path)
    assert path.read_text(encoding="utf-8") == content


# ── updating an item ──────────────────────────────────────────────


def test_update_checks_what_is_stored_and_not_what_the_caller_read(tmp_path: Path) -> None:
    poam = _poam(_step())
    save_poam(poam, tmp_path)
    mine = load_poam_by_id(poam.id, tmp_path)
    assert mine is not None
    poam.poam_milestones[0].status = POAMState.COMPLETED
    save_poam(poam, tmp_path)

    mine.poam_milestones[0].status = POAMState.IN_PROGRESS
    with pytest.raises(PoamRuleError, match="completed → in_progress"):
        update_poam(mine, tmp_path)
    stored = load_poam_by_id(poam.id, tmp_path)
    assert stored is not None and stored.poam_milestones[0].status == "completed"


def test_update_keeps_the_dates_of_creation(tmp_path: Path) -> None:
    poam = _poam(_step(created_at=EARLIER), created_at=EARLIER)
    save_poam(poam, tmp_path)

    update_poam(_changed(poam, created_at="2030-01-01T00:00:00Z", assigned_to="me"), tmp_path)
    sent = poam.model_dump(mode="json", exclude={"created_at": True, "poam_milestones": {0: {"created_at"}}})
    update_poam(ControlGap.model_validate(sent | {"assigned_to": "you"}), tmp_path)

    stored = load_poam_by_id(poam.id, tmp_path)
    assert stored is not None
    assert (stored.created_at, stored.poam_milestones[0].created_at) == (EARLIER, EARLIER)
    assert stored.assigned_to == "you"


def test_update_keeps_the_dates_of_milestones_that_share_an_id(tmp_path: Path) -> None:
    dates = [EARLIER, EARLIER.replace(year=2025)]
    states = [POAMState.COMPLETED, POAMState.PLANNED]
    steps = [_step(state, id="step-1", created_at=day) for state, day in zip(states, dates, strict=True)]
    poam = _poam(*steps)
    save_poam(poam, tmp_path)

    sent = poam.model_dump(mode="json", exclude={"poam_milestones": {"__all__": {"created_at"}}})
    update_poam(ControlGap.model_validate(sent), tmp_path)

    stored = load_poam_by_id(poam.id, tmp_path)
    assert stored is not None
    assert [milestone.created_at for milestone in stored.poam_milestones] == dates


def test_update_does_not_create_an_item(tmp_path: Path) -> None:
    with pytest.raises(PoamNotFoundError):
        update_poam(_poam(), tmp_path)
    assert not list(tmp_path.glob("*.json"))
