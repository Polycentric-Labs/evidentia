"""Which name goes into a governance record, and what the record says about it."""

from __future__ import annotations

import re

import pytest
from evidentia_core.governance import Attribution, CallerType, Workflow, WorkflowStep, start_workflow
from evidentia_core.governance.attribution import (
    ACTOR_NAME_SCHEMA,
    MAX_ACTOR_NAME,
    ActorMismatchError,
    ActorMissingError,
    ActorNameError,
    attribute,
)
from evidentia_core.governance.effective_challenge import EffectiveChallenge
from evidentia_core.models.common import current_version

ALICE = "alice@example.com"


@pytest.mark.parametrize("caller", [CallerType.AUTHENTICATED, CallerType.COMMAND_LINE])
@pytest.mark.parametrize("claimed", [None, "", "  ", ALICE, "Alice@Example.com", f"{ALICE}@@acme"])
def test_a_caller_with_an_identity_is_the_actor(caller: CallerType, claimed: str | None) -> None:
    name, attribution = attribute(claimed, caller, f"{ALICE}@@acme")
    assert name == ALICE
    assert attribution == Attribution(caller=caller, identity=f"{ALICE}@@acme", claimed=False)


@pytest.mark.parametrize("caller", [CallerType.AUTHENTICATED, CallerType.COMMAND_LINE])
@pytest.mark.parametrize("claimed", ["bob@example.com", "alice", f"{ALICE}@@other", f"{ALICE}, bob@example.com"])
def test_nobody_acts_under_another_name(caller: CallerType, claimed: str) -> None:
    with pytest.raises(ActorMismatchError, match="the caller is"):
        attribute(claimed, caller, f"{ALICE}@@acme")


@pytest.mark.parametrize(
    ("caller", "identity"),
    [
        (CallerType.SHARED_TOKEN, "local-operator"),
        (CallerType.SHARED_TOKEN, None),
        (CallerType.LOCAL, None),
        (CallerType.COMMAND_LINE, None),
    ],
)
def test_a_caller_without_an_identity_is_believed_and_the_record_says_so(
    caller: CallerType, identity: str | None
) -> None:
    name, attribution = attribute(f" {ALICE} ", caller, identity)
    assert name == ALICE
    assert attribution == Attribution(caller=caller, identity=identity, claimed=True)
    with pytest.raises(ActorMissingError):
        attribute(" ", caller, identity)


@pytest.mark.parametrize("caller", [CallerType.AUTHENTICATED, CallerType.COMMAND_LINE])
@pytest.mark.parametrize("identity", ["", "   ", "@@acme", "  @@acme"])
def test_an_identity_without_a_name_proves_nothing(caller: CallerType, identity: str) -> None:
    name, attribution = attribute(ALICE, caller, identity)
    assert name == ALICE
    assert attribution.claimed is True
    assert attribution.identity == (identity.strip() or None)
    assert attribution.describe().startswith("claimed, ")
    with pytest.raises(ActorMissingError):
        attribute(None, caller, identity)


def test_every_kind_of_caller_has_words_of_its_own() -> None:
    known = [Attribution(caller=caller, claimed=True).describe() for caller in CallerType]
    assert len(set(known)) == len(CallerType)


# Each of these ends a line or changes the order of what is shown.
CONTROLS = ["\n", "\r", "\t", "\x00", "\x1b", "\x7f", "\x85", "\u2028", "\u2029", "\u202e", "\u2066"]


@pytest.mark.parametrize("control", CONTROLS)
@pytest.mark.parametrize(
    ("caller", "identity"),
    [(CallerType.LOCAL, None), (CallerType.SHARED_TOKEN, "local-operator"), (CallerType.COMMAND_LINE, None)],
)
def test_a_name_is_one_line_of_plain_text(caller: CallerType, identity: str | None, control: str) -> None:
    with pytest.raises(ActorNameError, match="control character"):
        attribute(f"bob{control}alice", caller, identity)
    # The rule that the API publishes is the same one.
    assert re.search(ACTOR_NAME_SCHEMA["pattern"], f"bob{control}alice") is None


@pytest.mark.parametrize("caller", [CallerType.AUTHENTICATED, CallerType.COMMAND_LINE])
def test_the_rule_for_names_holds_for_an_identity_too(caller: CallerType) -> None:
    with pytest.raises(ActorNameError):
        attribute(None, caller, "bob\nalice")


def test_a_name_has_a_limit() -> None:
    longest = "x" * MAX_ACTOR_NAME
    assert attribute(longest, CallerType.LOCAL, None)[0] == longest
    with pytest.raises(ActorNameError, match=str(MAX_ACTOR_NAME)):
        attribute(f"{longest}x", CallerType.LOCAL, None)
    assert ACTOR_NAME_SCHEMA["maxLength"] == MAX_ACTOR_NAME


@pytest.mark.parametrize("name", [ALICE, "Zoë O'Neil", "山田 太郎", "CN=Alice, OU=Risk", "alice+risk_team@example.com"])
def test_the_name_of_a_person_passes(name: str) -> None:
    assert attribute(name, CallerType.LOCAL, None)[0] == name
    assert re.search(ACTOR_NAME_SCHEMA["pattern"], name)


@pytest.mark.parametrize("blank", ["", " ", "\xa0", "\u3000 "])
def test_the_published_rule_refuses_a_blank_name(blank: str) -> None:
    assert re.search(ACTOR_NAME_SCHEMA["pattern"], blank) is None


def test_a_workflow_starts_from_its_definition_alone() -> None:
    long_ago = "2001-01-01T00:00:00Z"
    event = {"actor": "bob", "from_status": "pending", "to_status": "approved", "occurred_at": long_ago}
    forged = Workflow.model_validate(
        {
            "name": "Review",
            "description": "Quarterly.",
            "initiator": ALICE,
            "status": "approved",
            "attribution": {"caller": "authenticated", "identity": ALICE, "claimed": False},
            "created_at": long_ago,
            "updated_at": long_ago,
            "evidentia_version": "9.9.9",
            "steps": [
                {"name": "One", "required_role": "1LOD", "status": "approved", "history": [event], "sla_days": 7},
                {"name": "Two", "required_role": "2LOD", "status": "skipped", "history": [event]},
            ],
        }
    )
    known = Attribution(caller=CallerType.LOCAL, claimed=True)
    started = start_workflow(forged, initiator="carol", attribution=known)
    assert [(step.status, step.history) for step in started.steps] == [("in_progress", []), ("pending", [])]
    assert started.status == "in_progress"
    assert (started.initiator, started.attribution) == ("carol", known)
    assert started.created_at == started.updated_at
    assert started.created_at.year > 2001
    assert started.evidentia_version == current_version()
    assert (started.id, started.name, started.steps[0].sla_days) == (forged.id, "Review", 7)
    assert forged.steps[0].status == "approved", "the definition was changed in place"


def test_a_workflow_without_steps_stays_a_draft() -> None:
    empty = Workflow(name="Empty", description="No steps.", initiator=ALICE)
    known = Attribution(caller=CallerType.LOCAL, claimed=True)
    assert start_workflow(empty, initiator=ALICE, attribution=known).status == "draft"


def test_records_from_before_v0_14_load_without_an_attribution() -> None:
    workflow = Workflow(
        name="Old", description="Old.", initiator=ALICE, steps=[WorkflowStep(name="1", required_role="x")]
    )
    stored = workflow.model_dump(mode="json")
    del stored["attribution"]
    assert Workflow.model_validate(stored).attribution is None
    challenge = {
        "subject_model_id": "11111111-1111-1111-1111-111111111111",
        "challenger_email": ALICE,
        "challenger_role": "MRM",
        "challenge_date": "2026-05-01",
        "challenge_topic": "Topic",
        "challenge_substance": "Substance",
    }
    assert EffectiveChallenge.model_validate(challenge).attribution is None
