"""An inventory is read, or refused in words that say what is wrong."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.gap_analyzer import load_inventory
from evidentia_core.models.control import ControlInventory, ControlStatus

Place = tuple[str | int, ...]

OSCAL: dict[str, Any] = {
    "component-definition": {
        "metadata": {"title": "Example"},
        "components": [
            {
                "control-implementations": [
                    {
                        "implemented-requirements": [
                            {
                                "control-id": "ac-2",
                                "props": [
                                    {"name": "label", "value": "Accounts"},
                                    {"name": "implementation-status", "value": "partial"},
                                ],
                                "statements": [{"description": "Joiners."}, {"description": "Leavers."}],
                            },
                            {"control-id": "ac-3"},
                        ]
                    }
                ]
            }
        ],
    }
}
CISO_ASSISTANT: dict[str, Any] = {
    "ciso_assistant": True,
    "organization": {"name": "Example"},
    "assessments": [
        {
            "requirements": [
                {
                    "ref_id": "AC-2",
                    "name": "Account Management",
                    "description": "Manage the accounts.",
                    "status": "partially_compliant",
                    "observation": "Leavers are open.",
                },
                {"urn": "urn:example:ac-3", "status": "compliant"},
                {"name": "A heading"},
            ]
        }
    ],
}
EVIDENTIA: dict[str, Any] = {
    "schema_version": 1,
    "organization": "Example",
    "system_name": "Example System",
    "controls": [
        {
            "id": "AC-2",
            "title": "Account Management",
            "description": "Manage the accounts.",
            "status": "planned",
            "implementation_notes": "Next year.",
            "notes": "Next year.",
            "owner": "IAM",
            "responsible_roles": ["IAM"],
            "evidence_references": ["accounts.csv"],
            "frameworks": ["example"],
            "tags": ["access"],
        }
    ],
}

COMPONENT: Place = ("component-definition", "components", 0)
IMPLEMENTATION: Place = (*COMPONENT, "control-implementations", 0)
OSCAL_REQUIREMENT: Place = (*IMPLEMENTATION, "implemented-requirements", 0)
CISO_REQUIREMENT: Place = ("assessments", 0, "requirements", 0)

# Every type of JSON, empty and with something in it.
WRONG_VALUES = [None, True, 0, 1.5, "", "text", [], ["text"], [None], {}, {"name": "text"}]

both_formats = pytest.mark.parametrize("document", [OSCAL, CISO_ASSISTANT], ids=["OSCAL", "CISO Assistant"])


def _load(folder: Path, document: object) -> ControlInventory:
    file = folder / "inventory.json"
    file.write_text(json.dumps(document), encoding="utf-8")
    return load_inventory(file)


def _places(node: object, place: Place = ()) -> Iterator[tuple[Place, object]]:
    """Every place in a document that holds a value, with the value."""
    children = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for key, child in children:
        yield (*place, key), child
        yield from _places(child, (*place, key))


def _with(document: dict[str, Any], place: Place, value: object) -> dict[str, Any]:
    """A copy of the document that holds another value in one place."""
    changed = copy.deepcopy(document)
    node: Any = changed
    for key in place[:-1]:
        node = node[key]
    node[place[-1]] = value
    return changed


def test_a_component_definition_is_read(tmp_path: Path) -> None:
    inventory = _load(tmp_path, OSCAL)
    assert (inventory.source_format, inventory.organization) == ("oscal", "Example")
    assert [(control.id, control.status, control.description) for control in inventory.controls] == [
        ("AC-2", ControlStatus.PARTIALLY_IMPLEMENTED, "Joiners.\nLeavers."),
        ("AC-3", ControlStatus.IMPLEMENTED, None),
    ]


@pytest.mark.parametrize("key", ["assessments", "compliance_assessments"])
def test_a_ciso_assistant_export_is_read(tmp_path: Path, key: str) -> None:
    export = {name: value for name, value in CISO_ASSISTANT.items() if name != "assessments"}
    inventory = _load(tmp_path, {**export, key: CISO_ASSISTANT["assessments"]})
    assert (inventory.source_format, inventory.organization) == ("ciso-assistant", "Example")
    # The heading has neither a ref_id nor a urn, so it is no control.
    assert [(control.id, control.status, control.title) for control in inventory.controls] == [
        ("AC-2", ControlStatus.PARTIALLY_IMPLEMENTED, "Account Management"),
        ("urn:example:ac-3", ControlStatus.IMPLEMENTED, None),
    ]
    assert inventory.controls[0].description == "Manage the accounts."
    assert inventory.controls[0].implementation_notes == "Leavers are open."


@pytest.mark.parametrize(
    ("document", "place", "message"),
    [
        (OSCAL, COMPONENT[:1], "component-definition must be a JSON object"),
        (OSCAL, (*COMPONENT[:1], "metadata"), "component-definition.metadata must be a JSON object"),
        (OSCAL, COMPONENT[:-1], "component-definition.components must be a JSON array"),
        (OSCAL, COMPONENT, "component-definition.components[0] must be a JSON object"),
        (OSCAL, IMPLEMENTATION[:-1], "component.control-implementations must be a JSON array"),
        (OSCAL, OSCAL_REQUIREMENT[:-1], "control-implementation.implemented-requirements must be a JSON array"),
        (OSCAL, (*OSCAL_REQUIREMENT, "control-id"), "implemented-requirement.control-id must be a JSON string"),
        (OSCAL, (*OSCAL_REQUIREMENT, "props"), "implemented-requirement.props must be a JSON array"),
        (OSCAL, (*OSCAL_REQUIREMENT, "props", 1, "value"), "implementation-status.value must be a JSON string"),
        (OSCAL, (*OSCAL_REQUIREMENT, "statements"), "implemented-requirement.statements must be a JSON array"),
        (OSCAL, (*OSCAL_REQUIREMENT, "statements", 0, "description"), "statement.description must be a JSON string"),
        (CISO_ASSISTANT, ("organization",), "CISO Assistant organization must be a JSON object"),
        (CISO_ASSISTANT, ("assessments",), "CISO Assistant assessments must be a JSON array"),
        (CISO_ASSISTANT, CISO_REQUIREMENT[:-1], "CISO Assistant assessment.requirements must be a JSON array"),
        (CISO_ASSISTANT, CISO_REQUIREMENT, "CISO Assistant assessment.requirements[0] must be a JSON object"),
        (
            CISO_ASSISTANT,
            (*CISO_REQUIREMENT, "ref_id"),
            "CISO Assistant requirement.ref_id (or urn) must be a JSON string",
        ),
        (CISO_ASSISTANT, (*CISO_REQUIREMENT, "status"), "CISO Assistant requirement.status must be a JSON string"),
    ],
)
def test_a_null_is_named_with_its_place(tmp_path: Path, document: dict[str, Any], place: Place, message: str) -> None:
    with pytest.raises(ValueError) as caught:
        _load(tmp_path, _with(document, place, None))
    assert str(caught.value) == f"{message}, got NoneType"


@both_formats
def test_something_empty_is_not_taken_for_an_empty_list(tmp_path: Path, document: dict[str, Any]) -> None:
    # Without its props, a requirement of an OSCAL file counts as implemented.
    lists = [place for place, value in _places(document) if isinstance(value, list)]
    assert lists
    for place in lists:
        _load(tmp_path, _with(document, place, []))
        for empty in ({}, ""):
            with pytest.raises(ValueError, match="must be a JSON array"):
                _load(tmp_path, _with(document, place, empty))


@pytest.mark.parametrize("document", [OSCAL, CISO_ASSISTANT, EVIDENTIA], ids=["OSCAL", "CISO Assistant", "Evidentia"])
def test_a_wrong_value_never_ends_in_another_error(tmp_path: Path, document: dict[str, Any]) -> None:
    # `gap analyze` prints the reason of a ValueError. Any other error ends in a traceback.
    escaped = []
    for place, _ in _places(document):
        for value in WRONG_VALUES:
            try:
                _load(tmp_path, _with(document, place, value))
            except ValueError:
                pass  # A refusal with a reason.
            except Exception as exc:
                escaped.append((place, value, type(exc).__name__))
    assert escaped == []


def test_a_csv_line_that_ends_before_the_id_is_skipped(tmp_path: Path) -> None:
    file = tmp_path / "inventory.csv"
    file.write_text(
        "title,status,control_id\nAccount Management,implemented,AC-2\nNo ID,implemented,\nTotal: 1 control\n",
        encoding="utf-8",
    )
    assert [control.id for control in load_inventory(file).controls] == ["AC-2"]


# --- the words of the publishers -----------------------------------------------


@pytest.mark.parametrize(
    ("word", "status"),
    [
        # The values of implementation-status/@state in oscal_implementation-common_metaschema.xml, OSCAL 1.2.3.
        ("implemented", ControlStatus.IMPLEMENTED),
        ("partial", ControlStatus.PARTIALLY_IMPLEMENTED),
        ("planned", ControlStatus.PLANNED),
        ("alternative", ControlStatus.IMPLEMENTED),
        ("not-applicable", ControlStatus.NOT_APPLICABLE),
        # OSCAL allows other words. Evidentia has its own, and nothing else counts as implemented.
        ("not-implemented", ControlStatus.NOT_IMPLEMENTED),
        ("Partially_Implemented", ControlStatus.PARTIALLY_IMPLEMENTED),
        ("inherited", ControlStatus.NOT_IMPLEMENTED),
        ("", ControlStatus.NOT_IMPLEMENTED),
    ],
)
def test_the_status_words_of_oscal(tmp_path: Path, word: str, status: ControlStatus) -> None:
    document = _with(OSCAL, (*OSCAL_REQUIREMENT, "props", 1, "value"), word)
    assert _load(tmp_path, document).controls[0].status == status


def test_a_published_component_definition(tmp_path: Path) -> None:
    """Four requirements of ComplianceAsCode/oscal-content, rhel9-e8-base, OSCAL 1.1.3, shortened."""
    words = {
        "patching": "implemented",
        "mfa": "alternative",
        "restrict_admin": "partial",
        "restrict_macros": "not-applicable",
    }
    requirements = [
        {
            "control-id": control_id,
            "description": f"No notes for control-id {control_id}.",
            "props": [
                {"name": "implementation-status", "value": word},
                {"name": "Rule_Id", "value": "package_telnet_removed"},
            ],
        }
        for control_id, word in words.items()
    ]
    document = _with(OSCAL, OSCAL_REQUIREMENT[:-1], requirements)

    assert {control.id: control.status for control in _load(tmp_path, document).controls} == {
        "PATCHING": ControlStatus.IMPLEMENTED,
        "MFA": ControlStatus.IMPLEMENTED,
        "RESTRICT_ADMIN": ControlStatus.PARTIALLY_IMPLEMENTED,
        "RESTRICT_MACROS": ControlStatus.NOT_APPLICABLE,
    }


@pytest.mark.parametrize("requirement", [{}, {"control-id": ""}, {"control-id": " "}])
def test_a_requirement_without_a_control_id_is_refused(tmp_path: Path, requirement: dict[str, Any]) -> None:
    document = _with(OSCAL, (*OSCAL_REQUIREMENT[:-1], 1), {"description": "Logs.", **requirement})
    with pytest.raises(ValueError) as caught:
        _load(tmp_path, document)
    assert str(caught.value) == "control-implementation.implemented-requirements[1] has no control-id"


def test_a_published_ciso_assistant_requirement(tmp_path: Path) -> None:
    """Results as CISO Assistant v4.5.1 stores them for nodes of its GDPR checklist, which have no ref_id.

    ``result`` holds a value of ``RequirementAssessment.Result``. ``status`` says how far the work on the
    assessment is (backend/core/models.py).
    """
    node = "urn:intuitem:risk:req_node:gdpr-checklist:node"
    results = {
        "compliant": ControlStatus.IMPLEMENTED,
        "partially_compliant": ControlStatus.PARTIALLY_IMPLEMENTED,
        "non_compliant": ControlStatus.NOT_IMPLEMENTED,
        "not_applicable": ControlStatus.NOT_APPLICABLE,
        "not_assessed": ControlStatus.NOT_IMPLEMENTED,
    }
    requirements = [
        {"urn": f"{node}{number}", "ref_id": None, "status": "done", "result": result}
        for number, result in enumerate(results, 3)
    ]

    inventory = _load(tmp_path, _with(CISO_ASSISTANT, CISO_REQUIREMENT[:-1], requirements))

    assert [(control.id, control.status) for control in inventory.controls] == [
        (f"{node}{number}", status) for number, status in enumerate(results.values(), 3)
    ]


@pytest.mark.parametrize("ref_id", [None, "", " "])
def test_the_urn_stands_in_for_an_empty_ref_id(tmp_path: Path, ref_id: str | None) -> None:
    requirement = {"ref_id": ref_id, "urn": "urn:example:ac-2", "status": "compliant"}
    inventory = _load(tmp_path, _with(CISO_ASSISTANT, CISO_REQUIREMENT, requirement))
    assert (inventory.controls[0].id, inventory.controls[0].status) == ("urn:example:ac-2", ControlStatus.IMPLEMENTED)


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        ({"result": None, "status": "compliant"}, ControlStatus.IMPLEMENTED),
        ({"result": "", "status": "compliant"}, ControlStatus.IMPLEMENTED),
        ({"result": " ", "status": "not_applicable"}, ControlStatus.NOT_APPLICABLE),
        ({"result": None}, ControlStatus.NOT_IMPLEMENTED),
        ({"result": ""}, ControlStatus.NOT_IMPLEMENTED),
        ({"result": None, "status": "done"}, ControlStatus.NOT_IMPLEMENTED),
        ({}, ControlStatus.NOT_IMPLEMENTED),
        # A result that is there decides, whatever the status says.
        ({"result": "non_compliant", "status": "compliant"}, ControlStatus.NOT_IMPLEMENTED),
        ({"result": "partially_compliant", "status": None}, ControlStatus.PARTIALLY_IMPLEMENTED),
    ],
)
def test_the_status_stands_in_for_an_empty_result(
    tmp_path: Path, answer: dict[str, Any], status: ControlStatus
) -> None:
    inventory = _load(tmp_path, _with(CISO_ASSISTANT, CISO_REQUIREMENT, {"ref_id": "AC-2", **answer}))
    assert (inventory.controls[0].id, inventory.controls[0].status) == ("AC-2", status)


@pytest.mark.parametrize("result", [0, False, 1, [], ["compliant"], {}])
def test_a_result_of_another_type_is_refused(tmp_path: Path, result: object) -> None:
    requirement = {"ref_id": "AC-2", "result": result, "status": "compliant"}
    with pytest.raises(ValueError, match=r"CISO Assistant requirement\.result must be a JSON string"):
        _load(tmp_path, _with(CISO_ASSISTANT, CISO_REQUIREMENT, requirement))


# --- the format of Evidentia ---------------------------------------------------

LISTS = ["responsible_roles", "evidence_references", "frameworks", "tags"]


@pytest.mark.parametrize("name", LISTS)
def test_a_list_without_a_value_is_empty(tmp_path: Path, name: str) -> None:
    file = tmp_path / "inventory.yaml"
    file.write_text(f"organization: Example\ncontrols:\n  - id: AC-2\n    {name}:\n", encoding="utf-8")
    assert getattr(load_inventory(file).controls[0], name) == []


@pytest.mark.parametrize("name", LISTS)
@pytest.mark.parametrize("value", ["''", "text", "0", "false", "{}", "[null]"])
def test_a_list_of_another_type_is_refused(tmp_path: Path, name: str, value: str) -> None:
    file = tmp_path / "inventory.yaml"
    file.write_text(f"organization: Example\ncontrols:\n  - id: AC-2\n    {name}: {value}\n", encoding="utf-8")
    with pytest.raises(ValueError, match=name):
        load_inventory(file)
