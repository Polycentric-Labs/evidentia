"""The shared refusal of a format that a later version of Evidentia writes."""

from __future__ import annotations

import json
from datetime import date

import pytest
from evidentia_core.models.common import EvidentiaModel
from evidentia_core.schema_version import (
    NewerFormatError,
    newer_format_refusal,
    refuse_later_version,
    refuse_newer_format,
    without_format_number,
)
from pydantic import ConfigDict, ValidationError


class _Record(EvidentiaModel):
    name: str


class _Quiet(_Record):
    model_config = ConfigDict(hide_input_in_errors=True)


class _Dated(EvidentiaModel):
    day: date


FIRST = [None, 1, 1.0, "1", "1.0"]
LATER = [2, 1.5, "2", "2.0", "1.1"]
# Evidentia numbers no file like this, so somebody else did, and an upgrade would not help.
OTHER = [0, "0", "v1", "v2", "1.0.0", "2026-01", "2030-01-01", "", "\u0662", "9" * 10_000, [2], {}]


def test_a_format_without_a_number_is_the_first_one() -> None:
    assert without_format_number({"a": 1}, "example.yaml") == {"a": 1}


@pytest.mark.parametrize("found", FIRST)
def test_the_first_format_is_accepted(found: object) -> None:
    document = {"schema_version": found, "a": 1}

    refuse_newer_format(document, "example.yaml")

    assert without_format_number(document, "example.yaml") == {"a": 1}


@pytest.mark.parametrize("found", OTHER)
def test_any_other_value_is_an_entry_like_the_others(found: object) -> None:
    document = {"schema_version": found, "a": 1}

    refuse_newer_format(document, "example.yaml")

    assert without_format_number(document, "example.yaml") == document


@pytest.mark.parametrize("found", LATER)
def test_a_later_format_is_refused(found: object) -> None:
    with pytest.raises(NewerFormatError) as refusal:
        refuse_newer_format({"version": found}, "example.yaml", field="version")

    assert str(refusal.value) == (
        f"example.yaml has version {found!r}, which this version of Evidentia does not know. "
        "Upgrade Evidentia to read it."
    )


def test_the_message_shortens_a_long_value() -> None:
    with pytest.raises(NewerFormatError) as refusal:
        refuse_newer_format({"schema_version": 10**400}, "example.yaml")

    assert len(str(refusal.value)) < 200


@pytest.mark.parametrize("found", LATER)
@pytest.mark.parametrize("load", ["model_validate", "model_validate_json"])
def test_a_model_names_a_newer_format(load: str, found: object) -> None:
    document = {"name": "Example", "schema_version": found}
    given = json.dumps(document) if load == "model_validate_json" else document

    with pytest.raises(ValidationError) as refusal:
        getattr(_Record, load)(given)

    assert [error["type"] for error in refusal.value.errors()] == ["newer_schema_version"]
    assert "Upgrade Evidentia" in str(refusal.value)
    assert refusal.value.title == "_Record"


@pytest.mark.parametrize("found", OTHER)
@pytest.mark.parametrize("load", ["model_validate", "model_validate_json"])
def test_a_model_refuses_any_other_value_as_an_unknown_field(load: str, found: object) -> None:
    document = {"name": "Example", "schema_version": found}
    given = json.dumps(document) if load == "model_validate_json" else document

    with pytest.raises(ValidationError) as refusal:
        getattr(_Record, load)(given)

    fields = [(error["type"], error["loc"]) for error in refusal.value.errors()]
    assert fields == [("extra_forbidden", ("schema_version",))]
    assert newer_format_refusal(refusal.value) is None


@pytest.mark.parametrize("number", FIRST)
@pytest.mark.parametrize("load", ["model_validate", "model_validate_json"])
def test_a_model_reads_a_record_that_names_the_first_format(load: str, number: object) -> None:
    document = {"name": "Example", "schema_version": number}
    given = json.dumps(document) if load == "model_validate_json" else document

    record = getattr(_Record, load)(given)

    assert record == _Record(name="Example")
    assert json.loads(record.model_dump_json()) == {"name": "Example"}
    assert document["schema_version"] == number, "the caller's mapping changed"


def test_the_number_does_not_change_how_json_is_validated() -> None:
    """A date is text in JSON, which strict validation accepts only in JSON."""
    text = '{"day": "2026-01-31", "schema_version": 1}'

    assert _Dated.model_validate_json(text, strict=True).day == date(2026, 1, 31)
    with pytest.raises(ValidationError):
        _Dated.model_validate(json.loads(text), strict=True)


@pytest.mark.parametrize("load", ["model_validate", "model_validate_json"])
@pytest.mark.parametrize("extra", [{"other": 2}, {"other": 2, "schema_version": 1}])
def test_a_model_refuses_other_unknown_fields_as_before(load: str, extra: dict[str, int]) -> None:
    document = {"name": "Example", **extra}
    given = json.dumps(document) if load == "model_validate_json" else document

    with pytest.raises(ValidationError) as refusal:
        getattr(_Record, load)(given)

    assert [(error["type"], error["loc"]) for error in refusal.value.errors()] == [("extra_forbidden", ("other",))]


def test_a_reader_gets_a_mapping_without_the_number() -> None:
    document = {"schema_version": 1, "a": "2026-01-31"}

    assert without_format_number(document, "example.yaml") == {"a": "2026-01-31"}
    assert document == {"schema_version": 1, "a": "2026-01-31"}
    with pytest.raises(NewerFormatError):
        without_format_number({"schema_version": 2}, "example.yaml")


def test_a_model_that_hides_input_still_hides_it() -> None:
    with pytest.raises(ValidationError) as refusal:
        _Quiet.model_validate({"name": "Example", "schema_version": 987_654})

    assert "Upgrade Evidentia" in str(refusal.value) and "987654" not in str(refusal.value)


@pytest.mark.parametrize(
    ("known", "found"),
    [
        (1, 2),
        (1, 10),
        ("1", "2"),
        ("example/v1", "example/v2"),
        ("example-v9", "example-v10"),
        ("example/v1.9", "example/v2.0"),
        ("1", "1.1"),
        ("example/v1", "example/v1.1"),
        ("example/v1.9.2", "example/v1.10"),
    ],
)
def test_a_strict_reader_names_a_later_version_of_its_format(known: int | str, found: int | str) -> None:
    with pytest.raises(NewerFormatError) as refusal:
        refuse_later_version(found, known, "The example file")

    assert str(refusal.value) == (
        f"The example file has schema_version {found!r}, which this version of Evidentia does not know. "
        "Upgrade Evidentia to read it."
    )


@pytest.mark.parametrize(
    ("known", "found"),
    [
        (1, 1),
        (1, 0),
        (1, True),
        (1, 2.0),
        (1, "2"),
        (1, None),
        ("1", "1"),
        ("1", "0"),
        ("1", 2),
        ("1", ""),
        ("1", "two"),
        ("1", "\u0662"),
        ("example/v1", "example/v1"),
        ("example/v1", "example/v"),
        ("example/v1", "other/v2"),
        ("example/v1", "example/v2-draft"),
        ("example/v2.0", "example/v1.9"),
        ("1", "1.0"),
        ("example/v1.1", "example/v1"),
        ("example/v2", "example/v1.9.2"),
        ("1", "9" * 10_000),
    ],
)
def test_a_strict_reader_keeps_its_own_error_for_any_other_value(known: int | str, found: object) -> None:
    """Only the known name with a higher number can come from a later version."""
    refuse_later_version(found, known, "The example file")


def test_the_refusal_is_found_in_both_kinds_of_error() -> None:
    with pytest.raises(NewerFormatError) as from_a_reader:
        refuse_newer_format({"schema_version": 2}, "example.yaml")
    with pytest.raises(ValidationError) as from_a_model:
        _Record.model_validate({"name": "Example", "schema_version": 2})

    assert newer_format_refusal(from_a_reader.value) == str(from_a_reader.value)
    assert newer_format_refusal(from_a_model.value) == (
        "This record has a schema_version that this version of Evidentia does not know. Upgrade Evidentia to read it."
    )


def test_other_errors_hold_no_refusal() -> None:
    with pytest.raises(ValidationError) as invalid:
        _Record.model_validate({"name": "Example", "other": 2})

    assert newer_format_refusal(invalid.value) is None
    assert newer_format_refusal(ValueError("Upgrade Evidentia")) is None
    assert newer_format_refusal(None) is None
