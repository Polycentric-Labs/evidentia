"""A value that does not fit its YAML type is refused with its line, whatever PyYAML raises for it."""

from __future__ import annotations

from datetime import date

import pytest
import yaml
from evidentia_core._yaml_loaders import DatesAsWritten, PlacedSafeLoader

MANY_PARTS = "1" + ":01" * 200 + ".5"  # Base 60, and too large for a float.


@pytest.mark.parametrize("loader", [PlacedSafeLoader, DatesAsWritten])
@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("!!bool maybe", "bool"),
        ('!!int ""', "int"),
        ("!!int many", "int"),
        ('!!float ""', "float"),
        pytest.param(MANY_PARTS, "float", id="many-parts"),
        # A mapping with the key "=" stands for one value, and PyYAML builds these from it as well.
        ("!!bool {=: maybe}", "bool"),
        ("!!timestamp {=: 2026-01-01}", "timestamp"),
    ],
)
def test_a_value_that_does_not_fit_its_type_is_refused_with_its_line(
    loader: type[yaml.SafeLoader], value: str, kind: str
) -> None:
    with pytest.raises(yaml.constructor.ConstructorError, match=f"this value is not a valid {kind}") as refusal:
        yaml.load(f"first: 1\nitems:\n  - second: {value}\n", Loader=loader)
    mark = refusal.value.problem_mark
    assert mark is not None and (mark.line, mark.column) == (2, 12)


@pytest.mark.parametrize("value", ["2026-02-30", "2026-02-28 25:00:00", "!!timestamp soon", '!!timestamp ""'])
def test_a_date_that_cannot_be_read_is_refused_or_kept_as_written(value: str) -> None:
    content = f"first: 1\nsecond: {value}\n"
    with pytest.raises(yaml.constructor.ConstructorError, match="this value is not a valid timestamp") as refusal:
        yaml.load(content, Loader=PlacedSafeLoader)
    assert "line 2, column 9" in str(refusal.value) and value in str(refusal.value)
    written = value.removeprefix("!!timestamp ").strip('"')
    assert yaml.load(content, Loader=DatesAsWritten) == {"first": 1, "second": written}


@pytest.mark.parametrize("key", ["!!merge [a]", "!!merge {a: 1}"])
def test_a_merge_key_that_is_no_text_is_refused_with_its_line(key: str) -> None:
    with pytest.raises(yaml.constructor.ConstructorError, match="this key is not a valid merge") as refusal:
        yaml.load(f"first: 1\nsecond:\n  ? {key}\n  : b\n", Loader=PlacedSafeLoader)
    assert "line 3, column 5" in str(refusal.value)


@pytest.mark.parametrize("loader", [PlacedSafeLoader, DatesAsWritten])
def test_a_document_without_a_problem_reads_as_before(loader: type[yaml.SafeLoader]) -> None:
    content = "a: 2026-02-28\nb: !!bool yes\nc: [1, 1.5, null, text]\nd: &d {e: '2026-02-30'}\nf: {<<: *d, g: 1}\n"
    assert yaml.load(content, Loader=loader) == yaml.safe_load(content)
    assert yaml.load(content, Loader=loader)["a"] == date(2026, 2, 28)


def test_a_bug_in_a_constructor_of_ours_is_not_taken_for_a_wrong_value() -> None:
    class Broken(PlacedSafeLoader):
        pass

    def bug(loader: Broken, node: yaml.MappingNode) -> None:
        raise KeyError("a bug")

    Broken.add_constructor("tag:yaml.org,2002:map", bug)
    with pytest.raises(KeyError, match="a bug"):
        yaml.load("a: 1\n", Loader=Broken)
