"""A framework that a gap analysis cannot use is refused in words, not with 100 % coverage."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.gap_analyzer import GapAnalyzer, UnusableFrameworkError
from evidentia_core.models.control import ControlImplementation, ControlInventory, ControlStatus

DATA = Path(__file__).resolve().parents[3] / "packages/evidentia-core/src/evidentia_core/catalogs/data"
CONTROL = {"id": "A-1", "title": "One", "description": "Do it.", "family": "A"}
MANIFEST = """\
version: 1
frameworks:
- id: mine
  name: Mine
  version: '1'
  tier: D
  category: control
  path: {file}
"""


@pytest.fixture(autouse=True)
def _own_catalogs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "catalogs"))
    FrameworkRegistry.reset_instance()
    yield
    FrameworkRegistry.reset_instance()


@pytest.fixture
def register(tmp_path: Path) -> Callable[..., None]:
    """Register the framework ``mine``. Its entry says ``control``, as `catalog import` writes it."""

    def _register(content: str | None, *, file: str = "mine.json") -> None:
        folder = tmp_path / "catalogs"
        folder.mkdir()
        (folder / "frameworks.yaml").write_text(MANIFEST.format(file=file), encoding="utf-8")
        if content is not None:
            (folder / file).write_text(content, encoding="utf-8")

    return _register


def _catalog(**changes: Any) -> str:
    data = {"framework_id": "mine", "framework_name": "Mine", "version": "1", "source": "me", "controls": [CONTROL]}
    return json.dumps({**data, **changes})


def _inventory() -> ControlInventory:
    return ControlInventory(
        organization="Test", controls=[ControlImplementation(id="A-1", status=ControlStatus.IMPLEMENTED)]
    )


def _refusal(*frameworks: str) -> UnusableFrameworkError:
    with pytest.raises(UnusableFrameworkError) as caught:
        GapAnalyzer().analyze(_inventory(), list(frameworks))
    return caught.value


@pytest.mark.parametrize(
    ("framework", "kind", "category"),
    [
        ("eu-gdpr", "an obligation catalog", "obligation"),
        ("mitre-attack-enterprise", "a technique catalog", "technique"),
        ("cisa-kev", "a vulnerability catalog", "vulnerability"),
    ],
)
def test_a_catalog_of_another_kind_is_named_with_what_to_do(framework: str, kind: str, category: str) -> None:
    error = _refusal("soc2-tsc", framework)
    assert str(error) == (
        f"Framework '{framework}' is {kind}. A gap analysis compares controls only, so leave this framework out "
        "and choose one whose category is 'control'."
    )
    assert (error.framework_id, error.category) == (framework, category)


def test_every_bundled_catalog_of_another_kind_is_refused() -> None:
    others = [entry["id"] for entry in FrameworkRegistry().list_frameworks() if entry["category"] != "control"]
    assert len(others) == 22
    assert [_refusal(framework).framework_id for framework in others] == others


def test_an_imported_catalog_counts_as_what_its_file_says(register: Callable[..., None]) -> None:
    # The entry of an imported catalog says "control" whatever the file holds.
    law = json.loads((DATA / "international" / "eu-gdpr.json").read_text(encoding="utf-8"))
    register(json.dumps({**law, "framework_id": "mine"}))
    error = _refusal("mine")
    assert str(error).startswith("Framework 'mine' is an obligation catalog.")
    assert error.category == "obligation"


@pytest.mark.parametrize("controls", [[], [{**CONTROL, "withdrawn": True}]], ids=["empty", "all withdrawn"])
def test_a_catalog_without_controls_is_not_full_coverage(
    register: Callable[..., None], controls: list[dict[str, Any]]
) -> None:
    register(_catalog(controls=controls))
    error = _refusal("soc2-tsc", "mine")
    assert str(error) == (
        "Framework 'mine' has no controls to compare. Import its catalog again, or leave this framework out."
    )
    assert error.category is None


def test_an_unknown_framework_keeps_its_words() -> None:
    error = _refusal("soc2-tsc", "nope")
    assert str(error).startswith("Unknown framework 'nope'. Available: ")
    assert "soc2-tsc" in str(error)
    assert (error.framework_id, error.category) == ("nope", None)


@pytest.mark.parametrize(
    ("content", "file", "reason"),
    [
        ('{"framework_id": "mine", ', "mine.json", "line 1 column 26"),
        ("[]", "mine.json", "must be a mapping"),
        ("controls: [", "mine.yaml", "expected the node content"),
        (_catalog(controls=[{"id": "A-1", "description": "No title."}]), "mine.json", "title"),
        (_catalog(category="poem"), "mine.json", "Unknown catalog category 'poem'"),
        (None, "mine.json", "its catalog file cannot be read"),
    ],
    ids=["damaged JSON", "a list", "damaged YAML", "a control without a title", "an unknown category", "no file"],
)
def test_a_catalog_that_cannot_be_read_says_why(
    register: Callable[..., None], tmp_path: Path, content: str | None, file: str, reason: str
) -> None:
    register(content, file=file)
    error = _refusal("mine")
    assert str(error).startswith("Framework 'mine' cannot be loaded: ")
    assert reason in str(error)
    # A client of the REST API gets this text too: no server path, and no
    # Python function, which it could not call.
    assert tmp_path.name not in str(error)
    assert "load_any_catalog" not in str(error)
    assert error.category is None


OSCAL_WITH_A_NUMBER_AS_CHOICE = {
    "catalog": {"groups": [{"controls": [{"id": "a-1", "params": [{"id": "p", "select": {"choice": [1]}}]}]}]}
}


@pytest.mark.parametrize(
    ("content", "reason", "cause"),
    [
        ("{}", "'framework_id' is missing", KeyError),
        ('{"framework_id": "mine", "controls": []}', "'framework_name' is missing", KeyError),
        (_catalog(controls=None), "a value in it has the wrong type", TypeError),
        (_catalog(controls=5), "a value in it has the wrong type", TypeError),
        (_catalog(controls={"A-1": CONTROL}), "a value in it has the wrong type", TypeError),
        (_catalog(controls=["A-1"]), "a value in it has the wrong type", TypeError),
        (_catalog(controls=[None]), "a value in it has the wrong type", TypeError),
        (json.dumps(OSCAL_WITH_A_NUMBER_AS_CHOICE), "a value in it has the wrong type", TypeError),
    ],
    ids=[
        "no id",
        "no name",
        "controls: null",
        "controls: a number",
        "controls: a mapping",
        "a control that is text",
        "a control that is null",
        "an OSCAL choice that is a number",
    ],
)
def test_a_file_without_the_shape_of_a_catalog_is_refused_in_words(
    register: Callable[..., None], content: str, reason: str, cause: type[Exception]
) -> None:
    register(content)
    error = _refusal("soc2-tsc", "mine")
    assert str(error) == (
        f"Framework 'mine' cannot be loaded: its catalog file does not have the shape of a catalog, because {reason}"
    )
    assert (error.framework_id, error.category) == ("mine", None)
    assert type(error.__cause__) is cause


def test_an_id_that_is_not_text_is_not_blamed_on_a_catalog_file() -> None:
    with pytest.raises(TypeError):
        GapAnalyzer().analyze(_inventory(), [["soc2-tsc"]])  # type: ignore[list-item]


def test_the_catalog_error_stays_the_cause(register: Callable[..., None]) -> None:
    register(None)
    assert isinstance(_refusal("mine").__cause__, FileNotFoundError)


@pytest.mark.parametrize("kind", [ValueError, KeyError, TypeError])
def test_an_error_of_the_analysis_itself_is_not_blamed_on_a_framework(
    monkeypatch: pytest.MonkeyPatch, kind: type[Exception]
) -> None:
    def broken(*args: object) -> float:
        raise kind("a bug")

    monkeypatch.setattr(GapAnalyzer, "_compute_priority", broken)
    with pytest.raises(kind) as caught:
        GapAnalyzer().analyze(_inventory(), ["soc2-tsc"])
    assert type(caught.value) is kind
    assert caught.value.args == ("a bug",)
