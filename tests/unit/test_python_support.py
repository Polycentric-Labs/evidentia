"""Tests for ``evidentia_core._python_support``."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from evidentia_core import _python_support
from packaging.requirements import Requirement

REPO_ROOT = Path(__file__).resolve().parents[2]


def _requirements_of_the_extras() -> list[Requirement]:
    requirements = []
    for path in REPO_ROOT.glob("packages/*/pyproject.toml"):
        extras = tomllib.loads(path.read_text(encoding="utf-8"))["project"].get("optional-dependencies", {})
        requirements += [Requirement(text) for extra in extras.values() for text in extra]
    return requirements


def test_the_table_equals_the_markers_of_the_extras() -> None:
    """A marker without a table entry brings back the advice to install an extra that installs nothing."""
    marked: dict[str, tuple[int, int]] = {}
    for requirement in _requirements_of_the_extras():
        prefix, _, version = str(requirement.marker or "").partition('python_version < "')
        if version:
            assert prefix == "", str(requirement)
            major, minor = version.rstrip('"').split(".")
            marked[requirement.name] = (int(major), int(minor))

    assert marked == _python_support._NO_RELEASE_FROM


@pytest.mark.parametrize("running", [(3, 15), (3, 16)])
def test_a_python_without_a_release_gets_the_reason(monkeypatch: pytest.MonkeyPatch, running: tuple[int, int]) -> None:
    monkeypatch.setattr(_python_support, "_RUNNING", running)
    assert _python_support.missing_release("py-ocsf-models") == (
        f"py-ocsf-models has no release for Python {running[0]}.{running[1]} yet. "
        "Use Python 3.14 or earlier for this feature."
    )


def test_a_library_under_a_cap_gets_the_cap_as_the_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    """Driver 5.2.0 does have a wheel for 3.15, so "no release" would send the user to a driver we refuse."""
    monkeypatch.setattr(_python_support, "_RUNNING", (3, 15))
    assert _python_support.missing_release("snowflake-connector-python") == (
        "Evidentia supports snowflake-connector-python below version 5, and none of those releases "
        "has a wheel for Python 3.15. Use Python 3.14 or earlier for this feature."
    )


def test_every_extra_carries_the_cap_that_the_reason_names() -> None:
    for library, cap in _python_support._SUPPORTED_BELOW.items():
        requirements = [requirement for requirement in _requirements_of_the_extras() if requirement.name == library]
        assert requirements, library
        for requirement in requirements:
            uppers = {spec.version for spec in requirement.specifier if spec.operator == "<"}
            assert uppers == {cap}, str(requirement)


@pytest.mark.parametrize("library", ["py-ocsf-models", "snowflake-connector-python"])
@pytest.mark.parametrize("running", [(3, 12), (3, 14)])
def test_an_older_python_gets_no_reason(
    monkeypatch: pytest.MonkeyPatch, running: tuple[int, int], library: str
) -> None:
    monkeypatch.setattr(_python_support, "_RUNNING", running)
    assert _python_support.missing_release(library) is None


def test_a_library_with_releases_gets_no_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_python_support, "_RUNNING", (3, 15))
    assert _python_support.missing_release("boto3") is None
