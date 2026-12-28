"""``catalog list`` shows how many controls a packaged native catalog has, without deriving it again.

That the recorded numbers are those of the loaded catalogs is checked where the tests load them, in
``test_ism_catalog.py`` and ``test_scuba_catalog.py``.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from evidentia.cli.main import app
from evidentia_core.catalogs import open_corpora, packaged_counts
from evidentia_core.catalogs.loader import DATA_DIR
from evidentia_core.models.open_corpora import NativeSourceError
from typer.testing import CliRunner

ISM, SCUBA = "international/au-ism.json", "cisa/scuba.json"
SCUBA_SOURCES = "sources/cisa-scuba-m365/7ef9501d7de9804ddb9d6013af6b665cccfb39d9"


@pytest.fixture(autouse=True)
def _no_imports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "catalogs"))


def _refuse(path: Path) -> object:
    raise NativeSourceError()


def _rows() -> dict[str, tuple[str, str]]:
    """The columns Controls and Loaded of the Tier A catalogs."""
    result = CliRunner(env={"COLUMNS": "200"}).invoke(app, ["catalog", "list", "--tier", "A"])
    assert result.exit_code == 0, result.output
    cells = [[cell.strip() for cell in line.split("│")] for line in result.stdout.splitlines()]
    return {row[1]: (row[5], row[8]) for row in cells if len(row) == 10 and row[1]}


def test_the_list_does_not_derive_the_packaged_catalogs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(open_corpora, "load_packaged_catalog", _refuse)

    rows = _rows()

    assert rows["au-ism"] == ("1143", "yes") and rows["cisa-scuba"] == ("128", "yes")


def test_the_list_loads_a_catalog_that_differs_from_the_record(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(packaged_counts.RECORDED, SCUBA, (128, "0" * 64))
    monkeypatch.setattr(open_corpora, "load_packaged_catalog", _refuse)

    assert _rows()["cisa-scuba"] == ("-", "no")


@pytest.mark.parametrize("catalog", [ISM, SCUBA])
def test_the_record_describes_the_packaged_files(catalog: str) -> None:
    digest = packaged_counts.packaged_digest(DATA_DIR, catalog)

    assert packaged_counts.RECORDED[catalog][1] == digest, (
        "The packaged files or the converter have changed. Record the new digest, and the new number "
        "of controls if the test that loads this catalog asks for it."
    )


def _damage(data: Path) -> None:
    file = data / SCUBA_SOURCES / "aad.md"
    file.write_bytes(b"!" + file.read_bytes()[1:])


@pytest.mark.parametrize(
    "change",
    [
        _damage,
        lambda data: (data / SCUBA).write_bytes((data / SCUBA).read_bytes() + b" "),
        lambda data: (data / "notices/scuba.txt").write_bytes(b"other"),
        lambda data: (data / SCUBA_SOURCES / "teams.md").unlink(),
        lambda data: (data / SCUBA_SOURCES / "extra.md").write_bytes(b""),
        lambda data: (data / SCUBA).unlink(),
    ],
    ids=["source", "catalog", "notice", "missing source", "extra file", "missing catalog"],
)
def test_a_changed_package_has_no_recorded_count(tmp_path: Path, change: Callable[[Path], object]) -> None:
    for part in ("cisa", "notices", SCUBA_SOURCES):
        shutil.copytree(DATA_DIR / part, tmp_path / part)
    assert packaged_counts.recorded_count(tmp_path, SCUBA) == 128

    change(tmp_path)

    assert packaged_counts.recorded_count(tmp_path, SCUBA) is None


def test_a_changed_converter_has_no_recorded_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(packaged_counts, "converter_sha256", lambda: "0" * 64)

    assert packaged_counts.recorded_count(DATA_DIR, SCUBA) is None


def test_any_other_catalog_has_no_recorded_count() -> None:
    assert packaged_counts.recorded_count(DATA_DIR, "us-federal/nist-csf-2.0.json") is None
