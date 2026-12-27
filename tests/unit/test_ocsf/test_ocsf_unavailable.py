"""What the OCSF functions say when ``py-ocsf-models`` is missing."""

from __future__ import annotations

import sys

import pytest
from evidentia_core import _python_support
from evidentia_core.ocsf import OCSFMappingError, finding_from_ocsf


@pytest.fixture(autouse=True)
def _library_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    # None stops the import, whether the library is installed or not.
    monkeypatch.setitem(sys.modules, "py_ocsf_models.events.findings.activity_id", None)


@pytest.mark.parametrize(
    ("running", "message"),
    [
        (
            (3, 14),
            "OCSF mapping needs the optional 'ocsf' extra. Install it with: pip install 'evidentia-core[ocsf]'.",
        ),
        (
            (3, 15),
            "py-ocsf-models has no release for Python 3.15 yet. Use Python 3.14 or earlier for this feature.",
        ),
    ],
)
def test_the_advice_works_on_the_running_python(
    monkeypatch: pytest.MonkeyPatch, running: tuple[int, int], message: str
) -> None:
    monkeypatch.setattr(_python_support, "_RUNNING", running)
    with pytest.raises(OCSFMappingError) as excinfo:
        finding_from_ocsf({})
    assert str(excinfo.value) == message
