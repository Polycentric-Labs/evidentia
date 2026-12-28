"""Pages and docstrings name the folders that the stores really use."""

from __future__ import annotations

import os
import re
from importlib import import_module
from pathlib import Path

import platformdirs
import pytest
from platformdirs import macos, unix, windows

ROOT = Path(__file__).resolve().parents[2]
TEXTS = ("docs/*.md", "docs/wiki/[1-5]*/**/*.md", "packages/*/src/**/*.py")
GETTER = re.compile(r"^def (get_\w+_dir)\(", re.MULTILINE)
SYSTEMS = {
    "windows": (windows.Windows, re.compile(r"%(?:LOCAL)?APPDATA%\\+Evidentia[\w\\]*", re.IGNORECASE)),
    "macos": (macos.MacOS, re.compile(r"~/Library/Application Support/Evidentia[\w/]*", re.IGNORECASE)),
    "linux": (unix.Unix, re.compile(r"~/\.local/share/Evidentia[\w/]*", re.IGNORECASE)),
}


def _plain(folder: object) -> str:
    """Write a folder with slashes and one at the end. Windows does not tell capital letters from small ones."""
    plain = re.sub(r"[\\/]+", "/", f"{folder}/")
    return plain.lower() if plain.startswith("%") else plain


def _stores(monkeypatch: pytest.MonkeyPatch, system: str) -> dict[str, str]:
    """Ask every store for its default folder on this system. The key is the path of its module."""
    for variable in list(os.environ):
        if variable.startswith(("EVIDENTIA_", "XDG_")):
            monkeypatch.delenv(variable)
    monkeypatch.setattr(platformdirs, "PlatformDirs", SYSTEMS[system][0])
    monkeypatch.setattr(windows, "get_win_folder", {"CSIDL_LOCAL_APPDATA": "%LOCALAPPDATA%"}.__getitem__)
    stores = {}
    for path in ROOT.glob("packages/*/src/**/*.py"):
        text = path.read_text(encoding="utf-8")
        if "import user_data_dir" in text and (getter := GETTER.search(text)):
            place = path.relative_to(ROOT)
            module = import_module(".".join(place.with_suffix("").parts[3:]))
            stores[place.as_posix()] = _plain(getattr(module, getter[1])()).replace(_plain(Path.home()), "~/")
    return stores


def _mistakes(texts: dict[str, str], system: str, stores: dict[str, str]) -> list[str]:
    """Find the names that are neither the folder of a store nor a folder with every store in it.

    The docstring of a store describes this store. A page can describe any of them.
    """
    mistakes = []
    for place, text in texts.items():
        described = (stores[place],) if place in stores else tuple(stores.values())
        for name in SYSTEMS[system][1].findall(text):
            folder = _plain(name)
            if not (folder.startswith(described) or all(store.startswith(folder) for store in described)):
                mistakes.append(f"{place}: {name}")
    return mistakes


@pytest.mark.parametrize("system", SYSTEMS)
def test_every_text_names_the_folder_of_the_store(monkeypatch: pytest.MonkeyPatch, system: str) -> None:
    stores = _stores(monkeypatch, system)
    texts = {
        path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
        for pattern in TEXTS
        for path in ROOT.glob(pattern)
    }

    assert len(stores) >= 12
    assert any(SYSTEMS[system][1].search(text) for text in texts.values())
    assert _mistakes(texts, system, stores) == []


@pytest.mark.parametrize(
    ("place", "name", "right"),
    [
        pytest.param("page.md", r"%LOCALAPPDATA%\Evidentia", True, id="both"),
        pytest.param("page.md", r"%LOCALAPPDATA%\Evidentia\evidentia", False, id="only-one"),
        pytest.param("page.md", r"%LOCALAPPDATA%\Evidentia\metric_store", True, id="one-store"),
        pytest.param("page.md", r"%LOCALAPPDATA%\Evidentia\evidentia\metric_store", False, id="wrong-parent"),
        pytest.param("poam_store.py", r"%LOCALAPPDATA%\\Evidentia\\evidentia\\poam_store\\", True, id="own"),
        pytest.param("metric_store.py", r"%LOCALAPPDATA%\\Evidentia\\evidentia\\poam_store\\", False, id="copied"),
    ],
)
def test_a_name_must_fit_the_store_that_it_describes(place: str, name: str, right: bool) -> None:
    stores = {
        "poam_store.py": "%localappdata%/evidentia/evidentia/poam_store/",
        "metric_store.py": "%localappdata%/evidentia/metric_store/",
    }

    assert _mistakes({place: name}, "windows", stores) == ([] if right else [f"{place}: {name}"])
