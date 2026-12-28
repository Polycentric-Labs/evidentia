"""The console's files are the only ones that the page route serves, and it needs no sign-in."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from evidentia_api import app as app_module
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """Serve a small console to somebody on another computer who has not signed in."""
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("the console", encoding="utf-8")
    (static / "logo.svg").write_text("the logo", encoding="utf-8")
    (static / "assets" / "app.js").write_text("the script", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("the secret", encoding="utf-8")
    monkeypatch.setattr(app_module, "STATIC_DIR", static)
    return TestClient(app_module.create_app(), client=("203.0.113.9", 50000), base_url="http://evidentia.example")


@pytest.mark.parametrize(
    ("path", "answer"),
    [
        ("/logo.svg", "the logo"),
        ("/assets/app.js", "the script"),
        ("/gaps/42", "the console"),
        ("/%2e%2e/secret.txt", "the console"),
        ("/..%2fsecret.txt", "the console"),
        ("/..%5csecret.txt", "the console"),
    ],
)
def test_the_page_route_serves_the_console_only(client: TestClient, path: str, answer: str) -> None:
    response = client.get(path)
    assert (response.status_code, response.text) == (200, answer)


@pytest.mark.parametrize(
    "path",
    [
        "%5C%5Chost.example%5Cshare%5Cx.js",
        "%2F%2Fhost.example%2Fshare%2Fx.js",
        "%5C%5C%3F%5CUNC%5Chost.example%5Cshare%5Cx.js",
        "%5C%3F%3F%5CUNC%5Chost.example%5Cshare%5Cx.js",
    ],
)
@pytest.mark.parametrize(("start", "answer"), [("/", (200, "the console")), ("/assets/", (404, None))])
def test_an_address_cannot_name_a_host(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, start: str, answer: tuple[int, str | None], path: str
) -> None:
    """Windows would sign in to that host with the account of the server."""
    asked = _paths_outside_the_console(monkeypatch)
    response = client.get(start + path)
    assert (response.status_code, response.text if answer[1] else None) == answer
    assert asked == []


@pytest.mark.parametrize(
    "path", ["/%2Fnet%2Fhost.example%2Fx.js", "/..%2F..%2F..%2Fnet%2Fhost.example%2Fx.js", "/Q:/x.js"]
)
def test_a_page_is_not_looked_for_outside_the_console(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    """Below /net, an automounter can reach any host by its name. A drive letter can stand for a share."""
    asked = _paths_outside_the_console(monkeypatch)
    response = client.get(path)
    assert (response.status_code, response.text) == (200, "the console")
    assert asked == []


def _paths_outside_the_console(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Collect the paths that the system is asked to resolve, apart from those of the console."""
    asked: list[str] = []
    original = os.path.realpath

    def realpath(path: str | Path, **options: bool) -> str:
        if Path(os.path.abspath(path)).is_relative_to(app_module.STATIC_DIR):
            return original(path, **options)
        asked.append(str(path))
        return os.path.abspath(path)

    monkeypatch.setattr(os.path, "realpath", realpath)
    return asked
