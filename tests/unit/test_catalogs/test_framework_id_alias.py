"""Deprecated framework-id aliases keep resolving, with a warning.

V13-15: the model-risk catalog shipped as ``occ-sr-26-02``, but the real
designators carry no leading zero and no "a" suffix: the Federal Reserve
letter is SR 26-2 and the OCC bulletin is 2026-13. v0.13 renames the
catalog to ``occ-sr-26-2`` and keeps the old id as a deprecated alias until
the release that ``docs/deprecation-calendar.md`` gives for its removal. Per
the calendar's process rule 5, this test EXERCISES the deprecated surface and
asserts the warning fires, so the alias path stays covered through its
maintenance window.
"""

from __future__ import annotations

import warnings

import pytest
from evidentia.cli.main import app
from evidentia_api.routers import catalog as catalog_routes
from evidentia_core.catalogs.loader import load_catalog
from typer.testing import CliRunner

from tests.loopback import loopback_client, router_app

OLD_ID = "occ-sr-26-02"
NEW_ID = "occ-sr-26-2"


def test_old_id_loads_via_alias_and_warns() -> None:
    with pytest.warns(DeprecationWarning, match=OLD_ID):
        catalog = load_catalog(OLD_ID)
    assert catalog.framework_id == NEW_ID


@pytest.mark.parametrize("command", ["where", "license-info", "show"])
def test_the_command_line_finds_the_catalog_by_its_former_id(command: str) -> None:
    with pytest.warns(DeprecationWarning, match=OLD_ID):
        former = CliRunner().invoke(app, ["catalog", command, OLD_ID])

    assert former.exit_code == 0, former.output
    assert former.stdout == CliRunner().invoke(app, ["catalog", command, NEW_ID]).stdout


@pytest.mark.parametrize("address", ["where?framework_id={}", "license-info/{}"])
def test_the_rest_api_finds_the_catalog_by_its_former_id(address: str) -> None:
    client = loopback_client(router_app(catalog_routes.router))
    with pytest.warns(DeprecationWarning, match=OLD_ID):
        former = client.get("/api/catalog/" + address.format(OLD_ID))

    assert former.status_code == 200, former.text
    assert former.json()["framework_id"] == NEW_ID
    assert former.json() == client.get("/api/catalog/" + address.format(NEW_ID)).json()


def test_new_id_loads_without_deprecation_warning() -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        catalog = load_catalog(NEW_ID)
    assert catalog.framework_id == NEW_ID
    ours = [w for w in caught if OLD_ID in str(w.message) or NEW_ID in str(w.message)]
    assert not ours, f"canonical id must load warning-free, got: {ours}"


def test_alias_and_canonical_load_the_same_catalog() -> None:
    with pytest.warns(DeprecationWarning):
        via_alias = load_catalog(OLD_ID)
    canonical = load_catalog(NEW_ID)
    assert via_alias.framework_id == canonical.framework_id
    assert len(via_alias.controls) == len(canonical.controls)
    assert "SR 26-2" in canonical.framework_name
    assert "2026-13" in canonical.framework_name
    assert "2026-13a" not in canonical.framework_name
    assert "SR 26-02" not in canonical.framework_name
