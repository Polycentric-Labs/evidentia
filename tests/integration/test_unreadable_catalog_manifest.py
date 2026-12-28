"""A damaged manifest of imported catalogs is named, and the packaged catalogs stay usable."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

import pytest
from evidentia.cli import catalog as catalog_cli
from evidentia.cli.main import app
from evidentia_core.catalogs import user_dir
from evidentia_core.catalogs.loader import load_any_catalog, load_catalog
from evidentia_core.catalogs.registry import FrameworkRegistry
from evidentia_core.gap_analyzer import GapAnalyzer, UnusableFrameworkError
from evidentia_core.models.control import ControlInventory
from evidentia_mcp.server import build_server
from fastapi.testclient import TestClient
from mcp.server.mcpserver.exceptions import ToolError
from rich.console import Console
from typer.testing import CliRunner, Result

from tests.loopback import loopback_client

ENTRY = "- {{id: {}, name: Ours, version: '1', tier: {}, path: {}.json}}\n"
PACKAGED = "nist-csf-2.0"  # Not named in the damaged manifest.
SHADOWED = "soc2-tsc"  # Packaged as well, and named in the damaged manifest.
OWN = "our-policy"  # Only in the damaged manifest.
DAMAGED = ("version: 1\nframeworks:\n" + ENTRY.format(SHADOWED, "C", SHADOWED) + ENTRY.format(OWN, "Z", OWN)).encode()
PROBLEM = "frameworks.1.tier: Input should be 'A', 'B', 'C' or 'D'"


@pytest.fixture(autouse=True)
def _empty_registry() -> None:
    FrameworkRegistry.reset_instance()


@pytest.fixture
def catalogs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The folder of imported catalogs with a damaged manifest."""
    folder = tmp_path / "catalogs"
    folder.mkdir()
    (folder / "frameworks.yaml").write_bytes(DAMAGED)
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(folder))
    return folder


# --- the reader ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("content", "problem"),
    [
        (DAMAGED, PROBLEM),
        (b"version: 1\nframeworks:\n- id: [\n", "line 4, column 1"),
        (b"version: 1\nversion: 1\nframeworks: []\n", "line 2, column 1: the key 'version' appears twice"),
        (b"version: 1\nframeworks: &a []\nother: *a\n", "line 3, column 8: the alias *a is not supported"),
        (b"version: 1\nframeworks: !!bool ours\n", "line 2, column 13: this value is not a valid bool"),
        (b"version: !!timestamp soon\n", "line 1, column 10: this value is not a valid timestamp"),
        (b'version: !!int ""\n', "line 1, column 10: this value is not a valid int"),
        (b"- one\n", "it is not a mapping with the key frameworks"),
        (b"frameworks: {}\n", "frameworks: Input should be a valid list"),
        (b"version: 1\nunknown: 1\n", "unknown: Extra inputs are not permitted"),
        ("version: 1\n".encode("utf-16"), "it is not UTF-8 text"),
        (("frameworks:\n" + ENTRY.format(OWN, "C", OWN) * 2).encode(), f"the framework id '{OWN}' appears twice"),
    ],
)
def test_the_reader_names_the_file_and_its_first_problem(catalogs: Path, content: bytes, problem: str) -> None:
    file = catalogs / "frameworks.yaml"
    file.write_bytes(content)

    with pytest.raises(user_dir.UnreadableManifestError) as refusal:
        user_dir.load_user_manifest()

    assert str(file) in str(refusal.value) and problem in str(refusal.value)
    assert refusal.value.code == "catalog_manifest_invalid"
    assert problem in refusal.value.public and "frameworks.yaml" in refusal.value.public
    assert str(catalogs) not in refusal.value.public


@pytest.mark.parametrize(
    "content",
    [b"#" * (4_194_304 + 1), b"a: " + b"[" * 80 + b"]" * 80, b"frameworks:\n" + b"- {}\n" * 4097],
    ids=["bytes", "levels", "entries"],
)
def test_a_manifest_over_a_limit_says_so(catalogs: Path, content: bytes) -> None:
    (catalogs / "frameworks.yaml").write_bytes(content)

    with pytest.raises(user_dir.UnreadableManifestError, match=r"4 MiB, 4096 entries or 64 levels") as refusal:
        user_dir.load_user_manifest()

    assert refusal.value.code == "catalog_storage_limit_exceeded"


def test_a_folder_in_place_of_the_manifest_is_named(tmp_path: Path) -> None:
    (tmp_path / "frameworks.yaml").mkdir()

    with pytest.raises(user_dir.UnreadableManifestError, match="not a regular file") as refusal:
        user_dir.load_user_manifest(tmp_path)

    assert str(tmp_path / "frameworks.yaml") in str(refusal.value)


def test_a_manifest_without_permission_is_named(catalogs: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def denied(*args: object, **kwargs: object) -> bytes:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(user_dir, "_bounded_read", denied)

    with pytest.raises(user_dir.UnreadableManifestError, match="Permission denied"):
        user_dir.load_user_manifest()
    assert load_any_catalog(PACKAGED) is not None


def test_a_packaged_catalog_stays_usable_with_a_warning(catalogs: Path, caplog: pytest.LogCaptureFixture) -> None:
    assert load_catalog(PACKAGED).framework_id == PACKAGED
    assert FrameworkRegistry.get_instance().get_catalog(PACKAGED).framework_id == PACKAGED

    warnings = [record.getMessage() for record in caplog.records if record.levelname == "WARNING"]
    assert warnings and all(PROBLEM in warning and "packaged catalog" in warning for warning in warnings)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_the_packaged_catalog_does_not_stand_in_for_one_that_the_manifest_names(catalogs: Path, encoding: str) -> None:
    """Otherwise an analysis would use the stub in place of the text that the user imported."""
    (catalogs / "frameworks.yaml").write_bytes(DAMAGED.decode().encode(encoding))

    for framework_id in (SHADOWED, OWN):
        with pytest.raises(user_dir.UnreadableManifestError):
            load_catalog(framework_id)
        with pytest.raises(user_dir.UnreadableManifestError):
            FrameworkRegistry.get_instance().get_catalog(framework_id)


def test_an_import_under_the_former_id_counts_as_named(catalogs: Path) -> None:
    (catalogs / "frameworks.yaml").write_text(
        "frameworks:\n" + ENTRY.format("occ-sr-26-02", "Z", "x"), encoding="utf-8"
    )

    with pytest.raises(user_dir.UnreadableManifestError):
        load_catalog("occ-sr-26-2")


def test_a_longer_id_does_not_count_as_named(catalogs: Path) -> None:
    (catalogs / "frameworks.yaml").write_text("frameworks:\n" + ENTRY.format(f"{PACKAGED}-ours", "Z", "x"), "utf-8")

    assert load_catalog(PACKAGED).framework_id == PACKAGED


def test_an_analysis_names_the_manifest_without_its_folder(catalogs: Path) -> None:
    inventory = ControlInventory(organization="Example", controls=[])

    with pytest.raises(UnusableFrameworkError, match=re.escape(PROBLEM)) as refusal:
        GapAnalyzer().analyze(inventory, [SHADOWED])

    assert str(catalogs) not in str(refusal.value) and "frameworks.yaml" in str(refusal.value)
    assert GapAnalyzer().analyze(inventory, [PACKAGED]).total_controls_required > 0


# --- the command line ---------------------------------------------------------


@pytest.fixture(autouse=True)
def _wide_console(monkeypatch: pytest.MonkeyPatch) -> None:
    """A narrow one breaks a path in the middle."""
    monkeypatch.setattr(catalog_cli, "console", Console(width=400))


def _run(*arguments: str) -> Result:
    return CliRunner().invoke(app, ["catalog", *arguments])


def _assert_named(result: Result, folder: Path) -> None:
    assert result.exit_code == 1, result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert str(folder / "frameworks.yaml") in result.output and PROBLEM in result.output


def test_the_list_shows_the_packaged_catalogs_and_names_the_manifest(catalogs: Path) -> None:
    result = _run("list", "--tier", "C")

    assert result.exit_code == 0, result.output
    assert str(catalogs / "frameworks.yaml") in result.stderr and PROBLEM in result.stderr
    assert result.stderr.count(PROBLEM) == 1
    rows = {row[1].strip(): row[8].strip() for line in result.stdout.splitlines() if len(row := line.split("│")) == 10}
    assert rows["iso-27001-2022"] == "yes"
    # The packaged one is not in use, and the imported one cannot be loaded.
    assert rows[SHADOWED] == "no"


@pytest.mark.parametrize(
    "arguments",
    [
        ("list", "--user-only"),
        ("where", SHADOWED),
        ("where", "unknown-to-the-package"),
        ("license-info", SHADOWED),
        ("license-info", "unknown-to-the-package"),
        ("show", SHADOWED),
        ("remove", OWN, "--yes"),
    ],
)
def test_a_command_that_needs_the_manifest_names_it(catalogs: Path, arguments: tuple[str, ...]) -> None:
    _assert_named(_run(*arguments), catalogs)


@pytest.mark.parametrize("command", ["where", "license-info", "show"])
def test_a_command_about_another_packaged_catalog_answers(catalogs: Path, command: str) -> None:
    result = _run(command, PACKAGED)

    assert result.exit_code == 0, result.output
    assert "Cybersecurity Framework" in result.output


def test_an_import_names_the_manifest(catalogs: Path, tmp_path: Path) -> None:
    source = tmp_path / "ours.json"
    source.write_text(json.dumps({"framework_id": "ours", "framework_name": "Ours", "version": "1", "controls": []}))

    _assert_named(_run("import", str(source)), catalogs)

    assert (catalogs / "frameworks.yaml").read_bytes() == DAMAGED


def test_an_mcp_client_reads_the_reason(catalogs: Path) -> None:
    arguments = {"framework_id": SHADOWED, "control_id": "CC6.1"}

    with pytest.raises(ToolError, match=re.escape(PROBLEM)) as refusal:
        asyncio.run(build_server().call_tool("get_control", arguments))

    assert "frameworks.yaml" in str(refusal.value) and catalogs.parent.name not in str(refusal.value)


# --- the REST API -------------------------------------------------------------


@pytest.fixture
def client(catalogs: Path) -> TestClient:
    from evidentia_api.app import create_app

    return loopback_client(create_app(loopback_role="admin"), raise_server_exceptions=False)


@pytest.mark.parametrize("framework_id", [SHADOWED, OWN])
@pytest.mark.parametrize(
    "address",
    ["frameworks/{}", "frameworks/{}/controls/CC6.1", "catalog/where?framework_id={}", "catalog/license-info/{}"],
)
def test_a_route_that_needs_the_manifest_gives_the_reason(
    client: TestClient, catalogs: Path, caplog: pytest.LogCaptureFixture, address: str, framework_id: str
) -> None:
    answer = client.get("/api/" + address.format(framework_id))

    assert answer.status_code == 503, answer.text
    assert answer.json()["detail"]["error"] == "catalog_manifest_invalid"
    assert PROBLEM in answer.json()["detail"]["message"] and "frameworks.yaml" in answer.json()["detail"]["message"]
    assert catalogs.parent.name not in answer.text
    assert any(str(catalogs / "frameworks.yaml") in message for message in caplog.messages)


def test_an_explanation_gives_the_reason_as_well(client: TestClient) -> None:
    answer = client.post(f"/api/explain/{SHADOWED}/CC6.1")

    assert answer.status_code == 503, answer.text
    assert answer.json()["detail"]["error"] == "catalog_manifest_invalid"


@pytest.mark.parametrize(
    "address",
    ["frameworks/{}", "frameworks/{}/controls/GV.OC-01", "catalog/where?framework_id={}", "catalog/license-info/{}"],
)
def test_a_route_about_another_packaged_catalog_answers(client: TestClient, address: str) -> None:
    assert client.get("/api/" + address.format(PACKAGED)).status_code == 200


def test_the_routes_with_closed_codes_log_the_reason(
    client: TestClient, catalogs: Path, caplog: pytest.LogCaptureFixture
) -> None:
    manifest = catalogs / "frameworks.yaml"
    manifest.write_bytes(DAMAGED + ENTRY.format("cisa-scuba", "C", "x").encode())
    native = client.get(f"/api/frameworks/cisa-scuba/native-source?bundle_sha256={'0' * 64}")
    assert (native.status_code, native.json()) == (422, {"code": "native_source_invalid"})
    assert any(PROBLEM in message for message in caplog.messages)
    caplog.clear()

    catalog = {"framework_id": "ours", "framework_name": "Ours", "version": "1", "controls": []}
    imported = client.post("/api/catalog/import", json={"framework_id": "ours", "content": json.dumps(catalog)})
    assert (imported.status_code, imported.json()["code"]) == (503, "catalog_manifest_invalid")
    assert any(PROBLEM in message for message in caplog.messages)
    caplog.clear()

    before = manifest.read_bytes()
    removed = client.delete(f"/api/catalog/{OWN}")
    assert (removed.status_code, removed.json()["code"]) == (503, "catalog_manifest_invalid")
    assert any(PROBLEM in message for message in caplog.messages)
    assert manifest.read_bytes() == before
