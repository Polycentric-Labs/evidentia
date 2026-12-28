"""What a user reads when a stored file has a newer format: over REST, on the command line and in an MCP client."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from evidentia.cli.main import app
from evidentia_core.exit_codes import ExitCode
from evidentia_mcp.server import build_server
from fastapi.testclient import TestClient
from httpx import Response
from typer.testing import CliRunner, Result

from ._pack import STORES, add_field, copy_store, local_client
from .test_schema_version import LATEST

# The route and the command that show one record. "{}" stands for its id.
RECORDS = {
    "poam_store": ("/api/poam/items/{}", "poam show {}"),
    "vendor_store": ("/api/tprm/vendors/{}", "tprm vendor show {}"),
    "model_store": ("/api/model-risk/models/{}", "model-risk model show {}"),
    "challenge_store": ("/api/governance/challenges/{}", "governance challenge show {}"),
    "workflow_store": ("/api/governance/workflows/{}", "governance workflow status {}"),
    "metric_store": ("/api/governance/metrics/{}", "governance metrics show {}"),
    "retention_store": ("/api/retention/{}", "retention show {}"),
    "ai_registry": ("/api/ai-gov/systems/{}", "ai-gov show {}"),
    "ai_acquisition": ("/api/ai-gov/acquisitions/{}", "ai-gov acquisition show {}"),
    "evidence_store": ("/api/evidence/{}/versions/1", "evidence show {} --version 1"),
}


def _use(store: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point Evidentia at a copy of a recorded store."""
    data = copy_store(LATEST, store, tmp_path)
    monkeypatch.setenv(STORES[store]["environment"][0], str(data))
    return data


def _record(data: Path) -> tuple[Path, str]:
    """One record of a store and its id."""
    path = min([*data.glob("*.json"), *data.glob("*/v1.json")])
    return path, path.parent.name if path.stem == "v1" else path.stem


def _client() -> TestClient:
    return local_client(raise_server_exceptions=False)


def _assert_named(answer: Response, tmp_path: Path) -> None:
    """The answer names the reason and no path of the server."""
    assert answer.status_code == 409
    detail = answer.json()["detail"]
    assert detail["error"] == "newer_schema_version"
    assert "version" in detail["message"] and "Upgrade Evidentia" in detail["message"]
    assert tmp_path.name not in answer.text


def _run(*arguments: str | Path) -> Result:
    return CliRunner().invoke(app, [str(argument) for argument in arguments])


def _assert_refused(result: Result) -> None:
    """One message on stderr and exit code 1, without a traceback."""
    assert result.exit_code == 1 and isinstance(result.exception, SystemExit)
    assert [("version" in line, "Upgrade Evidentia" in line) for line in result.stderr.splitlines()] == [(True, True)]


@pytest.mark.parametrize("store", RECORDS)
def test_the_api_says_why_it_refuses_a_newer_record(
    store: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    path, name = _record(_use(store, tmp_path, monkeypatch))
    address = RECORDS[store][0].format(name)
    client = _client()
    assert client.get(address).status_code == 200
    add_field(path, "schema_version", 2)

    answer = client.get(address)

    _assert_named(answer, tmp_path)
    assert any(address in message and "Upgrade Evidentia" in message for message in caplog.messages)


@pytest.mark.parametrize("store", RECORDS)
def test_the_command_line_says_why_it_refuses_a_newer_record(
    store: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, name = _record(_use(store, tmp_path, monkeypatch))
    command = RECORDS[store][1].format(name).split()
    assert _run(*command).exit_code == 0
    add_field(path, "schema_version", 2)

    result = _run(*command)

    assert result.exit_code == 1 and isinstance(result.exception, SystemExit)
    # Two commands print the error themselves, and Rich wraps it at the width of the terminal.
    assert "schema_version" in result.output and "Upgrade Evidentia" in " ".join(result.output.split())


def test_every_reader_of_a_stored_gap_report_says_why_it_refuses_a_newer_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _use("gap_store", tmp_path, monkeypatch)
    newer, *others = sorted(data.glob("*.json"))
    client = _client()
    routes = [
        ("GET", f"/api/gap/reports/{newer.stem}", None),
        ("POST", "/api/gap/diff", {"base_key": newer.stem, "head_key": others[0].stem}),
        ("POST", "/api/gap/diff", {"base_key": others[0].stem, "head_key": newer.stem}),
    ]
    for method, address, body in routes:
        assert client.request(method, address, json=body).status_code == 200, address
    add_field(newer, "schema_version", 2)

    for method, address, body in routes:
        _assert_named(client.request(method, address, json=body), tmp_path)
    _assert_refused(_run("gap", "diff", "--base", newer, "--head", others[0]))


def test_the_dedup_list_says_why_it_refuses_a_newer_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = copy_store(LATEST, "conmon_alert_dedup", tmp_path) / "alert-dedup.json"
    monkeypatch.setenv("EVIDENTIA_CONMON_ALERT_DEDUP_FILE", str(path))
    client = _client()
    assert client.get("/api/conmon/dedup-list").json()["entries"]
    add_field(path, "schema_version", 2)

    _assert_named(client.get("/api/conmon/dedup-list"), tmp_path)
    _assert_refused(_run("conmon", "dedup-list", "--alert-dedup-file", path))


def test_the_status_of_the_daemon_is_refused_but_a_scrape_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    path = copy_store(LATEST, "conmon_daemon_status", tmp_path) / "daemon-status.json"
    monkeypatch.setenv("EVIDENTIA_CONMON_DAEMON_STATUS_FILE", str(path))
    client = _client()
    assert client.get("/api/conmon/daemon-status").status_code == 200
    assert "evidentia_conmon_daemon" in client.get("/api/metrics").text
    add_field(path, "schema_version", 2)

    _assert_named(client.get("/api/conmon/daemon-status"), tmp_path)
    caplog.clear()
    scrape = client.get("/api/metrics")

    assert scrape.status_code == 200 and "evidentia_uptime_seconds" in scrape.text
    assert "evidentia_conmon_daemon" not in scrape.text
    assert [("daemon-status.json" in line, "Upgrade Evidentia" in line) for line in caplog.messages] == [(True, True)]


def test_a_newer_state_file_is_named_when_a_cycle_is_completed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = copy_store(LATEST, "conmon_state", tmp_path) / "conmon-state.yaml"
    monkeypatch.setenv("EVIDENTIA_CONMON_STATE_FILE", str(path))
    body = {"slug": "nist-800-53-rev5-ca7", "when": "2026-06-30"}
    client = _client()
    assert client.post("/api/conmon/mark-completed", json=body).status_code == 200
    add_field(path, "schema_version", 2)

    _assert_named(client.post("/api/conmon/mark-completed", json=body), tmp_path)


def test_a_newer_configuration_file_is_named_over_rest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = copy_store(LATEST, "config_file", tmp_path)
    monkeypatch.chdir(data)
    client = _client()
    assert client.get("/api/config").status_code == 200
    add_field(data / "evidentia.yaml", "schema_version", 2)

    _assert_named(client.get("/api/config"), tmp_path)
    # The file may name another model than the default, so nothing is judged or asked instead of it.
    _assert_named(client.get("/api/llm-status"), tmp_path)
    _assert_named(client.post("/api/doctor/check-air-gap"), tmp_path)
    _assert_named(client.post("/api/explain/nist-csf-2.0/GV.OC-01"), tmp_path)


def test_newer_data_in_a_request_is_a_mistake_of_the_sender(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vendor = _record(_use("vendor_store", tmp_path, monkeypatch))[1]
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "gaps"))
    client = _client()
    inventory = copy_store(LATEST, "init_wizard", tmp_path) / "my-controls.yaml"
    questionnaire = copy_store(LATEST, "vendor_questionnaire", tmp_path) / "questionnaire.json"
    export = copy_store(LATEST, "dlp_export_file", tmp_path) / "dlp-export.json"

    def answers() -> list[Response]:
        gap_analysis = {"frameworks": ["nist-csf-2.0"], "inventory_content": inventory.read_text("utf-8")}
        collection = {"tenant_label": "example", "capabilities": ["dlp-export"]}
        return [
            client.post("/api/gap/analyze", json=gap_analysis),
            client.post(
                f"/api/tprm/vendors/{vendor}/dd-questionnaire/ingest",
                json=json.loads(questionnaire.read_text("utf-8")),
            ),
            client.post(
                "/api/collectors/entra-m365/collect", json={**collection, "dlp_content": export.read_text("utf-8")}
            ),
        ]

    assert [answer.status_code for answer in answers()] == [200, 200, 200]
    for path in (inventory, questionnaire, export):
        add_field(path, "schema_version", 2)

    for answer in answers():
        assert answer.status_code == 400
        detail = answer.json()["detail"]
        assert detail["error"] == "newer_schema_version"
        assert "schema_version" in detail["message"] and "Upgrade Evidentia" in detail["message"]
        assert tmp_path.name not in answer.text


def test_the_risk_stream_names_a_newer_system_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = min(_use("gap_store", tmp_path, monkeypatch).glob("*.json")).stem
    context = copy_store(LATEST, "init_wizard", tmp_path) / "system-context.yaml"
    monkeypatch.chdir(context.parent)
    add_field(context, "schema_version", 2)

    answer = _client().post("/api/risk/generate", json={"report_key": report, "context_path": context.name})

    assert '"phase": "error"' in answer.text
    assert "schema_version" in answer.text and "Upgrade Evidentia" in answer.text


def test_the_server_names_newer_retention_profiles_when_it_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = copy_store(LATEST, "enterprise_retention_profiles", tmp_path) / "enterprise-retention-profiles.json"
    monkeypatch.setenv("EVIDENTIA_ENTERPRISE_RETENTION_PROFILES_FILE", str(path))
    with _client() as client:
        assert client.get("/api/health").status_code == 200
    add_field(path, "schema_version", "enterprise-retention-profiles/v2")

    with pytest.raises(RuntimeError, match=r"could not be loaded.*retention-profiles/v2.*Upgrade Evidentia"), _client():
        pass


def test_the_collect_commands_name_a_newer_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    export = copy_store(LATEST, "dlp_export_file", tmp_path) / "dlp-export.json"
    clocks = copy_store(LATEST, "incident_clock_profiles", tmp_path) / "incident-clock-profiles.json"
    profiles = copy_store(LATEST, "enterprise_retention_profiles", tmp_path) / "enterprise-retention-profiles.json"
    monkeypatch.setenv("EVIDENTIA_ENTERPRISE_RETENTION_PROFILES_FILE", str(profiles))
    clock_request = tmp_path / "clock-request.json"
    clock = {"provider": "servicenow", "profile_alias": "example-servicenow", "clock_alias": "workflow"}
    clock_request.write_text(json.dumps({**clock, "record_id": "1" * 32}), encoding="utf-8")
    retention_request = tmp_path / "retention-request.json"
    retention = {"provider": "splunk-enterprise", "profile_alias": "example", "scope_label": "example"}
    retention_request.write_text(json.dumps({**retention, "targets": [{"index": "events"}]}), encoding="utf-8")
    add_field(export, "schema_version", 2)
    add_field(clocks, "schema_version", "2")
    add_field(profiles, "schema_version", "enterprise-retention-profiles/v2")

    for command in (
        ("entra-m365", "--tenant-label", "example", "--capability", "dlp-export", "--dlp-export", export),
        ("incident-clock", "--provider", "servicenow", "--request-file", clock_request, "--profiles-file", clocks),
        ("enterprise-retention", "--request-file", retention_request),
    ):
        _assert_refused(_run("collect", *command))


@pytest.mark.parametrize(
    ("store", "file", "command", "code"),
    [
        ("evidence_file", "evidence.yaml", "evidence save", 2),
        ("ksi_status_file", "ksi-status.yaml", "conmon ksi --out sdr.json --status-file", 2),
        (
            "conmon_state",
            "conmon-state.yaml",
            "conmon ksi --out sdr.json --status-file ksi-status.yaml --state-file",
            1,
        ),
    ],
    ids=["evidence save", "conmon ksi, status file", "conmon ksi, state file"],
)
def test_a_newer_file_gives_the_exit_code_of_a_damaged_one(
    store: str, file: str, command: str, code: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EVIDENTIA_EVIDENCE_STORE_DIR", str(tmp_path / "evidence"))
    monkeypatch.chdir(copy_store(LATEST, "ksi_status_file", tmp_path))
    path = copy_store(LATEST, store, tmp_path / "input") / file
    good = _run(*command.split(), path)
    add_field(path, "schema_version", 2)
    newer = _run(*command.split(), path)
    path.write_text("{", encoding="utf-8")
    damaged = _run(*command.split(), path)

    assert (good.exit_code, newer.exit_code, damaged.exit_code) == (0, code, code)
    assert "Upgrade Evidentia" in " ".join(newer.output.split())
    assert "Upgrade Evidentia" not in " ".join(damaged.output.split())


@pytest.fixture
def newer_configuration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The working directory holds an evidentia.yaml of a later version."""
    data = copy_store(LATEST, "config_file", tmp_path)
    monkeypatch.chdir(data)
    add_field(data / "evidentia.yaml", "schema_version", 2)
    return data


def test_a_command_refuses_a_newer_configuration_file(newer_configuration: Path) -> None:
    _assert_refused(_run("poam", "list"))


@pytest.mark.parametrize("version", ["1.0", "v1", "2026-01"])
def test_a_version_that_a_person_gave_a_file_does_not_stop_a_command(
    version: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    configuration = copy_store(LATEST, "config_file", tmp_path)
    inventory = copy_store(LATEST, "init_wizard", tmp_path) / "my-controls.yaml"
    monkeypatch.chdir(configuration)
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "gaps"))
    for path in (configuration / "evidentia.yaml", inventory):
        add_field(path, "schema_version", version)
    output = tmp_path / "report.json"

    result = _run("gap", "analyze", "--inventory", inventory, "--frameworks", "nist-csf-2.0", "--output", output)

    assert result.exit_code == 0 and output.exists() and "schema_version" not in result.output


def _assert_one_warning(result: Result) -> None:
    warnings = [line for line in result.stderr.splitlines() if "Upgrade Evidentia" in line]
    assert len(warnings) == 1 and warnings[0].startswith("Warning: ") and "schema_version 2" in warnings[0]


@pytest.mark.parametrize(
    ("command", "output"),
    [
        ("version", "Evidentia"),
        ("doctor", "Evidentia Diagnostics"),
        ("doctor --check-air-gap", "Air-gap Posture Report"),
        ("init -d new", "new"),
    ],
)
def test_commands_that_need_no_configuration_still_run(
    command: str, output: str, newer_configuration: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("EVIDENTIA_LLM_MODEL", "ollama/example")

    result = _run(*command.split())

    assert result.exit_code == 0 and output in result.stdout
    _assert_one_warning(result)


@pytest.mark.parametrize("place", ["found in the folder", "named with --config"])
def test_the_air_gap_report_asks_for_a_review_of_a_model_that_it_could_not_read(
    place: str, newer_configuration: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The file may name a hosted model, so the report must not look as if this was settled."""
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.delenv("EVIDENTIA_LLM_MODEL", raising=False)
    global_options: tuple[object, ...] = ()
    if place == "named with --config":
        global_options = ("--config", newer_configuration / "evidentia.yaml")
        monkeypatch.chdir(tmp_path)

    def posture() -> str:
        result = _run(*global_options, "doctor", "--check-air-gap")
        assert result.exit_code != ExitCode.ERROR
        _assert_one_warning(result)
        return next(line for line in result.stdout.splitlines() if "LLM client" in line)

    unknown = posture()
    # The variable wins over the file, so the row does not depend on the file then.
    monkeypatch.setenv("EVIDENTIA_LLM_MODEL", "ollama/example")
    known = posture()

    assert "REVIEW CONFIG" in unknown and "later version" in unknown
    assert "CONFIG ONLY" in known


@pytest.mark.usefixtures("newer_configuration")
def test_a_newer_file_beside_the_named_one_does_not_matter(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No command would use the file in the folder, so the report neither judges it nor warns about it."""
    monkeypatch.setenv("COLUMNS", "200")
    for name in ("EVIDENTIA_LLM_MODEL", "OLLAMA_API_BASE"):
        monkeypatch.delenv(name, raising=False)
    named = tmp_path / "named.yaml"
    named.write_text("llm: {model: ollama/example}", encoding="utf-8")

    result = _run("--config", named, "doctor", "--check-air-gap")

    assert result.exit_code == ExitCode.OK and result.stderr == ""
    row = next(line for line in result.stdout.splitlines() if "LLM client" in line)
    assert "CONFIG ONLY" in row and "later version" not in result.stdout


CATALOG_ROUTES = [
    "/api/frameworks/nist-csf-2.0",
    "/api/frameworks/nist-csf-2.0/controls/GV.OC-01",
    "/api/catalog/where?framework_id=nist-csf-2.0",
    "/api/catalog/license-info/nist-csf-2.0",
]


def test_the_catalog_routes_name_a_newer_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Not "unknown framework", and not the bundled catalog: the user may have imported another one under its id."""
    data = _use("user_catalogs", tmp_path, monkeypatch)
    client = _client()
    for address in CATALOG_ROUTES:
        assert client.get(address).status_code == 200, address
    add_field(data / "frameworks.yaml", "version", 2)

    for address in CATALOG_ROUTES:
        _assert_named(client.get(address), tmp_path)
    _assert_named(client.delete("/api/catalog/example-baseline"), tmp_path)


def test_a_request_that_needs_a_catalog_names_a_newer_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = _use("user_catalogs", tmp_path, monkeypatch)
    monkeypatch.setenv("EVIDENTIA_GAP_STORE_DIR", str(tmp_path / "gaps"))
    inventory = copy_store(LATEST, "init_wizard", tmp_path) / "my-controls.yaml"
    analysis = {"frameworks": ["nist-csf-2.0"], "inventory_content": inventory.read_text("utf-8")}
    client = _client()

    def answers() -> list[Response]:
        return [
            client.post("/api/gap/analyze", json=analysis),
            # The control does not exist, so no language model is asked.
            client.post("/api/explain/nist-csf-2.0/no-such-control"),
        ]

    assert [answer.status_code for answer in answers()] == [200, 404]
    add_field(data / "frameworks.yaml", "version", 2)

    for answer in answers():
        _assert_named(answer, tmp_path)


def test_a_native_source_keeps_its_documented_answer_and_logs_a_newer_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The answer has a closed list of codes that clients decode, so the reason goes to the log."""
    data = _use("user_catalogs", tmp_path, monkeypatch)
    address = f"/api/frameworks/cisa-scuba/native-source?bundle_sha256={'0' * 64}"
    client = _client()
    assert client.get(address).json() == {"code": "catalog_generation_changed"}
    add_field(data / "frameworks.yaml", "version", 2)

    answer = client.get(address)

    assert (answer.status_code, answer.json()) == (422, {"code": "native_source_invalid"})
    assert any("version 2" in message and "Upgrade Evidentia" in message for message in caplog.messages)


def test_an_import_keeps_its_documented_answer_and_logs_a_newer_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The answer has a closed list of codes that clients decode, so the reason goes to the log."""
    data = _use("user_catalogs", tmp_path, monkeypatch)
    add_field(data / "frameworks.yaml", "version", 2)
    before = (data / "frameworks.yaml").read_bytes()
    catalog = {"framework_id": "example-new", "framework_name": "Example", "version": "1", "controls": []}
    body = {"framework_id": "example-new", "content": json.dumps({**catalog, "source": "", "families": []})}

    answer = _client().post("/api/catalog/import", json=body)

    assert answer.status_code == 503 and answer.json()["code"] == "catalog_manifest_invalid"
    assert any("version 2" in message and "Upgrade Evidentia" in message for message in caplog.messages)
    assert (data / "frameworks.yaml").read_bytes() == before


@pytest.mark.parametrize(
    "command",
    [
        "catalog list",
        "catalog where nist-csf-2.0",
        "catalog license-info nist-csf-2.0",
        "catalog remove example-baseline --yes",
    ],
)
def test_the_catalog_commands_name_a_newer_manifest(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = _use("user_catalogs", tmp_path, monkeypatch)
    add_field(data / "frameworks.yaml", "version", 2)

    result = _run(*command.split())

    _assert_refused(result)
    assert result.stdout == ""


def test_a_gap_analysis_names_a_newer_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = _use("user_catalogs", tmp_path, monkeypatch)
    inventory = copy_store(LATEST, "init_wizard", tmp_path) / "my-controls.yaml"
    add_field(data / "frameworks.yaml", "version", 2)
    output = tmp_path / "report.json"

    result = _run("gap", "analyze", "--inventory", inventory, "--frameworks", "nist-csf-2.0", "--output", output)

    _assert_refused(result)
    assert not output.exists()


def test_showing_or_importing_a_catalog_names_a_newer_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = _use("user_catalogs", tmp_path, monkeypatch)
    source = tmp_path / "catalog.json"
    source.write_bytes(min(data.glob("generations/**/*.json"), default=min(data.rglob("*.json"))).read_bytes())
    add_field(data / "frameworks.yaml", "version", 2)

    for command in (("show", "nist-csf-2.0"), ("import", source, "--framework-id", "example-new")):
        result = _run("catalog", *command)
        assert result.exit_code == 1 and isinstance(result.exception, SystemExit)
        # Rich wraps the text at the width of the terminal.
        assert "has version 2" in " ".join(result.output.split()), result.output


def _call(tool: str, **arguments: Any) -> Any:
    return asyncio.run(build_server().call_tool(tool, arguments))


def test_the_mcp_tools_say_why_they_refuse_a_newer_file(tmp_path: Path) -> None:
    inventory = copy_store(LATEST, "init_wizard", tmp_path) / "my-controls.yaml"
    report = copy_store(LATEST, "gap_report_file", tmp_path) / "gap-report.json"
    state = copy_store(LATEST, "conmon_state", tmp_path) / "conmon-state.yaml"
    calls = [
        ("gap_analyze", {"inventory_path": str(inventory), "frameworks": ["nist-csf-2.0"]}),
        ("gap_analyze_sarif", {"inventory_path": str(inventory), "frameworks": ["nist-csf-2.0"]}),
        ("gap_diff", {"base_report_path": str(report), "head_report_path": str(report)}),
        ("conmon_check_state", {"state_file_path": str(state)}),
        ("conmon_health", {"state_file_path": str(state)}),
    ]
    for tool, arguments in calls:
        _call(tool, **arguments)
    for path in (inventory, report, state):
        add_field(path, "schema_version", 2)

    for tool, arguments in calls:
        with pytest.raises(Exception, match=rf"(?s){tool}.*schema_version.*Upgrade Evidentia"):
            _call(tool, **arguments)
