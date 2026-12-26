"""Read every recorded store the way Evidentia itself reads it.

``record.py`` runs these readers inside an old release and keeps the answer as
``expected.json``. The tests run the same readers with the current code. Both
sides therefore answer the same question, and the answers are plain JSON that
can be compared for equality.

A store with a loader of its own is read through that loader. A file that only
commands read is read by running those commands, because a copy of their code
here would not notice a change in them. ``init_wizard`` has the one exception.

Each reader takes the ``data`` directory of one store and must not write to it.
Evidentia is imported inside the readers: some modules do not exist in every
release, and importing this module must stay cheap.
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import chdir, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, get_args
from unittest import mock

import typer
import yaml
from pydantic import BaseModel
from pydantic_core import to_jsonable_python
from typer.testing import CliRunner

Reader = Callable[[Path], Any]

READERS: dict[str, Reader] = {}

TENANT = "example-tenant"


def reader(store: str) -> Callable[[Reader], Reader]:
    """Register the reader of one store under its name in ``inventory.json``."""

    def register(function: Reader) -> Reader:
        READERS[store] = function
        return function

    return register


def read(store: str, data: Path) -> Any:
    """Return what the installed code reads from ``data``, as plain JSON values."""
    return json.loads(json.dumps(READERS[store](data)))


def dump(model: BaseModel) -> dict[str, Any]:
    """Only the fields the file sets, so an optional field added later stays out."""
    return model.model_dump(mode="json", exclude_unset=True)


def _models_in(annotation: Any) -> Iterator[type[BaseModel]]:
    """The models in a type such as ``dict[str, Entry] | None``."""
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        yield annotation
    for argument in get_args(annotation):
        yield from _models_in(argument)


def defaults() -> dict[str, dict[str, Any]]:
    """The value of each field that a hand-written file may leave out, by model.

    ``dump`` leaves such a field out, so no answer of a reader shows what it means.
    """
    from evidentia_ai.risk_statements.templates import SystemContext
    from evidentia_core.ai_governance.classification import AISystemDescriptor
    from evidentia_core.config import EvidentiaConfig
    from evidentia_core.governance.lines_of_defense import Owner
    from evidentia_core.governance.workflows import Workflow
    from evidentia_core.models.catalog import ControlCatalog
    from evidentia_core.models.control import ControlInventory
    from evidentia_core.models.evidence import EvidenceArtifact
    from evidentia_core.models.fedramp_ksi import KsiStatusDocument
    from evidentia_core.models.model_risk import ModelInventory
    from evidentia_core.models.tprm import Vendor
    from evidentia_core.models.traceability import TraceabilityMatrix
    from evidentia_core.rbac.multi_tenant import TenantRBACPolicy
    from evidentia_core.risk_quant.open_fair import OpenFAIRScenario
    from evidentia_mcp.cimd import CIMDRegistry

    models: list[type[BaseModel]] = [
        AISystemDescriptor,
        CIMDRegistry,
        ControlCatalog,
        ControlInventory,
        EvidenceArtifact,
        EvidentiaConfig,
        KsiStatusDocument,
        ModelInventory,
        OpenFAIRScenario,
        Owner,
        SystemContext,
        TenantRBACPolicy,
        TraceabilityMatrix,
        Vendor,
        Workflow,
    ]
    found: dict[str, dict[str, Any]] = {}
    while models:
        model = models.pop()
        if model.__name__ in found:
            continue
        found[model.__name__] = {}
        for name, field in model.model_fields.items():
            models.extend(_models_in(field.annotation))
            # A new id or the time of reading differs from one run to the next.
            if not field.is_required() and field.default_factory in (None, list, dict):
                found[model.__name__][name] = to_jsonable_python(field.get_default(call_default_factory=True))
    return {model: fields for model, fields in found.items() if fields}


@contextmanager
def environment(**values: str) -> Iterator[None]:
    """Set environment variables for loaders that take no directory argument."""
    before = {name: os.environ.get(name) for name in values}
    os.environ.update(values)
    try:
        yield
    finally:
        for name, value in before.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


@contextmanager
def scratch() -> Iterator[Path]:
    """An empty working directory for everything the commands write."""
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name).resolve()
        stores = ("AI_REGISTRY", "GAP_STORE", "MODEL_STORE", "POAM_STORE", "VENDOR_STORE", "WORKFLOW_STORE")
        with chdir(folder), environment(**{f"EVIDENTIA_{store}_DIR": str(folder / store) for store in stores}):
            yield folder


def command(*arguments: str | Path) -> None:
    """Run one command of the installed code. A refusal is an error with the text the command printed."""
    from evidentia.cli.main import app

    result = CliRunner().invoke(app, [str(argument) for argument in arguments])
    if result.exit_code != 0:
        # Long lines are printed with line breaks in them.
        printed = " ".join(f"{result.output} {result.exception}".split())
        raise RuntimeError(f"{' '.join(map(str, arguments[:3]))} ended with {result.exit_code}: {printed}")


def tool(name: str, **arguments: str) -> None:
    """Call one tool of the installed MCP server."""
    from evidentia_mcp.server import build_server

    asyncio.run(build_server().call_tool(name, arguments))


def records_read(model: type[BaseModel], run: Callable[[], None]) -> list[dict[str, Any]]:
    """The records of ``model`` that ``run`` reads, each as it was when it was read."""
    found: list[dict[str, Any]] = []

    def watch(validate: Callable[..., BaseModel]) -> Callable[..., BaseModel]:
        def watched(*arguments: Any, **options: Any) -> BaseModel:
            record = validate(*arguments, **options)
            found.append(dump(record))
            return record

        return watched

    methods = {name: watch(getattr(model, name)) for name in ("model_validate", "model_validate_json")}
    with mock.patch.multiple(model, **methods):
        run()
    if not found:
        raise AssertionError(f"no {model.__name__} was read")
    return found


def _agreed(answers: list[Any]) -> Any:
    """The answer of all commands that read the same file."""
    if any(answer != answers[0] for answer in answers):
        raise AssertionError("two commands read this file differently")
    return answers[0]


def _records(
    data: Path,
    load: Callable[[str], BaseModel | None],
    listed: Iterable[BaseModel],
    id_field: str = "id",
) -> dict[str, Any]:
    """Load each ``<id>.json`` by its id; the store's list has to hold the same records.

    The list functions skip a file they cannot read and only log a warning, so
    loading by id alone would miss a record that disappears from the list.
    """
    records = {}
    for path in sorted(data.glob("*.json")):
        record = load(path.stem)
        if record is None:
            raise AssertionError(f"{path.name} is in the store but was not found by its id")
        records[path.stem] = dump(record)
    if records != {getattr(record, id_field): dump(record) for record in listed}:
        raise AssertionError(f"the list of {data.name} differs from the records loaded by their ids")
    return records


# ── one JSON file per record ──────────────────────────────────────


@reader("poam_store")
def _poam_store(data: Path) -> Any:
    from evidentia_core.poam_store import get_poam_store_dir, list_poams, load_poam_by_id

    result = {}
    for scope, tenant in (("single_tenant", None), ("tenant", TENANT)):
        store = get_poam_store_dir(data, tenant=tenant)
        result[scope] = _records(store, lambda record, store=store: load_poam_by_id(record, store), list_poams(store))
    return result


@reader("vendor_store")
def _vendor_store(data: Path) -> Any:
    from evidentia_core.vendor_store import list_vendors, load_vendor_by_id

    return _records(data, lambda record: load_vendor_by_id(record, data), list_vendors(data))


@reader("model_store")
def _model_store(data: Path) -> Any:
    from evidentia_core.model_risk_store import list_models, load_model_by_id

    return _records(data, lambda record: load_model_by_id(record, data), list_models(data))


@reader("challenge_store")
def _challenge_store(data: Path) -> Any:
    from evidentia_core.effective_challenge_store import list_challenges, load_challenge_by_id

    return _records(data, lambda record: load_challenge_by_id(record, override=data), list_challenges(override=data))


@reader("workflow_store")
def _workflow_store(data: Path) -> Any:
    from evidentia_core.workflow_store import list_workflows, load_workflow_by_id

    return _records(data, lambda record: load_workflow_by_id(record, override=data), list_workflows(override=data))


@reader("metric_store")
def _metric_store(data: Path) -> Any:
    from evidentia_core.metric_store import list_metrics, load_metric_by_id

    return _records(data, lambda record: load_metric_by_id(record, override=data), list_metrics(override=data))


@reader("retention_store")
def _retention_store(data: Path) -> Any:
    from evidentia_core.retention_metadata_store import list_retention, load_retention_by_id

    return _records(data, lambda record: load_retention_by_id(record, override=data), list_retention(override=data))


@reader("ai_registry")
def _ai_registry(data: Path) -> Any:
    from evidentia_core.ai_governance.registry_store import AIRegistryStore

    store = AIRegistryStore(data)
    return _records(data, store.load, store.list_all(), id_field="system_id")


@reader("ai_registry_idempotency")
def _ai_registry_idempotency(data: Path) -> Any:
    from evidentia_api.routers import ai_gov
    from evidentia_core.ai_governance.registry_store import AIRegistryStore

    with environment(EVIDENTIA_AI_REGISTRY_DIR=str(data)):
        entries = ai_gov._load_idempotency_store()
    store = AIRegistryStore(data)
    systems = {}
    for entry in entries.values():
        system = store.load(entry["system_id"])
        systems[entry["system_id"]] = None if system is None else dump(system)
    return {"entries": entries, "systems": systems}


@reader("ai_acquisition")
def _ai_acquisition(data: Path) -> Any:
    from evidentia_core.ai_governance.acquisition_store import AIAcquisitionStore

    store = AIAcquisitionStore(data)
    return _records(data, store.load, store.list_all(), id_field="acquisition_id")


@reader("gap_store")
def _gap_store(data: Path) -> Any:
    from evidentia_core.gap_store import list_reports, load_report_by_key

    # list_reports sorts by file time, which a checkout does not keep.
    keys = sorted(path.stem for path in list_reports(data))
    reports = {}
    for key in keys:
        report = load_report_by_key(key, data)
        if report is None:
            raise AssertionError(f"{key} is listed but was not found by its key")
        reports[key] = dump(report)
    return reports


@reader("storage_plugin")
def _storage_plugin(data: Path) -> Any:
    from evidentia_core.models.tprm import Vendor
    from evidentia_core.plugins.storage.file_backend import FilesystemStorageBackend

    backend = FilesystemStorageBackend(base_dir=data, record_type=Vendor)
    return {record: dump(backend.load(record)) for record in sorted(backend.list_records())}


# ── evidence ──────────────────────────────────────────────────────


@reader("evidence_store")
def _evidence_store(data: Path) -> Any:
    from evidentia_core.evidence_store import (
        get_evidence_store_dir,
        list_lineage,
        list_lineages,
        load_evidence_version,
    )

    result = {}
    for scope, tenant in (("single_tenant", None), ("tenant", TENANT)):
        store = get_evidence_store_dir(data, tenant=tenant)
        lineages = {}
        for lineage in list_lineages(store):
            # The list leaves out a version it cannot read, like the lists of the other stores.
            numbers = sorted(int(path.stem.removeprefix("v")) for path in (store / lineage).glob("v*.json"))
            versions = [load_evidence_version(lineage, number, store) for number in numbers]
            if list_lineage(lineage, store) != versions:
                raise AssertionError(f"lineage {lineage} differs between the list and the single versions")
            lineages[lineage] = [dump(artifact) for artifact in versions]
        result[scope] = lineages
    return result


@reader("evidence_worm_mirror")
def _evidence_worm_mirror(data: Path) -> Any:
    from evidentia_core.evidence_store_worm import fetch_from_worm
    from evidentia_core.retention.worm import LocalFilesystemWORM

    backend = LocalFilesystemWORM(data)
    result = {}
    for path in sorted(data.glob("*.bin")):
        lineage, version = path.stem.rsplit("_v", 1)
        result[path.stem] = {
            "artifact": dump(fetch_from_worm(lineage, int(version), backend)),
            "retention": dump(backend.get_metadata(path.stem)),
        }
    return result


@reader("conmon_series")
def _conmon_series(data: Path) -> Any:
    from evidentia_core.conmon.series import assert_series, latest_observations
    from evidentia_core.evidence_store import iter_artifacts, list_lineages

    artifacts = list(iter_artifacts(data))
    slugs = sorted({str(artifact.metadata["cadence_slug"]) for artifact in artifacts})
    window = {
        "window_start": datetime(2026, 1, 1, tzinfo=UTC),
        "window_end": datetime(2026, 6, 30, tzinfo=UTC),
    }
    return {
        "lineages": sorted(list_lineages(data)),
        "series": {slug: dump(assert_series(slug, artifacts, **window)) for slug in slugs},
        "latest": {slug: when.isoformat() for slug, when in sorted(latest_observations(artifacts).items())},
    }


@reader("release_cadence")
def _release_cadence(data: Path) -> Any:
    from evidentia_core.release_cadence._limits import start_budget
    from evidentia_core.release_cadence._store import discover

    snapshot = discover(data, "Example", "Synthetic", start_budget())
    status = snapshot.summary()["status"]
    if status != "complete":
        raise AssertionError(f"the store of releases was not read: {status}")
    return {
        "status": status,
        "records": {record.native()["id"]: record.native() for record in snapshot.records},
    }


# ── continuous monitoring files ───────────────────────────────────


@reader("conmon_state")
def _conmon_state(data: Path) -> Any:
    from evidentia_core.conmon.daemon import load_state_file

    return {slug: when.isoformat() for slug, when in sorted(load_state_file(data / "conmon-state.yaml").items())}


@reader("conmon_daemon_status")
def _conmon_daemon_status(data: Path) -> Any:
    from evidentia_core.conmon.daemon import read_daemon_status

    return read_daemon_status(data / "daemon-status.json")


@reader("conmon_daemon_history")
def _conmon_daemon_history(data: Path) -> Any:
    from evidentia_core.conmon.daemon import read_daemon_history

    return read_daemon_history(data / "daemon-history.jsonl")


@reader("conmon_alert_dedup")
def _conmon_alert_dedup(data: Path) -> Any:
    from evidentia_core.conmon.alerting import AlertDeduper

    deduper = AlertDeduper.from_hours(data / "alert-dedup.json", 24)
    return [[slug, state, when.isoformat()] for slug, state, when in deduper.list_entries()]


# ── configuration an operator keeps ───────────────────────────────


@reader("user_catalogs")
def _user_catalogs(data: Path) -> Any:
    from evidentia_core.catalogs.loader import load_any_catalog
    from evidentia_core.catalogs.user_dir import load_user_manifest

    manifest = load_user_manifest(data)
    # The storage path is the layout of the writing release, not a value it promises.
    entries = []
    for entry in manifest.frameworks:
        row = dump(entry)
        row.pop("path")
        entries.append(row)
    with environment(EVIDENTIA_CATALOG_DIR=str(data)):
        catalogs = {entry.id: dump(load_any_catalog(entry.id)) for entry in manifest.frameworks}
    return {"version": manifest.version, "frameworks": entries, "catalogs": catalogs}


@reader("rbac_policy")
def _rbac_policy(data: Path) -> Any:
    from evidentia_core.rbac.multi_tenant import load_rbac_policy_auto
    from evidentia_core.rbac.policy import load_policy_from_file

    result = {}
    for name in ("rbac-policy.yaml", "rbac-policy.json"):
        policy = load_policy_from_file(data / name)
        if load_rbac_policy_auto(data / name) != policy:
            raise AssertionError(f"{name} is read differently by the automatic loader")
        result[name] = dump(policy)
    return result


@reader("rbac_multi_tenant_policy")
def _rbac_multi_tenant_policy(data: Path) -> Any:
    from evidentia_core.rbac.multi_tenant import load_multi_tenant_policy_from_file, load_rbac_policy_auto

    policy = load_multi_tenant_policy_from_file(data / "rbac-tenants.yaml")
    if load_rbac_policy_auto(data / "rbac-tenants.yaml") != policy:
        raise AssertionError("the automatic loader reads the tenant policy differently")
    return dump(policy)


@reader("config_file")
def _config_file(data: Path) -> Any:
    from evidentia_core import config

    config._load_config_cached.cache_clear()
    return {name: dump(config.load_config(data / name)) for name in ("evidentia.yaml", "saved/evidentia.yaml")}


@reader("init_wizard")
def _init_wizard(data: Path) -> Any:
    from evidentia_ai.risk_statements.templates import SystemContext
    from evidentia_core import config
    from evidentia_core.gap_analyzer.inventory import load_inventory

    config._load_config_cached.cache_clear()
    inventories = {}
    for path in sorted(data.glob("my-controls*.yaml")):
        # The releases cannot read what their own preset ``empty`` writes; test_load.py reads it.
        if yaml.safe_load(path.read_text("utf-8"))["controls"] is None:
            continue
        inventories[path.name] = dump(load_inventory(path))
        # The loader stores the path it was given.
        inventories[path.name].pop("source_file")
    # Not SystemContext.from_yaml: the releases refuse the empty key that their own wizard writes.
    context = yaml.safe_load((data / "system-context.yaml").read_text("utf-8"))
    given = {key: value for key, value in context.items() if value is not None}
    return {
        "evidentia.yaml": dump(config.load_config(data / "evidentia.yaml")),
        **inventories,
        "system-context.yaml": dump(SystemContext.model_validate(given)),
    }


@reader("mcp_client_registry")
def _mcp_client_registry(data: Path) -> Any:
    from evidentia_mcp.cimd import CIMDRegistry

    return {path.name: dump(CIMDRegistry.from_file(path)) for path in sorted(data.glob("*.json"))}


@reader("incident_clock_profiles")
def _incident_clock_profiles(data: Path) -> Any:
    from evidentia_collectors.incident_clock._profiles import load_profile_store

    # The store has no public view of its content; its text form is redacted.
    return json.loads(load_profile_store(data / "incident-clock-profiles.json")._content)


@reader("enterprise_retention_profiles")
def _enterprise_retention_profiles(data: Path) -> Any:
    from evidentia_collectors.enterprise_retention._profiles import load_profile_registry

    return [
        {
            "alias": profile.alias,
            "provider": profile.provider,
            "origin": profile.origin,
            "credential_ref": profile.credential_ref,
            "address_policy": [profile.address_policy.mode, *profile.address_policy.cidrs],
            "api_principals": sorted(profile.api_principals),
            "allow_local_cli": profile.allow_local_cli,
        }
        for profile in load_profile_registry(data / "enterprise-retention-profiles.json").profiles
    ]


@reader("dlp_export_file")
def _dlp_export_file(data: Path) -> Any:
    from evidentia_collectors.entra_m365.dlp_export import parse_dlp_export

    return {
        path.name: dump(parse_dlp_export(path.read_text("utf-8"), format="evidentia-dlp-v1"))
        for path in sorted(data.glob("*.json"))
    }


# ── files one command writes and another reads ────────────────────


def _analysis(folder: Path) -> list[str | Path]:
    """A gap analysis against the smallest bundled framework."""
    inventory = folder / "inventory.yaml"
    inventory.write_text("organization: Example Corp\ncontrols: []\n", encoding="utf-8")
    return [
        *("gap", "analyze", "--inventory", inventory, "--frameworks", "uk-cyber-essentials"),
        *("--output", folder / "analysis.json"),
    ]


def _system_context(folder: Path) -> Path:
    path = folder / "system-context.yaml"
    path.write_text(
        "organization: Example Corp\nsystem_name: Example System\n"
        "system_description: An invented system.\nhosting: Example hosting\n",
        encoding="utf-8",
    )
    return path


def _publish(gaps: Path, *options: str | Path) -> None:
    """Publish to Power BI. All integration commands share the functions that load their files."""
    ids = ("--workspace-id", "example", "--tenant-id", "example", "--client-id", "example")
    nothing = SimpleNamespace(datasets=[], skipped=[])
    with mock.patch("evidentia_integrations.powerbi.publish_report", return_value=nothing):
        command("integrations", "powerbi", "publish", "--gaps", gaps, *ids, *options)


@reader("findings_file")
def _findings_file(data: Path) -> Any:
    from evidentia_core.models.finding import SecurityFinding

    path = data / "findings.json"
    with scratch() as folder:
        runs: list[Callable[[], None]] = [
            lambda: command("collect", "convert", "--input", path, "--output", folder / "bundle.json"),
            lambda: command(*_analysis(folder), "--format", "oscal-ar", "--findings", path),
        ]
        return _agreed([records_read(SecurityFinding, run) for run in runs])


@reader("gap_report_file")
def _gap_report_file(data: Path) -> Any:
    from evidentia_core.models.gap import GapAnalysisReport
    from evidentia_core.models.risk import RiskStatement

    path, renamed = data / "gap-report.json", data / "model-risk-report.json"
    # Stands in for the language model. An evaluation compares its answers, so they have to be equal.
    model = mock.Mock()
    model.generate.return_value = RiskStatement.model_construct(id="example")
    with (
        scratch() as folder,
        mock.patch("evidentia_ai.risk_statements.RiskStatementGenerator", return_value=model),
    ):
        inputs = ("--context", _system_context(folder), "--gaps", path)
        runs: list[Callable[[], None]] = [
            lambda: command("gap", "diff", "--base", path, "--head", path, "--format", "json"),
            lambda: tool("gap_diff", base_report_path=str(path), head_report_path=str(path)),
            lambda: command("poam", "create", "--from-gap-report", path, "--all"),
            lambda: command("risk", "generate", *inputs, "--output", folder / "risks.json"),
            lambda: command("eval", "risk-determinism", *inputs),
            lambda: _publish(path),
        ]
        compared = records_read(
            GapAnalysisReport,
            lambda: command("gap", "diff", "--base", renamed, "--head", renamed, "--format", "json"),
        )
        return {
            path.name: _agreed([report for run in runs for report in records_read(GapAnalysisReport, run)]),
            renamed.name: _agreed(compared),
        }


@reader("vendor_inventory_file")
def _vendor_inventory_file(data: Path) -> Any:
    from evidentia_core.models.tprm import Vendor

    with scratch() as folder:
        arguments = (*_analysis(folder), "--format", "oscal-ar", "--vendor-inventory", data / "vendors.json")
        return records_read(Vendor, lambda: command(*arguments))


@reader("risk_statements_file")
def _risk_statements_file(data: Path) -> Any:
    from evidentia_core.models.risk import RiskStatement

    with scratch() as folder:
        command(*_analysis(folder))
        return records_read(RiskStatement, lambda: _publish(folder / "analysis.json", "--risks", data / "risks.json"))


@reader("vendor_questionnaire")
def _vendor_questionnaire(data: Path) -> Any:
    from evidentia_core.tprm.questionnaire import parse_completed_questionnaire

    result = {}
    for path in sorted(data.iterdir()):
        completed = dump(parse_completed_questionnaire(path))
        # Both describe the act of reading, not the file.
        completed.pop("ingested_at", None)
        completed.pop("source_path", None)
        result[path.name] = completed
    return result


@reader("explain_cache")
def _explain_cache(data: Path) -> Any:
    from evidentia_ai.explain.cache import load_cached

    result = {}
    for path in sorted(data.glob("*.json")):
        raw = json.loads(path.read_text(encoding="utf-8"))
        context = raw["generation_context"] or {"model": "example-model", "temperature": 0.0}
        found = load_cached(raw["framework_id"], raw["control_id"], context["model"], context["temperature"], data)
        if found is None:
            raise AssertionError(f"{path.name} is in the cache but was not found by its key")
        result[path.stem] = dump(found)
    return result


@reader("ksi_status_file")
def _ksi_status_file(data: Path) -> Any:
    from evidentia_core.models.fedramp_ksi import KsiStatusDocument

    def status(name: str) -> dict[str, Any]:
        with scratch() as folder:
            arguments = ("conmon", "ksi", "--status-file", data / name, "--out", folder / "sdr.json")
            (document,) = records_read(KsiStatusDocument, lambda: command(*arguments))
            return document

    whole = status("whole-catalog.yaml")
    # All its entries are alike, so the names are enough.
    names = {section: list(whole[section]) for section in ("indicators", "requirements") if section in whole}
    return {"ksi-status.yaml": status("ksi-status.yaml"), "whole-catalog.yaml": names}


@reader("fair_scenarios_file")
def _fair_scenarios_file(data: Path) -> Any:
    from evidentia_core.risk_quant.open_fair import OpenFAIRScenario

    with scratch() as folder:
        arguments = ("risk", "quantify", "--scenarios", data / "fair-scenarios.yaml", "--output", folder / "risks.json")
        return records_read(OpenFAIRScenario, lambda: command(*arguments))


@reader("traceability_matrix_file")
def _traceability_matrix_file(data: Path) -> Any:
    from evidentia_core.models.traceability import TraceabilityMatrix

    with scratch() as folder:
        arguments = ("traceability", "emit", "--input", data / "traceability.yaml", "--output", folder / "profile.json")
        (matrix,) = records_read(TraceabilityMatrix, lambda: command(*arguments))
        return matrix


@reader("ocsf_bundle_file")
def _ocsf_bundle_file(data: Path) -> Any:
    with scratch() as folder:
        command("collect", "ocsf", "--input", data / "bundle.json", "--output", folder / "findings.json")
        findings = json.loads((folder / "findings.json").read_text("utf-8"))
    for finding in findings:
        # Describes the act of reading, not the file.
        finding.pop("collection_context")
    return findings


@reader("oscal_profile_file")
def _oscal_profile_file(data: Path) -> Any:
    from evidentia_core.catalogs.loader import load_any_catalog

    with scratch() as folder, environment(EVIDENTIA_CATALOG_DIR=str(folder / "catalogs")):
        command("catalog", "import", "--profile", data / "profile.json")
        # The import makes the id out of the title.
        return dump(load_any_catalog("example-matrix"))


@reader("control_inventory_file")
def _control_inventory_file(data: Path) -> Any:
    from evidentia_core.gap_analyzer.inventory import load_inventory

    inventories = {path.name: dump(load_inventory(path)) for path in sorted(data.iterdir())}
    for inventory in inventories.values():
        # The loader stores the path it was given.
        inventory.pop("source_file")
    return inventories


@reader("system_context_file")
def _system_context_file(data: Path) -> Any:
    from evidentia_ai.risk_statements.templates import SystemContext

    return dump(SystemContext.from_yaml(data / "system-context.yaml"))


@reader("workflow_template_file")
def _workflow_template_file(data: Path) -> Any:
    from evidentia_core.governance.workflows import Workflow

    arguments = ("governance", "workflow", "run", "--template", data / "workflow-template.yaml")
    with scratch():
        return records_read(Workflow, lambda: command(*arguments))


@reader("ai_system_descriptor_file")
def _ai_system_descriptor_file(data: Path) -> Any:
    from evidentia_core.ai_governance.classification import AISystemDescriptor

    given = ("--descriptor", data / "ai-system.yaml")
    runs: list[Callable[[], None]] = [
        lambda: command("ai-gov", "classify", *given),
        lambda: command("ai-gov", "register", *given, "--provider", "Example Corp", "--owner", "owner@example.com"),
    ]
    with scratch():
        return _agreed([records_read(AISystemDescriptor, run) for run in runs])


@reader("evidence_file")
def _evidence_file(data: Path) -> Any:
    from evidentia_core.models.evidence import EvidenceArtifact

    with scratch() as folder:
        arguments = ("evidence", "save", data / "evidence.yaml", "--store-dir", folder / "evidence")
        return records_read(EvidenceArtifact, lambda: command(*arguments))


def _added_and_edited(model: type[BaseModel], path: Path, store: str, *group: str) -> Any:
    """The record that ``add`` and ``edit`` read from the same file."""
    with scratch() as folder:
        (added,) = records_read(model, lambda: command(*group, "add", "--from-yaml", path))
        (stored,) = (folder / store).glob("*.json")
        *_, edited = records_read(model, lambda: command(*group, "edit", stored.stem, "--from-yaml", path))
    # Both come from the stored record.
    del edited["id"], edited["created_at"]
    return _agreed([added, edited])


@reader("vendor_file")
def _vendor_file(data: Path) -> Any:
    from evidentia_core.models.tprm import Vendor

    return _added_and_edited(Vendor, data / "vendor.yaml", "VENDOR_STORE", "tprm", "vendor")


@reader("model_file")
def _model_file(data: Path) -> Any:
    from evidentia_core.models.model_risk import ModelInventory

    return _added_and_edited(ModelInventory, data / "model.yaml", "MODEL_STORE", "model-risk", "model")


@reader("owner_classifications_file")
def _owner_classifications_file(data: Path) -> Any:
    from evidentia_core.governance.lines_of_defense import Owner

    arguments = ("governance", "lines-report", "--classifications", data / "owners.yaml")
    with scratch():
        return records_read(Owner, lambda: command(*arguments))


@reader("source_clauses_file")
def _source_clauses_file(data: Path) -> Any:
    from evidentia_eval import DFAHarness

    clauses: dict[str, Any] = {}

    def run(_: Any, *, samples: list[Any], **__: Any) -> None:
        clauses.update({sample.prompt_id: sample.source_clauses for sample in samples})
        # The file has been read, and the evaluation would ask a language model.
        raise typer.Exit

    with scratch() as folder, mock.patch.object(DFAHarness, "run", run):
        command(*_analysis(folder))
        inputs = ("--context", _system_context(folder), "--gaps", folder / "analysis.json")
        file = data / "source-clauses.yaml"
        command("eval", "risk-determinism", *inputs, "--check-faithfulness", "--source-clauses-file", file)
    return clauses
