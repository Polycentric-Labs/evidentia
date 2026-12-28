"""Every operation that does more than show something leaves a record of its outcome.

:mod:`evidentia_core.operations` names the audit events of each command and each REST operation. The tests
here take that table and run every one of them: once so that it works, once as a caller who may not do it, and
for the REST operations once with a request that cannot work. Each of those runs leaves exactly one. A new row
with events fails :func:`test_every_operation_with_a_record_is_run` until somebody adds a run for it.
"""

from __future__ import annotations

import base64
import json
import logging
import re
import signal
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import typer
from click.testing import Result as CliResult
from evidentia.cli import _rbac, _rbac_lifecycle
from evidentia.cli.main import app as cli
from evidentia_core.audit.logger import _reset_for_tests
from evidentia_core.models.gap import (
    ControlGap,
    GapAnalysisReport,
    GapSeverity,
    ImplementationEffort,
)
from evidentia_core.operations import COMMANDS, OPERATIONS, ROUTES
from evidentia_core.rbac import RBACPolicy, Role
from fastapi.testclient import TestClient
from httpx import Response
from loopback import loopback_client
from surface import leaf_commands
from typer.main import get_command
from typer.testing import CliRunner

from tests.unit.test_catalogs.test_bsi_external import synthetic_sources  # noqa: F401 (a fixture)

ROOT = Path(__file__).parents[2]
SCANS = ROOT / "tests" / "fixtures" / "scans"
INVENTORY = ROOT / "tests" / "fixtures" / "sample-inventory.yaml"
CONTEXT = ROOT / "tests" / "fixtures" / "sample-system-context.yaml"
RELEASES = ROOT / "tests" / "fixtures" / "release_cadence"

NOBODY = "00000000-0000-4000-8000-000000000000"
SECRET = "do-not-log-" + "s" * 20
"""The value of every credential that a run needs. It must not be in any record."""

STORES = (
    *("EVIDENCE_STORE", "POAM_STORE", "CATALOG", "VENDOR_STORE", "AI_REGISTRY", "MODEL_STORE", "GAP_STORE"),
    *("EXPLAIN_CACHE", "AI_ACQUISITION", "WORKFLOW_STORE", "RETENTION_STORE", "METRIC_STORE", "CHALLENGE_STORE"),
)

COMMANDS_WITH_A_RECORD = {name: row for name, row in COMMANDS.items() if row.events}
ROUTES_WITH_A_RECORD = {name: row for name, row in ROUTES.items() if row.events}

# They read and compute, and yet they leave a record: the result goes to somebody who relies on it.
READS_WITH_A_RECORD = {
    "POST /api/gap/export",
    "collect release-cadence",
    "conmon ksi",
    "conmon release-series",
    "conmon series",
    "eval stub-smoke",
    "eval verify",
    "model-risk doc generate",
    "model-risk validation-report generate",
    "oscal verify",
    "traceability emit",
}


@dataclass
class Case:
    """How to run an operation, and what its record has to say."""

    request: list[str] | dict[str, Any] | str | None = None
    """The arguments of a command, or the body of a request."""

    path: str = ""
    """The path of a request, if it is not the one of the route."""

    code: int | None = None
    """The exit code or the status, if it is not the usual one for something that works."""

    result: str = "done"
    fields: dict[str, Any] = field(default_factory=dict)
    """Some of what the record has to name."""

    answer: str | None = None
    """What to type when the command asks."""


class World:
    """An empty installation in a folder of its own, and what the runs need to find in it."""

    def __init__(self, folder: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
        self.folder = folder
        self.monkeypatch = monkeypatch
        self.request = request
        self._client: TestClient | None = None

    @property
    def client(self) -> TestClient:
        if self._client is None:
            from evidentia_api.app import create_app

            self._client = loopback_client(create_app(loopback_role="admin"))
        return self._client

    def create(self, path: str, body: Any) -> dict[str, Any]:
        """Create something over the API. The commands use the same stores."""
        response = self.client.post(path, json=body)
        assert response.status_code < 300, response.text
        return response.json()

    def file(self, name: str, content: Any) -> str:
        path = self.folder / name
        path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        return str(path)

    def vendor(self) -> str:
        return self.create("/api/tprm/vendors", VENDOR)["id"]

    def model(self) -> str:
        return self.create("/api/model-risk/models", MODEL)["id"]

    def poam(self) -> str:
        return self.create("/api/poam/items", POAM)["id"]

    def milestone(self) -> tuple[str, str]:
        poam = self.poam()
        changed = self.create(f"/api/poam/items/{poam}/milestones", MILESTONE)
        return poam, changed["poam_milestones"][0]["id"]

    def metric(self) -> str:
        return self.create("/api/governance/metrics", METRIC)["id"]

    def workflow(self) -> str:
        return self.create("/api/governance/workflows", WORKFLOW)["id"]

    def retention(self) -> str:
        return self.create("/api/retention", {"classification": "sox-404"})["id"]

    def system(self) -> str:
        return self.create("/api/ai-gov/register", AI_SYSTEM)["system_id"]

    def acquisition(self) -> str:
        return self.create("/api/ai-gov/acquisitions", {"name": "Translation service"})["acquisition_id"]

    def framework(self) -> str:
        self.create("/api/catalog/import", CATALOG_IMPORT)
        return "acme-internal"

    def report_key(self) -> str:
        from evidentia_core.gap_store import save_report

        return save_report(REPORT).stem

    def report_file(self) -> str:
        return self.file("report.json", REPORT.model_dump_json())

    def series_evidence(self) -> None:
        from datetime import UTC, datetime, timedelta

        from evidentia_core.evidence_store import save_evidence
        from evidentia_core.models.evidence import EvidenceArtifact

        for week in range(4):
            save_evidence(
                EvidenceArtifact(
                    title="Weekly page check",
                    evidence_type="configuration",
                    source_system="test",
                    collected_by="test",
                    collected_at=datetime(2026, 6, 1, tzinfo=UTC) + timedelta(days=7 * week),
                    content={"week": week},
                    metadata={"cadence_slug": "pci-dss-11-6-1-weekly"},
                )
            )

    def release_evidence(self) -> None:
        known = json.loads((RELEASES / "expected-identities.json").read_bytes())["fixtures"]
        for item in (entry["artifact"] for entry in known.values()):
            if item["content"]["record_kind"] == "release_publication":
                target = self.folder / "evidence_store" / item["id"] / "v1.json"
                target.parent.mkdir(parents=True)
                target.write_text(json.dumps(item), encoding="utf-8")

    def no_releases(self) -> None:
        """Let the provider answer that the project has published nothing."""
        from evidentia_collectors.release_cadence import _traversal

        from tests.unit.test_collectors.release_cadence._helpers import pages

        pages(self.monkeypatch, _traversal, [(b"[]", ())])

    def model_provider(self, kind: str) -> None:
        """Answer in the place of the model provider."""
        client = MagicMock()
        if kind == "explain":
            client.chat.completions.create.return_value = _explanation()
            self.monkeypatch.setattr("evidentia_ai.explain.generator.get_instructor_client", lambda *a, **k: client)
            return
        generator = "evidentia_ai.risk_statements.generator"
        client.chat.completions.create.return_value = _risk()
        waiting = MagicMock()
        waiting.chat.completions.create = AsyncMock(return_value=_risk())
        self.monkeypatch.setattr(f"{generator}.get_instructor_client", lambda *a, **k: client)
        self.monkeypatch.setattr(f"{generator}.get_async_instructor_client", lambda *a, **k: waiting)

    def outside(self, product: str, function: str, errored: int = 0) -> None:
        """Answer in the place of the system that a push or a publication goes to."""
        for name in ("JIRA_API_TOKEN", "EVIDENTIA_SERVICENOW_PASSWORD", "TABLEAU_PAT_SECRET", "POWERBI_CLIENT_SECRET"):
            self.monkeypatch.setenv(name, SECRET)
        self.monkeypatch.setenv("JIRA_BASE_URL", "https://jira.example.com")
        self.monkeypatch.setenv("JIRA_EMAIL", "user@example.com")
        self.monkeypatch.setenv("JIRA_PROJECT_KEY", "SEC")
        self.monkeypatch.setenv("EVIDENTIA_SERVICENOW_INSTANCE_URL", "https://acme.service-now.com")
        self.monkeypatch.setenv("EVIDENTIA_SERVICENOW_USER", "svc-user")
        self.monkeypatch.setenv("EVIDENTIA_SERVICENOW_TABLE", "incident")
        self.monkeypatch.setenv("TABLEAU_PAT_NAME", "evidentia")
        self.monkeypatch.setenv("EVIDENTIA_COLLECTOR_ALLOWED_HOSTS", "tableau=93.184.216.34")
        table = SimpleNamespace(name="gaps", datasource_id="d1", dataset_id="d1", table_name="gaps", rows=1)
        answer = SimpleNamespace(
            **{"created": 1, "updated": 0, "existing": 0, "skipped": [], "errored": errored, "outcomes": []},
            datasets=[table],
            server_url="https://tableau.example.com",
            model_dump=lambda **_: {"datasets": [{"name": "gaps", "rows": 1}]},
        )
        if function != "publish_report":
            answer.skipped = 0
        self.monkeypatch.setattr(f"evidentia_integrations.{product}.{function}", lambda *a, **k: answer)
        if product == "jira":  # the command imports it when the CLI starts
            self.monkeypatch.setattr(f"evidentia.cli.integrations.{function}", lambda *a, **k: answer)


def _gap() -> ControlGap:
    return ControlGap(
        framework="nist-800-53-rev5-moderate",
        control_id="AC-2",
        control_title="Account Management",
        control_description="Manage system accounts.",
        gap_severity=GapSeverity.HIGH,
        implementation_status="missing",
        gap_description="No automated lifecycle.",
        remediation_guidance="Automate it.",
        implementation_effort=ImplementationEffort.MEDIUM,
    )


REPORT = GapAnalysisReport(
    organization="Synthetic",
    frameworks_analyzed=["nist-800-53-rev5-moderate"],
    total_controls_required=1,
    total_controls_in_inventory=0,
    total_gaps=1,
    critical_gaps=0,
    high_gaps=1,
    medium_gaps=0,
    low_gaps=0,
    coverage_percentage=0,
    gaps=[_gap()],
)
VENDOR = {
    "name": "Acme Cloud",
    "type": "cloud_provider",
    "criticality_tier": "critical",
    "relationship_owner": "owner@example.com",
    "contract_start_date": "2025-01-01",
}
MODEL = {
    "name": "Scorer",
    "purpose": "Score applications",
    "methodology": "ml",
    "vendor_or_internal": "internal",
    "tier": "tier_1",
    "owner": "ml@example.com",
}
POAM = {
    "framework": "nist-800-53-rev5",
    "control_id": "AC-2",
    "control_title": "Account Management",
    "control_description": "Manage system accounts.",
    "gap_severity": "high",
    "implementation_status": "missing",
    "gap_description": "No automated lifecycle.",
    "remediation_guidance": "Automate it.",
    "implementation_effort": "medium",
}
MILESTONE = {"target_date": "2099-06-30", "description": "Deliver it", "status": "planned"}
METRIC = {
    "name": "Failed logins",
    "description": "Failed logins for each 1,000 attempts.",
    "kind": "kri",
    "direction": "higher_is_worse",
    "unit": "per 1k",
}
STEPS = [{"name": "One", "required_role": "1LOD"}, {"name": "Two", "required_role": "2LOD"}]
WORKFLOW = {"name": "Review", "description": "Quarterly.", "initiator": "owner@example.com", "steps": STEPS}
CHALLENGE = {
    "subject_model_id": NOBODY,
    "challenger_email": "reviewer@example.com",
    "challenger_role": "MRM",
    "challenge_date": "2026-05-01",
    "challenge_topic": "Features",
    "challenge_substance": "No rationale.",
}
DESCRIPTOR = {"name": "resume-screener", "purpose": "Score applicants", "annex_iii_domain": "employment"}
AI_SYSTEM = {"descriptor": DESCRIPTOR, "provider": "acme-ai", "owner": "hr-team", "deployment_status": "pilot"}
CATALOG = {
    "framework_id": "acme-internal",
    "framework_name": "ACME Internal Controls",
    "version": "1.0",
    "category": "control",
    "controls": [{"id": "AC-1", "title": "Access policy", "description": "Keep one.", "family": "Access"}],
}
CATALOG_IMPORT = {"framework_id": "acme-internal", "content": json.dumps(CATALOG)}
EVIDENCE = {
    "title": "Account list",
    "evidence_type": "configuration",
    "source_system": "okta",
    "collected_by": "collector:okta",
    "content": {"users": 42},
}
THREATS = {
    "title": "Control-to-threat traceability",
    "catalog_href": "nist-800-53-rev5-moderate.json",
    "framework_id": "nist-800-53-rev5-moderate",
    "crosswalk_source": "self-attested",
    "mappings": [
        {
            "control_id": "AC-2",
            "threat_id": "T1078",
            "threat_framework": "mitre-attack",
            "threat_name": "Valid Accounts",
            "relationship": "mitigates",
            "coverage": "partial",
        }
    ],
}
SERIES = {"slug": "pci-dss-11-6-1-weekly", "since": "2026-06-01", "until": "2026-06-22"}
RELEASE = {
    "source_profile": "github-public-releases-2026-03-10",
    "owner": "Example",
    "repository": "Synthetic",
}
POLL = {**RELEASE, "schema_version": "release-poll-request-v1", "channel": "full_releases", "persist": True}
RELEASE_SERIES = {
    **RELEASE,
    "schema_version": "release-series-request-v1",
    "channel": "all_published",
    "window_start": "1999-12-31T00:00:00.000000Z",
    "window_end": "2000-01-03T00:00:00.000000Z",
    "interval_days": 1,
    "tolerance_days": 0,
}
KSI_STATUS = """\
certification_package_overview_uri: "https://provider.example/fedramp/cpo.json"
document_version: "1.0.0"
source: "Tests"
indicators:
  KSI-CED-RAT:
    status: Implemented
    implementation: ["Quarterly training."]
    tests: ["test-training-coverage"]
"""
REGISTRY = {
    "version": 1,
    "clients": {
        "agent": {
            "client_id": "agent",
            "client_name": "Agent",
            "scope": "list_frameworks",
            "redirect_uris": [],
            "policy_uri": None,
            "tos_uri": None,
        }
    },
}


def _explanation() -> Any:
    from evidentia_ai.explain.models import PlainEnglishExplanation

    return PlainEnglishExplanation(
        framework_id="nist-800-53-rev5-moderate",
        control_id="AC-2",
        control_title="Account Management",
        plain_english="You need a documented process for creating, changing and removing user accounts.",
        why_it_matters="Accounts that nobody manages are a common way in, because old credentials keep working.",
        what_to_do=["Write the procedure down", "Review access every quarter", "Disable accounts nobody uses"],
        effort_estimate="Medium: the policy and a review every quarter.",
    )


def _risk() -> Any:
    from evidentia_core.models.risk import ImpactRating, LikelihoodRating, RiskLevel, RiskStatement, RiskTreatment

    return RiskStatement(
        asset="Portal",
        threat_source="External attacker",
        threat_event="Credential stuffing",
        vulnerability="No account deactivation",
        likelihood=LikelihoodRating.HIGH,
        likelihood_rationale="Dormant accounts.",
        impact=ImpactRating.HIGH,
        impact_rationale="Exposure of personal data.",
        risk_level=RiskLevel.HIGH,
        risk_description="An attacker could take over a dormant account.",
        recommended_controls=["AC-2"],
        remediation_priority=2,
        treatment=RiskTreatment.MITIGATE,
    )


def _assessment(*, tampered: bool = False) -> str:
    """An OSCAL Assessment Result with one piece of evidence, changed after it was hashed if ``tampered``."""
    from evidentia_core.models.finding import SecurityFinding
    from evidentia_core.oscal.exporter import gap_report_to_oscal_ar

    finding = SecurityFinding(
        title="No MFA",
        description="An account has no MFA.",
        severity="high",
        source_system="aws-config",
        control_ids=["AC-2"],
    )
    document = gap_report_to_oscal_ar(REPORT, findings=[finding])
    if tampered:
        resource = document["assessment-results"]["back-matter"]["resources"][0]
        resource["base64"]["value"] = base64.b64encode(b'{"changed": true}').decode("ascii")
    return json.dumps(document)


# ── The runs that work ─────────────────────────────────────────────

Run = Callable[[World], Case]
COMMAND_RUNS: dict[str, Run] = {}
ROUTE_RUNS: dict[str, Run] = {}


def _on(runs: dict[str, Run], name: str) -> Callable[[Callable[[World], Any]], Callable[[World], Any]]:
    """Register the function as the run of one operation. It returns the request or a whole case."""

    def register(function: Callable[[World], Any]) -> Callable[[World], Any]:
        assert name not in runs, name

        def run(world: World) -> Case:
            made = function(world)
            return made if isinstance(made, Case) else Case(made)

        runs[name] = run
        return function

    return register


def _command(name: str) -> Callable[[Callable[[World], Any]], Callable[[World], Any]]:
    return _on(COMMAND_RUNS, name)


def _route(name: str) -> Callable[[Callable[[World], Any]], Callable[[World], Any]]:
    return _on(ROUTE_RUNS, name)


def _simple(name: str, made: Callable[[World], Any]) -> None:
    """Register a run that fits on a line."""
    _on(ROUTE_RUNS if " /api/" in name else COMMAND_RUNS, name)(made)


def _at(path: str, name: str, body: Any = None, code: int | None = None, **fields: Any) -> Case:
    """A request to a path with an ID in it, which the record has to name."""
    return Case(body, path=path, code=code, fields=fields or {name: path.split("/")[4]})


# The installation
_simple("PUT /api/config", lambda w: {"organization": "Acme", "frameworks": ["soc2-tsc"]})
_simple("init", lambda w: Case(["--directory", str(w.folder / "project")], fields={"files_created": 3}))
_simple(
    "POST /api/init/commit", lambda w: Case({"organization": "Acme", "preset": "empty"}, fields={"files_created": 3})
)


@_command("mcp cimd-migrate")
def _(world: World) -> Case:
    return Case([world.file("registry.json", REGISTRY)], fields={"clients_changed": 1})


# Catalogs
@_command("catalog import")
def _(world: World) -> Case:
    return Case([world.file("catalog.json", CATALOG)], fields={"framework_id": "acme-internal"})


_simple("POST /api/catalog/import", lambda w: Case(CATALOG_IMPORT, fields={"framework_id": "acme-internal"}))
_simple("catalog remove", lambda w: Case([w.framework(), "--yes"], fields={"framework_id": "acme-internal"}))


@_route("POST /api/catalog/import-native")
def _(world: World) -> Case:
    sources = world.request.getfixturevalue("synthetic_sources")
    keys = {
        "Grundschutz++-resolved_catalog.json": "bsi-catalog",
        "LICENSE": "bsi-license",
        "README.md": "bsi-readme",
    }
    documents = [{"source_key": keys[name], "raw_utf8": raw.decode()} for name, raw in sources.items()]
    profile = "bsi-grundschutz-plus-plus-367d7750"
    return Case({"profile": profile, "documents": documents}, fields={"profile": profile})


@_route("DELETE /api/catalog/{framework_id}")
def _(world: World) -> Case:
    return Case(path=f"/api/catalog/{world.framework()}", fields={"framework_id": "acme-internal"})


# Gap analysis and risk
@_command("gap analyze")
def _(world: World) -> Case:
    arguments = ["--inventory", str(INVENTORY), "--frameworks", "soc2-tsc"]
    return Case([*arguments, "--output", str(world.folder / "out.json")], fields={"frameworks": ["soc2-tsc"]})


@_route("POST /api/gap/analyze")
def _(world: World) -> Case:
    body = {"frameworks": ["soc2-tsc"], "inventory_content": INVENTORY.read_text("utf-8"), "inventory_format": "yaml"}
    return Case(body, fields={"frameworks": ["soc2-tsc"]})


@_route("POST /api/gap/export")
def _(world: World) -> Case:
    return Case({"format": "oscal-ar", "report": REPORT.model_dump(mode="json")}, fields={"format": "oscal-ar"})


@_command("risk generate")
def _(world: World) -> Any:
    world.model_provider("risk")
    return ["--context", str(CONTEXT), "--gaps", world.report_file(), "--output", str(world.folder / "risks.json")]


@_route("POST /api/risk/generate")
def _(world: World) -> Any:
    world.model_provider("risk")
    context = world.folder / "context.yaml"
    context.write_text(CONTEXT.read_text("utf-8"), "utf-8")
    body = {"report_key": world.report_key(), "top_n": 1, "context_path": str(context)}
    return Case(body, fields={"succeeded": 1, "failed": 0, "total": 1})


@_command("explain control")
def _(world: World) -> Any:
    world.model_provider("explain")
    return ["AC-2", "--framework", "nist-800-53-rev5-moderate", "--format", "json"]


@_route("POST /api/explain/{framework}/{control_id:path}")
def _(world: World) -> Any:
    world.model_provider("explain")
    return Case(path="/api/explain/nist-800-53-rev5-moderate/AC-2")


_simple("explain cache clear", lambda w: Case(["--yes"], fields={"removed": 0}))
_simple("eval stub-smoke", lambda w: [])


@_command("eval risk-determinism")
def _(world: World) -> Any:
    world.model_provider("risk")
    # A generator that puts a new ID into each statement would not be deterministic.
    risk = _risk()
    world.monkeypatch.setattr("evidentia_ai.risk_statements.RiskStatementGenerator.generate", lambda *a, **k: risk)
    return ["--context", str(CONTEXT), "--gaps", world.report_file(), "--samples-per-prompt", "2", "--model", "stub"]


@_command("eval verify")
def _(world: World) -> Any:
    valid = SimpleNamespace(valid=True, signer_identity=None, signer_issuer=None, rekor_log_index=None, details="")
    world.monkeypatch.setattr("evidentia_eval.signing.verify_eval_result", lambda *a, **k: valid)
    return [world.file("eval.json", {})]


# Scans and releases
def _scan(name: str, sample: str, result: str) -> None:
    fixture = SCANS / sample
    # The record says that a scan is incomplete, whatever the exit code is.
    _simple(f"collect {name}", lambda w: Case(["--file", str(fixture), "--allow-incomplete"], result=result))
    _simple(
        f"POST /api/collectors/{name}/collect",
        lambda w: Case({"content": fixture.read_text("utf-8")}, result=result),
    )


_scan("nessus", "nessus-sample.nessus", "incomplete")
_scan("greenbone", "greenbone-sample.xml", "done")

RELEASE_OPTIONS = ["--owner", "Example", "--repository", "Synthetic", "--channel"]


@_command("collect release-cadence")
def _(world: World) -> Any:
    world.no_releases()
    return Case([*RELEASE_OPTIONS, "full_releases", "--persist"], fields={"repository": "Example/Synthetic"})


# Outside systems
def _push(product: str, verb: str, function: str, options: list[str], body: dict[str, Any] | None) -> None:
    @_command(f"integrations {product} {verb}")
    def command(world: World) -> Case:
        world.outside(product, function)
        return Case(["--gaps", world.report_file(), *options])

    @_route(f"POST /api/integrations/{product}/{verb}/{{report_key}}")
    def route(world: World) -> Case:
        world.outside(product, function)
        key = world.report_key()
        return Case(body, path=f"/api/integrations/{product}/{verb}/{key}", fields={"report_key": key})


AZURE = {"workspace_id": "w1", "tenant_id": "t1", "client_id": "c1"}
_push("jira", "push", "push_open_gaps", [], {})
_push("jira", "sync", "sync_report", [], None)
_push("servicenow", "push", "push_open_gaps", [], {})
_push(
    "tableau",
    "publish",
    "publish_report",
    ["--server-url", "https://tableau.example.com"],
    {"server_url": "https://93.184.216.34"},
)
_push(
    "powerbi",
    "publish",
    "publish_report",
    ["--workspace-id", "w1", "--tenant-id", "t1", "--client-id", "c1"],
    AZURE,
)


# Documents
_simple("oscal verify", lambda w: Case([w.file("ar.json", _assessment())], fields={"document": "ar.json"}))
_simple("POST /api/oscal/verify", lambda w: Case({"content": _assessment()}, fields={"digests_checked": 1}))
_simple("POST /api/traceability/emit", lambda w: THREATS)


@_command("traceability emit")
def _(world: World) -> Case:
    arguments = ["--input", world.file("matrix.yaml", THREATS), "--output", str(world.folder / "profile.json")]
    return Case(arguments, fields={"mappings": 1})


# Vendors
@_command("tprm vendor add")
def _(world: World) -> Any:
    return ["--name", "Acme", "--type", "cloud_provider", "--criticality-tier", "critical", "--owner", "o@example.com",
            "--contract-start-date", "2025-01-01"]  # fmt: skip


_simple("POST /api/tprm/vendors", lambda w: Case(VENDOR, code=201))
_simple("tprm vendor edit", lambda w: [w.vendor(), "--region", "EU"])
_simple("PUT /api/tprm/vendors/{vendor_id}", lambda w: _at(f"/api/tprm/vendors/{w.vendor()}", "vendor_id", VENDOR))
_simple("tprm vendor delete", lambda w: [w.vendor(), "--yes"])
_simple("DELETE /api/tprm/vendors/{vendor_id}", lambda w: _at(f"/api/tprm/vendors/{w.vendor()}", "vendor_id"))


# Models
@_command("model-risk model add")
def _(world: World) -> Any:
    return ["--name", "Scorer", "--purpose", "Score", "--methodology", "ml", "--vendor-or-internal", "internal",
            "--tier", "tier_1", "--owner", "ml@example.com"]  # fmt: skip


_simple("POST /api/model-risk/models", lambda w: Case(MODEL, code=201))
_simple("model-risk model edit", lambda w: [w.model(), "--owner", "new@example.com"])
_simple(
    "PUT /api/model-risk/models/{model_id}", lambda w: _at(f"/api/model-risk/models/{w.model()}", "model_id", MODEL)
)
_simple("model-risk model delete", lambda w: [w.model(), "--yes"])
_simple("DELETE /api/model-risk/models/{model_id}", lambda w: _at(f"/api/model-risk/models/{w.model()}", "model_id"))
for _document, _path in (("doc", "documentation"), ("validation-report", "validation-report")):
    _simple(f"model-risk {_document} generate", lambda w: Case([w.model()]))
    _simple(
        f"GET /api/model-risk/models/{{model_id}}/{_path}",
        lambda w, end=_path: _at(f"/api/model-risk/models/{w.model()}/{end}", "model_id"),
    )


# Governance
@_command("governance challenge add")
def _(world: World) -> Any:
    return ["--subject-model-id", NOBODY, "--challenger-role", "MRM", "--challenge-date", "2026-05-01",
            "--challenge-topic", "Features", "--challenge-substance", "None given.",
            "--challenger-email", "reviewer@example.com"]  # fmt: skip


_simple("POST /api/governance/challenges", lambda w: Case(CHALLENGE, code=201))


@_command("governance metrics add")
def _(world: World) -> Any:
    return ["--name", "Failed logins", "--description", "For each 1,000.", "--kind", "kri",
            "--direction", "higher_is_worse", "--unit", "per 1k"]  # fmt: skip


OBSERVATION = {"value": 6.0, "observed_at": "2026-05-10"}
_simple("POST /api/governance/metrics", lambda w: Case(METRIC, code=201))
_simple("governance metrics observe", lambda w: [w.metric(), "--value", "6", "--observed-at", "2026-05-10"])
_simple("governance metrics delete", lambda w: [w.metric(), "--yes"])
_simple(
    "POST /api/governance/metrics/{metric_id}/observations",
    lambda w: _at(f"/api/governance/metrics/{w.metric()}/observations", "metric_id", OBSERVATION),
)
_simple(
    "DELETE /api/governance/metrics/{metric_id}",
    lambda w: _at(f"/api/governance/metrics/{w.metric()}", "metric_id"),
)
_simple("governance workflow run", lambda w: ["--template", w.file("template.yaml", WORKFLOW)])
_simple("POST /api/governance/workflows", lambda w: Case(WORKFLOW, code=201))
ADVANCE = {"step_index": 0, "new_status": "approved", "actor": "owner@example.com"}
_simple(
    "governance workflow advance",
    lambda w: [w.workflow(), "--step", "0", "--new-status", "approved", "--actor", "owner@example.com"],
)
_simple(
    "POST /api/governance/workflows/{workflow_id}/advance",
    lambda w: _at(f"/api/governance/workflows/{w.workflow()}/advance", "workflow_id", ADVANCE),
)
_simple("governance workflow delete", lambda w: [w.workflow(), "--yes"])
_simple(
    "DELETE /api/governance/workflows/{workflow_id}",
    lambda w: _at(f"/api/governance/workflows/{w.workflow()}", "workflow_id"),
)

# Retention
_simple("retention set", lambda w: ["--classification", "sox-404"])
_simple("POST /api/retention", lambda w: Case({"classification": "sox-404"}, code=201))
_simple("retention extend", lambda w: [w.retention(), "--new-lock-until", "2099-01-01"])
_simple("retention transition", lambda w: [w.retention(), "--new-stage", "preserved"])
_simple("retention delete", lambda w: [w.retention(), "--yes"])


def _retention(world: World, end: str, body: Any = None) -> Case:
    record = world.retention()
    return Case(body, path=f"/api/retention/{record}{end}")


_simple(
    "POST /api/retention/{retention_id}/extend", lambda w: _retention(w, "/extend", {"new_lock_until": "2099-01-01"})
)
_simple(
    "POST /api/retention/{retention_id}/transition", lambda w: _retention(w, "/transition", {"new_stage": "preserved"})
)
_simple("DELETE /api/retention/{retention_id}", lambda w: _retention(w, ""))

# POA&M
_simple("poam create", lambda w: ["--from-gap-report", w.report_file()])
_simple("POST /api/poam/items", lambda w: Case(POAM, code=201))
_simple("poam update", lambda w: [w.poam(), "--assigned-to", "owner@example.com"])
_simple("poam delete", lambda w: [w.poam(), "--yes"])
_simple(
    "PUT /api/poam/items/{poam_id}",
    lambda w: Case({**POAM, "assigned_to": "owner@example.com"}, path=f"/api/poam/items/{w.poam()}"),
)
_simple("DELETE /api/poam/items/{poam_id}", lambda w: Case(path=f"/api/poam/items/{w.poam()}"))
_simple("poam milestone add", lambda w: [w.poam(), "--target-date", "2099-06-30", "--description", "Deliver it"])
_simple(
    "POST /api/poam/items/{poam_id}/milestones",
    lambda w: Case(MILESTONE, path=f"/api/poam/items/{w.poam()}/milestones"),
)
_simple("poam milestone update", lambda w: [*w.milestone(), "--status", "completed"])


@_route("PATCH /api/poam/items/{poam_id}/milestones/{milestone_id}")
def _(world: World) -> Case:
    poam, milestone = world.milestone()
    return Case({"status": "completed"}, path=f"/api/poam/items/{poam}/milestones/{milestone}")


# Continuous monitoring
@_command("conmon watch")
def _(world: World) -> Case:
    from evidentia_core.conmon import daemon

    poll = daemon.poll_once

    def last_poll(config: Any) -> Any:
        signal.raise_signal(signal.SIGINT)  # Ctrl+C, which the command answers by ending after this poll
        return poll(config)

    world.monkeypatch.setattr(daemon, "poll_once", last_poll)
    return Case(["--state-file", world.file("state.yaml", "")])


CYCLE = {"slug": "nist-800-53-rev5-ca7", "when": "2026-07-01"}
_simple("POST /api/conmon/mark-completed", lambda w: CYCLE)


@_command("conmon mark-completed")
def _(world: World) -> Any:
    return [CYCLE["slug"], "--when", CYCLE["when"], "--state-file", str(world.folder / "state.yaml")]


@_command("conmon ksi")
def _(world: World) -> Case:
    arguments = ["--status-file", world.file("ksi.yaml", KSI_STATUS), "--out", str(world.folder / "sdr.json")]
    return Case(arguments, fields={"indicators": 1})


@_command("conmon series")
def _(world: World) -> Case:
    world.series_evidence()
    slug, since, until = SERIES.values()
    return Case([slug, "--since", since, "--until", until], fields={"slug": slug, "verdict": "continuous"})


@_route("POST /api/conmon/series")
def _(world: World) -> Case:
    world.series_evidence()
    return Case(SERIES, fields={"slug": SERIES["slug"], "verdict": "continuous"})


@_command("conmon release-series")
def _(world: World) -> Case:
    world.release_evidence()
    window = ["--window-start", RELEASE_SERIES["window_start"], "--window-end", RELEASE_SERIES["window_end"]]
    arguments = [*RELEASE_OPTIONS, "all_published", *window, "--interval-days", "1", "--tolerance-days", "0"]
    return Case(arguments, fields={"repository": "Example/Synthetic", "verdict": "continuous"})


# AI governance
_simple(
    "ai-gov register",
    lambda w: ["--descriptor", w.file("system.yaml", DESCRIPTOR), "--provider", "acme-ai", "--owner", "hr-team"],
)
_simple("POST /api/ai-gov/register", lambda w: AI_SYSTEM)
_simple("ai-gov update", lambda w: [w.system(), "--owner", "new-team"])
_simple("PUT /api/ai-gov/systems/{system_id}", lambda w: Case({"owner": "b"}, path=f"/api/ai-gov/systems/{w.system()}"))
_simple("ai-gov retire", lambda w: [w.system()])
_simple("DELETE /api/ai-gov/systems/{system_id}", lambda w: Case(path=f"/api/ai-gov/systems/{w.system()}"))


def _system(verb: str, options: list[str], body: dict[str, Any] | None) -> None:
    if verb != "retire":
        _simple(f"ai-gov {verb}", lambda w: [w.system(), *options])
    _simple(
        f"POST /api/ai-gov/systems/{{system_id}}/{verb}",
        lambda w: Case(body, path=f"/api/ai-gov/systems/{w.system()}/{verb}"),
    )


IMPACT = {"confidentiality": "moderate", "integrity": "high", "availability": "low"}
_system("retire", [], None)
_system("categorize-fips", [part for name, value in IMPACT.items() for part in (f"--{name}", value)], IMPACT)
_system("set-omb-impact", ["--category", "neither"], {"category": "neither"})
_system("set-high-impact", ["--determination", "not_high_impact"], {"determination": "not_high_impact"})


def _assessed(world: World) -> str:
    """A practice belongs to an assessment, so that has to be there first."""
    system = world.system()
    world.create(f"/api/ai-gov/systems/{system}/set-high-impact", {"determination": "high_impact"})
    return system


_simple("ai-gov set-practice", lambda w: [_assessed(w), "--practice", "human_training", "--status", "implemented"])
_simple(
    "POST /api/ai-gov/systems/{system_id}/set-practice",
    lambda w: Case(
        {"practice": "human_training", "status": "implemented"},
        path=f"/api/ai-gov/systems/{_assessed(w)}/set-practice",
    ),
)
PHASE = {"phase": "solicitation_development", "status": "in_progress"}
_simple("ai-gov acquisition register", lambda w: ["Translation service"])
_simple("POST /api/ai-gov/acquisitions", lambda w: {"name": "Translation service"})
_simple(
    "ai-gov acquisition set-phase",
    lambda w: [w.acquisition(), "--phase", PHASE["phase"], "--status", PHASE["status"]],
)
_simple(
    "POST /api/ai-gov/acquisitions/{acquisition_id}/set-phase",
    lambda w: Case(PHASE, path=f"/api/ai-gov/acquisitions/{w.acquisition()}/set-phase"),
)

# Evidence
_simple("evidence save", lambda w: [w.file("artifact.yaml", EVIDENCE)])
_simple("POST /api/evidence", lambda w: Case(EVIDENCE, code=201))


# These two take only a caller whom an AuthProvider named.
@_route("POST /api/collect/release-cadence")
def _(world: World) -> Case:
    world.no_releases()
    return Case(POLL, fields={"repository": "Example/Synthetic"})


@_route("POST /api/conmon/release-series")
def _(world: World) -> Case:
    world.release_evidence()
    return Case(RELEASE_SERIES, fields={"repository": "Example/Synthetic", "verdict": "continuous"})


# ── The tests ──────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _own_installation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """A folder for every store, no policy, and no configuration file from further up."""
    monkeypatch.chdir(tmp_path)
    for store in STORES:
        monkeypatch.setenv(f"EVIDENTIA_{store}_DIR", str(tmp_path / store.lower()))
    for name, file in {
        "STATE_FILE": "state.yaml",
        "DAEMON_STATUS_FILE": "status.json",
        "DAEMON_HISTORY_FILE": "history.jsonl",
        "ALERT_DEDUP_FILE": "dedup.json",
    }.items():
        monkeypatch.setenv(f"EVIDENTIA_CONMON_{name}", str(tmp_path / file))
    for name in ("POLICY_FILE", "IDENTITY", "TENANT"):
        monkeypatch.delenv(f"EVIDENTIA_RBAC_{name}", raising=False)
    monkeypatch.setattr(_rbac_lifecycle, "_OVERRIDE_IDENTITY", None)
    monkeypatch.setattr(typer.core, "rich", None, raising=False)
    from evidentia_core.catalogs.registry import FrameworkRegistry

    _rbac_lifecycle._reset_rbac_cache()
    _reset_for_tests()
    FrameworkRegistry.reset_instance()
    yield
    _rbac_lifecycle._reset_rbac_cache()
    _reset_for_tests()
    FrameworkRegistry.reset_instance()


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> World:
    return World(tmp_path, monkeypatch, request)


Records = Callable[[], list[dict[str, Any]]]


@pytest.fixture
def records(caplog: pytest.LogCaptureFixture) -> Records:
    """Return the records of operations since the last call, and check that none of them says too much."""
    caplog.set_level(logging.INFO)

    def read() -> list[dict[str, Any]]:
        found = [record.ecs_record for record in caplog.records if hasattr(record, "ecs_record")]
        for record in found:
            text = json.dumps(record, default=str)
            assert SECRET not in text
            assert len(text) < 5000, "a record this long holds a document"
        caplog.clear()
        outcomes = {event.value for row in OPERATIONS for event in (*row.events, row.failure) if event}
        return [record for record in found if record["event"]["action"] in outcomes]

    return read


def _check(record: dict[str, Any], operation: str, result: str) -> None:
    """Check what every record has in common."""
    row = COMMANDS.get(operation) or ROUTES[operation]
    evidentia = record["evidentia"]
    assert evidentia["operation"] == operation
    assert evidentia["caller"]["kind"], "the record does not say who called"
    outcome = {"done": "success", "incomplete": "unknown", "not_verified": "unknown"}.get(result, "failure")
    assert record["event"]["outcome"] == outcome
    assert record["event"]["action"] in {event.value for event in (*row.events, row.failure) if event}
    # Code that writes the event itself does not repeat its outcome as a result.
    assert evidentia.get("result", result) == result


def _invoke(name: str, case: Case) -> CliResult:
    assert isinstance(case.request, list)
    return CliRunner().invoke(cli, [*name.split(), *case.request], input=case.answer)


def _send(client: TestClient, route: str, case: Case) -> Response:
    method, _, template = route.partition(" ")
    path = case.path or template
    assert "{" not in path, path
    if case.request is None:
        return client.request(method, path)
    return client.request(method, path, json=case.request)


def test_every_operation_with_a_record_is_run() -> None:
    assert COMMAND_RUNS.keys() == COMMANDS_WITH_A_RECORD.keys()
    assert ROUTE_RUNS.keys() == ROUTES_WITH_A_RECORD.keys()


def test_every_operation_that_changes_something_has_a_record() -> None:
    without = [row.command or row.routes for row in OPERATIONS if row.action in {"write", "admin"} and not row.events]
    assert without == []
    reads = {row.command or row.routes[0] for row in OPERATIONS if row.action not in {"write", "admin"} and row.events}
    assert reads == READS_WITH_A_RECORD


@pytest.mark.parametrize("name", sorted(COMMANDS_WITH_A_RECORD))
def test_a_command_that_works_leaves_one_record(name: str, world: World, records: Records) -> None:
    case = COMMAND_RUNS[name](world)
    records()

    done = _invoke(name, case)

    assert done.exit_code == (case.code or 0), (done.output, done.exception)
    [record] = records()
    _check(record, name, case.result)
    assert record["evidentia"].items() >= case.fields.items()
    assert record["evidentia"]["caller"]["kind"] == "command_line"


@pytest.mark.parametrize("route", sorted(ROUTES_WITH_A_RECORD))
def test_a_request_that_works_leaves_one_record(route: str, world: World, records: Records) -> None:
    case = ROUTE_RUNS[route](world)
    if route in {"POST /api/collect/release-cadence", "POST /api/conmon/release-series"}:
        _sign_in(world.client, Role.EDITOR)
    records()

    done = _send(world.client, route, case)

    assert done.status_code == case.code if case.code else done.is_success, done.text
    [record] = records()
    _check(record, route, case.result)
    assert record["evidentia"].items() >= case.fields.items()


def _sign_in(client: TestClient, role: Role) -> None:
    """Give the server a provider and a policy, and the client the credential."""
    from evidentia_api._release_cadence_authority import _record_policy
    from evidentia_core.plugins.auth import AuthProvider, AuthResult

    class Provider(AuthProvider):
        def authenticate(self, *, authorization_header: str | None) -> AuthResult:
            known = authorization_header == f"Bearer {SECRET}"
            return AuthResult(authenticated=known, principal="alice" if known else None)

        def name(self) -> str:
            return "test"

    policy = RBACPolicy(identities={"alice": role}, default_role=Role.DENY)
    client.app.state.auth_provider = Provider()  # type: ignore[attr-defined]
    client.app.state.rbac_policy = policy  # type: ignore[attr-defined]
    _record_policy(client.app, policy, "loaded")  # type: ignore[arg-type]
    client.headers["Authorization"] = f"Bearer {SECRET}"


def _somewhere(template: str) -> str:
    """Fill the parameters of a path with an ID that nobody has."""
    return re.sub(r"\{report_key\}", "0" * 16, re.sub(r"\{(?!report_key)[^}]*\}", NOBODY, template))


def test_a_refused_command_leaves_one_record(monkeypatch: pytest.MonkeyPatch, records: Records) -> None:
    monkeypatch.setattr(_rbac, "get_rbac_policy", lambda: RBACPolicy(default_role=Role.DENY))
    commands = dict(leaf_commands(get_command(cli)))
    for name in COMMANDS_WITH_A_RECORD:
        command = commands[name]
        with pytest.raises(typer.Exit), command.context_class(command).scope():
            command.callback()
        [record] = records()
        _check(record, name, "refused")


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("eval stub-smoke", lambda w: ["--output", str(w.folder / "eval.json"), "--sign"]),
        ("traceability emit", lambda w: [*COMMAND_RUNS["traceability emit"](w).request, "--sign-with-sigstore"]),
    ],
)
def test_a_signature_that_a_reader_may_not_make_leaves_one_record(
    name: str, arguments: Callable[[World], list[str]], world: World, records: Records
) -> None:
    case = Case(arguments(world))
    world.monkeypatch.setattr(_rbac, "get_rbac_policy", lambda: RBACPolicy(default_role=Role.READER))

    assert _invoke(name, case).exit_code == 77

    [record] = records()
    _check(record, name, "refused")
    assert record["evidentia"]["result"] == "refused"


@pytest.mark.parametrize("signed_in", [False, True])
def test_a_refused_request_leaves_one_record(signed_in: bool, world: World, records: Records) -> None:
    _sign_in(world.client, Role.DENY)
    if not signed_in:
        del world.client.headers["Authorization"]
    for route in ROUTES_WITH_A_RECORD:
        method, _, template = route.partition(" ")
        answer = world.client.request(method, _somewhere(template), json={})
        assert answer.status_code == (403 if signed_in else 401), route
        [record] = records()
        _check(record, route, "refused")
        assert record["evidentia"]["status_code"] == answer.status_code
        caller = {"kind": "authenticated", "identity": "alice"} if signed_in else {"kind": "unauthenticated"}
        assert record["evidentia"]["caller"].items() >= caller.items()


@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_every_event_of_a_refused_request_names_the_caller(
    method: str, world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The check itself reports a refusal inside a tenant, before any route runs."""
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "tenants: {acme: {identities: {}, default_role: deny}}\ndefault_tenant: acme\ncross_tenant_admin_role: admin\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("EVIDENTIA_RBAC_POLICY_FILE", str(policy))
    caplog.set_level(logging.INFO)
    client = world.client
    caplog.clear()
    assert client.request(method, "/api/poam/items/any").status_code == 403

    events = [record.ecs_record for record in caplog.records if hasattr(record, "ecs_record")]
    assert "evidentia.rbac.tenant_boundary_crossed" in {event["event"]["action"] for event in events}
    assert all(event["evidentia"].get("caller") for event in events), events


def test_a_request_that_cannot_work_leaves_one_record(world: World, records: Records) -> None:
    _sign_in(world.client, Role.ADMIN)
    for route in ROUTES_WITH_A_RECORD:
        method, _, template = route.partition(" ")
        content = None if method in {"GET", "DELETE"} else b"["
        answer = world.client.request(
            method, _somewhere(template), content=content, headers={"Content-Type": "application/json"}
        )
        if route == "DELETE /api/ai-gov/systems/{system_id}":
            assert answer.json()["removed"] is False
        else:
            assert answer.status_code >= 400, route
        [record] = records()
        _check(record, route, "failed")
        assert record["evidentia"]["status_code"] == answer.status_code


COMMANDS_THAT_CANNOT_WORK: dict[str, Run] = {
    "catalog remove": lambda w: Case(["nothing", "--yes"], code=1, result="failed"),
    "gap analyze": lambda w: Case(
        ["--inventory", str(INVENTORY), "--frameworks", "nothing", "--output", str(w.folder / "out.json")],
        code=1,
        result="failed",
    ),
    "tprm vendor edit": lambda w: Case([NOBODY, "--region", "EU"], code=1, fields={"vendor_id": NOBODY}),
    "tprm vendor add": lambda w: Case(["--name", "Acme"], code=2),
    "model-risk doc generate": lambda w: Case([NOBODY], code=1),
    "poam delete": lambda w: Case([NOBODY, "--yes"], code=1),
    "retention extend": lambda w: Case([w.retention(), "--new-lock-until", "1999-01-01"], code=1),
    "governance metrics delete": lambda w: Case([NOBODY, "--yes"], code=1),
    "ai-gov retire": lambda w: Case([NOBODY], code=1),
    "conmon mark-completed": lambda w: Case(
        ["nothing", "--when", "2026-07-01", "--state-file", str(w.folder / "state.yaml")], code=2
    ),
    "conmon ksi": lambda w: Case(
        ["--status-file", w.file("ksi.yaml", "[]"), "--out", str(w.folder / "sdr.json")], code=2
    ),
    # Click checks most arguments before the command runs. This check is in the command.
    "oscal verify": lambda w: Case([w.file("ar.json", "{}"), "--expected-identity", "a@example.com"], code=2),
}


@pytest.mark.parametrize("name", sorted(COMMANDS_THAT_CANNOT_WORK))
def test_a_command_that_cannot_work_leaves_one_record(name: str, world: World, records: Records) -> None:
    case = COMMANDS_THAT_CANNOT_WORK[name](world)
    records()

    done = _invoke(name, case)

    assert done.exit_code == case.code, (done.output, done.exception)
    [record] = records()
    _check(record, name, "failed")
    assert record["evidentia"].items() >= case.fields.items()


def _stub_smoke_without_a_folder(world: World) -> list[str]:
    return ["--output", str(world.folder / "missing" / "eval.json")]


def _stub_smoke_without_a_credential(world: World) -> list[str]:
    from evidentia_core.oscal.sigstore import SigstoreSigningError

    def sign(*_: Any, **__: Any) -> None:
        raise SigstoreSigningError("no OIDC credential")

    world.monkeypatch.setattr("evidentia_core.oscal.sigstore.sign_file", sign)
    return ["--output", str(world.folder / "eval.json"), "--sign"]


def _risk_determinism_without_a_folder(world: World) -> list[str]:
    case = COMMAND_RUNS["eval risk-determinism"](world)
    assert isinstance(case.request, list)
    return [*case.request, "--output", str(world.folder / "missing" / "eval.json")]


def _poam_create_with_a_full_disk(world: World) -> list[str]:
    from evidentia_core.poam_store import create_poam

    saved: list[str] = []

    def create(gap: ControlGap) -> tuple[ControlGap, bool]:
        if saved:
            raise OSError("no space left")
        saved.append(gap.id)
        return create_poam(gap)

    world.monkeypatch.setattr("evidentia.cli.poam.create_poam", create)
    report = REPORT.model_copy(update={"gaps": [_gap(), _gap()]})
    return ["--from-gap-report", world.file("two.json", report.model_dump_json())]


def _watch_that_is_interrupted(world: World) -> list[str]:
    def stop(*_: Any, **__: Any) -> None:
        raise KeyboardInterrupt

    world.monkeypatch.setattr("evidentia_core.conmon.daemon.poll_once", stop)
    return ["--state-file", world.file("state.yaml", "")]


@pytest.mark.parametrize(
    ("name", "prepare", "error", "result"),
    [
        ("eval stub-smoke", _stub_smoke_without_a_folder, "FileNotFoundError", "failed"),
        ("eval stub-smoke", _stub_smoke_without_a_credential, "SigstoreSigningError", "failed"),
        ("eval risk-determinism", _risk_determinism_without_a_folder, "FileNotFoundError", "failed"),
        ("poam create", _poam_create_with_a_full_disk, "OSError", "failed"),
        ("conmon watch", _watch_that_is_interrupted, "KeyboardInterrupt", "cancelled"),
    ],
)
def test_a_command_that_breaks_after_its_event_leaves_a_second_record(
    name: str, prepare: Callable[[World], list[str]], error: str, result: str, world: World, records: Records
) -> None:
    """The first event says that the work is done. Without another one, nobody learns that the rest failed."""
    arguments = prepare(world)
    records()

    done = _invoke(name, Case(arguments))

    assert done.exit_code != 0, done.output
    first, last = records()
    _check(first, name, "done")
    _check(last, name, result)
    assert last["evidentia"]["result"] == result
    assert last["error"] == {"type": error}
    if name == "poam create":
        assert last["evidentia"].items() >= {"created": 1, "source_report_id": REPORT.id}.items()


@pytest.mark.parametrize(("samples", "code", "result"), [("1", 5, "not_verified"), ("2", 0, "done")])
def test_a_check_of_nothing_is_not_recorded_as_a_success(
    samples: str, code: int, result: str, world: World, records: Records
) -> None:
    """One sample has nothing to be compared with, although the event of the run says success."""
    case = COMMAND_RUNS["eval risk-determinism"](world)
    assert isinstance(case.request, list)
    arguments = [*case.request, "--samples-per-prompt", samples]

    assert _invoke("eval risk-determinism", Case(arguments)).exit_code == code
    _check(records()[-1], "eval risk-determinism", result)


CONFIRMED = {
    "catalog remove": World.framework,
    "tprm vendor delete": World.vendor,
    "model-risk model delete": World.model,
    "governance metrics delete": World.metric,
    "governance workflow delete": World.workflow,
    "retention delete": World.retention,
    "poam delete": World.poam,
    "explain cache clear": None,
}


@pytest.mark.parametrize("answer", ["n\n", ""])
@pytest.mark.parametrize("name", sorted(CONFIRMED))
def test_a_deletion_that_nobody_confirmed_is_cancelled(name: str, answer: str, world: World, records: Records) -> None:
    make = CONFIRMED[name]
    case = Case([make(world)] if make else [], answer=answer)
    records()

    done = _invoke(name, case)

    assert done.exit_code == (0 if answer else 1), (done.output, done.exception)
    [record] = records()
    _check(record, name, "cancelled")


def test_no_command_deletes_without_a_confirmation_test() -> None:
    commands = dict(leaf_commands(get_command(cli)))
    asking = {name for name, command in commands.items() if any("--yes" in option.opts for option in command.params)}
    assert asking == CONFIRMED.keys()


@pytest.mark.parametrize(
    ("made", "code", "result"),
    [
        (lambda: _assessment(tampered=True), 3, "gate_failed"),
        (lambda: json.dumps({"assessment-results": {}}), 5, "not_verified"),
        (lambda: "no JSON", 1, "failed"),
    ],
    ids=["tampered", "nothing to check", "unreadable"],
)
def test_the_record_of_a_verification_holds_the_verdict(
    made: Callable[[], str], code: int, result: str, world: World, records: Records
) -> None:
    done = _invoke("oscal verify", Case([world.file("ar.json", made())]))
    assert done.exit_code == code, done.output
    [record] = records()
    _check(record, "oscal verify", result)

    # The answer of the route is 200 whatever the verdict is, except for something that is no document.
    answer = world.client.post("/api/oscal/verify", json={"content": made()})
    assert answer.status_code == (400 if result == "failed" else 200)
    [record] = records()
    _check(record, "POST /api/oscal/verify", result)


@pytest.mark.parametrize(
    ("product", "verb", "function"),
    [("jira", "push", "push_open_gaps"), ("jira", "sync", "sync_report"), ("servicenow", "push", "push_open_gaps")],
)
def test_a_push_with_errors_failed(product: str, verb: str, function: str, world: World, records: Records) -> None:
    world.outside(product, function, errored=2)

    done = _invoke(f"integrations {product} {verb}", Case(["--gaps", world.report_file()]))
    assert done.exit_code == 1, done.output
    [record] = records()
    _check(record, f"integrations {product} {verb}", "failed")
    assert record["evidentia"]["errored"] == 2

    answer = world.client.post(f"/api/integrations/{product}/{verb}/{world.report_key()}", json={})
    assert answer.status_code == 200
    [record] = records()
    _check(record, f"POST /api/integrations/{product}/{verb}/{{report_key}}", "failed")
    assert record["evidentia"]["errored"] == 2


@pytest.mark.parametrize(("failing", "result"), [((), "done"), ((1,), "incomplete"), ((0, 1), "failed")])
def test_the_record_of_risk_statements_counts_the_ones_that_failed(
    failing: tuple[int, ...], result: str, world: World, records: Records
) -> None:
    def answer(*_: Any, **__: Any) -> Any:
        asked.append(None)
        if len(asked) - 1 in failing:
            raise RuntimeError(f"cannot use {SECRET}")
        return _risk()

    asked: list[None] = []
    world.monkeypatch.setattr("evidentia_ai.risk_statements.RiskStatementGenerator.generate", answer)
    gaps = [_gap(), _gap()]
    report = world.file("two.json", REPORT.model_copy(update={"gaps": gaps}).model_dump_json())
    output = world.folder / "risks.json"

    done = _invoke("risk generate", Case(["--context", str(CONTEXT), "--gaps", report, "--output", str(output)]))

    assert done.exit_code == 0, (done.output, done.exception)
    assert len(json.loads(output.read_text("utf-8"))) == 2 - len(failing)
    [record] = records()
    _check(record, "risk generate", result)
    counts = {"total": 2, "succeeded": 2 - len(failing), "failed": len(failing)}
    assert record["evidentia"].items() >= counts.items()


def test_a_series_with_a_gap_failed_its_gate(world: World, records: Records) -> None:
    from evidentia_core.evidence_store import list_lineages

    world.series_evidence()
    store = world.folder / "evidence_store"
    for artifact in store.rglob("v1.json"):
        if json.loads(artifact.read_text("utf-8"))["content"] == {"week": 1}:
            artifact.unlink()
    assert len(list_lineages(store)) >= 3
    records()

    slug, since, until = SERIES.values()
    assert _invoke("conmon series", Case([slug, "--since", since, "--until", until])).exit_code == 3
    [record] = records()
    _check(record, "conmon series", "gate_failed")

    assert world.client.post("/api/conmon/series", json=SERIES).json()["series"]["verdict"] == "gapped"
    [record] = records()
    _check(record, "POST /api/conmon/series", "gate_failed")


@pytest.mark.parametrize("name", ["nessus", "greenbone"])
def test_a_scan_that_is_not_stored_leaves_no_record(name: str, world: World, records: Records) -> None:
    fixture = next(path for path in SCANS.iterdir() if path.name.startswith(f"{name}-sample"))
    done = _invoke(f"collect {name}", Case(["--file", str(fixture), "--no-save-evidence", "--allow-incomplete"]))
    assert done.exit_code == 0, done.output
    body = {"content": fixture.read_text("utf-8"), "save_evidence": False}
    assert world.client.post(f"/api/collectors/{name}/collect", json=body).status_code == 200
    assert records() == []


def test_a_second_poam_create_on_the_same_report_leaves_no_record(world: World, records: Records) -> None:
    again = Case(["--from-gap-report", world.report_file()])
    assert _invoke("poam create", again).exit_code == 0
    [created] = records()
    _check(created, "poam create", "done")

    assert _invoke("poam create", again).exit_code == 0

    assert records() == []


def test_a_poam_create_that_the_filter_leaves_empty_leaves_no_record(world: World, records: Records) -> None:
    low = _gap().model_copy(update={"gap_severity": "low"})
    report = REPORT.model_copy(update={"gaps": [low]})
    done = _invoke("poam create", Case(["--from-gap-report", world.file("low.json", report.model_dump_json())]))

    assert done.exit_code == 0, done.output
    assert records() == []


@pytest.mark.parametrize("valid", [0, 1])
def test_a_poam_create_that_drops_a_gap_is_incomplete(valid: int, world: World, records: Records) -> None:
    gaps = [_gap().model_copy(update={"id": "not-an-id"}), *[_gap() for _ in range(valid)]]
    report = REPORT.model_copy(update={"gaps": gaps})
    done = _invoke("poam create", Case(["--from-gap-report", world.file("odd.json", report.model_dump_json())]))

    assert done.exit_code == 0, done.output
    *created, last = records()
    assert len(created) == valid
    _check(last, "poam create", "incomplete")
    expected = {"result": "incomplete", "created": valid, "malformed": 1, "source_report_id": REPORT.id}
    assert last["evidentia"].items() >= expected.items()


@pytest.mark.parametrize(("error", "result"), [(None, "done"), (OSError("no space left"), "incomplete")])
def test_the_record_of_an_analysis_says_whether_the_report_was_stored(
    error: OSError | None, result: str, world: World, records: Records
) -> None:
    """`gap diff` and the web interface read the store, so an analysis that is not in it is missing there."""
    case = COMMAND_RUNS["gap analyze"](world)
    if error:

        def save(*_: Any, **__: Any) -> None:
            raise error

        world.monkeypatch.setattr("evidentia_core.gap_store.save_report", save)

    done = _invoke("gap analyze", case)

    assert done.exit_code == 0, done.output
    [record] = records()
    _check(record, "gap analyze", result)
    assert record["evidentia"]["result"] == result
    assert record["evidentia"]["stored"] is (error is None)


def test_a_preview_leaves_no_record(world: World, records: Records) -> None:
    done = _invoke("mcp cimd-migrate", Case([world.file("registry.json", REGISTRY), "--dry-run"]))
    assert done.exit_code == 0, done.output
    assert records() == []


@pytest.mark.parametrize(("threshold", "code", "result"), [("0.5", 0, "done"), ("0.95", 3, "gate_failed")])
def test_the_record_of_an_evaluation_holds_the_verdict(
    threshold: str, code: int, result: str, world: World, records: Records
) -> None:
    """One statement of six is different. Whether that is good enough depends on the threshold."""
    arguments = ["--context", str(CONTEXT), "--gaps", world.report_file(), "--samples-per-prompt", "6"]
    same = _risk()
    other = same.model_copy(update={"asset": "Something else"})
    answers = iter([same, same, same, same, same, other])
    world.monkeypatch.setattr(
        "evidentia_ai.risk_statements.RiskStatementGenerator.generate", lambda *a, **k: next(answers)
    )
    done = _invoke("eval risk-determinism", Case([*arguments, "--fail-on-determinism-rate-below", threshold]))
    assert done.exit_code == code, (done.output, done.exception)
    assert "determinism violations: 1" in done.output
    [record] = records()
    _check(record, "eval risk-determinism", result)
    assert record["evidentia"]["determinism_threshold"] == float(threshold)


@pytest.mark.parametrize("what", ["risk", "explain"])
def test_a_stream_that_ends_with_an_error_failed(what: str, world: World, records: Records) -> None:
    """The status of a stream is 200 before the first statement is asked for."""

    def broken(*_: Any, **__: Any) -> Any:
        raise RuntimeError(f"cannot use {SECRET}")

    if what == "explain":
        world.monkeypatch.setattr("evidentia_ai.explain.ExplanationGenerator.generate", broken)
        route, path, body = (
            "POST /api/explain/{framework}/{control_id:path}",
            "/api/explain/nist-csf-2.0/GV.OC-01",
            None,
        )
    else:
        route, path = "POST /api/risk/generate", "/api/risk/generate"
        body = {"report_key": world.report_key(), "top_n": 1}
    answer = world.client.post(path, json=body)
    assert answer.status_code == 200
    assert '"phase": "error"' in answer.text
    [record] = records()
    _check(record, route, "failed")


def test_a_broken_configuration_file_is_recorded_with_the_caller(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    """The file is read before the command starts, so there is no operation yet, and no record of one."""
    world.file("evidentia.yaml", "organization: [")
    caplog.set_level(logging.INFO)
    done = CliRunner().invoke(cli, ["--rbac-identity", "alice", "--rbac-tenant", "acme", "poam", "delete", NOBODY])
    assert done.exit_code == 1, done.output
    [record] = [record.ecs_record for record in caplog.records if hasattr(record, "ecs_record")]
    assert record["event"]["action"] == "evidentia.config.invalid"
    assert record["evidentia"]["caller"] == {"kind": "command_line", "identity": "alice@@acme"}
    assert record["user"] == {"id": "alice@@acme"}
    assert "operation" not in record["evidentia"]


DOCUMENT = "Somebody's whole document. " * 9_000


@pytest.mark.parametrize(
    ("route", "body"),
    [
        ("POST /api/governance/workflows", {**WORKFLOW, "name": DOCUMENT}),
        ("POST /api/governance/challenges", {**CHALLENGE, "challenge_topic": DOCUMENT}),
    ],
)
def test_a_request_cannot_put_a_document_into_the_log(
    route: str, body: dict[str, Any], world: World, records: Records, caplog: pytest.LogCaptureFixture
) -> None:
    done = _send(world.client, route, Case(body))
    assert done.is_success, done.text[:500]
    assert max(len(line) for line in caplog.text.splitlines()) < 2000
    [record] = records()  # it checks the length of the record
    _check(record, route, "done")
    assert "Somebody's whole document." in record["message"]


def test_a_command_cannot_put_a_document_into_the_log(
    world: World, records: Records, caplog: pytest.LogCaptureFixture
) -> None:
    template = world.file("template.yaml", {**WORKFLOW, "name": DOCUMENT})
    done = _invoke("governance workflow run", Case(["--template", template]))
    assert done.exit_code == 0, done.output[:500]
    assert max(len(line) for line in caplog.text.splitlines()) < 2000
    [record] = records()
    _check(record, "governance workflow run", "done")


def test_an_identity_cannot_put_a_document_into_the_log(world: World, records: Records) -> None:
    arguments = ["--rbac-identity", DOCUMENT, "poam", "delete", NOBODY, "--yes"]
    assert CliRunner().invoke(cli, arguments).exit_code == 1
    [record] = records()
    _check(record, "poam delete", "failed")
    assert record["evidentia"]["caller"]["identity"] == record["user"]["id"]
    assert record["user"]["id"].startswith("Somebody's whole document.")


def test_an_operation_that_only_shows_something_leaves_no_record(world: World, records: Records) -> None:
    assert _invoke("poam list", Case([])).exit_code == 0
    assert world.client.get("/api/poam/items").status_code == 200
    assert world.client.get("/api/health").status_code == 200
    assert records() == []


def test_a_request_that_breaks_is_recorded_by_the_class_of_the_error(world: World, records: Records) -> None:
    def broken(*_: Any, **__: Any) -> Any:
        raise RuntimeError(f"cannot use {SECRET}")

    world.monkeypatch.setattr("evidentia_api.routers.tprm.save_vendor", broken)
    client = loopback_client(world.client.app, raise_server_exceptions=False)
    assert client.post("/api/tprm/vendors", json=VENDOR).status_code == 500
    [record] = records()
    _check(record, "POST /api/tprm/vendors", "failed")
    assert record["error"] == {"type": "RuntimeError"}


def test_a_mounted_application_and_a_prefix_are_recognized(world: World, records: Records) -> None:
    from fastapi import FastAPI

    outer = FastAPI()
    outer.mount("/grc", world.client.app)
    assert loopback_client(outer).post("/grc/api/tprm/vendors", json=VENDOR).status_code == 201
    [record] = records()
    _check(record, "POST /api/tprm/vendors", "done")
