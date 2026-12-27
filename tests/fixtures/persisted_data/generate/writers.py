"""Write one small synthetic data set per store with the installed release.

``record.py`` calls each writer with the empty ``data`` directory of its store.
Everything goes through the release: its command line, its API or the library
functions behind them. The exceptions are the files an operator writes by hand;
those writers say so.

The names are invented. Between them the records fill in every field and use
every enum value that the release knows. ``record.py`` stops at an exception
that ``inventory.json`` does not name.
"""

from __future__ import annotations

import csv
import io
import json
import os
import shutil
from collections.abc import Callable, Iterable
from datetime import UTC, date, datetime, timedelta
from enum import Enum
from itertools import zip_longest
from pathlib import Path
from typing import Any, get_args
from unittest import mock
from uuid import UUID

import yaml
from pydantic import BaseModel
from readers import TENANT
from typer.testing import CliRunner

Writer = Callable[[Path], None]

WRITERS: dict[str, Writer] = {}

NOTE = "Prüfung abgeschlossen, 確認済み."
FRAMEWORK = "example-baseline"
MODEL = "example-model"
SHA256 = "0123456789abcdef" * 4


def writer(store: str) -> Callable[[Writer], Writer]:
    """Register the writer of one store under its name in ``inventory.json``."""

    def register(function: Writer) -> Writer:
        WRITERS[store] = function
        return function

    return register


def pick(values: type[Enum], index: int) -> Any:
    """Walk through an enum and start over at its end."""
    members = list(values)
    return members[index % len(members)]


def widest(*enums: type[Enum]) -> range:
    """Enough steps to use every value of the longest enum."""
    return range(max(len(values) for values in enums))


def complete[M: BaseModel](model: M, *empty: str) -> M:
    """Refuse a record that leaves a field empty or at its default.

    ``empty`` names the fields that cannot be filled in here. A field that a
    later release adds stops the recording until its writer fills it in.
    """
    for name, field in type(model).model_fields.items():
        value = getattr(model, name)
        if name not in empty and (value in (None, "", [], {}) or value == field.default):
            raise ValueError(f"{type(model).__name__}.{name} has no value of its own")
        nested = value.values() if isinstance(value, dict) else value if isinstance(value, list) else [value]
        for item in nested:
            if isinstance(item, BaseModel):
                complete(item, *empty)
    return model


def cli(*arguments: str | Path) -> str:
    """Run one command of the installed release and return what it printed."""
    from evidentia.cli.main import app

    result = CliRunner().invoke(app, [str(argument) for argument in arguments])
    if result.exit_code != 0:
        raise RuntimeError(f"{arguments} ended with {result.exit_code}: {result.output}") from result.exception
    return result.stdout


def recorded(data: Path, store: str) -> Path:
    """The data of a store that was recorded earlier in the same run."""
    return data.parents[1] / store / "data"


def model_risk_framework() -> str:
    """The id of a bundled framework that a release renamed."""
    from evidentia_core.catalogs.manifest import load_manifest

    (framework,) = {entry.id for entry in load_manifest().frameworks} & {"occ-sr-26-02", "occ-sr-26-2"}
    return framework


def model_risk_cadence() -> str:
    """The slug of a cadence that a release renamed."""
    from evidentia_core.conmon.calendar import list_cadences

    (slug,) = {cadence.slug for cadence in list_cadences()} & {"occ-2026-13a-model-risk", "occ-2026-13-model-risk"}
    return slug


def by_hand(path: Path, text: str) -> None:
    """Write a file that an operator, not Evidentia, would write."""
    path.write_text(text, encoding="utf-8")


def as_json(document: Any) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False)


def as_yaml(record: BaseModel) -> str:
    """A record as an operator would write it, who leaves these fields to Evidentia."""
    document = record.model_dump(exclude={"id", "created_at", "updated_at", "evidentia_version"})
    return yaml.safe_dump(document, allow_unicode=True, sort_keys=False)


# ── gaps, POA&M items and reports ─────────────────────────────────


def _gap(index: int, **fields: Any) -> Any:
    from evidentia_core.models.gap import ControlGap, GapSeverity, GapStatus, ImplementationEffort

    return ControlGap(
        **{
            "framework": FRAMEWORK,
            "control_id": f"EX-{index + 1}",
            "control_title": f"Example control {index + 1}",
            "control_description": "An invented control.",
            "gap_severity": pick(GapSeverity, index),
            "implementation_status": "missing",
            "gap_description": "No record of the last review.",
            "status": pick(GapStatus, index),
            "remediation_guidance": "Keep the signed record.",
            "implementation_effort": pick(ImplementationEffort, index),
        }
        | fields
    )


def _full_gap(*states: Any) -> Any:
    from evidentia_core.models.gap import Milestone

    milestones = [
        Milestone(
            target_date=date(2026, 9, 1) + timedelta(days=30 * index),
            description=f"Step {index + 1}. {NOTE}",
            status=state,
            evidence_ref=f"evidence-{index + 1}",
            owner="owner@example.com",
            reviewer="reviewer@example.com",
        )
        for index, state in enumerate(states)
    ]
    complete(milestones[-1])
    return complete(
        _gap(
            1,
            control_family="Access control",
            gap_description=f"Reviews are late. {NOTE}",
            equivalent_controls_in_inventory=["EX-7"],
            cross_framework_value=["example-baseline:EX-7"],
            priority_score=7.25,
            jira_issue_key="EXAMPLE-1",
            servicenow_ticket_id="INC0000001",
            poam_milestones=milestones,
            remediated_at=datetime(2026, 8, 1, 9, 30, tzinfo=UTC),
            assigned_to="owner@example.com",
            tags=["example", "quarterly"],
        ),
        # The first milestone has the default status.
        "status",
    )


@writer("poam_store")
def _poam_store(data: Path) -> None:
    from evidentia_core.models.gap import GapSeverity, GapStatus, POAMState
    from evidentia_core.poam_store import get_poam_store_dir, save_poam

    save_poam(_full_gap(*POAMState), data)
    for index in widest(GapSeverity, GapStatus):
        save_poam(_gap(index), data)
    save_poam(_gap(0), get_poam_store_dir(data, tenant=TENANT))


CATALOG = {
    "framework_id": FRAMEWORK,
    "framework_name": "Example Baseline",
    "version": "1.0",
    "source": "https://example.com/baseline",
    "families": ["Access control", "Logging"],
    "controls": [
        {
            "id": f"EX-{index}",
            "title": f"Example control {index}",
            "description": f"An invented control. {NOTE}",
            "family": "Access control" if index < 4 else "Logging",
            "priority": "P1",
            "related_controls": ["EX-1"],
        }
        for index in range(1, 7)
    ],
}


def _full_catalog() -> dict[str, Any]:
    from evidentia_core.catalogs.loader import load_evidentia_catalog
    from evidentia_core.models.catalog import CatalogControl

    dates = {"verified_on": "2026-08-01", "source_url": "https://example.com/source", "notes": NOTE}
    control = {
        "id": "EX-1",
        "title": "Example control 1",
        "description": f"An invented control. {NOTE}",
        "family": "Access control",
        "class": "technical",
        "control_class": "SP800-53",
        "priority": "P1",
        "baseline_impact": ["low", "high"],
        "enhancements": [{"id": "EX-1(1)", "title": "Example enhancement", "description": "An invented detail."}],
        "related_controls": ["EX-2"],
        "assessment_objectives": ["The list of accounts is complete."],
        "objective": "Know who has access.",
        "risk_tier": "high",
        "applies_to_annex_iii": "all",
        "guidance": "Ask the owner of each system.",
        "examples": ["A list that the owner signs."],
        "parameters": {"ex-1_prm_1": "every quarter"},
        "ordering": 1,
        "tier": "C",
        "license_required": True,
        "license_url": "https://example.com/license",
        "placeholder": True,
        "properties": {"baseline": "moderate"},
        "source_rows": [
            {
                "source_sha256": SHA256,
                "sheet": "Example sheet",
                "row": row,
                "source_id": 1.5,
                "source_id_format": "0.0",
                "interpreted_id": "EX-1",
                "kind": kind,
                "values": {"text": NOTE, "number": 1.5, "flag": True, "nothing": None},
                "resolved_values": {"text": "Merged cell"},
                "provenance": {"tool": "example-converter"},
            }
            for row, kind in enumerate(("aggregate", "clause", "fragment"), 1)
        ],
    }
    known = {field.alias or name for name, field in CatalogControl.model_fields.items()}
    control = {name: value for name, value in control.items() if name in known}
    short = [{"id": name, "title": name, "description": "An invented control."} for name in ("EX-2", "EX-3")]
    if "withdrawn" in CatalogControl.model_fields:
        short.append({"id": "EX-9", "title": "Withdrawn control", "description": "", "withdrawn": True})
    text = json.dumps(
        {
            "framework_id": "example-copy",
            "framework_name": "Example Copy",
            "version": "2.0",
            "source": "https://example.com/copy",
            "controls": [control, *short],
            "families": ["Access control"],
            "family_hierarchy": {"Access control": ["Accounts"]},
            "tier": "C",
            "v0_9_3_note": NOTE,
            "annex_iii_risk_categories": ["employment"],
            "license_required": True,
            "license_terms": "Example terms of the publisher",
            "license_url": "https://example.com/license",
            "placeholder": True,
            "status": "superseded",
            "notes": NOTE,
            "verified_on": "2026-08-01",
            "superseded_by": FRAMEWORK,
            "audit_contexts": {
                "US-TX": {"authority": "Example authority", "version": "1.0", "valid_through": "2027-08-01"} | dates
            },
            "publication_notices": [
                {
                    "id": f"example-{status}",
                    "title": "Example revision",
                    "status": status,
                    "source_url": "https://example.com/notice",
                    "approved_on": "2026-01-01",
                    "published_on": "2026-02-01",
                    "order_effective_on": "2026-03-01",
                    "effective_on": "2026-04-01",
                    "inactive_on": "2028-04-01",
                    "superseded_by": "example-3.0",
                    "notes": NOTE,
                }
                for status in ("approved-future", "approved-superseded", "pending")
            ],
        }
    )
    by_hand(Path("every-field.json"), text)
    # A release drops other catalog fields that it does not read, so only what it read goes into the pack.
    catalog = load_evidentia_catalog(Path("every-field.json"))
    return catalog.model_dump(mode="json", by_alias=True, exclude_defaults=True)


# An operator may import more than controls, and a catalog in the OSCAL format is stored as it is.
OTHER_CATALOGS: dict[str, dict[str, Any]] = {
    "example-techniques": {
        "category": "technique",
        "tactics": ["Initial Access"],
        "techniques": [
            {
                "id": "T0001.001",
                "name": "Example technique",
                "description": f"An invented technique. {NOTE}",
                "tactic_ids": ["TA0001"],
                "tactic_names": ["Initial Access"],
                "platforms": ["Example platform"],
                "data_sources": ["Example log"],
                "detection": "Read the example log.",
                "kill_chain_phases": ["Initial Access"],
                "mitigations": ["M0001"],
                "references": ["https://example.com/technique"],
                "is_subtechnique": True,
                "parent_technique_id": "T0001",
                "deprecated": True,
            }
        ],
    },
    "example-vulnerabilities": {
        "category": "vulnerability",
        "vulnerabilities": [
            {
                "cve_id": "CVE-2026-0001",
                "vendor": "Example Corp",
                "product": "Example product",
                "vulnerability_name": "Example weakness",
                "description": f"An invented vulnerability. {NOTE}",
                "cwe_ids": ["CWE-287"],
                "cvss_v3_score": 9.8,
                "cvss_v4_score": 9.3,
                "date_published": "2026-07-01",
                "date_added": "2026-07-02",
                "known_ransomware_use": True,
                "required_action": "Install the update.",
                "due_date": "2026-07-23",
                "references": ["https://example.com/vulnerability"],
            }
        ],
    },
    "example-obligations": {
        "category": "obligation",
        "regime": {
            "jurisdiction": "Example state",
            "effective_date": "2026-01-01",
            "amendments": ["Example amendment"],
            "subject_rights": [
                *("access", "delete", "correct", "portability", "opt-out-sale", "opt-out-sharing"),
                *("opt-out-profiling", "limit-sensitive", "appeal", "restrict-processing", "object"),
                "non-discrimination",
            ],
            "data_minimization_required": True,
            "dpia_required": True,
            "breach_notification_threshold_days": 30,
            "breach_notification_to_subjects": True,
            "private_right_of_action": True,
            "cure_period_days": 60,
            "applicability_revenue_threshold_usd": 25000000,
            "applicability_record_threshold": 100000,
            "applicability_revenue_share_from_data": 0.5,
            "regulator": "Example regulator",
            "notes": NOTE,
        },
        "obligations": [
            {
                "id": "EXAMPLE-1",
                "title": "Example obligation",
                "description": f"An invented obligation. {NOTE}",
                "citation": "Example Code 1",
                "category": "notice",
                "applies_to": ["controller"],
                "references": ["https://example.com/obligation"],
                "placeholder": True,
            }
        ],
    },
    "example-oscal": {
        "catalog": {
            "uuid": "00000000-0000-4000-8000-000000000001",
            "metadata": {
                "title": "Example OSCAL catalog",
                "last-modified": "2026-08-01T00:00:00Z",
                "version": "1.0",
                "oscal-version": "1.1.2",
            },
            "groups": [
                {
                    "id": "ex",
                    "class": "family",
                    "title": "Access control",
                    "controls": [
                        {
                            "id": "ex-1",
                            "class": "SP800-53",
                            "title": "Example control 1",
                            "params": [{"id": "ex-1_prm_1", "label": "every quarter"}],
                            "parts": [
                                {"id": "ex-1_smt", "name": "statement", "prose": f"An invented control. {NOTE}"},
                                {"id": "ex-1_obj", "name": "assessment-objective", "prose": "The list is complete."},
                                {"id": "ex-1_gdn", "name": "guidance", "prose": "Ask the owner."},
                            ],
                            "controls": [
                                {
                                    "id": "ex-1.1",
                                    "title": "Example enhancement",
                                    "parts": [{"id": "ex-1.1_smt", "name": "statement", "prose": "A detail."}],
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    },
}


@writer("user_catalogs")
def _user_catalogs(data: Path) -> None:
    from evidentia_core.models import catalog as models

    def load(name: str, catalog: dict[str, Any], *options: str) -> None:
        Path(name).write_text(as_json(catalog), encoding="utf-8")
        cli("catalog", "import", name, *options, "--catalog-dir", data)

    load("baseline.json", CATALOG, "--license-terms", "Example terms", "--tier", "B")
    # An import may replace a bundled framework. This one takes an id that a
    # release renamed, so the user's copy has to follow the new name.
    replaced = ("--framework-id", model_risk_framework(), "--name", "Example copy of a bundled framework")
    load("copy.json", _full_catalog(), *replaced)
    for (framework, content), tier in zip(OTHER_CATALOGS.items(), "ABCD", strict=True):
        about = {"framework_name": "Example catalog", "version": "1.0", "source": f"https://example.com/{framework}"}
        terms = {
            "tier": tier,
            "license_required": True,
            "license_terms": "Example terms",
            "license_url": "https://example.com/license",
            "placeholder": True,
        }
        extended = content if "catalog" in content else about | content | terms
        load(f"{framework}.json", extended, "--framework-id", framework, "--tier", tier)
    # A release that knows the state of a publication gets a list of headings for each state.
    for status in get_args(getattr(models, "CatalogStatus", None)):
        heading = {"id": "EX-1", "title": "Example heading", "description": "Example heading"}
        about = {"framework_id": f"example-{status}", "framework_name": "Example headings", "version": "1.0"}
        load(f"{status}.json", {**about, "source": "https://example.com", "status": status, "controls": [heading]})


INVENTORY = """\
organization: Example Corp
controls:
  - id: EX-1
    title: Example control 1
    status: implemented
    owner: owner@example.com
  - id: EX-2
    status: partially_implemented
    implementation_notes: Prüfung läuft, 確認中.
  - id: EX-3
    status: planned
"""


def _analyze(data: Path, output: Path, framework: str = FRAMEWORK) -> None:
    by_hand(Path("inventory.yaml"), INVENTORY)
    os.environ["EVIDENTIA_CATALOG_DIR"] = str(recorded(data, "user_catalogs"))
    cli("gap", "analyze", "--inventory", "inventory.yaml", "--frameworks", framework, "--output", output)


@writer("gap_store")
def _gap_store(data: Path) -> None:
    from evidentia_core.gap_store import save_report
    from evidentia_core.models.gap import EfficiencyOpportunity, GapAnalysisReport, POAMState

    os.environ["EVIDENTIA_GAP_STORE_DIR"] = str(data)
    _analyze(data, Path("gap-report.json"))
    opportunity = EfficiencyOpportunity(
        control_id="EX-2",
        control_title="Example control 2",
        frameworks_satisfied=[FRAMEWORK, "soc2-tsc"],
        framework_count=2,
        total_gaps_closed=3,
        implementation_effort="low",
        value_score=1.5,
    )
    save_report(
        complete(
            GapAnalysisReport(
                organization="Example Corp",
                frameworks_analyzed=[FRAMEWORK, "soc2-tsc"],
                total_controls_required=10,
                total_controls_in_inventory=4,
                total_gaps=1,
                critical_gaps=5,
                high_gaps=4,
                medium_gaps=3,
                low_gaps=2,
                informational_gaps=1,
                coverage_percentage=66.7,
                gaps=[_full_gap(POAMState.COMPLETED)],
                efficiency_opportunities=[complete(opportunity)],
                prioritized_roadmap=["EX-2"],
                inventory_source="example-inventory.yaml",
                notes=NOTE,
            )
        ),
        data,
    )


@writer("gap_report_file")
def _gap_report_file(data: Path) -> None:
    _analyze(data, data / "gap-report.json")
    # The same gaps have to be found again under the framework's new id.
    _analyze(data, data / "model-risk-report.json", model_risk_framework())


@writer("risk_statements_file")
def _risk_statements_file(data: Path) -> None:
    import evidentia_ai.risk_statements as package

    class Generator:
        """Stands in for the model call; the command writes what it returns."""

        def __init__(self, **_: Any) -> None:
            self.count = 0

        def generate(self, gap: Any, *_: Any, **__: Any) -> Any:
            self.count += 1
            return _risk(self.count - 1, gap.id)

    package.RiskStatementGenerator = Generator  # type: ignore[misc,assignment]
    by_hand(Path("system-context.yaml"), SYSTEM_CONTEXT)
    report = recorded(data, "gap_report_file") / "gap-report.json"
    cli(
        *("risk", "generate", "--context", "system-context.yaml", "--gaps", report),
        *("--output", data / "risks.json"),
    )


SYSTEM_CONTEXT = """\
organization: Example Corp
system_name: Example System
system_description: An invented system.
hosting: Example hosting
"""


def _risk(index: int, gap_id: str) -> Any:
    from evidentia_core.models.risk import (
        ImpactRating,
        LikelihoodRating,
        ReasoningTrace,
        RiskLevel,
        RiskStatement,
        RiskTreatment,
        TraceClaim,
    )

    fields = {
        "asset": "Example database",
        "threat_source": "Outsider",
        "threat_event": "Unauthorized access",
        "vulnerability": "Late access reviews",
        "likelihood": pick(LikelihoodRating, index),
        "likelihood_rationale": "Example rationale.",
        "impact": pick(ImpactRating, index),
        "impact_rationale": "Example rationale.",
        "risk_level": pick(RiskLevel, index),
        "risk_description": f"An invented risk. {NOTE}",
        "recommended_controls": ["EX-2"],
        "remediation_priority": 2,
        "treatment": pick(RiskTreatment, index),
    }
    if index > 0:
        return RiskStatement(**fields)
    return complete(
        RiskStatement(
            **fields,
            predisposing_conditions=["Shared accounts"],
            remediation_steps=["Review access every quarter."],
            estimated_remediation_effort="two weeks",
            treatment_rationale="Agreed in the example review.",
            generated_by="example-generator",
            model_used=MODEL,
            generation_context=_generation_context(),
            reviewed_by="reviewer@example.com",
            reviewed_at=datetime(2026, 8, 2, tzinfo=UTC),
            accepted=True,
            source_gap_id=gap_id,
            framework_mappings=["example-baseline:EX-2"],
            model_inventory_ref="example-model-record",
            reasoning_trace=ReasoningTrace(
                claims=[TraceClaim(claim="Reviews are late.", clause_citations=["EX-2"], confidence=0.75)],
                methodology="example",
                overall_confidence=0.5,
            ),
            tags=["example"],
        )
    )


def _generation_context() -> Any:
    from evidentia_core.audit.provenance import GenerationContext

    return GenerationContext(
        model=MODEL,
        temperature=0.25,
        prompt_hash=SHA256,
        run_id="01J00000000000000000000000",
        attempts=2,
        instructor_max_retries=4,
        credential_identity="example-identity",
    )


# ── vendors, models, challenges, workflows, metrics, retention ────


def _evidence_reference() -> Any:
    from evidentia_core.models.tprm import EvidenceRef

    return EvidenceRef(
        title="Example report",
        artifact_id="example-artifact",
        file_path="reports/example.pdf",
        sha256=SHA256,
        sigstore_bundle_path="reports/example.pdf.sigstore.json",
        notes=NOTE,
    )


def _vendor(index: int, **fields: Any) -> Any:
    from evidentia_core.models.tprm import CriticalityTier, Vendor, VendorType

    return Vendor(
        **{
            "name": f"Example Vendor {index + 1}",
            "type": pick(VendorType, index),
            "criticality_tier": pick(CriticalityTier, index),
            "relationship_owner": "owner@example.com",
            "contract_start_date": date(2026, 1, 1),
        }
        | fields
    )


def _vendors() -> list[Any]:
    from evidentia_core.models.tprm import CriticalityTier, FourthParty, RegulatoryClassification, VendorType

    full = _vendor(
        0,
        region="Example region",
        contract_end_date=date(2027, 12, 31),
        last_due_diligence_review=date(2026, 6, 1),
        next_review_due=date(2027, 6, 1),
        regulatory_classification=list(RegulatoryClassification),
        fourth_parties=[
            FourthParty(
                name="Example Subprocessor",
                type=VendorType.CLOUD_PROVIDER,
                relationship="Hosting",
                disclosed_at=date(2026, 2, 1),
            )
        ],
        residual_risk_score=12,
        notes=NOTE,
        evidence_refs=[_evidence_reference()],
    )
    return [complete(full), *(_vendor(index) for index in widest(VendorType, CriticalityTier))]


@writer("vendor_store")
def _vendor_store(data: Path) -> None:
    from evidentia_core.vendor_store import save_vendor

    for vendor in _vendors():
        save_vendor(vendor, data)


@writer("storage_plugin")
def _storage_plugin(data: Path) -> None:
    from evidentia_core.models.tprm import Vendor
    from evidentia_core.plugins.storage.file_backend import FilesystemStorageBackend

    backend = FilesystemStorageBackend(base_dir=data, record_type=Vendor)
    for name, vendor in zip(("full-record", "Short_Record"), _vendors(), strict=False):
        backend.save(record_id=name, record=vendor)


@writer("vendor_inventory_file")
def _vendor_inventory_file(data: Path) -> None:
    os.environ["EVIDENTIA_VENDOR_STORE_DIR"] = str(recorded(data, "vendor_store"))
    # The command prints the list; its help text tells the operator to redirect it.
    (data / "vendors.json").write_text(cli("tprm", "vendor", "list", "--json"), encoding="utf-8")


@writer("vendor_questionnaire")
def _vendor_questionnaire(data: Path) -> None:
    from evidentia_core.vendor_store import list_vendors

    store = recorded(data, "vendor_store")
    os.environ["EVIDENTIA_VENDOR_STORE_DIR"] = str(store)
    vendor = next(vendor for vendor in list_vendors(store) if vendor.notes)
    generate = ("tprm", "dd-questionnaire", "generate", "--vendor-id", vendor.id)
    for suffix in ("json", "csv"):
        cli(*generate, "--output-format", suffix, "--output", data / f"questionnaire.{suffix}")
    for framework in ("caiq-full", "caiq-lite"):
        path = data / f"{framework}.json"
        cli(*generate, "--format", framework, "--output", path)
        # These are long, so this vendor answers two questions and deletes the rest.
        questionnaire = json.loads(path.read_text(encoding="utf-8"))
        answered = [question | {"vendor_response": "Yes"} for question in questionnaire["questions"][:2]]
        by_hand(path, as_json(questionnaire | {"questions": answered}))

    # The vendor fills in the answers and sends the file back.
    path = data / "questionnaire.json"
    questionnaire = json.loads(path.read_text(encoding="utf-8"))
    for index, question in enumerate(questionnaire["questions"]):
        question["vendor_response"] = f"Answer {index + 1}. {NOTE}" if index == 0 else "Yes"
    by_hand(path, as_json(questionnaire))

    path = data / "questionnaire.csv"
    with path.open(encoding="utf-8", newline="") as file:
        rows = list(csv.reader(file))
    head = next(index for index, row in enumerate(rows) if "vendor_response" in row)
    column = rows[head].index("vendor_response")
    for index, row in enumerate(rows[head + 1 :]):
        row[column] = f"Answer {index + 1}. {NOTE}" if index == 0 else "Yes"
    text = io.StringIO()
    csv.writer(text).writerows(rows)
    with path.open("w", encoding="utf-8", newline="") as file:
        file.write(text.getvalue())


def _model(index: int, **fields: Any) -> Any:
    from evidentia_core.models.model_risk import Methodology, ModelInventory, Provenance, Tier

    provenance = pick(Provenance, index)
    return ModelInventory(
        name=f"Example Model {index + 1}",
        purpose="An invented model.",
        methodology=pick(Methodology, index),
        vendor_or_internal=provenance,
        # A vendor's model has to name the vendor, and only that one may.
        vendor_id="example-vendor" if provenance == Provenance.VENDOR else None,
        tier=pick(Tier, index),
        owner="owner@example.com",
        **fields,
    )


def _full_model() -> Any:
    from evidentia_core.models.model_risk import (
        ModelInput,
        ModelOutput,
        Provenance,
        ValidationFinding,
        ValidationSeverity,
        ValidationStatus,
    )

    findings = [
        ValidationFinding(
            title=f"Finding {index + 1}",
            description=NOTE,
            severity=pick(ValidationSeverity, index),
            status=pick(ValidationStatus, index + 1),
            detected_at=date(2026, 3, 1),
            remediation_plan="Retrain the model.",
            remediation_due_date=date(2026, 9, 1),
            remediated_at=date(2026, 8, 1),
        )
        for index in widest(ValidationSeverity, ValidationStatus)
    ]
    complete(findings[0])
    full = _model(
        list(Provenance).index(Provenance.VENDOR),
        inputs=[
            ModelInput(
                name="Example input",
                source_system="example-system",
                transformation="Average per month",
                data_classification="internal",
                refresh_cadence="monthly",
            )
        ],
        outputs=[ModelOutput(name="Example score", decision_type="advice", downstream_consumers=["example-report"])],
        last_validation_date=date(2026, 3, 1),
        validation_findings=findings,
        next_validation_due=date(2027, 3, 1),
        retirement_plan="Replace in 2028.",
        notes=NOTE,
        evidence_refs=[_evidence_reference()],
    )
    # One finding has the default status.
    return complete(full, "status")


@writer("model_store")
def _model_store(data: Path) -> None:
    from evidentia_core.model_risk_store import save_model
    from evidentia_core.models.model_risk import Methodology, Provenance, Tier

    save_model(_full_model(), data)
    for index in widest(Methodology, Provenance, Tier):
        save_model(_model(index), data)


@writer("challenge_store")
def _challenge_store(data: Path) -> None:
    from evidentia_core.effective_challenge_store import save_challenge
    from evidentia_core.governance.effective_challenge import ChallengeOutcome, EffectiveChallenge

    def challenge(index: int, **fields: Any) -> Any:
        return EffectiveChallenge(
            subject_model_id="example-model-record",
            challenger_email="challenger@example.com",
            challenger_role="Example validator",
            challenge_date=date(2026, 4, 1),
            challenge_topic=f"Topic {index + 1}",
            challenge_substance=f"The data is old. {NOTE}",
            outcome=pick(ChallengeOutcome, index),
            **fields,
        )

    full = challenge(
        0,
        response="The data was replaced.",
        outcome_rationale="The answer is sufficient.",
        resolved_at=date(2026, 4, 20),
    )
    save_challenge(complete(full), override=data)
    for index in widest(ChallengeOutcome):
        save_challenge(challenge(index), override=data)


@writer("workflow_store")
def _workflow_store(data: Path) -> None:
    from evidentia_core.governance.workflows import (
        Workflow,
        WorkflowStatus,
        WorkflowStep,
        WorkflowStepEvent,
        WorkflowStepStatus,
    )
    from evidentia_core.workflow_store import save_workflow

    def workflow(index: int, **fields: Any) -> Any:
        return Workflow(
            name=f"Example workflow {index + 1}",
            description="An invented approval.",
            status=pick(WorkflowStatus, index),
            initiator="initiator@example.com",
            **fields,
        )

    steps = [
        WorkflowStep(
            name=f"Step {index + 1}",
            description=NOTE,
            required_role="reviewer",
            status=status,
            sla_days=5,
            history=[
                WorkflowStepEvent(
                    actor="reviewer@example.com",
                    from_status=WorkflowStepStatus.PENDING,
                    to_status=status,
                    note="Example note",
                )
            ],
        )
        for index, status in enumerate(WorkflowStepStatus)
    ]
    full = workflow(1, template="example-template", subject="example-policy", steps=steps)
    # The first step has the default status.
    save_workflow(complete(full, "status"), override=data)
    for index in widest(WorkflowStatus):
        save_workflow(workflow(index), override=data)


@writer("metric_store")
def _metric_store(data: Path) -> None:
    from evidentia_core.governance.metrics import Metric, MetricDirection, MetricKind, MetricObservation
    from evidentia_core.metric_store import save_metric

    def metric(index: int, **fields: Any) -> Any:
        return Metric(
            name=f"Example metric {index + 1}",
            description="An invented metric.",
            kind=pick(MetricKind, index),
            direction=pick(MetricDirection, index),
            unit="percent",
            **fields,
        )

    full = metric(
        0,
        owner_email="owner@example.com",
        warning_threshold=5.5,
        critical_threshold=10.0,
        observations=[
            MetricObservation(observed_at=date(2026, 5, 1), value=4.125, note=NOTE),
            MetricObservation(observed_at=date(2026, 6, 1), value=-1e-07, note="Small and negative"),
        ],
        notes=NOTE,
    )
    save_metric(complete(full), override=data)
    for index in widest(MetricKind, MetricDirection):
        save_metric(metric(index), override=data)


def _retention(index: int, **fields: Any) -> Any:
    from evidentia_core.retention.metadata import (
        RetentionClassification,
        RetentionLifecycleStage,
        RetentionMetadata,
    )

    return RetentionMetadata(
        classification=pick(RetentionClassification, index),
        retention_period_days=365 * (index + 1),
        lifecycle_stage=pick(RetentionLifecycleStage, index),
        **fields,
    )


def _full_retention() -> Any:
    return complete(
        _retention(
            1,
            legal_hold=True,
            lock_until=date(2033, 8, 17),
            policy_name="Example policy",
            record_pointer="example-archive/record-1",
            notes=NOTE,
        )
    )


@writer("retention_store")
def _retention_store(data: Path) -> None:
    from evidentia_core.retention.metadata import RetentionClassification, RetentionLifecycleStage
    from evidentia_core.retention_metadata_store import save_retention

    save_retention(_full_retention(), override=data)
    for index in widest(RetentionClassification, RetentionLifecycleStage):
        save_retention(_retention(index), override=data)


# ── AI systems and acquisitions ───────────────────────────────────


def _decision_roles() -> list[Any]:
    from evidentia_core.ai_governance.classification import AISystemDescriptor

    # The enum itself is private.
    return list(type(AISystemDescriptor(name="Example", purpose="Example").decision_role))


def _descriptor() -> Any:
    from evidentia_core.ai_governance.classification import AISystemDescriptor, AnnexIIIDomain

    descriptor = AISystemDescriptor(
        name="Example assistant",
        purpose=f"An invented system. {NOTE}",
        annex_iii_domain=AnnexIIIDomain.EMPLOYMENT,
        decision_role=_decision_roles()[1],
        affects_natural_persons=True,
        interacts_with_natural_persons=True,
        generates_synthetic_content=True,
        is_prohibited_practice=True,
    )
    return complete(descriptor)


@writer("ai_registry")
def _ai_registry(data: Path) -> None:
    from evidentia_core.ai_governance.classification import AISystemDescriptor, AnnexIIIDomain, classify
    from evidentia_core.ai_governance.fips199 import FIPS199Categorization, FIPS199Impact
    from evidentia_core.ai_governance.omb_m_24_10 import OMBImpactCategory
    from evidentia_core.ai_governance.omb_m_25_21 import (
        HighImpactBasis,
        HighImpactDetermination,
        MinimumPractice,
        MinimumPracticeRecord,
        OMBHighImpactAssessment,
        PracticeStatus,
        PracticeWaiver,
    )
    from evidentia_core.ai_governance.registry import AISystemRegistryEntry, ATOReference, DeploymentStatus
    from evidentia_core.ai_governance.registry_store import AIRegistryStore

    roles = _decision_roles()

    def entry(index: int, descriptor: Any, **fields: Any) -> Any:
        return AISystemRegistryEntry(
            descriptor=descriptor,
            classification=classify(descriptor),
            provider="Example Corp",
            owner="owner@example.com",
            deployment_status=pick(DeploymentStatus, index),
            **fields,
        )

    store = AIRegistryStore(data)
    practices = {
        practice: MinimumPracticeRecord(
            status=pick(PracticeStatus, index),
            notes=NOTE,
            last_reviewed=date(2026, 7, 1),
            waiver=PracticeWaiver(
                issued_on=date(2026, 6, 1),
                issued_by="official@example.com",
                justification="Example justification.",
                last_certified_on=date(2026, 7, 1),
                reported_to_omb_on=date(2026, 7, 2),
            )
            if pick(PracticeStatus, index) == PracticeStatus.WAIVED
            else None,
        )
        for index, practice in enumerate(MinimumPractice)
    }
    full = entry(
        1,
        _descriptor(),
        linked_controls=["EX-1", "EX-2"],
        last_assessed_at=datetime(2026, 7, 1, 8, 0, tzinfo=UTC),
        fips_199_categorization=FIPS199Categorization(
            confidentiality_impact=FIPS199Impact.LOW,
            integrity_impact=FIPS199Impact.MODERATE,
            availability_impact=FIPS199Impact.HIGH,
            rationale=NOTE,
        ),
        ato_reference=ATOReference(
            system_name="Example System",
            authorizing_official="Example Official",
            ato_date=date(2026, 1, 15),
            expiry_date=date(2029, 1, 15),
            ato_letter_uri="https://example.com/ato",
            notes=NOTE,
        ),
        ssp_reference="https://example.com/ssp",
        omb_impact=pick(OMBImpactCategory, 0),
        omb_high_impact=OMBHighImpactAssessment(
            determination=HighImpactDetermination.HIGH_IMPACT,
            bases=list(HighImpactBasis),
            rationale=NOTE,
            practices=practices,
        ),
    )
    # Only a waived practice has a waiver, and the release writes the disclaimer.
    store.save(complete(full, "waiver", "disclaimer"))
    for index in widest(AnnexIIIDomain, DeploymentStatus):
        store.save(
            entry(
                index,
                AISystemDescriptor(
                    name=f"Example system {index + 1}",
                    purpose="An invented system.",
                    annex_iii_domain=pick(AnnexIIIDomain, index),
                    decision_role=roles[index % len(roles)],
                ),
                omb_impact=pick(OMBImpactCategory, index),
                omb_high_impact=OMBHighImpactAssessment(determination=pick(HighImpactDetermination, index)),
            )
        )
    # The one risk tier the others leave out.
    chat = AISystemDescriptor(name="Example chat", purpose="An invented system.", interacts_with_natural_persons=True)
    store.save(entry(0, chat))


@writer("ai_registry_idempotency")
def _ai_registry_idempotency(data: Path) -> None:
    from evidentia_api.app import create_app
    from fastapi.testclient import TestClient

    os.environ["EVIDENTIA_AI_REGISTRY_DIR"] = str(data)
    with TestClient(create_app()) as client:
        for index in range(2):
            response = client.post(
                "/api/ai-gov/register",
                headers={"X-Idempotency-Key": f"example-key-{index + 1}"},
                json=REGISTRATIONS[index],
            )
            if response.status_code >= 300:
                raise RuntimeError(f"registration refused: {response.status_code} {response.text}")


REGISTRATIONS: tuple[dict[str, Any], ...] = (
    {
        "descriptor": {"name": "Example short request", "purpose": "An invented system."},
        "provider": "Example Corp",
        "owner": "owner@example.com",
    },
    {
        "descriptor": {
            "name": "Example full request",
            "purpose": f"An invented system. {NOTE}",
            "annex_iii_domain": "employment",
            "decision_role": "hybrid",
            "affects_natural_persons": True,
        },
        "provider": "Example Corp",
        "owner": "owner@example.com",
        "deployment_status": "production",
    },
)


@writer("ai_acquisition")
def _ai_acquisition(data: Path) -> None:
    from evidentia_core.ai_governance.acquisition_store import AIAcquisitionStore
    from evidentia_core.ai_governance.omb_m_25_21 import HighImpactDetermination
    from evidentia_core.ai_governance.omb_m_25_22 import (
        AcquisitionPhase,
        AcquisitionPhaseRecord,
        AcquisitionPhaseStatus,
        AIAcquisition,
    )

    store = AIAcquisitionStore(data)
    full = AIAcquisition(
        name="Example acquisition",
        solicitation_reference="EXAMPLE-RFQ-1",
        description=NOTE,
        linked_system_id="example-system",
        likely_high_impact=HighImpactDetermination.HIGH_IMPACT,
        covered_note="Covered as an example.",
        phases={
            phase: AcquisitionPhaseRecord(
                status=pick(AcquisitionPhaseStatus, index), notes=NOTE, last_reviewed=date(2026, 7, 1)
            )
            for index, phase in enumerate(AcquisitionPhase)
        },
    )
    store.save(complete(full))
    for index, determination in enumerate(HighImpactDetermination):
        store.save(AIAcquisition(name=f"Example acquisition {index + 2}", likely_high_impact=determination))


# ── evidence ──────────────────────────────────────────────────────


def _evidence(index: int, **fields: Any) -> Any:
    from evidentia_core.models.evidence import EvidenceArtifact, EvidenceSufficiency, EvidenceType

    return EvidenceArtifact(
        **{
            "title": f"Example evidence {index + 1}",
            "evidence_type": pick(EvidenceType, index),
            "source_system": "example-system",
            "collected_by": "collector@example.com",
            "content": {"index": index},
            "sufficiency": pick(EvidenceSufficiency, index),
        }
        | fields
    )


def _control_mappings() -> list[Any]:
    from evidentia_core.models.common import ControlMapping, OLIRRelationship

    return [
        ControlMapping(
            framework=FRAMEWORK,
            control_id=f"EX-{index + 1}",
            control_title=f"Example control {index + 1}",
            relationship=relationship,
            justification=NOTE,
        )
        for index, relationship in enumerate(OLIRRelationship)
    ]


def _first_evidence() -> Any:
    first = _evidence(
        1,
        description=NOTE,
        # Every JSON type.
        content={"text": NOTE, "number": 1.5, "count": 3, "flag": True, "nothing": None, "list": [1, "two"]},
        content_format="example-json",
        file_size_bytes=120,
        control_mappings=_control_mappings(),
        sufficiency_rationale="Covers the whole quarter.",
        missing_elements=["Signature"],
        validator_confidence=0.875,
        validated_at=datetime(2026, 7, 1, 8, 0, tzinfo=UTC),
        validated_by="validator@example.com",
        expires_at=datetime(2027, 7, 1, 8, 0, tzinfo=UTC),
        tags=["example"],
        metadata={"ticket": "EXAMPLE-1", "nested": {"depth": 2}},
    )
    first.compute_hash()
    return first


@writer("evidence_store")
def _evidence_store(data: Path) -> None:
    from evidentia_core.evidence_store import get_evidence_store_dir, save_evidence
    from evidentia_core.models.evidence import EvidenceSufficiency, EvidenceType

    # A chain of three versions.
    first = _first_evidence()
    second = first.new_version(content={"text": "Second collection"}, tags=["example", "second"])
    second.compute_hash()
    third = second.new_version(content="Dritte Fassung.\nZweite Zeile.\n", content_format="text")
    third.compute_hash()
    # Only a file has a path, and OLIR's default relationship is one of the six.
    complete(second, "file_path", "relationship")
    for artifact in (first, second, third):
        save_evidence(artifact, data)

    # Evidence kept in a file is hashed from the file.
    files = data.parent / "files"
    files.mkdir()
    by_hand(files / "example-report.txt", f"Example report\n{NOTE}\n")
    os.chdir(files)
    from_file = _evidence(2, content=None, content_format="text", file_path="example-report.txt")
    from_file.compute_hash()
    save_evidence(from_file, data)

    # Without a hash, as a caller may leave it.
    for index in widest(EvidenceType, EvidenceSufficiency):
        save_evidence(_evidence(index), data)

    tenant = _evidence(0)
    tenant.compute_hash()
    save_evidence(tenant, get_evidence_store_dir(data, tenant=TENANT))


@writer("evidence_worm_mirror")
def _evidence_worm_mirror(data: Path) -> None:
    from evidentia_core.evidence_store import list_lineage, list_lineages
    from evidentia_core.evidence_store_worm import mirror_to_worm
    from evidentia_core.retention.worm import LocalFilesystemWORM

    backend = LocalFilesystemWORM(data)
    store = recorded(data, "evidence_store")
    chains = [list_lineage(lineage, store) for lineage in list_lineages(store)]
    chain = next(versions for versions in chains if len(versions) > 1)
    # The mirror began with the second version.
    for artifact, retention in zip(chain[1:], (_full_retention(), _retention(0)), strict=True):
        mirror_to_worm(artifact, backend, retention)


@writer("conmon_series")
def _conmon_series(data: Path) -> None:
    from evidentia_core.evidence_store import save_evidence

    def scan(index: int, when: datetime, **metadata: Any) -> None:
        artifact = _evidence(
            index,
            title=f"Example scan {index + 1}",
            collected_at=when,
            metadata={"cadence_slug": "fedramp-conmon-scans", "timestamp_source": "record", **metadata},
        )
        artifact.compute_hash()
        save_evidence(artifact, data)

    for month in range(1, 7):
        scan(month, datetime(2026, month, 5, 6, 0, tzinfo=UTC))
    scan(7, datetime(2026, 3, 20, tzinfo=UTC), collection_complete=False)
    scan(8, datetime(2026, 4, 20, tzinfo=UTC), timestamp_source="collection_time")
    # One spacing in this series is too long.
    for index, month in enumerate((1, 2, 5)):
        scan(9 + index, datetime(2026, month, 1, tzinfo=UTC), cadence_slug="nist-800-53-rev5-ca7")


@writer("release_cadence")
def _release_cadence(data: Path) -> None:
    from evidentia_core.evidence_store import save_evidence_version_one
    from evidentia_core.release_cadence._identity import build_observation, build_publication, to_core_artifact

    # The functions the released collector calls after it has fetched a page.
    release = {
        "id": 101,
        "node_id": "SYNTHETIC_RELEASE_101",
        "url": "https://api.github.com/repos/Example/Synthetic/releases/101",
        "html_url": "https://github.com/Example/Synthetic/releases/tag/synthetic-v1",
        "tag_name": "synthetic-v1",
        "target_commitish": "synthetic-main",
        "name": None,
        "draft": False,
        "prerelease": False,
        "created_at": "1999-12-31T12:00:00Z",
        "published_at": "2000-01-01T00:00:00Z",
    }

    def observed(poll: int, retrieved_at: str, completed_at: str) -> dict[str, Any]:
        return {
            "poll_id": f"00000000-0000-4000-8000-00000000000{poll}",
            "request_sha256": "25f5e0a63bc512d087dc14b299493eab15bb30e53d7b70ddc95ee78e9c6b3ba7",
            "requested_owner": "Example",
            "requested_repository": "Synthetic",
            "channel": "all_published",
            "page_ordinal": 1,
            "page_number": 1,
            "record_index": 0,
            "retrieved_at": retrieved_at,
            "traversal_completed_at": completed_at,
            "response_raw_sha256": SHA256,
            "response_decoded_sha256": SHA256,
        }

    publication = build_publication(release, observed(1, "2000-01-03T00:00:00.000000Z", "2000-01-03T00:00:00.000100Z"))
    save_evidence_version_one(to_core_artifact(publication), evidence_store_dir=data)
    observation = build_observation(
        release | {"name": "Synthetic é", "immutable": False, "updated_at": None},
        observed(2, "2000-01-04T00:00:00.123456Z", "2000-01-04T00:00:00.123457Z"),
        publication,
    )
    save_evidence_version_one(to_core_artifact(observation), evidence_store_dir=data)


# ── continuous monitoring files ───────────────────────────────────


@writer("conmon_state")
def _conmon_state(data: Path) -> None:
    from evidentia_core.conmon.calendar import list_cadences
    from evidentia_core.conmon.daemon import mark_completed, save_state_file

    path = data / "conmon-state.yaml"
    slugs = sorted(cadence.slug for cadence in list_cadences())
    save_state_file(path, {slug: date(2026, 1, 1) + timedelta(days=index) for index, slug in enumerate(slugs)})
    mark_completed(path, "fedramp-conmon-scans", date(2026, 8, 3))


STARTED = datetime(2026, 8, 17, 12, 0, tzinfo=UTC)


def _daemon_status(path: Path, polls: int, error: str | None) -> None:
    from evidentia_core.conmon.daemon import write_daemon_status

    write_daemon_status(
        path,
        started_at=STARTED,
        last_poll_at=STARTED + timedelta(hours=polls),
        last_poll_outcome="failed" if error else "success",
        last_poll_error=error,
        recognized_cadence_count=7,
        unknown_cadence_count=1,
        poll_interval_seconds=3600,
        state_file=Path("conmon-state.yaml"),
        window_days=30,
    )


@writer("conmon_daemon_status")
def _conmon_daemon_status(data: Path) -> None:
    _daemon_status(data / "daemon-status.json", 2, NOTE)


@writer("conmon_daemon_history")
def _conmon_daemon_history(data: Path) -> None:
    from evidentia_core.conmon.daemon import append_daemon_history, read_daemon_status

    # The daemon appends the status it has just written.
    for polls in range(3):
        _daemon_status(Path("daemon-status.json"), polls, NOTE if polls == 1 else None)
        append_daemon_history(data / "daemon-history.jsonl", read_daemon_status(Path("daemon-status.json")) or {})


@writer("conmon_alert_dedup")
def _conmon_alert_dedup(data: Path) -> None:
    from evidentia_core.conmon.alerting import AlertDeduper
    from evidentia_core.conmon.calendar import CycleAttentionState, list_cadences
    from evidentia_core.conmon.daemon import CycleObservation

    deduper = AlertDeduper.from_hours(data / "alert-dedup.json", 24)
    for index, cadence in enumerate(sorted(list_cadences(), key=lambda cadence: cadence.slug)):
        observation = CycleObservation(
            cadence=cadence,
            last_completed=date(2026, 1, 1),
            next_due=date(2026, 2, 1),
            state=pick(CycleAttentionState, index),
            days_until_due=-1,
        )
        deduper.mark_dispatched(observation, now=STARTED + timedelta(minutes=index))


# ── configuration an operator keeps ───────────────────────────────


@writer("rbac_policy")
def _rbac_policy(data: Path) -> None:
    by_hand(
        data / "rbac-policy.yaml",
        "identities:\n  admin@example.com: admin\n  editor@example.com: editor\n  reader@example.com: reader\n"
        "  former@example.com: deny\ndefault_role: deny\n",
    )
    by_hand(data / "rbac-policy.json", as_json({"identities": {"admin@example.com": "admin"}}))


@writer("rbac_multi_tenant_policy")
def _rbac_multi_tenant_policy(data: Path) -> None:
    by_hand(
        data / "rbac-tenants.yaml",
        "tenants:\n  example-tenant:\n    identities:\n      editor@example.com: editor\n    default_role: reader\n"
        "  other-tenant:\n    identities:\n      admin@example.com: admin\n    default_role: deny\n"
        "default_tenant: example-tenant\ncross_tenant_admin_role: admin\n",
    )


@writer("config_file")
def _config_file(data: Path) -> None:
    from evidentia_api.app import create_app
    from fastapi.testclient import TestClient

    # The last three keys belong to v0.2; the loader still accepts them.
    by_hand(
        data / "evidentia.yaml",
        "# Example settings\norganization: Example Corp\nsystem_name: Prüfsystem\n"
        "frameworks:\n  - example-baseline\n  - soc2-tsc\n"
        "llm:\n  model: example-model\n  temperature: 0.25\n"
        "version: '1'\nstorage:\n  path: .evidentia\nlogging:\n  level: info\n",
    )
    # The console saves its settings page through the API.
    saved = data / "saved"
    saved.mkdir()
    by_hand(saved / "evidentia.yaml", "organization: Example Corp\n")
    os.chdir(saved)
    with TestClient(create_app()) as client:
        settings = {
            "organization": "Example Corp",
            "system_name": "Prüfsystem",
            "frameworks": [FRAMEWORK],
            "llm": {"model": MODEL, "temperature": 0.25},
        }
        response = client.put("/api/config", json=settings)
        if response.status_code != 200:
            raise RuntimeError(f"settings refused: {response.status_code} {response.text}")


@writer("init_wizard")
def _init_wizard(data: Path) -> None:
    from evidentia_core.init_wizard import Preset

    cli(
        *("init", "--directory", data, "--organization", "Example Corp"),
        *("--frameworks", "soc2-tsc,nist-800-53-rev5-low", "--preset", "soc2-starter"),
    )
    (data / ".evidentia").rmdir()
    # The other presets change only the inventory.
    for preset in get_args(Preset):
        if preset != "soc2-starter":
            Path(preset).mkdir()
            cli("init", "--directory", preset, "--organization", "Example Corp", "--preset", preset)
            shutil.copyfile(Path(preset, "my-controls.yaml"), data / f"my-controls-{preset}.yaml")


@writer("mcp_client_registry")
def _mcp_client_registry(data: Path) -> None:
    registry = {
        "version": 1,
        "clients": {
            "example-client": {
                "client_id": "example-client",
                "client_name": "Example Client",
                "scope": "list_frameworks get_control",
                "redirect_uris": ["https://example.com/callback"],
                "policy_uri": "https://example.com/policy",
                "tos_uri": "https://example.com/terms",
            },
            "example-denied": {"client_id": "example-denied", "client_name": "Example without grants"},
        },
    }
    by_hand(data / "cimd-registry.json", as_json(registry))
    by_hand(data / "cimd-registry-migrated.json", as_json(registry))
    cli("mcp", "cimd-migrate", data / "cimd-registry-migrated.json")


@writer("incident_clock_profiles")
def _incident_clock_profiles(data: Path) -> None:
    from evidentia_collectors.incident_clock._contracts import PagerDutyEventType

    def clock(start: dict[str, Any], end: dict[str, Any], alias: str = "workflow") -> dict[str, Any]:
        return {
            "clock_alias": alias,
            "label": "Example workflow",
            "mapping_reference": "Example runbook",
            "declared_workflow_meaning": "Two operational events",
            "start": {"label": "Start", "meaning": "Work begins", **start},
            "end": {"label": "End", "meaning": "Work ends", **end},
        }

    def state(value: str | None) -> dict[str, Any]:
        return {"state": "null" if value is None else "value", "value": value}

    events = get_args(PagerDutyEventType)
    profiles = [
        {
            "alias": "example-servicenow",
            "provider": "servicenow",
            "origin": "https://instance.example.com",
            "credential_ref": "INCIDENT_CLOCK_SERVICENOW_TOKEN",
            "record_ids": ["1" * 32],
            "clocks": [clock({"field": "u_start"}, {"field": "u_end"})],
            "api_principals": ["reader@example.com"],
            "allow_local_cli": True,
        },
        {
            "alias": "example-jira",
            "provider": "jira",
            "cloud_id": "11111111-1111-1111-1111-111111111111",
            "credential_ref": "INCIDENT_CLOCK_JIRA_TOKEN",
            "record_ids": ["10001"],
            "clocks": [
                clock(
                    {"field_id": "status", "from": state(None), "to": state("100")},
                    {"field_id": "status", "from": state("100"), "to": state("200")},
                )
            ],
        },
        {
            "alias": "example-pagerduty",
            "provider": "pagerduty",
            "credential_ref": "INCIDENT_CLOCK_PAGERDUTY_TOKEN",
            "record_ids": ["P-123"],
            # One clock for every event that may start or end it.
            "clocks": [
                clock({"event_type": start}, {"event_type": end}, f"workflow-{index}")
                for index, (start, end) in enumerate(zip_longest(events[::2], events[1::2], fillvalue=events[0]))
            ],
        },
    ]
    by_hand(data / "incident-clock-profiles.json", as_json({"schema_version": "1", "profiles": profiles}))


@writer("enterprise_retention_profiles")
def _enterprise_retention_profiles(data: Path) -> None:
    profiles = [
        {
            "alias": "example-splunk",
            "provider": "splunk-enterprise",
            "origin": "https://splunk.example.com:8089",
            "credential_ref": "ENTERPRISE_RETENTION_SPLUNK_TOKEN",
            "address_policy": {"mode": "private", "cidrs": ["10.0.0.0/8"]},
            "api_principals": ["reader@example.com"],
            "allow_local_cli": True,
        },
        {
            "alias": "example-vault",
            "provider": "google-vault",
            "origin": "https://vault.googleapis.com:443",
            "credential_ref": "ENTERPRISE_RETENTION_VAULT_TOKEN",
            "address_policy": {"mode": "public", "cidrs": []},
        },
        {
            "alias": "example-elastic",
            "provider": "elastic-ilm",
            "origin": "https://elastic.example.com:9200",
            "credential_ref": "ENTERPRISE_RETENTION_ELASTIC_TOKEN",
            "address_policy": {"mode": "public", "cidrs": []},
        },
    ]
    registry = {"schema_version": "enterprise-retention-profiles/v1", "profiles": profiles}
    by_hand(data / "enterprise-retention-profiles.json", as_json(registry))


@writer("dlp_export_file")
def _dlp_export_file(data: Path) -> None:
    policy, rule = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
    export: dict[str, Any] = {
        "schema_version": 1,
        "source": {
            "kind": "operator-export",
            "producer": "Example exporter",
            "producer_version": "1.0.0",
            "captured_at": "2026-08-17T12:00:00Z",
            "parent_sha256": SHA256,
            "source_uri": "https://example.com/dlp-export",
            "sanitization": "operator-declared",
        },
        "policies": [
            {
                "Guid": policy,
                "Name": "Prüfregel",
                "Mode": "Enable",
                "DistributionStatus": "Success",
                "Workload": "Exchange",
                "Enabled": True,
                "IsValid": True,
            }
        ],
        "rules": [
            {
                "Guid": rule,
                "Policy": policy,
                "ParentPolicyName": "Prüfregel",
                "Mode": "Enforce",
                "Workload": "Exchange",
                "Disabled": disabled,
                "IsValid": valid,
            }
            for disabled, valid in ((False, None), (True, True))
        ],
    }
    by_hand(data / "dlp-export.json", as_json(export))
    # The two other ways to say where an export comes from.
    for kind, sanitization in (
        ("authored-synthetic", "synthetic"),
        ("recorded-provider-projection", "publisher-attested"),
    ):
        source = dict.fromkeys(export["source"]) | {"kind": kind, "producer": "Example", "sanitization": sanitization}
        by_hand(data / f"{kind}.json", as_json(export | {"source": source, "policies": [], "rules": []}))


@writer("ksi_status_file")
def _ksi_status_file(data: Path) -> None:
    from evidentia_core.catalogs.loader import load_catalog
    from evidentia_core.models import fedramp_ksi

    evidence = "".join(
        f"""\
      - evidence_type: {kind}
        description: Example evidence
        location: https://example.com/evidence
        text: Example text
        last_updated: 2026-07-01
"""
        for kind in get_args(fedramp_ksi.KsiEvidenceType)
    )

    sections = {"indicators": "fedramp-ksi-2026", "requirements": "fedramp-frr-2026"}
    catalogs = {
        section: [control.id for control in load_catalog(catalog).controls]
        for section, catalog in sections.items()
        if section in fedramp_ksi.KsiStatusDocument.model_fields
    }

    def every_state(section: str) -> str:
        """A short entry for each state."""
        states = get_args(fedramp_ksi.KsiImplementationStatus)
        names = [name for name in catalogs[section] if name not in ("KSI-CED-RAT", "SDR-CSO-FRR")]
        return "".join(
            f"  {name}: {{status: {state}, implementation: [Done.]}}\n"
            for name, state in zip(names, states, strict=False)
        )

    about = """\
certification_package_overview_uri: https://example.com/fedramp/cpo.json
document_version: 1.0.0
source: Example team
"""
    text = f"""\
{about}\
indicators:
  KSI-CED-RAT:
    status: Partially Implemented
    implementation:
      - {NOTE}
    validation:
      - The dashboard is reviewed every month.
    assessment:
      - An assessor sampled the records.
    tests:
      - example-test
    evidence:
{evidence}\
    persistence_cycles:
      - cadence_slug: fedramp-conmon-scans
        note: Example note
      - cadence_slug: {model_risk_cadence()}
{every_state("indicators")}\
"""
    if "requirements" in catalogs:
        text += f"""\
requirements:
  SDR-CSO-FRR:
    status: Implemented
    implementation:
      - The record is written on every run.
    validation:
      - The schema is checked.
    assessment:
      - An assessor sampled the records.
{every_state("requirements")}\
"""
    by_hand(data / "ksi-status.yaml", text)

    # FedRAMP removes rules now and then, so one file names everything the release's catalogs had.
    entry = "&entry {implementation: [Done.]}"
    for section, names in catalogs.items():
        about += f"{section}:\n"
        for name in names:
            about += f"  {name}: {entry}\n"
            entry = "*entry"
    by_hand(data / "whole-catalog.yaml", about)


@writer("fair_scenarios_file")
def _fair_scenarios_file(data: Path) -> None:
    by_hand(
        data / "fair-scenarios.yaml",
        """\
- id: example-scenario
  name: Example scenario
  description: Prüfung abgeschlossen, 確認済み.
  tef: {low: 0.5, most_likely: 2, high: 6}
  vulnerability: {low: 0.1, most_likely: 0.25, high: 0.5}
  primary_loss: {low: 1000, most_likely: 5000, high: 25000}
  secondary_loss: 1500.5
  asset: Example database
  threat_actor: Outsider
  notes: Example note
  created_at: 2026-08-01T09:00:00Z
  updated_at: 2026-08-02T09:00:00Z
- name: Example point estimate
  description: One number per factor.
  tef: 1.5
  vulnerability: 0.2
  primary_loss: 10000
""",
    )


@writer("traceability_matrix_file")
def _traceability_matrix_file(data: Path) -> None:
    by_hand(
        data / "traceability.yaml",
        """\
title: Example matrix
catalog_href: catalogs/example-baseline.json
framework_id: example-baseline
crosswalk_source: Example crosswalk
mappings:
  - control_id: EX-1
    threat_id: T1078
    threat_framework: mitre-attack
    relationship: partially-mitigates
    coverage: partial
    threat_name: Valid Accounts
    mapping_id: example-1
    notes: Prüfung abgeschlossen, 確認済み.
  - control_id: EX-2
    threat_id: CWE-287
    threat_framework: cwe
    relationship: detects
    coverage: compensating
  - control_id: EX-3
    threat_id: CAPEC-600
    threat_framework: capec
  - control_id: EX-4
    threat_id: CAPEC-600
    threat_framework: capec
    relationship: mitigates
    coverage: full
  - control_id: EX-5
    threat_id: CAPEC-600
    threat_framework: capec
    relationship: compensating
""",
    )


# ── findings and explanations ─────────────────────────────────────


@writer("findings_file")
def _findings_file(data: Path) -> None:
    from evidentia.cli.collect import _write_findings
    from evidentia_core.audit.provenance import CollectionContext, PaginationContext
    from evidentia_core.models.common import Severity
    from evidentia_core.models.finding import ComplianceStatus, FindingStatus, SecurityFinding

    def context(**fields: Any) -> Any:
        return CollectionContext(
            collector_id="example-collector",
            collector_version="1.0.0",
            run_id="01J00000000000000000000001",
            credential_identity="example-identity",
            source_system_id="example-system",
            **fields,
        )

    def finding(index: int, **fields: Any) -> Any:
        return SecurityFinding(
            **{
                "title": f"Example finding {index + 1}",
                "description": "An invented finding.",
                "severity": pick(Severity, index),
                "status": pick(FindingStatus, index),
                "compliance_status": pick(ComplianceStatus, index),
                "source_system": "example-system",
                "collection_context": context(),
            }
            | fields
        )

    full = finding(
        1,
        description=NOTE,
        remediation="Example fix.",
        source_finding_id="example-1",
        resource_type="example-database",
        resource_id="example-resource",
        resource_region="example-region",
        resource_account="example-account",
        control_mappings=_control_mappings(),
        collection_context=context(
            filter_applied={"severity": ["high"]},
            pagination_context=PaginationContext(
                page_size=50, page_number=1, total_pages=2, continuation_token="example-page", is_complete=False
            ),
        ),
        raw_data={"example": [1, 2.5, None, True, NOTE]},
        resolved_at=datetime(2026, 8, 3, tzinfo=UTC),
    )
    findings: Iterable[Any] = [
        # OLIR's default relationship is one of the six.
        complete(full, "relationship"),
        *(finding(index) for index in widest(Severity, FindingStatus, ComplianceStatus)),
    ]
    # What `evidentia collect ... --output` ends with, without a cloud account.
    _write_findings(findings, data / "findings.json", title="Example")


@writer("explain_cache")
def _explain_cache(data: Path) -> None:
    from evidentia_ai.explain.cache import store
    from evidentia_ai.explain.models import PlainEnglishExplanation

    def explanation(control: str, **fields: Any) -> Any:
        return PlainEnglishExplanation(
            framework_id=FRAMEWORK,
            control_id=control,
            control_title="Example control",
            plain_english="Someone has to check every quarter who may open the system.",
            why_it_matters="People change jobs. Without a check they keep the access they had before, and nobody notices.",
            what_to_do=["List the accounts.", "Ask the owner.", "Remove what is not needed."],
            effort_estimate="About one day per quarter.",
            **fields,
        )

    full = complete(explanation("EX-1", common_misconceptions=NOTE, generation_context=_generation_context()))
    store(full, MODEL, 0.25, data)
    store(explanation("EX-2"), MODEL, 0.0, data)


@writer("ocsf_bundle_file")
def _ocsf_bundle_file(data: Path) -> None:
    findings = recorded(data, "findings_file") / "findings.json"
    cli("collect", "convert", "--input", findings, "--output", data / "bundle.json")


@writer("oscal_profile_file")
def _oscal_profile_file(data: Path) -> None:
    from evidentia_core.models import common
    from evidentia_core.oscal import traceability_exporter

    # The publisher's catalog, at the place that the matrix names.
    controls = [
        {
            "id": f"ex-{index}",
            "title": f"Example control {index}",
            "parts": [{"id": f"ex-{index}_smt", "name": "statement", "prose": f"An invented control. {NOTE}"}],
        }
        for index in range(1, 4)
    ]
    metadata = {
        "title": "Example Baseline",
        "last-modified": "2026-08-01T00:00:00Z",
        "version": "1.0",
        "oscal-version": "1.1.2",
    }
    group = {"id": "ac", "title": "Access control", "controls": controls}
    (data / "catalogs").mkdir()
    by_hand(
        data / "catalogs" / "example-baseline.json",
        as_json({"catalog": {"uuid": str(UUID(int=1)), "metadata": metadata, "groups": [group]}}),
    )
    by_hand(
        Path("matrix.yaml"),
        """\
title: Example matrix
catalog_href: catalogs/example-baseline.json
framework_id: example-baseline
mappings:
  - {control_id: EX-1, threat_id: T1078, threat_framework: mitre-attack, threat_name: Valid Accounts}
  - {control_id: EX-3, threat_id: CWE-287, threat_framework: cwe}
""",
    )
    # The exporter has a clock and a source of ids of its own.
    with (
        mock.patch.object(traceability_exporter, "datetime", common.datetime),
        mock.patch("uuid.uuid4", common.uuid4),
    ):
        cli("traceability", "emit", "--input", "matrix.yaml", "--output", data / "profile.json")


# ── files that an operator writes for one command ─────────────────


@writer("control_inventory_file")
def _control_inventory_file(data: Path) -> None:
    from evidentia_core.gap_analyzer.inventory import STATUS_ALIASES

    by_hand(
        data / "inventory.yaml",
        """\
organization: Example Corp
controls:
  - id: EX-1
    title: Example control 1
    description: Prüfung abgeschlossen, 確認済み.
    status: implemented
    implementation_notes: Example note
    responsible_roles: [Example analyst]
    evidence_references: [reports/example.pdf]
    owner: owner@example.com
    frameworks: [example-baseline]
    tags: [example]
  - id: EX-2
    status: partially_implemented
    notes: Example note
  - id: EX-3
""",
    )
    by_hand(data / "inventory.json", as_json({"controls": [{"id": "EX-1", "status": "planned"}]}))

    # Every name of a status, one that no release knows, and none.
    table = io.StringIO()
    writer = csv.writer(table, lineterminator="\n")
    writer.writerow(["Control ID", "Control Title", "Implementation Status", "Notes", "Control Owner"])
    writer.writerow(["EX-0", "Example control", "Fully Implemented", NOTE, "owner@example.com"])
    for index, status in enumerate([*STATUS_ALIASES, "example", ""], 1):
        writer.writerow([f"EX-{index}", "", status, "", ""])
    by_hand(data / "inventory.csv", table.getvalue())

    def requirement(index: int, status: str | None) -> dict[str, Any]:
        return {
            "uuid": str(UUID(int=index)),
            "control-id": f"ex-{index}",
            "description": "An invented control.",
            "props": [{"name": "implementation-status", "value": status}] if status else [],
            "statements": [{"statement-id": f"ex-{index}_smt", "uuid": str(UUID(int=10 + index)), "description": NOTE}],
        }

    statuses = ("implemented", "partial", "planned", "not-applicable", None)
    component = {
        "uuid": str(UUID(int=20)),
        "type": "software",
        "title": "Example component",
        "description": "An invented component.",
        "control-implementations": [
            {
                "uuid": str(UUID(int=21)),
                "source": "catalogs/example-baseline.json",
                "description": "An invented implementation.",
                "implemented-requirements": [requirement(*pair) for pair in enumerate(statuses, 1)],
            }
        ],
    }
    metadata = {
        "title": "Example Corp",
        "last-modified": "2026-08-01T09:00:00Z",
        "version": "1.0",
        "oscal-version": "1.1.2",
    }
    definition = {"uuid": str(UUID(int=22)), "metadata": metadata, "components": [component]}
    by_hand(data / "oscal-component.json", as_json({"component-definition": definition}))

    results = ("compliant", "partially_compliant", "non_compliant", "not_applicable", "not_assessed")
    requirements = [
        {"ref_id": f"EX-{index}", "name": "Example control", "description": NOTE, "status": status, "observation": NOTE}
        for index, status in enumerate(results, 1)
    ]
    export = {
        "organization": {"name": "Example Corp"},
        "framework": "example-baseline",
        "assessments": [{"requirements": requirements}],
    }
    by_hand(data / "ciso-assistant.json", as_json(export))
    # The two other names that the loader knows.
    other = {"ciso_assistant": {}, "compliance_assessments": [{"requirements": [{"urn": "urn:example:ex-1"}]}]}
    by_hand(data / "ciso-assistant-other.json", as_json(other))


@writer("system_context_file")
def _system_context_file(data: Path) -> None:
    by_hand(
        data / "system-context.yaml",
        """\
organization: Example Corp
system_name: Example System
system_description: An invented system.
data_classification: [PII, public]
hosting: Example hosting
components:
  - name: Example database
    type: database
    technology: Example engine
    data_handled: [PII]
    location: Example region
    notes: Example note
  - name: Example website
    type: web_app
    technology: Example framework
threat_actors: [Outsider]
existing_controls: [EX-1]
frameworks: [example-baseline]
risk_tolerance: low
regulatory_requirements: [GDPR]
annual_revenue: 10 to 50 million
employee_count: 50
customer_count: 1000
notes: Prüfung abgeschlossen, 確認済み.
""",
    )


@writer("workflow_template_file")
def _workflow_template_file(data: Path) -> None:
    by_hand(
        data / "workflow-template.yaml",
        """\
name: Example review
template: example-review-v1
description: Prüfung abgeschlossen, 確認済み.
subject: example-policy
initiator: initiator@example.com
steps:
  - name: Self-review
    description: Check the figures.
    required_role: Owner
    sla_days: 7
  - name: Sign-off
    required_role: Director
""",
    )


@writer("ai_system_descriptor_file")
def _ai_system_descriptor_file(data: Path) -> None:
    by_hand(data / "ai-system.yaml", as_yaml(_descriptor()))


@writer("evidence_file")
def _evidence_file(data: Path) -> None:
    first = _first_evidence()
    second = first.new_version(content=first.content, tags=["example", "second"])
    second.compute_hash()
    # Only a file has a path, and OLIR's default relationship is one of the six.
    by_hand(data / "evidence.yaml", as_yaml(complete(second, "file_path", "relationship")))


@writer("vendor_file")
def _vendor_file(data: Path) -> None:
    by_hand(data / "vendor.yaml", as_yaml(_vendors()[0]))


@writer("model_file")
def _model_file(data: Path) -> None:
    by_hand(data / "model.yaml", as_yaml(_full_model()))


@writer("owner_classifications_file")
def _owner_classifications_file(data: Path) -> None:
    by_hand(
        data / "owners.yaml",
        """\
- email: first@example.com
  line_of_defense: first
  team: Example team
  title: Example analyst
- email: second@example.com
  line_of_defense: second
- email: third@example.com
  line_of_defense: third
""",
    )


@writer("source_clauses_file")
def _source_clauses_file(data: Path) -> None:
    # The keys are the gaps of an analysis against this bundled framework.
    by_hand(
        data / "source-clauses.yaml",
        """\
uk-cyber-essentials:CE.1:
  - Every device sits behind a firewall.
  - Prüfung abgeschlossen, 確認済み.
uk-cyber-essentials:CE.2: [Default passwords are changed.]
uk-cyber-essentials:CE.3: [Updates are installed within 14 days.]
uk-cyber-essentials:CE.4: [Accounts are removed when people leave.]
uk-cyber-essentials:CE.5: []
""",
    )
