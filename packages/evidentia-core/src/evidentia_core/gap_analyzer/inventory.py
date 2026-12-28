"""Multi-format control inventory parser.

Supports four input formats with auto-detection:
1. Evidentia YAML (preferred)
2. CSV with fuzzy header matching
3. OSCAL component definition JSON
4. CISO Assistant JSON export
"""

from __future__ import annotations

import csv
import json
import logging
from io import StringIO
from pathlib import Path
from typing import Any

import yaml
from thefuzz import fuzz

from evidentia_core._yaml_loaders import PlacedSafeLoader
from evidentia_core.catalogs.loader import _iter_mappings, _require_mapping
from evidentia_core.models.control import (
    ControlImplementation,
    ControlInventory,
    ControlStatus,
)
from evidentia_core.schema_version import refuse_newer_format

logger = logging.getLogger(__name__)

# Known CSV column names and their canonical mappings
CSV_COLUMN_ALIASES: dict[str, list[str]] = {
    "control_id": [
        "control_id",
        "control id",
        "id",
        "control",
        "ctrl_id",
        "ctrl",
        "requirement_id",
        "requirement",
    ],
    "title": ["title", "control_title", "control title", "name", "control_name"],
    "status": [
        "status",
        "implementation_status",
        "implementation status",
        "state",
        "impl_status",
    ],
    "description": [
        "description",
        "notes",
        "implementation_notes",
        "details",
        "comments",
    ],
    "owner": [
        "owner",
        "control_owner",
        "responsible",
        "assignee",
        "responsible_party",
    ],
}

# Status aliases for fuzzy matching
STATUS_ALIASES: dict[str, ControlStatus] = {
    "implemented": ControlStatus.IMPLEMENTED,
    "fully implemented": ControlStatus.IMPLEMENTED,
    "complete": ControlStatus.IMPLEMENTED,
    "yes": ControlStatus.IMPLEMENTED,
    "partial": ControlStatus.PARTIALLY_IMPLEMENTED,
    "partially implemented": ControlStatus.PARTIALLY_IMPLEMENTED,
    "partially_implemented": ControlStatus.PARTIALLY_IMPLEMENTED,
    "in progress": ControlStatus.PARTIALLY_IMPLEMENTED,
    "planned": ControlStatus.PLANNED,
    "scheduled": ControlStatus.PLANNED,
    "not implemented": ControlStatus.NOT_IMPLEMENTED,
    "not_implemented": ControlStatus.NOT_IMPLEMENTED,
    "missing": ControlStatus.NOT_IMPLEMENTED,
    "no": ControlStatus.NOT_IMPLEMENTED,
    "not applicable": ControlStatus.NOT_APPLICABLE,
    "not_applicable": ControlStatus.NOT_APPLICABLE,
    "n/a": ControlStatus.NOT_APPLICABLE,
    "na": ControlStatus.NOT_APPLICABLE,
}

# The values that OSCAL names for implementation-status/@state in
# oscal_implementation-common_metaschema.xml. "alternative" is an implementation
# too, one that the remarks explain.
OSCAL_STATUS: dict[str, ControlStatus] = {
    "implemented": ControlStatus.IMPLEMENTED,
    "partial": ControlStatus.PARTIALLY_IMPLEMENTED,
    "planned": ControlStatus.PLANNED,
    "alternative": ControlStatus.IMPLEMENTED,
    "not-applicable": ControlStatus.NOT_APPLICABLE,
}

# RequirementAssessment.Result of CISO Assistant (backend/core/models.py).
CISO_ASSISTANT_RESULT: dict[str, ControlStatus] = {
    "compliant": ControlStatus.IMPLEMENTED,
    "partially_compliant": ControlStatus.PARTIALLY_IMPLEMENTED,
    "non_compliant": ControlStatus.NOT_IMPLEMENTED,
    "not_applicable": ControlStatus.NOT_APPLICABLE,
    "not_assessed": ControlStatus.NOT_IMPLEMENTED,
}


def load_inventory(path: str | Path) -> ControlInventory:
    """Load a control inventory from any supported format.

    Auto-detects format based on file extension and content structure. A file
    that does not have the shape of its format raises ``ValueError``.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Inventory file not found: {path}")

    suffix = path.suffix.lower()
    content = path.read_text(encoding="utf-8")

    if suffix in (".yaml", ".yml"):
        return _parse_evidentia_yaml(content, str(path))
    if suffix == ".csv":
        return _parse_csv(content, str(path))
    if suffix == ".json":
        return _parse_json(content, str(path))

    raise ValueError(f"Unsupported file extension '{suffix}'. Supported: .yaml, .yml, .json, .csv")


def _parse_json(content: str, source_path: str) -> ControlInventory:
    """Parse a JSON inventory — auto-detect OSCAL vs CISO Assistant vs Evidentia."""
    data = json.loads(content)

    if isinstance(data, dict):
        if "component-definition" in data:
            return _parse_oscal_component_definition(data, source_path)
        if "ciso_assistant" in data or ("framework" in data and "assessments" in data):
            return _parse_ciso_assistant(data, source_path)
        if "controls" in data:
            return _parse_evidentia_dict(data, source_path, "evidentia-json")

    raise ValueError(
        "Unrecognized JSON format. Expected one of: "
        "OSCAL component-definition, CISO Assistant export, "
        "or Evidentia format with 'controls' key."
    )


def _parse_evidentia_yaml(content: str, source_path: str) -> ControlInventory:
    """Parse Evidentia YAML format."""
    data = yaml.load(content, Loader=PlacedSafeLoader)
    if not isinstance(data, dict) or "controls" not in data:
        raise ValueError("Invalid Evidentia YAML: expected a mapping with 'controls' key")
    return _parse_evidentia_dict(data, source_path, "evidentia")


def _list(item: dict[str, Any], name: str) -> Any:
    """Return a list field. A name with nothing after it means an empty list; the model refuses a wrong type."""
    value = item.get(name)
    return [] if value is None else value


def _parse_evidentia_dict(data: dict[str, Any], source_path: str, format_name: str) -> ControlInventory:
    """Parse a Evidentia-format dict (from YAML or JSON)."""
    refuse_newer_format(data, source_path)
    entries = data["controls"]
    if entries is None:
        # "controls:" with nothing below it: "evidentia init" writes this for its empty preset.
        entries = []
    if not isinstance(entries, list):
        raise ValueError("Invalid Evidentia inventory: 'controls' has to be a list")

    controls: list[ControlImplementation] = []
    for number, item in enumerate(entries, 1):
        if not isinstance(item, dict) or "id" not in item:
            raise ValueError(f"Invalid Evidentia inventory: Control {number} has no 'id'")
        status_str = str(item.get("status", "not_implemented")).lower().strip()
        status = STATUS_ALIASES.get(status_str, ControlStatus.NOT_IMPLEMENTED)

        controls.append(
            ControlImplementation(
                id=str(item["id"]).strip(),
                title=item.get("title"),
                description=item.get("description"),
                status=status,
                implementation_notes=item.get("implementation_notes") or item.get("notes"),
                responsible_roles=_list(item, "responsible_roles"),
                evidence_references=_list(item, "evidence_references"),
                owner=item.get("owner"),
                frameworks=_list(item, "frameworks"),
                tags=_list(item, "tags"),
            )
        )

    return ControlInventory(
        organization=data.get("organization", "Unknown Organization"),
        system_name=str(data["system_name"]) if data.get("system_name") else None,
        controls=controls,
        source_format=format_name,
        source_file=source_path,
    )


def _parse_csv(content: str, source_path: str) -> ControlInventory:
    """Parse CSV with fuzzy header matching."""
    # restval: a line that ends early reads as if its last fields were empty.
    reader = csv.DictReader(StringIO(content), restval="")
    if not reader.fieldnames:
        raise ValueError("CSV file has no headers")

    # Map CSV headers to canonical names using fuzzy matching
    header_map: dict[str, str] = {}
    for canonical, aliases in CSV_COLUMN_ALIASES.items():
        best_match: str | None = None
        best_score = 0
        for csv_header in reader.fieldnames:
            for alias in aliases:
                score = fuzz.ratio(csv_header.lower().strip(), alias.lower())
                if score > best_score and score >= 70:
                    best_score = score
                    best_match = csv_header
        if best_match:
            header_map[canonical] = best_match

    if "control_id" not in header_map:
        raise ValueError(
            f"CSV must have a control ID column. "
            f"Found headers: {reader.fieldnames}. "
            f"Expected one of: {CSV_COLUMN_ALIASES['control_id']}"
        )

    controls: list[ControlImplementation] = []
    for row in reader:
        control_id = row.get(header_map["control_id"], "").strip()
        if not control_id:
            continue

        status_str = (row.get(header_map.get("status", ""), "not_implemented") or "not_implemented").lower().strip()
        status = STATUS_ALIASES.get(status_str, ControlStatus.NOT_IMPLEMENTED)

        controls.append(
            ControlImplementation(
                id=control_id,
                title=row.get(header_map.get("title", ""), None) or None,
                description=row.get(header_map.get("description", ""), None) or None,
                status=status,
                owner=row.get(header_map.get("owner", ""), None) or None,
            )
        )

    # %r (repr) escapes control chars in user-controlled source_path —
    # closes CodeQL py/log-injection alert #80 (CWE-117) per v0.7.8
    # P0.5 S2.
    logger.info("Parsed CSV inventory: %d controls from %r", len(controls), source_path)
    # v0.2.1: CSV format has no dedicated organization field, so we fall
    # back to a neutral placeholder. Callers that want a real org name
    # should pass `--organization` on the CLI or set it in
    # `evidentia.yaml` — both paths apply `model_copy(update=...)` after
    # load. The old ``"Unknown Organization (from CSV)"`` string leaked into
    # every exported report header and had no override path.
    return ControlInventory(
        organization="Unknown Organization",
        controls=controls,
        source_format="csv",
        source_file=source_path,
    )


def _require_text(value: Any, what: str) -> str:
    """Return ``value`` if it is text. ``str()`` would turn a null into the ID "None"."""
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a JSON string, got {type(value).__name__}")
    return value


def _oscal_status(word: str) -> ControlStatus:
    """Read a status word. OSCAL allows others than its own, and those of Evidentia are read as well."""
    own = STATUS_ALIASES.get(word.replace("-", " "), ControlStatus.NOT_IMPLEMENTED)
    return OSCAL_STATUS.get(word, own)


def _parse_oscal_component_definition(data: dict[str, Any], source_path: str) -> ControlInventory:
    """Parse an OSCAL component-definition JSON into a ControlInventory."""
    comp_def = _require_mapping(data["component-definition"], "component-definition")
    metadata = _require_mapping(comp_def.get("metadata", {}), "component-definition.metadata")

    controls: list[ControlImplementation] = []
    for component in _iter_mappings(comp_def.get("components", []), "component-definition.components"):
        for ctrl_impl in _iter_mappings(
            component.get("control-implementations", []), "component.control-implementations"
        ):
            requirements = "control-implementation.implemented-requirements"
            for number, impl_req in enumerate(
                _iter_mappings(ctrl_impl.get("implemented-requirements", []), requirements)
            ):
                control_id = _require_text(impl_req.get("control-id", ""), "implemented-requirement.control-id").upper()
                if not control_id.strip():
                    raise ValueError(f"{requirements}[{number}] has no control-id")

                # Determine status from OSCAL properties
                status = ControlStatus.IMPLEMENTED
                for prop in _iter_mappings(impl_req.get("props", []), "implemented-requirement.props"):
                    if prop.get("name") == "implementation-status":
                        status = _oscal_status(
                            _require_text(prop.get("value", ""), "implementation-status.value").lower().strip()
                        )

                description = ""
                for statement in _iter_mappings(impl_req.get("statements", []), "implemented-requirement.statements"):
                    description += _require_text(statement.get("description", ""), "statement.description") + "\n"

                controls.append(
                    ControlImplementation(
                        id=control_id,
                        title=None,
                        description=description.strip() or None,
                        status=status,
                    )
                )

    return ControlInventory(
        organization=metadata.get("title", "Unknown Organization"),
        controls=controls,
        source_format="oscal",
        source_file=source_path,
    )


def _parse_ciso_assistant(data: dict[str, Any], source_path: str) -> ControlInventory:
    """Parse a CISO Assistant JSON export into a ControlInventory."""
    organization = _require_mapping(data.get("organization", {}), "CISO Assistant organization")
    assessments = data.get("assessments", data.get("compliance_assessments", []))

    controls: list[ControlImplementation] = []
    for assessment in _iter_mappings(assessments, "CISO Assistant assessments"):
        for req in _iter_mappings(assessment.get("requirements", []), "CISO Assistant assessment.requirements"):
            # Many frameworks have requirements without a ref_id, and there it is null or empty.
            ids = [req[key] for key in ("ref_id", "urn") if key in req]
            given = [value for value in ids if value is not None and str(value).strip()]
            control_id = _require_text(
                next(iter(given or ids), ""), "CISO Assistant requirement.ref_id (or urn)"
            ).strip()
            if not control_id:
                continue

            # CISO Assistant keeps the answer in "result". Its "status" says how far the work is, and
            # counts only if there is no result.
            result = req.get("result")
            answer = "status" if result is None or not str(result).strip() else "result"
            word = _require_text(req.get(answer, ""), f"CISO Assistant requirement.{answer}").lower().strip()
            status = CISO_ASSISTANT_RESULT.get(word, ControlStatus.NOT_IMPLEMENTED)

            controls.append(
                ControlImplementation(
                    id=control_id,
                    title=req.get("name"),
                    description=req.get("description"),
                    status=status,
                    implementation_notes=req.get("observation"),
                )
            )

    return ControlInventory(
        organization=organization.get("name", "Unknown Organization"),
        controls=controls,
        source_format="ciso-assistant",
        source_file=source_path,
    )
