"""Request/response Pydantic schemas for the FastAPI layer.

Response models reuse core Evidentia types from ``evidentia_core.models``
wherever possible. Only request-body wrappers and response-framing helpers
are defined here — keeping the surface small means new core features
flow through without an API-layer edit.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from evidentia_core.audit.provenance import CollectionManifest
from evidentia_core.models.finding import SecurityFinding
from evidentia_core.models.gap import GapAnalysisReport
from evidentia_core.rbac import Role
from pydantic import BaseModel, ConfigDict, Field

# Engine-supported export formats, mirrored from
# ``evidentia_core.gap_analyzer.reporter.OutputFormat``. Kept as a
# module constant so the router can validate the requested format
# against the same set the CLI's ``--format`` honors without importing
# a private Literal alias. ``console`` / ``github`` are gap-*diff*
# formats, not gap-*report* formats, so they are intentionally absent.
GAP_EXPORT_FORMATS: tuple[str, ...] = (
    "json",
    "csv",
    "markdown",
    "oscal-ar",
    "sarif",
    "ocsf",
    "ocsf-detection",
    "cyclonedx-vex",
)


class HealthResponse(BaseModel):
    """Basic health probe response — used by the `/api/health` endpoint."""

    model_config = ConfigDict(extra="forbid")

    status: str = Field(description="'ok' when the server is serving requests.")
    version: str = Field(description="Installed Evidentia API version.")
    auth_configured: bool = Field(
        default=False,
        description=(
            "True when an AuthProvider is configured, so that every data route "
            "needs a credential. False: only callers on the server's own machine "
            "get in. The web console offers credentialed and network-egress "
            "actions (collect, integrations) only when this is true."
        ),
    )
    loopback_role: Role | None = Field(
        default=None,
        description=(
            "What the caller may do without a credential. Set only in the answer "
            "to a caller on the server's own machine, and null once an "
            "AuthProvider is configured."
        ),
    )


class VersionResponse(BaseModel):
    """Version detail returned by `/api/version`."""

    model_config = ConfigDict(extra="forbid")

    api_version: str
    core_version: str
    ai_version: str
    python_version: str


class GapAnalyzeRequest(BaseModel):
    """Body of `POST /api/gap/analyze`.

    Either ``inventory_path`` (server-side file) or ``inventory_content``
    (inline YAML/JSON uploaded from the browser) must be provided.
    """

    model_config = ConfigDict(extra="forbid")

    frameworks: list[str] = Field(
        min_length=1,
        description="One or more framework IDs to analyze against.",
    )
    inventory_path: Path | None = Field(
        default=None,
        description="Absolute path to inventory file (server-side).",
    )
    inventory_content: str | None = Field(
        default=None,
        max_length=8_000_000,
        description="Inline inventory YAML/JSON (browser upload), at most 8 MB.",
    )
    inventory_format: str = Field(
        default="yaml",
        description="One of: yaml, json, csv.",
    )
    organization: str | None = Field(
        default=None,
        description="Override inventory.organization.",
    )
    system_name: str | None = Field(
        default=None,
        description=(
            "Override inventory.system_name. Two runs of one uploaded inventory under different names are "
            "stored as two reports."
        ),
    )


class GapDiffRequest(BaseModel):
    """Body of `POST /api/gap/diff`."""

    model_config = ConfigDict(extra="forbid")

    base_key: str = Field(description="gap_store SHA-16 key of the base report.")
    head_key: str = Field(description="gap_store SHA-16 key of the head report.")


class GapExportRequest(BaseModel):
    """Body of `POST /api/gap/export`.

    Carries a full :class:`GapAnalysisReport` (the object the UI already
    holds after `POST /api/gap/analyze`) plus a target ``format``. The
    endpoint reuses the CLI's :func:`evidentia_core.gap_analyzer.export_report`
    emitters and streams the serialized artifact back as a download — no
    re-implementation of any format on the API side.

    ``report_key`` is accepted as an alternative source so a caller can
    export a report already persisted in the gap store without re-sending
    the whole body. Exactly one of ``report`` / ``report_key`` must be set.

    ``findings`` and ``collection_manifests`` are the evidence for an
    ``oscal-ar`` document, as a collect route returns them. They match the
    CLI's ``--findings`` and ``--collection-manifest``.
    """

    model_config = ConfigDict(extra="forbid")

    format: str = Field(
        default="json",
        description=(
            "One of: " + ", ".join(GAP_EXPORT_FORMATS) + ". "
            "OCSF formats (ocsf, ocsf-detection) require the server's "
            "[ocsf] extra; cyclonedx-vex / oscal-ar are always available."
        ),
    )
    vex_spec_version: Literal["1.6", "1.7"] = Field(
        default="1.6",
        description="CycloneDX version for cyclonedx-vex only. Omit for other formats.",
    )
    report: GapAnalysisReport | None = Field(
        default=None,
        description="Inline report to export (as returned by /api/gap/analyze).",
    )
    report_key: str | None = Field(
        default=None,
        description="gap_store SHA-16 key of a saved report to export instead.",
    )
    findings: list[SecurityFinding] | None = Field(
        default=None,
        max_length=100_000,
        description=(
            "Collector findings to embed as evidence, for oscal-ar only. A finding whose run "
            "has no record in collection_manifests is marked not-recorded in the document."
        ),
    )
    collection_manifests: list[CollectionManifest] | None = Field(
        default=None,
        max_length=1_000,
        description=(
            "Run records of those findings, for oscal-ar only. The document then states whether "
            "its evidence is complete. A record that matches none of the findings is refused, "
            "unless the run reported none."
        ),
    )


class RiskGenerateRequest(BaseModel):
    """Body of `POST /api/risk/generate` — SSE endpoint.

    Accepts either a list of explicit gap IDs or a report key + filter to
    select gaps. The stream emits one event per gap:
    `{gap_id, status: "generating"|"done"|"error", risk?: RiskStatement}`.
    """

    model_config = ConfigDict(extra="forbid")

    report_key: str = Field(description="gap_store SHA-16 key of the source report.")
    gap_ids: list[str] | None = Field(
        default=None,
        description="Explicit gap IDs. Omit to auto-pick top-N by priority score.",
    )
    top_n: int = Field(
        default=10,
        ge=1,
        le=50,
        description="When gap_ids is omitted, process this many highest-priority gaps.",
    )
    model: str | None = Field(
        default=None,
        description=(
            "LLM model override, a plain name without an address, such as ``gpt-4o`` or "
            "``ollama/llama3.1:8b``; falls back to EVIDENTIA_LLM_MODEL / config."
        ),
    )
    context_path: Path | None = Field(
        default=None,
        description=(
            "Path to system-context.yaml, inside the server's working directory "
            "(paths elsewhere are refused with 400). Required for generation."
        ),
    )


class InitWizardRequest(BaseModel):
    """Body of `POST /api/init/wizard` — generate starter YAML files."""

    model_config = ConfigDict(extra="forbid")

    organization: str
    system_name: str | None = None
    industry: str | None = Field(
        default=None,
        description="One of: fintech, healthtech, saas, ecommerce, govcon, other.",
    )
    hosting: str | None = Field(
        default=None,
        description="One of: aws, azure, gcp, on-prem, hybrid.",
    )
    data_classification: list[str] = Field(
        default_factory=list,
        description="Data types (e.g. PII, PCI-CDE, PHI, CUI).",
    )
    regulatory_requirements: list[str] = Field(
        default_factory=list,
        description="Frameworks the user thinks apply.",
    )
    preset: str = Field(
        default="soc2-starter",
        description="One of: soc2-starter, nist-moderate-starter, hipaa-starter, empty.",
    )


class InitWizardResponse(BaseModel):
    """Response from `POST /api/init/wizard`."""

    model_config = ConfigDict(extra="forbid")

    evidentia_yaml: str
    my_controls_yaml: str
    system_context_yaml: str
    recommended_frameworks: list[str]


class InitWizardCommitRequest(InitWizardRequest):
    """Body of `POST /api/init/commit` — write the starter files to disk.

    Carries the same onboarding answers as the preview request (the server
    regenerates the files; the client never sends file content) plus an
    `overwrite` flag mirroring the CLI's `init --force`.
    """

    overwrite: bool = Field(
        default=False,
        description="Overwrite files that already exist (mirrors `init --force`).",
    )


class InitWizardCommitResponse(BaseModel):
    """Response from `POST /api/init/commit`."""

    model_config = ConfigDict(extra="forbid")

    created: list[str] = Field(description="Filenames written this call.")
    skipped: list[str] = Field(description="Filenames left untouched because they already existed.")
    directory: str = Field(description="Absolute server directory written to.")


class LlmStatusResponse(BaseModel):
    """Response from `GET /api/llm-status`.

    Never includes key values, only booleans and source identifiers.
    """

    model_config = ConfigDict(extra="forbid")

    providers: dict[str, LlmProviderState]
    configured_model: str = Field(description="Default model from env/yaml/fallback.")


class LlmProviderState(BaseModel):
    """Per-provider configuration state (no key values)."""

    model_config = ConfigDict(extra="forbid")

    configured: bool
    source: str | None = Field(
        default=None,
        description="Where the setting comes from: 'env:OPENAI_API_KEY', 'model:ollama/llama3' or None.",
    )


class AirGapCheckResponse(BaseModel):
    """Response from `POST /api/doctor/check-air-gap`."""

    model_config = ConfigDict(extra="forbid")

    air_gapped: bool
    checks: list[AirGapCheck]


class AirGapCheck(BaseModel):
    """One subsystem's air-gap posture."""

    model_config = ConfigDict(extra="forbid")

    subsystem: str = Field(description="'llm_client', 'catalog_loader', etc.")
    status: str = Field(description="'ok', 'would_leak', or 'skipped'.")
    detail: str
