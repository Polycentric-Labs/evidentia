"""Unit tests for the Drata vendor-inventory collector (v0.7.9 P0.4).

Mocks ``httpx.Client`` end-to-end — no live Drata API calls. Covers:

- Happy path: vendors page maps to inventory + high-risk findings
- Pagination: the list is read to its last page by ``pagination.cursor``
- Auth failure: 401 / 403 surface as ``DrataAuthError``
- Connection failure: httpx network errors surface in manifest
- High-risk detection: defensive across multiple field shapes
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest
from evidentia_collectors.drata import (
    DrataAuthError,
    DrataCollector,
)
from evidentia_collectors.drata.collector import (
    BLIND_SPOTS,
    COLLECTOR_ID,
)

# ── Helpers ────────────────────────────────────────────────────────


def _vendor_record(
    *,
    vendor_id: str,
    name: str = "Acme SaaS",
    risk_level: str | None = "low",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a minimal Drata-shaped vendor record."""
    rec: dict[str, Any] = {
        "id": vendor_id,
        "name": name,
        "category": "Productivity",
        "owner": "owner-1",
        "url": "https://example.com",
    }
    if risk_level is not None:
        rec["riskLevel"] = risk_level
    if extra:
        rec.update(extra)
    return rec


def _page_response(
    vendors: list[dict[str, Any]],
    *,
    cursor: str | None = None,
) -> MagicMock:
    """Build a MagicMock response whose .json() returns a page as Drata documents it."""
    response = MagicMock(spec=httpx.Response)
    response.status_code = 200
    response.json.return_value = {"data": vendors, "pagination": {"cursor": cursor}}
    response.raise_for_status = MagicMock()
    return response


def _make_client(responses: list[Any]) -> MagicMock:
    """Mock ``httpx.Client`` whose .get() yields each response in order."""
    client = MagicMock(spec=httpx.Client)
    client.get = MagicMock(side_effect=responses)
    client.close = MagicMock()
    return client


# ── Tests ──────────────────────────────────────────────────────────


def test_collector_id_and_blind_spots_documented() -> None:
    """The first-slice collector must declare its identity + blind spots."""
    assert COLLECTOR_ID.startswith("drata")
    assert isinstance(BLIND_SPOTS, list)
    assert len(BLIND_SPOTS) >= 1


def test_collect_happy_path_emits_inventory_finding() -> None:
    vendor = _vendor_record(vendor_id="vendor-low-1", name="LowCo")
    page = _page_response([vendor])
    mock_client = _make_client([page])

    collector = DrataCollector(api_token="dr_test", client=mock_client)
    findings = collector.collect()

    assert any((f.source_finding_id or "").startswith("vendor-inventory:") for f in findings)
    assert not any((f.source_finding_id or "").startswith("vendor-high-risk:") for f in findings)


def test_collect_emits_high_risk_finding_on_high_level() -> None:
    vendors = [
        _vendor_record(vendor_id="v-high", name="HighCo", risk_level="high"),
        _vendor_record(vendor_id="v-low", name="LowCo", risk_level="low"),
    ]
    mock_client = _make_client([_page_response(vendors)])

    collector = DrataCollector(api_token="dr_test", client=mock_client)
    findings = collector.collect()

    high_risk = [f for f in findings if (f.source_finding_id or "").startswith("vendor-high-risk:")]
    assert len(high_risk) == 1
    assert "HighCo" in (high_risk[0].title + (high_risk[0].description or ""))


def test_collect_emits_high_risk_on_critical_level() -> None:
    vendor = _vendor_record(vendor_id="v-crit", name="CritCo", risk_level="critical")
    mock_client = _make_client([_page_response([vendor])])

    collector = DrataCollector(api_token="dr_test", client=mock_client)
    findings = collector.collect()

    assert any((f.source_finding_id or "").startswith("vendor-high-risk:") for f in findings)


def _documented_vendor(vendor_id: str, **risk: Any) -> dict[str, Any]:
    """A vendor with the fields that Drata documents for its API, and no level on an own scale."""
    return {
        "id": vendor_id,
        "name": f"{vendor_id} Inc.",
        "category": "ENGINEERING",
        "status": "ACTIVE",
        # Neither of these two is a risk level.
        "critical": True,
        "operationalImpact": "CRITICAL",
        "inherentRiskLevelId": None,
        "residualRiskLevelId": None,
        **risk,
    }


def _own_level(name: str) -> dict[str, Any]:
    """A risk level as Drata sends it when a customer defined the scale."""
    return {"id": 12, "name": name, "position": 1, "isSystem": False}


@pytest.mark.parametrize(
    ("risk", "high_risk"),
    [
        ({"risk": "HIGH", "impactLevel": "MINOR"}, True),
        ({"risk": "LOW", "impactLevel": "MAJOR"}, True),
        ({"risk": "NONE", "impactLevel": "CRITICAL"}, True),
        ({"risk": "MODERATE", "impactLevel": "MODERATE"}, False),
        ({"risk": "LOW", "impactLevel": "INSIGNIFICANT"}, False),
        ({"risk": "NONE", "impactLevel": "UNSCORED"}, False),
        ({"inherentRiskLevel": _own_level("Critical"), "residualRiskLevel": _own_level("Minor")}, True),
        ({"inherentRiskLevel": _own_level("Moderate"), "residualRiskLevel": _own_level("Major")}, True),
        ({"inherentRiskLevel": _own_level("Moderate"), "residualRiskLevel": None}, False),
        ({"inherentRiskLevel": _own_level("Very High"), "residualRiskLevel": _own_level("Major")}, True),
    ],
)
def test_every_risk_level_that_drata_documents_is_read(risk: dict[str, Any], high_risk: bool) -> None:
    vendor = _documented_vendor("v-1", **risk)

    findings = DrataCollector(api_token="dr_test", client=_make_client([_page_response([vendor])])).collect()

    assert ("vendor-high-risk:v-1" in [f.source_finding_id for f in findings]) is high_risk


def test_a_vendor_whose_risk_nobody_can_tell_is_named_in_a_warning() -> None:
    vendors = [
        _documented_vendor("Rated", risk="LOW", impactLevel="UNSCORED"),
        _documented_vendor("Assessed", risk="NONE", impactLevel="MODERATE"),
        _vendor_record(vendor_id="v-1", name="Score Ltd.", risk_level=None, extra={"inherentRisk": 2}),
        _documented_vendor("Unscored", risk="NONE", impactLevel="UNSCORED"),
        _documented_vendor("Own Scale", inherentRiskLevel=_own_level("Critical-Strategic")),
        _vendor_record(vendor_id="v-2", name="No Field Ltd.", risk_level=None),
        _vendor_record(vendor_id="v-3", name="No Number Ltd.", risk_level=None, extra={"residualRisk": 0}),
    ]

    _, manifest = DrataCollector(api_token="dr_test", client=_make_client([_page_response(vendors)])).collect_v2()

    # Nothing was lost, so the run stays complete.
    assert manifest.is_complete is True
    assert manifest.warnings[1:] == [
        (
            "vendors: 4 of 7 have no risk level that this collector can read, so a high risk would not show: "
            "Unscored Inc., Own Scale Inc., No Field Ltd., No Number Ltd."
        ),
        (
            "vendors: 2 of 7 have a readable level in only some of their risk ratings, so a high one would not show in "
            "the others: Rated Inc. (impactLevel: UNSCORED), Assessed Inc. (risk: NONE)"
        ),
    ]


@pytest.mark.parametrize(
    ("risk", "unread"),
    [
        pytest.param(
            {"inherentRiskLevel": _own_level("Very High"), "residualRiskLevel": _own_level("Low")},
            "inherentRiskLevel.name: Very High",
            id="own-scale",
        ),
        pytest.param(
            {"inherentRiskLevel": _own_level("Low"), "residualRiskLevel": _own_level("Tier 1")},
            "residualRiskLevel.name: Tier 1",
            id="own-scale-residual",
        ),
        pytest.param({"risk": "LOW", "impactLevel": "UNSCORED"}, "impactLevel: UNSCORED", id="unscored"),
        # One high rating is enough for the finding. The other one stays open all the same.
        pytest.param({"risk": "HIGH", "impactLevel": "UNSCORED"}, "impactLevel: UNSCORED", id="beside-a-high-one"),
        # Drata sends the id of a level to everybody, and its name to a request that asks for it.
        pytest.param({"risk": "LOW", "inherentRiskLevelId": 12}, "inherentRiskLevelId: 12", id="only-an-id"),
        pytest.param(
            {"residualRiskLevel": _own_level("Low"), "residualRiskLevelId": 12, "inherentRiskLevelId": 14},
            "inherentRiskLevelId: 14",
            id="one-id-with-its-name",
        ),
        pytest.param({"risk": "LOW", "inherentRiskLevel": {"id": 12}}, "inherentRiskLevel: {'id': 12}", id="no-name"),
        pytest.param({"risk": "LOW", "inherentRiskLevel": "Very High"}, "inherentRiskLevel: Very High", id="text"),
        pytest.param(
            {"riskAssessment": {"tier": "Very High", "level": "low"}}, "riskAssessment.tier: Very High", id="one-block"
        ),
        pytest.param({"risk": "LOW", "riskLevel": 4}, "riskLevel: 4", id="number"),
        pytest.param({"risk": "LOW", "inherentRisk": 40}, "inherentRisk: 40", id="score"),
        pytest.param(
            {"risk": "Very High", "impactLevel": "UNSCORED", "riskTier": "low"},
            "risk: Very High, impactLevel: UNSCORED",
            id="two-of-three",
        ),
        pytest.param({"risk": "LOW", "impactLevel": "x" * 50}, f"impactLevel: {'x' * 40}", id="long-value"),
    ],
)
def test_a_rating_that_cannot_be_read_shows_beside_one_that_can(risk: dict[str, Any], unread: str) -> None:
    vendors = [_documented_vendor("Mixed", **risk), _documented_vendor("Rated", risk="LOW", impactLevel="MINOR")]

    _, manifest = DrataCollector(api_token="dr_test", client=_make_client([_page_response(vendors)])).collect_v2()

    assert manifest.is_complete is True
    assert manifest.warnings[1:] == [
        "vendors: 1 of 2 have a readable level in only some of their risk ratings, so a high one would not show in "
        f"the others: Mixed Inc. ({unread})"
    ]


@pytest.mark.parametrize("empty", [None, "", {}, []], ids=["null", "no-text", "empty-block", "empty-list"])
def test_an_empty_field_is_no_rating(empty: object) -> None:
    vendor = _documented_vendor("Rated", risk="LOW", impactLevel=empty, inherentRiskLevel=empty, inherentRisk=empty)

    _, manifest = DrataCollector(api_token="dr_test", client=_make_client([_page_response([vendor])])).collect_v2()

    assert manifest.warnings[1:] == []


def test_high_risk_detection_handles_alternative_field_shapes() -> None:
    """Drata has surfaced multiple field shapes over time — all map."""
    variants = [
        _vendor_record(
            vendor_id="v-1",
            risk_level=None,
            extra={"risk_level": "high"},
        ),
        _vendor_record(
            vendor_id="v-2",
            risk_level=None,
            extra={"riskTier": "HIGH"},
        ),
        _vendor_record(
            vendor_id="v-3",
            risk_level=None,
            extra={"risk_tier": "critical"},
        ),
        _vendor_record(
            vendor_id="v-4",
            risk_level=None,
            extra={"riskAssessment": {"level": "high"}},
        ),
        _vendor_record(
            vendor_id="v-5",
            risk_level=None,
            extra={"inherentRisk": 4},  # 1-5 scale, 4+ = HIGH
        ),
        _vendor_record(
            vendor_id="v-6",
            risk_level=None,
            extra={"residualRisk": 20},  # 1-25 scale, 16+ = HIGH
        ),
        _vendor_record(
            vendor_id="v-7",
            risk_level=None,
            extra={"inherentRiskLevel": "High"},  # a plain level where Drata sends a block
        ),
        _vendor_record(
            vendor_id="v-8",
            risk_level=None,
            extra={"inherentRisk": "High"},  # a level in place of a score
        ),
    ]
    mock_client = _make_client([_page_response(variants)])

    collector = DrataCollector(api_token="dr_test", client=mock_client)
    findings = collector.collect()

    high_risk = [f for f in findings if (f.source_finding_id or "").startswith("vendor-high-risk:")]
    assert len(high_risk) == 8


def test_high_risk_detection_handles_extended_field_shapes_v0_7_13() -> None:
    """v0.7.13 P3 L-2: extended `_is_high_risk` covers more field shapes.

    Adds: top-level `severity`, `tier`, `risk` (bare), `riskRating`,
    `risk_rating`, `riskClass`, `risk_class`. Plus nested
    `assessment.{tier,level,severity,rating,class}` and
    `risk_summary.*` / `riskSummary.*`. Plus a third matched value
    `SEVERE` alongside `HIGH` / `CRITICAL`.
    """
    variants = [
        _vendor_record(
            vendor_id="v-ext-severity",
            risk_level=None,
            extra={"severity": "high"},
        ),
        _vendor_record(
            vendor_id="v-ext-tier",
            risk_level=None,
            extra={"tier": "CRITICAL"},
        ),
        _vendor_record(
            vendor_id="v-ext-bare-risk",
            risk_level=None,
            extra={"risk": "Severe"},
        ),
        _vendor_record(
            vendor_id="v-ext-rating",
            risk_level=None,
            extra={"riskRating": "high"},
        ),
        _vendor_record(
            vendor_id="v-ext-class",
            risk_level=None,
            extra={"risk_class": "critical"},
        ),
        _vendor_record(
            vendor_id="v-ext-nested-rating",
            risk_level=None,
            extra={"riskAssessment": {"rating": "HIGH"}},
        ),
        _vendor_record(
            vendor_id="v-ext-summary-block",
            risk_level=None,
            extra={"risk_summary": {"severity": "critical"}},
        ),
    ]
    mock_client = _make_client([_page_response(variants)])

    collector = DrataCollector(api_token="dr_test", client=mock_client)
    findings = collector.collect()

    high_risk = [f for f in findings if (f.source_finding_id or "").startswith("vendor-high-risk:")]
    assert len(high_risk) == 7, (
        f"Expected all 7 extended-field variants to map to high-risk; "
        f"got {len(high_risk)}: "
        f"{[f.source_finding_id for f in high_risk]}"
    )


def test_collect_follows_the_cursor_to_the_next_page() -> None:
    page_1 = _page_response(
        [_vendor_record(vendor_id="v-1")],
        cursor="cursor-page-2",
    )
    page_2 = _page_response(
        [_vendor_record(vendor_id="v-2")],
    )
    mock_client = _make_client([page_1, page_2])

    collector = DrataCollector(api_token="dr_test", client=mock_client)
    findings = collector.collect()

    inventory = [f for f in findings if (f.source_finding_id or "").startswith("vendor-inventory:")]
    assert len(inventory) == 2
    assert mock_client.get.call_count == 2


class _VendorList:
    """Answers ``GET /public/v2/vendors`` as Drata documents it, and refuses everything else."""

    def __init__(self, vendors: list[dict[str, Any]]) -> None:
        self.vendors = vendors
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        asked = request.url.params
        if request.url.path != "/public/v2/vendors":
            return httpx.Response(404, json={"message": f"Cannot GET {request.url.path}"})
        if unknown := sorted(set(asked) - {"cursor", "size", "includeTotalCount", "expand[]"}):
            return httpx.Response(400, json={"message": f"property {unknown[0]} should not exist"})
        size = int(asked.get("size", "50"))
        if not 1 <= size <= 500:
            return httpx.Response(400, json={"message": "size must not be greater than 500"})
        start = int(asked.get("cursor", "after-0").removeprefix("after-"))
        end = start + size
        # A level comes only to a request that asks for it.
        left_out = {"inherentRiskLevel", "residualRiskLevel"} - set(asked.get_list("expand[]"))
        page = [{key: value for key, value in v.items() if key not in left_out} for v in self.vendors[start:end]]
        paging: dict[str, Any] = {"cursor": f"after-{end}" if end < len(self.vendors) else None}
        if asked.get("includeTotalCount") == "true" and start == 0:
            paging["totalCount"] = len(self.vendors)
        return httpx.Response(200, json={"data": page, "pagination": paging})

    def client(self) -> httpx.Client:
        return httpx.Client(base_url="https://public-api.drata.com", transport=httpx.MockTransport(self))


def test_the_documented_vendor_list_is_read_whole() -> None:
    service = _VendorList([_documented_vendor(f"v-{n}", risk="LOW", impactLevel="MINOR") for n in range(250)])

    with service.client() as client:
        findings, manifest = DrataCollector(client=client).collect_v2()

    assert len({f.resource_id for f in findings}) == 250
    assert manifest.is_complete is True
    assert manifest.errors == []
    assert [request.url.params.get("cursor") for request in service.requests] == [None, "after-100", "after-200"]
    # Drata answers this one only with the first page.
    assert [request.url.params.get("includeTotalCount") for request in service.requests] == ["true", None, None]


def test_the_risk_levels_of_an_own_scale_are_asked_for_by_name() -> None:
    levels = {
        "inherentRiskLevelId": 12,
        "inherentRiskLevel": _own_level("Critical"),
        "residualRiskLevelId": 13,
        "residualRiskLevel": _own_level("Low"),
    }
    vendors = [_documented_vendor(f"v-{n}", risk="LOW", impactLevel="MINOR", **levels) for n in range(150)]

    with _VendorList(vendors).client() as client:
        findings, manifest = DrataCollector(client=client).collect_v2()

    high_risk = [f for f in findings if (f.source_finding_id or "").startswith("vendor-high-risk:")]
    assert len(high_risk) == 150
    assert manifest.warnings == ["not read by this collector: control tests, ongoing monitoring events"]


def test_collect_respects_max_vendors_ceiling() -> None:
    page_1 = _page_response(
        [_vendor_record(vendor_id=f"v-{i}") for i in range(3)],
        cursor="cursor-page-2",
    )
    page_2 = _page_response(
        [_vendor_record(vendor_id=f"v-{i}") for i in range(3, 6)],
    )
    mock_client = _make_client([page_1, page_2])

    collector = DrataCollector(
        api_token="dr_test",
        client=mock_client,
        max_vendors=4,
    )
    findings = collector.collect()

    inventory = [f for f in findings if (f.source_finding_id or "").startswith("vendor-inventory:")]
    assert len(inventory) == 4


def test_collect_raises_auth_error_on_401() -> None:
    response = MagicMock(spec=httpx.Response)
    response.status_code = 401
    response.text = "Unauthorized"
    response.json.return_value = {}
    response.raise_for_status = MagicMock()
    mock_client = _make_client([response])

    collector = DrataCollector(api_token="dr_bad", client=mock_client)
    with pytest.raises(DrataAuthError):
        collector.collect()


def test_collect_raises_auth_error_on_403() -> None:
    response = MagicMock(spec=httpx.Response)
    response.status_code = 403
    response.text = "Forbidden"
    response.json.return_value = {}
    response.raise_for_status = MagicMock()
    mock_client = _make_client([response])

    collector = DrataCollector(api_token="dr_bad", client=mock_client)
    with pytest.raises(DrataAuthError):
        collector.collect()


def test_collect_records_connection_error_in_manifest() -> None:
    """Connection errors are surfaced in the manifest's errors list
    rather than re-raised — auth errors are the only fatal class."""
    mock_client = MagicMock(spec=httpx.Client)
    mock_client.get = MagicMock(side_effect=httpx.ConnectError("Network unreachable"))
    mock_client.close = MagicMock()

    collector = DrataCollector(api_token="dr_test", client=mock_client)
    findings, manifest = collector.collect_v2()

    assert findings == []
    assert manifest.is_complete is False
    assert any("vendors" in err for err in manifest.errors)


def test_collector_context_manager_does_not_close_injected_client() -> None:
    """Caller-owned clients are NOT auto-closed; only collector-owned ones."""
    mock_client = _make_client([_page_response([])])

    with DrataCollector(api_token="dr_test", client=mock_client) as collector:
        collector.collect()

    mock_client.close.assert_not_called()


def test_collect_empty_inventory_yields_no_findings() -> None:
    mock_client = _make_client([_page_response([])])

    collector = DrataCollector(api_token="dr_test", client=mock_client)
    findings = collector.collect()

    assert findings == []


def test_inventory_finding_carries_vendor_metadata() -> None:
    vendor = _vendor_record(vendor_id="vendor-a", name="Vendor A", risk_level="low")
    mock_client = _make_client([_page_response([vendor])])

    collector = DrataCollector(api_token="dr_test", client=mock_client)
    findings = collector.collect()

    inv = next(f for f in findings if (f.source_finding_id or "").startswith("vendor-inventory:"))
    text = " ".join(filter(None, [inv.title, inv.description or ""]))
    assert "Vendor A" in text or "vendor-a" in text


# ── v0.7.10 P3 closures ────────────────────────────────────────────


def test_whitespace_only_token_rejected() -> None:
    """v0.7.9 M-1 closure: whitespace-only api_token rejected."""
    with pytest.raises(DrataAuthError):
        DrataCollector(api_token="   ")
    with pytest.raises(DrataAuthError):
        DrataCollector(api_token="\n\t")


def test_re_export_blind_spots_and_collector_id() -> None:
    """v0.7.9 L-7 closure."""
    from evidentia_collectors.drata import BLIND_SPOTS, COLLECTOR_ID

    assert COLLECTOR_ID == "drata-scan"
    assert isinstance(BLIND_SPOTS, list)
    assert len(BLIND_SPOTS) > 0
