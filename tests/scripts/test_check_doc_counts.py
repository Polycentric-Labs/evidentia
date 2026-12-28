"""Tests for ``scripts/check_doc_counts.py`` (v0.10.12 Wave 0).

The README "capabilities at a glance" counts (framework catalogs, inter-framework
crosswalks, evidence collectors, MCP tools) must equal the code-derived truth.
This gate parses the README table + derives each count from the live registries /
schema and fails on any drift. It also reads the totals that the other live pages
state.

The PURE functions (``parse_readme_counts``, ``compare_counts``,
``count_crosswalk_files``, ``count_mcp_tools``, ``count_collector_endpoints``)
are pinned here against tiny in-memory fixtures so the tests stay fast and
filesystem-/network-free. ``scripts/`` has no ``__init__.py``; the repo root is
placed on ``sys.path`` so it resolves as a PEP 420 namespace package, matching
the ``from scripts import …`` import form used across the gate tooling.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import check_doc_counts as c  # noqa: E402

_README_FIXTURE = """\
# Evidentia

Some prose mentioning 95 bundled catalogs that must NOT be parsed as a count.

| Capability | Count |
|---|---|
| Framework catalogs | 95 |
| Inter-framework crosswalks | 15 |
| Evidence collectors | 14 |
| MCP tools | 13 |
"""


def test_parse_readme_counts_extracts_the_four_table_rows() -> None:
    counts = c.parse_readme_counts(_README_FIXTURE)
    assert counts == {
        "catalogs": 95,
        "crosswalks": 15,
        "collectors": 14,
        "mcp_tools": 13,
    }


def test_parse_readme_counts_ignores_prose_numbers() -> None:
    # The "95 bundled catalogs" prose line is not a table row; only the
    # pipe-delimited "| label | int |" rows count.
    text = "Prose says 999 catalogs.\n| Framework catalogs | 95 |\n"
    assert c.parse_readme_counts(text)["catalogs"] == 95


def test_compare_counts_clean_when_equal() -> None:
    code = {"catalogs": 95, "crosswalks": 15, "collectors": 14, "mcp_tools": 13}
    readme = dict(code)
    assert c.compare_counts(code, readme) == []


def test_compare_counts_flags_mismatch() -> None:
    code = {"catalogs": 95, "crosswalks": 15, "collectors": 14, "mcp_tools": 13}
    readme = {"catalogs": 92, "crosswalks": 15, "collectors": 14, "mcp_tools": 13}
    errs = c.compare_counts(code, readme)
    assert len(errs) == 1
    assert "catalogs" in errs[0]
    assert "92" in errs[0] and "95" in errs[0]


def test_compare_counts_flags_missing_readme_key() -> None:
    code = {"catalogs": 95, "crosswalks": 15, "collectors": 14, "mcp_tools": 13}
    readme = {"catalogs": 95, "crosswalks": 15, "collectors": 14}  # mcp_tools absent
    errs = c.compare_counts(code, readme)
    assert any("mcp_tools" in e for e in errs)


def test_count_catalogs_counts_manifest_entries(tmp_path: Path) -> None:
    manifest = tmp_path / "frameworks.yaml"
    manifest.write_text("version: 1\nframeworks:\n- id: a\n- id: b\n- id: c\n", encoding="utf-8")
    assert c.count_catalogs(manifest) == 3


def test_count_catalogs_empty_manifest_is_zero(tmp_path: Path) -> None:
    manifest = tmp_path / "frameworks.yaml"
    manifest.write_text("version: 1\nframeworks: []\n", encoding="utf-8")
    assert c.count_catalogs(manifest) == 0


def test_count_crosswalk_files_counts_json_only(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text("{}", encoding="utf-8")
    (tmp_path / "b.json").write_text("{}", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("x", encoding="utf-8")
    assert c.count_crosswalk_files(tmp_path) == 2


def test_count_mcp_tools_counts_decorators() -> None:
    text = (
        "@server.tool()\n"
        "def a(): ...\n"
        "@server.tool()\n"
        "def b(): ...\n"
        "# @server.tool()  <- a comment, still a registration marker? no\n"
    )
    # Two real decorators; the commented line shares the token but is on a
    # comment line — the counter matches the decorator at column 0.
    assert c.count_mcp_tools(text) == 2


def test_count_collector_endpoints_counts_collect_paths() -> None:
    openapi = {
        "paths": {
            "/api/collectors/aws/collect": {"post": {}},
            "/api/collectors/sql/postgres/collect": {"post": {}},
            "/api/collectors/status": {"get": {}},
            "/api/gap/analyze": {"post": {}},
        }
    }
    assert c.count_collector_endpoints(openapi) == 2


def test_count_collector_endpoints_excludes_ocsf_ingest() -> None:
    # The OCSF ingest path (added v0.10.12 to mirror `evidentia collect ocsf`)
    # shares the /collect verb but is an importer of already-collected OCSF,
    # not a credentialed collection agent — it is excluded from the count.
    openapi = {
        "paths": {
            "/api/collectors/aws/collect": {"post": {}},
            "/api/collectors/ocsf/collect": {"post": {}},
        }
    }
    assert c.count_collector_endpoints(openapi) == 1


# ── parity badge (v0.12.1) ────────────────────────────────────────────────

_BADGE = (
    '<a href="docs/parity-coverage.md"><img src="https://img.shields.io/badge/'
    'CLI%E2%86%94GUI%20parity-{pct}%25-brightgreen.svg" alt="CLI↔GUI parity"></a>'
)


def _patch_live_pct(monkeypatch, pct: float) -> None:
    """Stand in for the check_parity import so the test needs no manifest."""
    import types

    fake = types.SimpleNamespace(
        load_manifest=lambda *a, **k: {"commands": []},
        status_counts=lambda rows: {},
        coverage_pct=lambda counts: pct,
    )

    class _Loader:
        @staticmethod
        def exec_module(mod) -> None:
            mod.load_manifest = fake.load_manifest
            mod.status_counts = fake.status_counts
            mod.coverage_pct = fake.coverage_pct

    class _Spec:
        loader = _Loader()

    monkeypatch.setattr(c.importlib.util, "spec_from_file_location", lambda *a, **k: _Spec())
    monkeypatch.setattr(c.importlib.util, "module_from_spec", lambda spec: types.SimpleNamespace())


def test_parity_badge_passes_when_it_matches_live(monkeypatch) -> None:
    _patch_live_pct(monkeypatch, 100.0)
    assert c.check_parity_badge(_BADGE.format(pct=100)) == []


def test_parity_badge_fails_on_the_real_v0120_drift(monkeypatch) -> None:
    """The exact defect: badge frozen at 93 while parity reached 100.

    The badge was hardcoded during the pre-v0.11.0 claim sweep and nothing
    compared it to the live number, so it understated a shipped capability by
    seven points on the project's most public surface for a full release.
    """
    _patch_live_pct(monkeypatch, 100.0)
    errs = c.check_parity_badge(_BADGE.format(pct=93))
    assert len(errs) == 1
    assert "93%" in errs[0] and "100.0%" in errs[0]


def test_parity_badge_tolerates_rounding(monkeypatch) -> None:
    """A whole-percent badge may legally round a fractional coverage number."""
    _patch_live_pct(monkeypatch, 93.4)
    assert c.check_parity_badge(_BADGE.format(pct=93)) == []


def test_parity_badge_fails_when_the_badge_is_missing(monkeypatch) -> None:
    """A removed or reformatted badge must fail loudly, not silently pass."""
    _patch_live_pct(monkeypatch, 100.0)
    errs = c.check_parity_badge("# Evidentia\n\nNo badge here.\n")
    assert len(errs) == 1
    assert "no CLI<->GUI parity badge" in errs[0]


def test_local_xml_importers_do_not_increment_credentialed_count() -> None:
    openapi = {
        "paths": {
            "/api/collectors/aws/collect": {"post": {}},
            "/api/collectors/nessus/collect": {"post": {}},
            "/api/collectors/greenbone/collect": {"post": {}},
            "/api/collectors/scap/collect": {"post": {}},
        }
    }
    assert c.count_collector_endpoints(openapi) == 1


def test_incident_clock_is_counted_without_a_collect_suffix() -> None:
    openapi = {
        "paths": {
            "/api/collectors/aws/collect": {"post": {}},
            "/api/collectors/incident-clock": {"post": {}},
            "/api/collectors/scap/collect": {"post": {}},
            "/api/collectors/registry": {"post": {}},
        }
    }
    assert c.count_collector_endpoints(openapi) == 2


def test_incident_clock_requires_the_exact_post_operation() -> None:
    openapi = {
        "paths": {
            "/api/collectors/incident-clock": {"get": {}},
            "/api/collectors/incident-clock/status": {"post": {}},
            "/other/incident-clock": {"post": {}},
        }
    }
    assert c.count_collector_endpoints(openapi) == 0


# ── totals on the other pages ─────────────────────────────────────────────


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("ships **107 bundled catalogs**.", ("catalogs", 107)),
        ("**107 bundled framework catalogs** across four tiers", ("catalogs", 107)),
        ("107 framework catalogs, one manifest", ("catalogs", 107)),
        ("Catalog discovery: 97 bundled frameworks load", ("catalogs", 97)),
        ("Catalog registry: 107 frameworks loaded", ("catalogs", 107)),
        ("the distribution across all 107 catalogs", ("catalogs", 107)),
        ("bundled multi-framework catalogs (107), supply-chain-hardened", ("catalogs", 107)),
        ("the original seven differentiators; 96\n> framework catalogs bundled", ("catalogs", 96)),
        ("Evidentia bundles **16 crosswalks**, one JSON file each", ("crosswalks", 16)),
        ("OLIR-typed + 15 bundled crosswalks + provenance", ("crosswalks", 15)),
        ("**19 credentialed collectors**:", ("collectors", 19)),
        ("grown to 19 evidence collectors", ("collectors", 19)),
        ("**19 credentialed evidence collectors** since v0.13.0", ("collectors", 19)),
        ("│ collectors (19)  │", ("collectors", 19)),
        ("**15 MCP tools**: use them from any host", ("mcp_tools", 15)),
        ("**15 read-mostly MCP tools** (since v0.13.0)", ("mcp_tools", 15)),
        ("the 15 Evidentia tools are listed", ("mcp_tools", 15)),
        ("MCP server: 15 tools registered", ("mcp_tools", 15)),
        ("a 15-tool MCP server", ("mcp_tools", 15)),
        ("Evidentia's MCP server (15 tools, signed output)", ("mcp_tools", 15)),
        ("## The append-only MCP tool surface (15 tools)", ("mcp_tools", 15)),
    ],
)
def test_find_totals_reads_the_ways_a_page_states_a_total(text: str, found: tuple[str, int]) -> None:
    assert [(key, value) for key, value, _ in c.find_totals(text)] == [found]


@pytest.mark.parametrize(
    "text",
    [
        "36 catalogs carry statement text for every entry",
        "**Tier D (21 frameworks; 3 with full text)**",
        "### US State Privacy (15 catalogs, all Tier-D obligations)",
        "**5 inter-framework crosswalks** at `mappings/osps-baseline_to_*.json`",
        "12 collectors populate `compliance_status`",
        "5 SQL DB collectors (v0.7.7)",
        "v0.10.2: MCP surface 8 → 12 tools",
        "a thin facade over a SaaS backend (14 tools)",
        "another vendor's MCP facade (14 tools)",
        "the NIST 800-53 framework catalogs",
        "OSCAL 1.2.1 framework catalogs",
    ],
)
def test_find_totals_leaves_a_part_of_the_total_alone(text: str) -> None:
    assert c.find_totals(text) == []


def test_find_totals_gives_the_line() -> None:
    text = "# Page\n\n107 bundled catalogs\n\n19 evidence\ncollectors\n"
    assert c.find_totals(text) == [("catalogs", 107, 3), ("collectors", 19, 5)]


def test_find_totals_reads_two_totals_in_one_line() -> None:
    assert c.find_totals("**107 framework catalogs + 16 crosswalks**: 36 catalogs carry text") == [
        ("catalogs", 107, 1),
        ("crosswalks", 16, 1),
    ]


def test_find_totals_stops_at_the_version_history() -> None:
    text = "107 bundled catalogs\n\n## 16. Version history\n\n| v0.7.9 | 88 bundled catalogs |\n"
    assert c.find_totals(text) == [("catalogs", 107, 1)]


def test_check_pages_names_the_page_the_line_and_both_numbers() -> None:
    code = {"catalogs": 107, "crosswalks": 16, "collectors": 19, "mcp_tools": 15}
    pages = {
        "docs/a.md": "107 bundled catalogs, 19 credentialed collectors, 15 MCP tools\n",
        "docs/b.md": "\n97 framework catalogs\n",
    }
    errs = c.check_pages(code, pages)
    assert len(errs) == 1
    assert errs[0].startswith("docs/b.md:2: ")
    assert "97" in errs[0] and "107" in errs[0]


def test_live_pages_leaves_out_what_describes_a_release(tmp_path: Path) -> None:
    read = [
        "CITATION.cff",
        "Dockerfile",
        "README.md",
        "docs/a.md",
        "docs/wiki/2-guides/b.md",
        "marketplace/x/README.md",
        "packages/p/README.md",
    ]
    past = [
        "CHANGELOG.md",
        "docs/ROADMAP.md",
        "docs/capability-matrix.md",
        "docs/releases/plans/v0.13-plan.md",
        "docs/wiki/6-project/changelog.md",
    ]
    for name in (*read, *past):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{name}\n", encoding="utf-8")
    assert c.live_pages(tmp_path) == {name: f"{name}\n" for name in sorted(read)}


def test_every_live_page_states_the_counts_of_the_code() -> None:
    assert c.check_pages(c.load_code_counts(), c.live_pages(REPO_ROOT)) == []


def test_the_scan_sees_the_pages_that_state_a_total() -> None:
    """A reworded sentence must not drop a page from the check without a word."""
    seen = {name: {key for key, _, _ in c.find_totals(text)} for name, text in c.live_pages(REPO_ROOT).items()}
    assert seen["README.md"] == set(c.KEYS)
    assert seen["docs/positioning-and-value.md"] == set(c.KEYS)
    assert seen["docs/wiki/3-concepts/architecture.md"] >= {"catalogs", "collectors", "mcp_tools"}
    assert seen["docs/gemara-mapping.md"] >= {"catalogs", "crosswalks"}
    assert "crosswalks" in seen["docs/wiki/3-concepts/crosswalk-engine.md"]
    assert seen["docs/enterprise-grade.md"] >= {"catalogs", "collectors"}
    assert seen["docs/integration-survey.md"] >= {"collectors", "mcp_tools"}
    assert seen["docs/wiki/2-guides/mcp-client-setup.md"] >= {"catalogs", "mcp_tools"}
    for name in (
        "CITATION.cff",
        "Dockerfile",
        "docs/walkthrough-federal-si.md",
        "docs/wiki/3-concepts/catalog-engine.md",
        "docs/wiki/5-compliance/catalog-inventory.md",
        "packages/evidentia-api/README.md",
    ):
        assert "catalogs" in seen[name], name
    for name in (
        "docs/wiki/2-guides/index.md",
        "docs/wiki/3-concepts/frozen-surfaces-and-stability.md",
        "marketplace/grc-engineering-suite/plugins/evidentia/README.md",
        "packages/evidentia-mcp/README.md",
    ):
        assert "mcp_tools" in seen[name], name
