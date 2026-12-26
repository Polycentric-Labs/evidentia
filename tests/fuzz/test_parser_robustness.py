"""Hypothesis property tests: parser robustness on arbitrary input.

These are the cross-platform complement to the atheris harnesses in
this directory (``fuzz_*.py``). atheris is Linux/CI-only; these
Hypothesis tests run everywhere under plain ``uv run pytest`` and
encode the SAME invariant each harness enforces:

    A parser fed arbitrary / malformed input must only raise one of its
    *declared* exception types. Any other exception type escaping is a
    robustness bug (the property fails and names the offending type).

Each test mirrors one harness:

  test_parser_robustness        harness file
  ----------------------------  -------------------------------
  catalog import                fuzz_catalog_import.py
  oscal profile                 fuzz_oscal_profile.py
  oscal verify                  fuzz_oscal_verify.py
  ocsf ingest                   fuzz_ocsf_ingest.py
  gap report loader             fuzz_gap_report.py
  tprm questionnaire            fuzz_tprm_questionnaire.py

The strategies bias toward *structurally plausible* documents (JSON
text, dict roots, partial OSCAL / OCSF shapes) so the property exercises
the parse logic rather than just the json.loads reject path — while
still including raw-text and wrong-type inputs.
"""

from __future__ import annotations

import base64
import csv
import json
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

# ── Shared strategies ────────────────────────────────────────────────────

# Small JSON-ish values (recursion-bounded to keep examples cheap).
_json_scalars = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(10**6), max_value=10**6),
    st.floats(allow_nan=False, allow_infinity=False, width=32),
    st.text(max_size=40),
)
_json_values = st.recursive(
    _json_scalars,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(st.text(max_size=12), children, max_size=5),
    ),
    max_leaves=20,
)
_json_objects = st.dictionaries(st.text(max_size=12), _json_values, max_size=6)

# Raw text: arbitrary unicode plus a slug of structural punctuation so the
# fuzzer regularly produces *almost*-JSON the parsers must reject cleanly.
_raw_text = st.one_of(
    st.text(max_size=200),
    st.text(alphabet='{}[]":,0123456789.eEtruefalsn \t\n-', max_size=200),
)


def _json_text() -> st.SearchStrategy[str]:
    """JSON documents (valid serialization of arbitrary JSON values)."""
    return _json_values.map(lambda v: json.dumps(v))


# ── 1. Catalog import (evidentia_core.catalogs.loader) ───────────────────


def test_catalog_loader_robustness(tmp_path: Path) -> None:
    from evidentia_core.catalogs.loader import (
        _load_catalog_data,
        load_evidentia_catalog,
        load_non_control_catalog,
        load_oscal_catalog,
    )

    declared = (
        ValueError,
        json.JSONDecodeError,
        ValidationError,
        KeyError,
        TypeError,
    )
    # yaml.YAMLError is a declared type too; import lazily for the union.
    import yaml

    declared = (*declared, yaml.YAMLError)

    @given(ext=st.sampled_from((".json", ".yaml", ".yml")), body=st.one_of(_json_text(), _raw_text))
    def _check(ext: str, body: str) -> None:
        path = tmp_path / f"cat{ext}"
        path.write_text(body, encoding="utf-8")
        for fn in (_load_catalog_data, load_oscal_catalog, load_evidentia_catalog, load_non_control_catalog):
            try:
                fn(path)
            except declared:
                # A declared error is an accepted outcome; any other one fails the test.
                pass

    _check()


# ── 2. OSCAL profile (evidentia_core.oscal.profile) ──────────────────────


def test_oscal_profile_robustness(tmp_path: Path) -> None:
    from evidentia_core.oscal.profile import (
        ProfileResolutionError,
        _load_oscal_json,
        resolve_profile,
    )

    declared = (
        ProfileResolutionError,
        json.JSONDecodeError,
        FileNotFoundError,
        ValueError,
        KeyError,
        TypeError,
    )

    @given(body=st.one_of(_json_text(), _raw_text))
    def _check(body: str) -> None:
        path = tmp_path / "profile.json"
        path.write_text(body, encoding="utf-8")
        try:
            _load_oscal_json(path)
        except declared:
            # A declared error is an accepted outcome; any other one fails the test.
            pass
        try:
            resolve_profile(path)
        except declared:
            # A declared error is an accepted outcome; any other one fails the test.
            pass

    _check()


# ── 3. OSCAL verify digests (evidentia_core.oscal.verify) ────────────────


def test_oscal_verify_digests_robustness() -> None:
    # WS-D Q1 + F-V1012-1: the fuzz scaffold surfaced undeclared exceptions in
    # verify_digests on malformed-but-valid-JSON OSCAL docs (CWE-248 uncaught
    # exception / DoS via `oscal verify`) — first a non-dict resources entry,
    # then (F-V1012-1) a non-dict base64 block, a non-list rlinks, and the
    # _extract_expected_digest hash chain. verify_digests is now fully hardened
    # to return a verdict list rather than raise on ANY parsed-JSON input; this
    # asserts that invariant directly (no exception is swallowed).
    from evidentia_core.oscal.completeness import CompletenessCheck, check_completeness
    from evidentia_core.oscal.verify import verify_digests

    # Content that reads like a finding or a run record, and a statement about it.
    _content = st.one_of(
        st.fixed_dictionaries({"collection_context": st.fixed_dictionaries({"run_id": _json_values})}),
        st.fixed_dictionaries(
            {"run_id": _json_values, "collector_id": _json_values, "collection_started_at": _json_values},
            optional={"is_complete": _json_values, "total_findings": _json_values, "errors": _json_values},
        ),
    )
    _statement = st.fixed_dictionaries(
        {
            "name": st.sampled_from(["collection-completeness", "collection-run-id", "evidence-digest"]),
            "ns": st.just("https://evidentia.dev/oscal"),
            "value": _json_values,
        }
    )
    _evidence = st.fixed_dictionaries(
        {
            "base64": _content.map(lambda c: {"value": base64.b64encode(json.dumps(c).encode()).decode()}),
            "rlinks": st.just([{"hashes": [{"algorithm": "SHA-256", "value": "0" * 64}]}]),
            "props": st.lists(_statement, max_size=3),
        }
    )

    # verify_digests takes an already-parsed dict; feed arbitrary dicts
    # plus partially-shaped OSCAL AR documents.
    _ar_like = st.fixed_dictionaries(
        {
            "assessment-results": st.fixed_dictionaries(
                {
                    "back-matter": st.fixed_dictionaries(
                        {"resources": st.lists(st.one_of(_json_values, _evidence), max_size=4)}
                    )
                }
            )
        }
    )

    @given(doc=st.one_of(_json_objects, _ar_like))
    def _check(doc: dict) -> None:
        # The invariant: verify_digests NEVER raises on a parsed-JSON document
        # — it returns a list of DigestCheck verdicts. No exception is swallowed
        # (F-V1012-2: the prior except-(ValueError, TypeError, KeyError) masked
        # exactly the class F-V1012-1 fixed). An uncaught raise fails the test.
        result = verify_digests(doc)
        assert isinstance(result, list)
        assert isinstance(check_completeness(doc), CompletenessCheck | None)

    _check()


# ── 4. OCSF ingest (evidentia_collectors.ocsf.collector) ─────────────────


def test_ocsf_ingest_robustness() -> None:
    pytest.importorskip(
        "py_ocsf_models",
        reason="py-ocsf-models not installed; install the [ocsf] extra",
    )
    from evidentia_collectors.ocsf.collector import (
        OCSFIngestError,
        _convert_ocsf_payload,
    )

    # _convert_ocsf_payload wraps every declared malformed-input case as
    # OCSFIngestError. Bias toward OCSF-shaped objects (class_uid present)
    # so the mapping path is reached, not just the JSON-reject path.
    _ocsf_like = st.fixed_dictionaries(
        {"class_uid": st.sampled_from((2003, 2004, 9999, None))},
    ).flatmap(lambda base: _json_objects.map(lambda extra: {**extra, **base}))
    bodies = st.one_of(
        _json_text(),
        _ocsf_like.map(lambda d: json.dumps(d)),
        _raw_text,
    )

    @given(raw=bodies)
    def _check(raw: str) -> None:
        try:
            _convert_ocsf_payload(raw, source="hypothesis")
        except OCSFIngestError:
            # A declared error is an accepted outcome; any other one fails the test.
            pass

    _check()


# ── 5. Gap-report loader (evidentia_core.models.gap) ─────────────────────


def test_gap_report_loader_robustness() -> None:
    from evidentia_core.models.gap import GapAnalysisReport

    declared = (ValidationError, ValueError)

    @given(raw=st.one_of(_json_text(), _raw_text))
    def _check(raw: str) -> None:
        try:
            GapAnalysisReport.model_validate_json(raw)
        except declared:
            # A declared error is an accepted outcome; any other one fails the test.
            pass

    _check()


# ── 6. TPRM questionnaire (evidentia_core.tprm.questionnaire) ────────────


def test_tprm_questionnaire_robustness(tmp_path: Path) -> None:
    from evidentia_core.tprm.questionnaire import (
        _parse_completed_csv,
        _parse_completed_json,
        parse_completed_questionnaire,
    )

    declared = (
        ValueError,
        json.JSONDecodeError,
        csv.Error,
        UnicodeDecodeError,
        KeyError,
        TypeError,
        ValidationError,
    )

    @given(
        ext_idx=st.sampled_from((0, 1)),
        body=st.one_of(_json_text(), _raw_text),
    )
    def _check(ext_idx: int, body: str) -> None:
        ext, sub = ((".json", _parse_completed_json), (".csv", _parse_completed_csv))[ext_idx]
        path = tmp_path / f"q{ext}"
        path.write_text(body, encoding="utf-8")
        try:
            parse_completed_questionnaire(path)
        except declared:
            # A declared error is an accepted outcome; any other one fails the test.
            pass
        try:
            sub(path)
        except declared:
            # A declared error is an accepted outcome; any other one fails the test.
            pass

    _check()
