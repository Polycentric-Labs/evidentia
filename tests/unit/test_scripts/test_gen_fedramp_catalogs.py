"""Tests for the two CR26 catalog generators and their class handling.

``scripts/catalogs/gen_fedramp_ksi.py`` and ``gen_fedramp_frr.py`` read the
same pinned ``FedRAMP/rules`` dataset. Since release CR26.v33 (2026-12-03)
that dataset records class differences as field overrides: a
``varies_by_class`` entry holds only the fields that change, and a rule's
subset declares the certification types, paths and classes it applies to.
These tests pin that contract on small synthetic datasets, so nothing here
needs the network or depends on the counts at the current pin.
"""

from __future__ import annotations

import importlib
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

SCRIPTS = Path(__file__).resolve().parents[3] / "scripts" / "catalogs"
MODULES = ("_generators", "gen_fedramp_ksi", "gen_fedramp_frr")


@pytest.fixture(scope="module")
def generators() -> Iterator[tuple[Any, Any]]:
    """Import both generators without leaving their modules in sys.modules."""
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(SCRIPTS))
        for name in MODULES:
            patch.delitem(sys.modules, name, raising=False)
        yield importlib.import_module("gen_fedramp_ksi"), importlib.import_module("gen_fedramp_frr")
        for name in MODULES:
            sys.modules.pop(name, None)


@pytest.fixture
def ksi(generators: tuple[Any, Any]) -> Any:
    return generators[0]


@pytest.fixture
def frr(generators: tuple[Any, Any]) -> Any:
    return generators[1]


# ── synthetic datasets ─────────────────────────────────────────────


def _indicator(**fields: Any) -> dict[str, Any]:
    return {"name": "An Indicator", "controls": ["ac-1"], **fields}


def _ksi_dataset(**fields: Any) -> dict[str, Any]:
    return {"KSI": {"XXX": {"name": "A Family", "indicators": {"KSI-XXX-ONE": _indicator(**fields)}}}}


def _applicability(
    types: tuple[str, ...] = ("20x", "Rev5"),
    paths: tuple[str, ...] = ("Program", "Agency"),
    classes: str = "ABCD",
) -> dict[str, Any]:
    return {"applicability": {"types": list(types), "paths": list(paths), "classes": list(classes)}}


def _frr_dataset(
    rule: dict[str, Any],
    *,
    scope: str = "all",
    info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if info is None:
        info = {"subsets": {"CSO": _applicability()}}
    rule = {"name": "A Rule", "affects": ["Providers"], **rule}
    return {"FRR": {"XXX": {"info": {"name": "A Ruleset", **info}, "data": {scope: {"CSO": {"XXX-CSO-ONE": rule}}}}}}


def _only_control(module: Any, dataset: dict[str, Any]) -> dict[str, Any]:
    _families, controls = module.build_catalog_controls(dataset)
    assert len(controls) == 1
    control: dict[str, Any] = controls[0]
    return control


# ── class content resolution ───────────────────────────────────────


def test_class_entry_replaces_only_the_fields_it_contains(ksi: Any) -> None:
    item = {"statement": "Shared.", "force": "MUST", "varies_by_class": {"a": {"force": "MAY"}}}
    resolved = ksi.resolve_classes("X", item, ("a", "b"))
    assert (resolved["a"]["statement"], resolved["a"]["force"]) == ("Shared.", "MAY")
    # No entry for class B: it inherits the common content. It is not "inapplicable".
    assert (resolved["b"]["statement"], resolved["b"]["force"]) == ("Shared.", "MUST")


def test_class_lists_replace_the_common_list_and_are_never_merged(ksi: Any) -> None:
    item = {
        "statement": "Shared.",
        "force": "MUST",
        "following_information": ["one", "two"],
        "varies_by_class": {"a": {"following_information": ["three"]}, "b": {"following_information": []}},
    }
    resolved = ksi.resolve_classes("X", item, ("a", "b", "c"))
    assert resolved["a"]["following_information"] == ["three"]
    assert resolved["b"]["following_information"] == []
    assert resolved["c"]["following_information"] == ["one", "two"]


def test_a_field_missing_for_one_class_is_not_borrowed_from_another(ksi: Any) -> None:
    item = {"statement": "Shared.", "force": "MUST", "varies_by_class": {"a": {"note": "Only for class A."}}}
    resolved = ksi.resolve_classes("X", item, ("a", "b"))
    assert resolved["a"]["note"] == "Only for class A."
    assert "note" not in resolved["b"]


@pytest.mark.parametrize("missing", ["statement", "force"])
def test_an_applicable_class_without_statement_or_force_stops_the_run(ksi: Any, missing: str) -> None:
    item = {"varies_by_class": {"c": {"statement": "Class C only.", "force": "MUST"}, "d": {"statement": "D."}}}
    if missing == "statement":
        item["varies_by_class"]["d"] = {"force": "MUST"}
    with pytest.raises(SystemExit, match=rf"KSI-XXX-ONE.*{missing}.*Class D"):
        ksi.resolve_classes("KSI-XXX-ONE", item, ("c", "d"))


def test_a_class_key_the_generators_do_not_know_stops_the_run(ksi: Any) -> None:
    """Dropping it would lose upstream text without a trace."""
    item = {"statement": "Shared.", "force": "MUST", "varies_by_class": {"e": {"force": "MAY"}}}
    with pytest.raises(SystemExit, match=r"KSI-XXX-ONE.*varies_by_class.*'e'"):
        ksi.resolve_classes("KSI-XXX-ONE", item, ("a", "b", "c", "d"))


@pytest.mark.parametrize(
    ("classes", "label"),
    [("a", "Class A"), ("ab", "Classes A and B"), ("bcd", "Classes B, C, and D")],
)
def test_class_labels_read_as_prose(ksi: Any, classes: str, label: str) -> None:
    assert ksi.class_label(list(classes)) == label


# ── KSI catalog ────────────────────────────────────────────────────


def test_ksi_force_is_shown_once_when_every_class_shares_it(ksi: Any) -> None:
    control = _only_control(ksi, _ksi_dataset(statement="Do it.", force="MUST"))
    assert control["description"] == "Do it."
    assert control["guidance"].startswith("Force: MUST.\n\n")
    assert "varies_by_class" not in control["guidance"]


def test_ksi_force_is_grouped_by_class_when_it_varies(ksi: Any) -> None:
    varies = {"a": {"force": "MAY"}, "b": {"force": "MAY"}, "c": {"force": "MUST"}, "d": {"force": "MUST"}}
    control = _only_control(ksi, _ksi_dataset(statement="Do it.", varies_by_class=varies))
    assert control["description"] == "Do it."
    assert "Force: MAY for Classes A and B; MUST for Classes C and D." in control["guidance"]
    # Only the force differs, so there is no per-class text to repeat.
    assert "Variant for" not in control["guidance"]


def test_ksi_class_statements_are_kept_and_class_c_is_the_description(ksi: Any) -> None:
    varies = {
        "a": {"statement": "**Optional:** Do it.", "force": "MAY"},
        "b": {"statement": "**Optional:** Do it.", "force": "MAY"},
        "c": {"statement": "Do it.", "force": "MUST"},
        "d": {"statement": "Do it.", "force": "MUST"},
    }
    control = _only_control(ksi, _ksi_dataset(varies_by_class=varies))
    assert control["description"] == "Do it."
    marker = "(upstream `varies_by_class`, verbatim)"
    assert f"Variant for Classes A and B {marker}: **Optional:** Do it." in control["guidance"]
    assert f"Variant for Classes C and D {marker}: Do it." in control["guidance"]


# ── FRR catalog: applicability ─────────────────────────────────────


def test_rule_reaching_every_type_path_and_class_applies_to_all(frr: Any) -> None:
    control = _only_control(frr, _frr_dataset({"statement": "Providers MUST.", "force": "MUST"}))
    assert "Applies to all FedRAMP authorizations." in control["guidance"]


@pytest.mark.parametrize(
    ("declared", "expected"),
    [
        (_applicability(types=("20x",)), "20x authorizations: Agency and Program paths, Classes A, B, C, and D."),
        (_applicability(paths=("Program",)), "20x and Rev 5 authorizations: Program path, Classes A, B, C, and D."),
        (_applicability(classes="BCD"), "20x and Rev 5 authorizations: Agency and Program paths, Classes B, C, and D."),
    ],
)
def test_one_missing_type_path_or_class_is_enough_to_say_where_a_rule_applies(
    frr: Any, declared: dict[str, Any], expected: str
) -> None:
    dataset = _frr_dataset({"statement": "Providers MUST.", "force": "MUST"}, info={"subsets": {"CSO": declared}})
    assert f"Applies to FedRAMP {expected}" in _only_control(frr, dataset)["guidance"]


def test_subset_narrows_a_rule_that_sits_in_the_all_scope(frr: Any) -> None:
    """Upstream keeps the Class A rules under ``all``; only the subset says 20x, Program, Class A."""
    info = {"subsets": {"CSO": _applicability(("20x",), ("Program",), "A")}}
    control = _only_control(frr, _frr_dataset({"statement": "Providers MUST.", "force": "MUST"}, info=info))
    assert "Applies to FedRAMP 20x authorizations: Program path, Class A." in control["guidance"]
    assert "Applies to all" not in control["guidance"]


def test_scope_narrows_the_types_a_subset_declares(frr: Any) -> None:
    control = _only_control(frr, _frr_dataset({"statement": "Providers MUST.", "force": "MUST"}, scope="rev5"))
    expected = "Applies to FedRAMP Rev 5 authorizations: Agency and Program paths, Classes A, B, C, and D."
    assert expected in control["guidance"]


def test_subset_declared_under_the_framework_is_found(frr: Any) -> None:
    info = {"20x": {"subsets": {"CSO": _applicability(("20x",), ("Program",), "BC")}}}
    dataset = _frr_dataset({"statement": "Providers MUST.", "force": "MUST"}, scope="20x", info=info)
    guidance = _only_control(frr, dataset)["guidance"]
    assert "Applies to FedRAMP 20x authorizations: Program path, Classes B and C." in guidance


def test_applicable_flag_adds_and_removes_classes(frr: Any) -> None:
    info = {"subsets": {"CSO": _applicability(classes="ABC")}}
    varies = {"a": {"applicable": False}, "d": {"applicable": True}}
    rule = {"statement": "Providers MUST.", "force": "MUST", "varies_by_class": varies}
    guidance = _only_control(frr, _frr_dataset(rule, info=info))["guidance"]
    assert "Classes B, C, and D." in guidance
    # The flags select classes. They are not content, so they add no paragraph.
    assert "Variant for" not in guidance


def test_undeclared_subset_stops_the_run(frr: Any) -> None:
    dataset = _frr_dataset({"statement": "Providers MUST.", "force": "MUST"}, info={"subsets": {}})
    with pytest.raises(SystemExit, match=r"XXX-CSO-ONE.*applicability"):
        frr.build_catalog_controls(dataset)


# ── FRR catalog: content ───────────────────────────────────────────


def test_description_never_comes_from_a_class_the_rule_does_not_apply_to(frr: Any) -> None:
    info = {"subsets": {"CSO": _applicability(classes="AB")}}
    varies = {
        "a": {"statement": "Providers MAY.", "force": "MAY"},
        "b": {"statement": "Providers SHOULD.", "force": "SHOULD"},
        "c": {"statement": "Providers MUST.", "force": "MUST"},
    }
    control = _only_control(frr, _frr_dataset({"varies_by_class": varies}, info=info))
    assert control["description"] == "Providers MAY."
    assert "Force: MAY for Class A; SHOULD for Class B." in control["guidance"]
    assert "Providers MUST." not in control["guidance"]


def test_common_list_and_note_print_once_when_no_class_changes_them(frr: Any) -> None:
    rule = {"statement": "Supply:", "force": "MUST", "following_information": ["one", "two"], "note": "Read this."}
    guidance = _only_control(frr, _frr_dataset(rule))["guidance"]
    assert guidance.count("Required information (upstream `following_information`, verbatim):\n- one\n- two") == 1
    assert guidance.count("Upstream note (verbatim): Read this.") == 1
    assert "Variant for" not in guidance


def test_each_group_of_classes_gets_its_own_list_and_note(frr: Any) -> None:
    varies = {
        "a": {"following_information": ["short"]},
        **{cls: {"following_information": ["one", "two"], "note": "Longer."} for cls in "bcd"},
    }
    rule = {"statement": "Supply:", "force": "MUST", "varies_by_class": varies}
    control = _only_control(frr, _frr_dataset(rule))
    marker = "(upstream `varies_by_class`, verbatim)"
    listing = "Required information (upstream `following_information`, verbatim):"
    assert (
        f"Variant for Class A {marker}: Supply:\n\n{listing}\n- short\n\n"
        f"Variant for Classes B, C, and D {marker}: Supply:\n\n{listing}\n- one\n- two\n\n"
        "Upstream note (verbatim): Longer."
    ) in control["guidance"]


def test_override_of_a_common_list_shows_both_lists_with_their_classes(frr: Any) -> None:
    rule = {
        "statement": "Supply:",
        "force": "MUST",
        "following_information": ["one", "two"],
        "varies_by_class": {"a": {"following_information": ["short"]}},
    }
    guidance = _only_control(frr, _frr_dataset(rule))["guidance"]
    class_a, others = guidance.split("Variant for Classes B, C, and D")
    assert "- short" in class_a and "- one" not in class_a
    assert "- one\n- two" in others and "- short" not in others


def test_a_note_that_differs_by_class_is_shown_with_its_class(frr: Any) -> None:
    rule = {
        "statement": "Supply it.",
        "force": "MUST",
        "note": "For the others.",
        "varies_by_class": {"a": {"note": "For class A."}},
    }
    guidance = _only_control(frr, _frr_dataset(rule))["guidance"]
    class_a, others = guidance.split("Variant for Classes B, C, and D")
    assert "Upstream note (verbatim): For class A." in class_a and "For the others." not in class_a
    assert "Upstream note (verbatim): For the others." in others and "For class A." not in others


def test_a_rule_with_several_notes_prints_all_of_them(frr: Any) -> None:
    """Upstream writes one note as ``note`` and two or more as ``notes``.

    CR26.v33 gave CDS-CSO-HAD a second note. Reading only ``note`` then lost the first one too.
    """
    rule = {"statement": "Providers MUST.", "force": "MUST", "notes": ["The first.", "The second."]}
    guidance = _only_control(frr, _frr_dataset(rule))["guidance"]
    assert guidance.count("Upstream notes (verbatim):\n- The first.\n- The second.") == 1
    assert "Variant for" not in guidance


def test_notes_that_only_one_class_has_are_shown_with_that_class(frr: Any) -> None:
    varies = {"a": {"notes": ["The first.", "The second."]}}
    rule = {"statement": "Supply it.", "force": "MUST", "varies_by_class": varies}
    guidance = _only_control(frr, _frr_dataset(rule))["guidance"]
    assert "Variant for Class A" in guidance
    class_a, others = guidance.split("Variant for Classes B, C, and D")
    assert "Upstream notes (verbatim):\n- The first.\n- The second." in class_a
    assert "Upstream notes" not in others


def test_a_warning_is_printed_ahead_of_the_notes(frr: Any) -> None:
    rule = {"statement": "Providers MUST.", "force": "MUST", "notes": ["One.", "Two."], "danger": "Be careful."}
    guidance = _only_control(frr, _frr_dataset(rule))["guidance"]
    assert "Upstream warning (verbatim): Be careful.\n\nUpstream notes (verbatim):\n- One.\n- Two." in guidance


def test_identical_text_under_every_class_key_is_not_repeated(frr: Any) -> None:
    varies = {cls: {"statement": "Providers MUST.", "force": "MUST"} for cls in "abcd"}
    control = _only_control(frr, _frr_dataset({"varies_by_class": varies}))
    assert control["description"] == "Providers MUST."
    assert "Force: MUST." in control["guidance"]
    assert "Variant for" not in control["guidance"]


def test_rules_that_do_not_name_providers_stay_out(frr: Any) -> None:
    dataset = _frr_dataset({"statement": "FedRAMP MUST.", "force": "MUST", "affects": ["FedRAMP"]})
    assert frr.build_catalog_controls(dataset) == ([], [])


# ── release and source strings ─────────────────────────────────────


def test_generated_files_name_the_upstream_release_and_commit(ksi: Any, frr: Any) -> None:
    """``info.version`` is a bare "33" now, so the files carry the release name instead."""
    pin = {"rules": {"repo": "FedRAMP/rules", "commit": "0123456789abcdef", "file": "f.json", "dataset_version": "33"}}
    dataset = {
        **_ksi_dataset(statement="Do it.", force="MUST"),
        **_frr_dataset({"statement": "Providers MUST.", "force": "MUST"}),
        "info": {"version": "33", "last_updated": "2026-12-03", "meta": {"baseline": "CR26"}},
    }
    rendered = {**ksi.generate(pin, dataset), **frr.generate(pin, dataset)}
    for path in (ksi.CATALOG_PATH, frr.CATALOG_PATH):
        catalog = json.loads(rendered[path])
        assert catalog["version"] == "CR26.v33"
        assert catalog["source"] == "FedRAMP: https://github.com/FedRAMP/rules @ 0123456789ab (f.json)"
    crosswalk = json.loads(rendered[ksi.CROSSWALK_PATH])
    assert crosswalk["version"] == "FedRAMP Consolidated Rules CR26.v33 / NIST 800-53 Rev 5"
    assert crosswalk["source"] == "https://github.com/FedRAMP/rules @ 0123456789ab (f.json, release CR26.v33)"
