"""Smoke tests for the framework registry and crosswalk engine."""

from __future__ import annotations

import contextlib
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from evidentia_core.catalogs import registry as registry_module
from evidentia_core.catalogs.crosswalk import CrosswalkEngine
from evidentia_core.catalogs.registry import FRAMEWORK_METADATA, FrameworkRegistry


@pytest.fixture(autouse=True)
def _reset_registry():
    FrameworkRegistry.reset_instance()
    yield
    FrameworkRegistry.reset_instance()


def test_registry_singleton():
    a = FrameworkRegistry.get_instance()
    b = FrameworkRegistry.get_instance()
    assert a is b


def test_framework_metadata_includes_baseline_frameworks():
    # v0.2.0: registry is manifest-driven — FRAMEWORK_METADATA is a
    # dynamically-built view over data/frameworks.yaml. We assert that
    # the core v0.1.x frameworks remain present; the full set is
    # validated by tests/unit/test_catalogs/test_manifest.py.
    ids = set(FRAMEWORK_METADATA.keys())
    assert "nist-800-53-mod" in ids
    assert "soc2-tsc" in ids
    # Sanity — v0.2.0 ships ~50+ frameworks
    assert len(ids) >= 50, f"Expected 50+ frameworks in v0.2.0, got {len(ids)}"


def test_load_bundled_nist_catalog():
    registry = FrameworkRegistry.get_instance()
    catalog = registry.get_catalog("nist-800-53-mod")
    assert catalog.framework_id == "nist-800-53-mod"
    assert len(catalog.controls) > 0
    # Check the index works
    assert catalog.get_control("AC-2") is not None
    assert catalog.get_control("ac-2") is not None  # case-insensitive


def test_load_bundled_soc2_catalog_is_licensed_stub():
    # v0.1.1: SOC 2 TSC ships as a Tier-C stub (AICPA copyrighted text
    # is not redistributable). Verify the stub shape so a future
    # accidental re-add of paraphrased AICPA content trips this test.
    registry = FrameworkRegistry.get_instance()
    catalog = registry.get_catalog("soc2-tsc")
    assert catalog.framework_id == "soc2-tsc"
    assert catalog.tier == "C"
    assert catalog.license_required is True
    assert catalog.placeholder is True
    assert catalog.license_url  # non-empty string
    cc61 = catalog.get_control("CC6.1")
    assert cc61 is not None
    assert cc61.placeholder is True
    assert cc61.license_required is True


def test_crosswalk_loads_bundled_mappings():
    registry = FrameworkRegistry.get_instance()
    crosswalk = registry.crosswalk
    # The bundled crosswalks key on the full catalog; the legacy 16-control
    # sample is a member of that family and resolves through it.
    assert "nist-800-53-rev5" in crosswalk.available_frameworks
    assert len(crosswalk.get_all_mapped_controls("nist-800-53-rev5", "AC-2")) > 0
    assert len(crosswalk.get_all_mapped_controls("nist-800-53-mod", "AC-2")) > 0


class _SideBySide:
    """Work that waits a second for another thread to begin it as well."""

    def __init__(self, work):
        self._work, self._both_have_begun = work, threading.Barrier(2)
        self.calls, self.met = 0, False

    def __call__(self, *args, **kwargs):
        self.calls += 1
        with contextlib.suppress(threading.BrokenBarrierError):
            self._both_have_begun.wait(timeout=1)
            self.met = True
        return self._work(*args, **kwargs)


def _in_two_threads(function, *arguments):
    with ThreadPoolExecutor(max_workers=2) as pool:
        return list(pool.map(function, arguments))


def test_two_threads_load_the_crosswalks_once(monkeypatch):
    """The server analyzes in threads. A mapping that is loaded twice counts twice in the priority of a gap."""
    ac_2 = ("nist-800-53-mod", "AC-2")
    alone = FrameworkRegistry().crosswalk.get_cross_framework_value(*ac_2)
    assert alone

    load_together = _SideBySide(CrosswalkEngine.load_all)
    monkeypatch.setattr(CrosswalkEngine, "load_all", lambda engine: load_together(engine))
    registry = FrameworkRegistry()
    _in_two_threads(lambda _: registry.crosswalk, 1, 2)

    assert registry.crosswalk.get_cross_framework_value(*ac_2) == alone


def test_two_threads_get_the_same_registry(monkeypatch):
    """Two registries would load every catalog twice."""
    create = _SideBySide(FrameworkRegistry.__init__)
    monkeypatch.setattr(FrameworkRegistry, "__init__", lambda registry: create(registry))
    first, second = _in_two_threads(lambda _: FrameworkRegistry.get_instance(), 1, 2)
    assert first is second


@pytest.mark.parametrize("framework_id", ["soc2-tsc", "au-ism"])
def test_two_threads_load_a_catalog_once(monkeypatch, framework_id):
    load = _SideBySide(lambda _: object())
    monkeypatch.setattr(registry_module, "load_catalog", load)
    first, second = _in_two_threads(FrameworkRegistry().get_catalog, framework_id, framework_id)
    assert first is second
    assert load.calls == 1


BSI = "bsi-grundschutz-plus-plus"


@pytest.mark.parametrize(
    ("first", "second", "side_by_side"),
    [
        ("au-ism", "cisa-scuba", False),
        ("au-ism", BSI, False),
        # The catalog that a user imported is read and verified for every request.
        (BSI, BSI, False),
        # Another catalog does not wait until a native one is loaded.
        ("au-ism", "soc2-tsc", True),
        (BSI, "soc2-tsc", True),
    ],
)
def test_native_catalogs_are_verified_one_after_the_other(monkeypatch, first, second, side_by_side):
    """They are verified against a clock. Side by side they slow each other down until all of them miss it."""
    from evidentia_core.catalogs import user_dir

    work = _SideBySide(lambda _: object())
    monkeypatch.setattr(registry_module, "load_catalog", work)
    monkeypatch.setattr(
        user_dir,
        "load_registered_native_catalog",
        lambda framework_id: work(framework_id) if framework_id == BSI else None,
    )
    _in_two_threads(FrameworkRegistry().get_catalog, first, second)
    assert work.met is side_by_side


def test_list_frameworks_carries_text_depth():
    rows = FrameworkRegistry.get_instance().list_frameworks()
    by_id = {row["id"]: row for row in rows}
    assert by_id["nist-800-53-rev5"]["text_depth"] == "full"
    assert by_id["iso-27001-2022"]["text_depth"] == "headings"


def test_registered_native_is_checked_before_existing_id_cache(monkeypatch):
    from evidentia_core.catalogs import user_dir

    registry = FrameworkRegistry()
    old = object()
    first, second = object(), object()
    registry._catalogs["bsi-grundschutz-plus-plus"] = old
    results = iter((first, second, None))
    calls = []

    def registered(framework_id):
        calls.append(framework_id)
        return next(results)

    monkeypatch.setattr(user_dir, "load_registered_native_catalog", registered)
    assert registry.get_catalog("bsi-grundschutz-plus-plus") is first
    assert registry.get_catalog("bsi-grundschutz-plus-plus") is second
    assert registry.get_catalog("bsi-grundschutz-plus-plus") is old
    assert calls == ["bsi-grundschutz-plus-plus"] * 3
    assert registry._catalogs["bsi-grundschutz-plus-plus"] is old


def test_broken_native_registration_cannot_return_cached_catalog(monkeypatch):
    from evidentia_core.catalogs import user_dir
    from evidentia_core.models.open_corpora import NativeSourceError

    registry = FrameworkRegistry()
    registry._catalogs["bsi-grundschutz-plus-plus"] = object()
    primary = NativeSourceError("catalog_generation_changed")

    def refuse(framework_id):
        raise primary

    monkeypatch.setattr(user_dir, "load_registered_native_catalog", refuse)
    with pytest.raises(NativeSourceError) as caught:
        registry.get_catalog("bsi-grundschutz-plus-plus")
    assert caught.value is primary
