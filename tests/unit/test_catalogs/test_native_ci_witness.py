"""Regression checks for native filesystem admission, the CI download and coverage guards."""

import ctypes
import hashlib
import importlib.util
import platform
from pathlib import Path
from types import SimpleNamespace

import evidentia_core.catalogs.user_dir as storage
import pytest
from evidentia_core.models.open_corpora import NativeBudget


@pytest.mark.parametrize("machine,symbol", [("arm64", "fstatfs"), ("x86_64", "fstatfs$INODE64")])
@pytest.mark.parametrize("flags,result", [(0x1000, 0), (0x1001, 0), (0, 0), (0x1000, -1)])
def test_darwin_descriptor_locality_uses_native_abi(monkeypatch, machine, symbol, flags, result):
    calls = []

    class Query:
        def __call__(self, descriptor, pointer):
            value = pointer._obj
            calls.append((descriptor, ctypes.sizeof(value), type(value).f_flags.offset))
            value.f_flags = flags
            return result

    monkeypatch.setattr(storage.sys, "platform", "darwin")
    monkeypatch.setattr(platform, "machine", lambda: machine)
    monkeypatch.setattr(ctypes, "CDLL", lambda *args, **kwargs: SimpleNamespace(**{symbol: Query()}))
    if result == 0 and flags & 0x1000:
        assert storage._darwin_filesystem_flags(73, NativeBudget()) == flags
    else:
        with pytest.raises(storage.CatalogStorageError, match="catalog_storage_unsupported"):
            storage._darwin_filesystem_flags(73, NativeBudget())
    assert calls == [(73, 2168, 64)]


@pytest.mark.parametrize("refusal", ["platform", "architecture", "pointer", "alignment", "symbol", "library"])
def test_darwin_unsupported_abi_or_query_is_refused(monkeypatch, refusal):
    monkeypatch.setattr(storage.sys, "platform", "linux" if refusal == "platform" else "darwin")
    monkeypatch.setattr(platform, "machine", lambda: "unknown" if refusal == "architecture" else "arm64")
    original_sizeof = ctypes.sizeof
    if refusal == "pointer":
        monkeypatch.setattr(ctypes, "sizeof", lambda value: 4 if value is ctypes.c_void_p else original_sizeof(value))
    if refusal == "alignment":
        monkeypatch.setattr(ctypes, "alignment", lambda value: 4)

    def library(*args, **kwargs):
        if refusal == "library":
            raise OSError("synthetic unavailable system library")
        assert refusal == "symbol"
        return SimpleNamespace()

    monkeypatch.setattr(ctypes, "CDLL", library)
    with pytest.raises(storage.CatalogStorageError, match="catalog_storage_unsupported"):
        storage._darwin_filesystem_flags(73, NativeBudget())


def witness():
    path = Path(__file__).resolve().parents[3] / "scripts/catalogs/verify_native_ci.py"
    spec = importlib.util.spec_from_file_location("native_ci_witness_guard", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PINNED = b"pinned publisher bytes"


@pytest.fixture
def publisher(monkeypatch, tmp_path):
    """Run the download against scripted answers; return the call, the requests and the waits."""
    module = witness()
    requests, waits = [], []

    def run(*answers):
        left = iter(answers)

        class Connection:
            def __init__(self, host, timeout):
                self.host = host

            def request(self, method, path, headers):
                requests.append((method, self.host, path))

            def getresponse(self):
                answer = next(left)
                if isinstance(answer, Exception):
                    raise answer
                status, body, headers = answer
                return SimpleNamespace(
                    status=status,
                    getheader=lambda name, default=None: headers.get(name, default),
                    read=lambda limit: body[:limit],
                )

            def close(self):
                pass

        monkeypatch.setattr(module.http.client, "HTTPSConnection", Connection)
        monkeypatch.setattr(module.time, "sleep", waits.append)
        row = {
            "upstream_path": "a file.xml",
            "name": "a.xml",
            "bytes": len(PINNED),
            "sha256": hashlib.sha256(PINNED).hexdigest(),
        }
        spec = {"repository": "publisher/catalogs", "commit": "a" * 16, "files": [row]}
        return module.fetch(tmp_path / f"inputs-{len(requests)}", spec)

    return SimpleNamespace(run=run, requests=requests, waits=waits)


@pytest.mark.parametrize(
    "failure", [(403, b"", {}), (429, b"", {}), (503, b"", {}), TimeoutError("timed out"), ConnectionResetError()]
)
def test_a_download_is_tried_again_after_a_passing_failure(publisher, failure):
    assert [row["name"] for row in publisher.run(failure, failure, (200, PINNED, {}))] == ["a.xml"]

    path = f"/publisher/catalogs/{'a' * 16}/a%20file.xml"
    assert publisher.requests == [("GET", "raw.githubusercontent.com", path)] * 3
    assert publisher.waits == [3, 6]


@pytest.mark.parametrize(
    ("asked", "waited"), [("20", 20), ("100000", 60), ("0", 3), ("Sat, 26 Dec 2026 05:08:00 GMT", 3)]
)
def test_a_download_waits_as_long_as_the_publisher_asks(publisher, asked, waited):
    publisher.run((429, b"", {"Retry-After": asked}), (200, PINNED, {}))

    assert publisher.waits == [waited]


def test_a_download_that_keeps_failing_names_the_last_answer(publisher):
    with pytest.raises(RuntimeError, match=r"a file\.xml: HTTP 429 after 6 attempts"):
        publisher.run(*[(503, b"", {})] * 5, (429, b"", {}))

    assert publisher.waits == [3, 6, 12, 24, 48]


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ((301, b"", {"Location": "https://example.com/"}), "HTTP 301"),
        ((404, b"", {}), "HTTP 404"),
        ((200, PINNED[:-1], {}), "byte count changed"),
        ((200, PINNED[:-1] + b"!", {}), "hash changed"),
        ((200, PINNED, {"Content-Encoding": "gzip"}), "content encoding"),
    ],
)
def test_a_wrong_answer_is_refused_at_once(publisher, answer, message):
    with pytest.raises(RuntimeError, match=message):
        publisher.run(answer, (200, PINNED, {}))

    assert len(publisher.requests) == 1 and publisher.waits == []


@pytest.mark.parametrize("version,name", [((3, 12), "CTracer"), ((3, 14), "SysMonitor"), ((3, 15), "SysMonitor")])
def test_native_coverage_accepts_only_the_required_tracer_type(version, name):
    guard = witness().coverage_tracer_names
    tracer = type(name, (), {})
    active = SimpleNamespace(
        config=SimpleNamespace(branch=False), _collector=SimpleNamespace(tracers=[tracer(), tracer()])
    )
    assert guard(active, version) == [name, name]
    for invalid in ([], [type("PyTracer", (), {})()], [tracer(), type("Unexpected", (), {})()]):
        active._collector.tracers = invalid
        with pytest.raises(RuntimeError, match="Coverage tracer changed"):
            guard(active, version)
    active._collector.tracers = [tracer()]
    with pytest.raises(RuntimeError, match="Unsupported coverage interpreter"):
        guard(active, (3, 16))
    active.config.branch = True
    with pytest.raises(RuntimeError, match="Normal statement coverage"):
        guard(active, version)
    with pytest.raises(RuntimeError, match="Normal statement coverage"):
        guard(None, version)
