"""What an MCP client reads when ``collect_ocsf`` refuses a file.

Nothing here needs ``py-ocsf-models``, so these tests also run where it is missing.
"""

from __future__ import annotations

import sys
from importlib.util import find_spec
from pathlib import Path

import anyio
import pytest
from evidentia_core import _python_support
from evidentia_mcp.server import build_server
from mcp import Client
from mcp_types import TextContent

GENERIC = "Error executing tool collect_ocsf"


async def _refusal(allow_root: Path, path: Path) -> str:
    """Return the only text that the client gets."""
    with anyio.fail_after(20):
        async with Client(build_server(allow_root=allow_root)) as client:
            result = await client.call_tool("collect_ocsf", {"input_path": str(path)})
    assert result.is_error
    (content,) = result.content
    assert isinstance(content, TextContent)
    return content.text


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("running", "advice"),
    [
        (
            (3, 14),
            "OCSF mapping needs the optional 'ocsf' extra. Install it with: pip install 'evidentia-core[ocsf]'.",
        ),
        (
            (3, 15),
            "py-ocsf-models has no release for Python 3.15 yet. Use Python 3.14 or earlier for this feature.",
        ),
    ],
)
async def test_the_client_learns_that_the_library_is_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, running: tuple[int, int], advice: str
) -> None:
    # Only an installed library needs the block. Without its parent package, a blocked submodule
    # makes the traceback module of Python 3.15 raise, and pytest cannot report a failure.
    if find_spec("py_ocsf_models"):
        monkeypatch.setitem(sys.modules, "py_ocsf_models.events.findings.activity_id", None)
    monkeypatch.setattr(_python_support, "_RUNNING", running)
    path = tmp_path.resolve() / "finding.json"
    path.write_text('{"class_uid": 2003}', encoding="utf-8")
    assert await _refusal(tmp_path, path) == f"{GENERIC}: {path}[0] failed OCSF conversion: {advice}"


@pytest.mark.anyio
async def test_a_path_outside_the_allowed_root_keeps_the_generic_text(tmp_path: Path) -> None:
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "finding.json"
    outside.write_text("not valid json", encoding="utf-8")
    assert await _refusal(root, outside) == GENERIC
