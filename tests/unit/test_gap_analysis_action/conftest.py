from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from ._project import Project, Toolbox, build_release

NEW, OLD = "0.14.0", "0.13.3"


@pytest.fixture(scope="session")
def toolbox(tmp_path_factory: pytest.TempPathFactory) -> Toolbox:
    folder = tmp_path_factory.mktemp("runner")
    for version in (NEW, OLD):
        build_release(folder / version, version)
    return Toolbox(folder, Path(sys.executable))


@pytest.fixture
def project(tmp_path: Path, toolbox: Toolbox) -> Project:
    """A repository whose workflow installs the stand-in tool from a folder of wheels."""
    offline = {"PIP_NO_INDEX": "1", "PIP_CONFIG_FILE": os.devnull}
    return Project(tmp_path, toolbox, {"wheel-dir": str(toolbox.folder / NEW)}, offline)
