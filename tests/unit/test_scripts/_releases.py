"""What the tests of the release workflows share: the two version forms and the package graph."""

from __future__ import annotations

import re
import tomllib

from ._workflow_step import ROOT

FINALS = ["0.13.3", "0.14.0", "0.14.10", "1.0.0", "10.20.30"]
CANDIDATES = ["0.14.0rc1", "0.14.0rc9", "0.14.0rc10", "1.0.0rc12"]
NOT_VERSIONS = [
    "",
    "1",
    "1.0",
    "1.0.0.1",
    "1x0x0",
    "01.0.0",
    "1.00.0",
    "1.0.00",
    "1.0.0rc",
    "1.0.0rc0",
    "1.0.0rc01",
    "1.0.0rc1rc2",
    "1.0.0rc1.1",
    "1.0.0RC1",
    "1.0.0Rc1",
    "1.0.0.rc1",
    "1.0.0-rc1",
    "1.0.0-rc.1",
    "1.0.0_rc1",
    "1.0.0c1",
    "1.0.0a1",
    "1.0.0b2",
    "1.0.0-beta",
    "1.0.0.dev1",
    "1.0.0rc1.dev1",
    "1.0.0.post1",
    "1.0.0+local",
    " 1.0.0",
    "1.0.0 ",
    "1.0.0\n",
    "1.0.0rc1\n",
    "1.0.0\n1.0.0",
    "\u0661.0.0",
    "1.0.\u00b2",
]


def siblings(*extras: str) -> set[str]:
    """The other Evidentia packages that an install of ``evidentia[extras]`` brings along."""
    found: set[str] = set()
    waiting = [("evidentia", extras)]
    while waiting:
        package, wanted = waiting.pop()
        pyproject = ROOT / "packages" / package / "pyproject.toml"
        project = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]
        needs = project.get("dependencies", []) + [
            line for extra in wanted for line in project["optional-dependencies"][extra]
        ]
        for line in needs:
            match = re.match(r"evidentia-[a-z]+", line)
            if match and match[0] not in found:
                found.add(match[0])
                waiting.append((match[0], ()))
    return found
