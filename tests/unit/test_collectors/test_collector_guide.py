"""Keep the collector guide in step with the commands, the console and the AWS calls."""

from __future__ import annotations

import json
import re
from pathlib import Path

from evidentia.cli.collect import app

ROOT = Path(__file__).resolve().parents[3]
GUIDE = ROOT / "docs/wiki/2-guides/run-collectors.md"
CONSOLE = ROOT / "packages/evidentia-ui/src/routes/CollectPage.tsx"
AWS = ROOT / "packages/evidentia-collectors/src/evidentia_collectors/aws"


def _section(start_of_heading: str) -> str:
    """Return the text below a heading, up to the next one of any level."""
    pattern = rf"^{re.escape(start_of_heading)}[^\n]*\n(.*?)(?=^#{{2,4}} |\Z)"
    found = re.findall(pattern, GUIDE.read_text(encoding="utf-8"), flags=re.MULTILINE | re.DOTALL)
    assert len(found) == 1, f"{start_of_heading!r} starts {len(found)} headings"
    return found[0]


def _aws_operations(module: str) -> set[str]:
    """Return the AWS operations that a module calls, spelled as in an IAM policy."""
    source = (AWS / module).read_text(encoding="utf-8")
    names = re.findall(r'\.get_paginator\("(\w+)"\)', source)
    names += re.findall(r'client(?:\("\w+"\))?\.(?!get_paginator)([a-z_]+)\(', source)
    return {"".join(word.title() for word in name.split("_")) for name in names}


def test_step_1_names_every_collect_command() -> None:
    named = re.findall(r"`([a-z0-9-]+)`", _section("## Step 1 "))
    assert {command.name for command in app.registered_commands} <= set(named)


def test_the_console_section_names_every_tab_in_order() -> None:
    tabs = re.findall(r"<TabsTrigger [^>]*>\s*([^<]+?)\s*</TabsTrigger>", CONSOLE.read_text(encoding="utf-8"))
    named = re.findall(r"\*\*([^*]+)\*\*", _section("## Running collectors in the web console"))
    assert [name for name in named if name in tabs] == tabs


def test_the_policy_allows_what_the_aws_command_calls() -> None:
    policy = json.loads(re.findall(r"```json\n(.*?)```", _section("### AWS"), flags=re.DOTALL)[0])
    allowed = [action.split(":") for statement in policy["Statement"] for action in statement["Action"]]
    services = re.findall(r'_client\("(\w+)"\)', (AWS / "collector.py").read_text(encoding="utf-8"))
    assert {service for service, _ in allowed} == set(services)
    assert {operation for _, operation in allowed} == _aws_operations("collector.py")


def test_the_guide_names_the_permissions_for_access_analyzer() -> None:
    named = re.findall(r"`access-analyzer:(\w+)`", _section("### AWS"))
    assert set(named) == _aws_operations("access_analyzer.py")
