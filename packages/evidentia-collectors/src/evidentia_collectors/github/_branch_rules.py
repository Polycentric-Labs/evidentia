"""What the rules on a branch ask for.

GitHub knows two kinds: the branch protection rule, and the rulesets of the
repository and the organization. It applies all of them together.
"""

from __future__ import annotations

from typing import Any


def parameters(rules: list[dict[str, Any]], rule_type: str) -> list[dict[str, Any]]:
    """Return the parameters of each ruleset rule of one type."""
    return [rule.get("parameters") or {} for rule in rules if rule.get("type") == rule_type]


def required_checks(protection: dict[str, Any] | None, rules: list[dict[str, Any]]) -> list[str]:
    """Name every check that has to pass before a merge, each of them once.

    A ruleset can also require a workflow file. That blocks a merge in the
    same way, so it counts as a check.
    """
    names = [str(name) for name in ((protection or {}).get("required_status_checks") or {}).get("contexts") or []]
    for rule in parameters(rules, "required_status_checks"):
        names += [str(check.get("context")) for check in rule.get("required_status_checks") or []]
    for rule in parameters(rules, "workflows"):
        names += [
            f"workflow {workflow.get('path')} of repository {workflow.get('repository_id')}"
            for workflow in rule.get("workflows") or []
        ]
    return list(dict.fromkeys(names))
