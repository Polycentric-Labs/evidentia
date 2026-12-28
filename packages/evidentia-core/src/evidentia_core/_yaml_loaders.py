"""YAML loaders that say which value of a file cannot be read.

PyYAML raises a bare ValueError for a date that does not exist, such as
2026-02-30, and a KeyError, an IndexError or an AttributeError for a value that
does not fit its tag, such as ``!!bool maybe``. None of them names the place,
and a caller takes the last three for a bug.
"""

from __future__ import annotations

from typing import Any

import yaml
from yaml.constructor import ConstructorError

_STANDARD_TAG = "tag:yaml.org,2002:"
_SCALAR_TAGS = frozenset(
    f"{_STANDARD_TAG}{kind}" for kind in ("binary", "bool", "float", "int", "null", "str", "timestamp")
)


class PlacedSafeLoader(yaml.SafeLoader):
    """Refuse a value that does not fit its type with a ``yaml.YAMLError`` that names its line."""

    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any:
        try:
            return super().construct_object(node, deep=deep)
        except (ArithmeticError, AttributeError, LookupError, TypeError, ValueError) as exc:
            # The tag and not the node: PyYAML also builds these from a mapping with the key "=".
            if node.tag not in _SCALAR_TAGS:
                raise  # Not about the text of one value, so it is a bug in a constructor.
            kind = node.tag.removeprefix(_STANDARD_TAG)
            raise ConstructorError(None, None, f"this value is not a valid {kind}", node.start_mark) from exc

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        for key, _ in node.value:
            # PyYAML expects the text "<<" here and raises a TypeError for a list or a mapping.
            if key.tag == f"{_STANDARD_TAG}merge" and not isinstance(key, yaml.ScalarNode):
                raise ConstructorError(None, None, "this key is not a valid merge", key.start_mark)
        super().flatten_mapping(node)


class DatesAsWritten(PlacedSafeLoader):
    """Return a date that cannot be read as the text in the file, so that its reader can name the entry."""


def _date_or_text(loader: DatesAsWritten, node: yaml.ScalarNode) -> Any:
    try:
        return loader.construct_yaml_timestamp(node)
    except (AttributeError, ValueError):
        return loader.construct_scalar(node)


DatesAsWritten.add_constructor(f"{_STANDARD_TAG}timestamp", _date_or_text)
