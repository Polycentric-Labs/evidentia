"""Load YAML in which people write dates.

PyYAML raises a bare ValueError for a date that does not exist, such as
2026-02-30. It names neither the entry nor the line, and every other entry of
the file is lost with it.
"""

from __future__ import annotations

from typing import Any

import yaml


class DatesAsWritten(yaml.SafeLoader):
    """Return a date that does not exist as the text in the file, so that its reader can name the entry."""


def _date_or_text(loader: DatesAsWritten, node: yaml.ScalarNode) -> Any:
    try:
        return loader.construct_yaml_timestamp(node)
    except ValueError:
        return loader.construct_scalar(node)


DatesAsWritten.add_constructor("tag:yaml.org,2002:timestamp", _date_or_text)
