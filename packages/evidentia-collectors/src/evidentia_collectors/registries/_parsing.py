"""Keep source, request and complete-result JSON admission separate."""

from evidentia_collectors.enterprise_retention._parsing import (
    JsonObject,
    ParsingError,
    canonical_json,
    checked_json,
    checked_result_json,
    parse_result_json,
    parse_strict_json,
    result_json_bytes,
)

__all__ = [
    "OBSERVATION_BYTE_LIMIT",
    "REQUEST_BYTE_LIMIT",
    "RESULT_BYTE_LIMIT",
    "SOURCE_BYTE_LIMIT",
    "JsonObject",
    "ParsingError",
    "canonical_json",
    "checked_json",
    "checked_result_json",
    "parse_result_json",
    "parse_strict_json",
    "result_json_bytes",
]

REQUEST_BYTE_LIMIT = 65_536
SOURCE_BYTE_LIMIT = 1_048_576
OBSERVATION_BYTE_LIMIT = 65_536
RESULT_BYTE_LIMIT = 4_194_304
