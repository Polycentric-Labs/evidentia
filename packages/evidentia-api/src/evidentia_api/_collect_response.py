"""How a collect route answers: the findings, and whether they are all of them.

The routes promised a plain list of findings, which has no room for the run
record. Two headers therefore say whether the run was complete, and
``include_manifest=true`` returns the findings and the run record together.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated, Any

from evidentia_core.audit import CollectionManifest
from evidentia_core.models.finding import SecurityFinding
from fastapi import Depends, Query, Response
from pydantic import BaseModel

from evidentia_api.errors import error_responses

COMPLETE_HEADER = "X-Evidentia-Collection-Complete"
REASON_HEADER = "X-Evidentia-Collection-Reason"

# Proxies commonly refuse a response whose headers exceed 4 or 8 KB in total.
_REASON_LIMIT = 512
_SHORTENED = "... (shortened)"


class CollectResponse(BaseModel):
    """The findings of a collection together with its run record."""

    findings: list[SecurityFinding]
    manifest: CollectionManifest


CollectBody = list[SecurityFinding] | CollectResponse


class _CollectAnswer:
    """Turns the result of a run into the body the caller asked for, and sets the headers."""

    def __init__(
        self,
        response: Response,
        include_manifest: Annotated[
            bool,
            Query(
                description="Return an object with ``findings`` and ``manifest`` (the run record) instead of the list."
            ),
        ] = False,
    ) -> None:
        self._response = response
        self._include_manifest = include_manifest

    def __call__(self, findings: list[SecurityFinding], manifest: CollectionManifest) -> CollectBody:
        self._response.headers[COMPLETE_HEADER] = "true" if manifest.is_complete else "false"
        if not manifest.is_complete:
            self._response.headers[REASON_HEADER] = _header_text(manifest.incomplete_reason)
        if self._include_manifest:
            return CollectResponse(findings=findings, manifest=manifest)
        return findings


CollectAnswer = Annotated[_CollectAnswer, Depends()]


def collect_responses(errors: Mapping[int, str]) -> dict[int | str, dict[str, Any]]:
    """Document both bodies of a collect route, their headers and its deliberate errors."""
    return {
        200: {
            "description": (
                "The findings as a list. With ``include_manifest=true``, an object with ``findings`` and ``manifest``."
            ),
            "headers": {
                COMPLETE_HEADER: {
                    "description": "``true`` when the run read everything it set out to read, otherwise ``false``.",
                    "required": True,
                    "schema": {"type": "string", "enum": ["true", "false"]},
                },
                REASON_HEADER: {
                    "description": (
                        "What an incomplete run missed, in printable ASCII. Absent when the run was complete. "
                        f"A longer reason ends with ``{_SHORTENED}``; ``manifest.incomplete_reason`` has all of it."
                    ),
                    "required": False,
                    "schema": {"type": "string", "maxLength": _REASON_LIMIT},
                },
            },
        },
        **error_responses(errors),
    }


def _header_text(reason: str | None) -> str:
    """Return ``reason`` as one bounded line of printable ASCII.

    A reason can quote the source system, so it may contain line breaks, which
    would start a new header, or characters that a header cannot carry.
    """
    text = (reason or "").encode("ascii", "replace").decode("ascii")
    line = " ".join("".join(char if char.isprintable() else " " for char in text).split())
    if len(line) > _REASON_LIMIT:
        line = line[: _REASON_LIMIT - len(_SHORTENED)] + _SHORTENED
    return line or "no reason given"
