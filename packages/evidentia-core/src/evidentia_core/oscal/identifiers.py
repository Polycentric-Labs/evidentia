"""Identifiers Evidentia writes into OSCAL documents and signatures.

Each one is a URI used as a name. Nothing fetches it. They were chosen on
evidentia.dev, a domain this project does not own, so a later release will write
the same paths on evidentiagrc.com. Readers accept both sets before that change,
because a verifier that knows only the old set would refuse every document
signed after it.

A writer uses ``emitted``. A reader asks ``value in PAIR``, which compares whole
strings. Neither value has an end date: signed evidence is kept for years and
cannot be rewritten.
"""

from __future__ import annotations

from typing import Final, NamedTuple


class IdentifierPair(NamedTuple):
    """One identifier on both domains."""

    emitted: str
    also_accepted: str


#: ``ns`` of the properties in assessment results and POA&M documents.
OSCAL_PROPERTY_NS: Final = IdentifierPair(
    emitted="https://evidentia.dev/oscal",
    also_accepted="https://evidentiagrc.com/oscal",
)

#: ``ns`` of the properties in a traceability profile.
TRACEABILITY_PROPERTY_NS: Final = IdentifierPair(
    emitted="https://evidentia.dev/ns/oscal/traceability",
    also_accepted="https://evidentiagrc.com/ns/oscal/traceability",
)

#: ``predicateType`` of the in-toto statement inside a DSSE envelope.
SIGNING_PREDICATE_TYPE: Final = IdentifierPair(
    emitted="https://evidentia.dev/attestations/oscal-signing/v1",
    also_accepted="https://evidentiagrc.com/attestations/oscal-signing/v1",
)
