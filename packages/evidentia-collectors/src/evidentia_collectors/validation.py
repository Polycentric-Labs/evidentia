"""How each collector has been checked against the system it reads.

PROVISIONAL, like the rest of the run record it feeds (see
``docs/api-stability.md``). This is the only place the status is kept: a
collector looks itself up here when it writes its manifest, and a test fails
when a collector has no entry.

``fixture`` is the honest default. Change an entry to ``live`` only in the same
commit as the document that records the run, with its date and what it covered.
A mocked endpoint, or a live run nobody wrote down, does not count.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from evidentia_core.audit.provenance import CollectorValidation

_FIXTURE = CollectorValidation(basis="fixture")

COLLECTOR_VALIDATION: Mapping[str, CollectorValidation] = MappingProxyType(
    {
        "aws": _FIXTURE,
        "aws-access-analyzer": _FIXTURE,
        "bitsight-scan": _FIXTURE,
        "databricks-scan": _FIXTURE,
        "drata-scan": _FIXTURE,
        "enterprise-retention": _FIXTURE,
        "entra-m365-scan": _FIXTURE,
        "github-dependabot": _FIXTURE,
        "github-osps": _FIXTURE,
        "github-repo-scan": _FIXTURE,
        "google-workspace-scan": _FIXTURE,
        "greenbone-file": _FIXTURE,
        "incident-clock": _FIXTURE,
        "nessus-file": _FIXTURE,
        "okta-scan": _FIXTURE,
        "public-registry": _FIXTURE,
        "scap": _FIXTURE,
        "securityscorecard-scan": _FIXTURE,
        "snowflake-scan": _FIXTURE,
        "sql-mssql-scan": _FIXTURE,
        "sql-mysql-scan": _FIXTURE,
        "sql-oracle-scan": _FIXTURE,
        "sql-postgres-scan": _FIXTURE,
        "sql-sqlite-scan": _FIXTURE,
        "storage-retention-scan": _FIXTURE,
        "vanta-scan": _FIXTURE,
    }
)


def validation_for(collector_id: str) -> CollectorValidation:
    """Return the recorded status, or raise ``LookupError`` for an unlisted collector."""
    try:
        return COLLECTOR_VALIDATION[collector_id]
    except KeyError:
        raise LookupError(f"collector {collector_id!r} has no entry in COLLECTOR_VALIDATION") from None
