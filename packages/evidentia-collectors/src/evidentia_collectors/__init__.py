"""Evidentia collectors: evidence collection agents for cloud and SaaS systems.

``collect_v2()`` returns the findings and the record of the run, a
:class:`~evidentia_core.audit.provenance.CollectionManifest`::

    findings, manifest = collector.collect_v2()
    if not manifest.is_complete:
        print(manifest.incomplete_reason)

Findings alone cannot show that a list was refused or cut short, so keep the
record with them. ``evidentia gap analyze --findings FINDINGS.json`` reads it
from ``FINDINGS.json.manifest.json``. In Python, pass ``findings=findings`` and
``collection_manifests=[manifest]`` to
:func:`evidentia_core.gap_analyzer.export_report` with the format ``oscal-ar``.
The Assessment Result then states whether its evidence is complete.
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

try:
    __version__ = _pkg_version("evidentia-collectors")
except PackageNotFoundError:  # pragma: no cover
    __version__ = "0.0.0+unknown"
