"""How many controls the two packaged native catalogs have, without loading them.

``load_packaged_catalog`` derives such a catalog from the files of its publisher each time, which takes
seconds. The result depends only on the packaged files and on the converter, so this module compares
these with the state that ``RECORDED`` describes. The tests load both catalogs and compare the numbers.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from evidentia_core.catalogs.open_corpora import (
    _CATALOG_PATHS,
    _NOTICES,
    _PACKAGE_DIRECTORIES,
    _directory_names,
    _read_file,
    converter_sha256,
)
from evidentia_core.models.open_corpora import native_operation

RECORDED: dict[str, tuple[int, str]] = {
    "international/au-ism.json": (1143, "8e0addad7a6b41c48dd2d1f2e64a9eb394b255560007c647c256f2216810f97b"),
    "cisa/scuba.json": (128, "c3dff1908f932bf6e522b4cca265afffafea83f051537a5fe09266d6533b73a6"),
}
"""The number of controls and the digest of the files, by the path of the catalog in the data directory."""


def packaged_digest(data_dir: Path, catalog: str) -> str:
    """Digest whatever decides if the catalog can be loaded, and what is in it."""
    profile = next(profile for profile, path in _CATALOG_PATHS.items() if path == catalog)
    directory = _PACKAGE_DIRECTORIES[profile]
    with native_operation() as budget:
        names = sorted(_directory_names(data_dir / directory, 64, budget))
        digest = hashlib.sha256(converter_sha256().encode())
        for path in (catalog, _NOTICES[profile][0], *(f"{directory}/{name}" for name in names)):
            content = _read_file(data_dir / path, 2_097_152, budget)
            digest.update(f"\n{path} {hashlib.sha256(content).hexdigest()}".encode())
    return digest.hexdigest()


def recorded_count(data_dir: Path, catalog: str) -> int | None:
    """The number of controls, or ``None`` if only loading the catalog can tell."""
    if catalog not in RECORDED:
        return None
    count, digest = RECORDED[catalog]
    try:
        return count if packaged_digest(data_dir, catalog) == digest else None
    except (OSError, ValueError):
        return None
