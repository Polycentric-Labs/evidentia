#!/usr/bin/env python3
"""Say whether a release becomes the latest one: print ``true`` or ``false``.

    python scripts/is_latest_release.py v1.0.4 v1.1.0

The first tag is the release that is coming out, the second the one that GitHub marks as the latest
release now. A maintenance branch can bring out a patch of an older version line after a newer
release. That patch must not take the ``latest`` image tag and GitHub's mark from the newer one, and
a candidate never gets them.

Standard library only: release.yml runs it on the runner's own interpreter.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_version


def is_latest(tag: str, now: str) -> bool:
    """Whether ``tag`` is a final release and not older than ``now``."""
    release, latest = (release_version.parse(text.removeprefix("v")) for text in (tag, now))
    # Equal in another attempt of a run that had created its Release already.
    return not release.is_prerelease and release >= latest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Say whether a release becomes the latest one.")
    parser.add_argument("tag", help="the tag that is being released, for example v1.0.4")
    parser.add_argument("now", help="the tag of the release that GitHub marks as the latest one")
    args = parser.parse_args(argv)
    try:
        latest = is_latest(args.tag, args.now)
    except ValueError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    print("true" if latest else "false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
