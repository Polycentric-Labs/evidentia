"""A link to a heading in the wiki works on the documentation site and on GitHub.

The two make different anchors from the same heading: a dash or a slash between two words becomes one hyphen
on the site and two on GitHub. The strict site build checks the links by the rule of the site (``anchors:
warn`` in mkdocs.yml), this test by the rule of GitHub. A heading like that gets an anchor of its own.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from itertools import pairwise
from pathlib import Path

from markdown_it import MarkdownIt

WIKI = Path(__file__).resolve().parents[2] / "docs" / "wiki"


def _anchors_and_links(page: Path) -> tuple[set[str], list[str]]:
    """Return the anchors that GitHub gives a page, and the targets of its links."""
    source = page.read_text(encoding="utf-8")
    anchors = set(re.findall(r'<a name="([^"]+)"></a>', source))
    links: list[str] = []
    seen: Counter[str] = Counter()
    for token, following in pairwise(MarkdownIt("commonmark").enable("table").parse(source)):
        if token.type == "heading_open":
            text = "".join(child.content for child in following.children or [])
            anchor = re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")
            anchors.add(f"{anchor}-{seen[anchor]}" if seen[anchor] else anchor)
            seen[anchor] += 1
        links += [str(child.attrs["href"]) for child in token.children or [] if child.type == "link_open"]
    return anchors, links


def test_a_link_to_a_heading_finds_the_anchor_that_github_makes() -> None:
    pages = {page: _anchors_and_links(page) for page in WIKI.rglob("*.md")}
    checked = 0
    broken: list[str] = []
    for page, (_, links) in pages.items():
        for link in links:
            path, _, fragment = link.partition("#")
            target = Path(os.path.normpath(page.parent / path)) if path else page
            if fragment and target in pages:
                checked += 1
                if fragment not in pages[target][0]:
                    broken.append(f"{page.relative_to(WIKI).as_posix()}: {link}")
    assert checked, "the test found no link to a heading"
    assert broken == []
