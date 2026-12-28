"""Threads for the work that takes much memory: one for each kind of it."""

from __future__ import annotations

import functools
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context


class Turns:
    """Decorates functions that then run one after the other, in a thread of their own.

    In memory, evidence, gap reports and native catalogs take several times the space of
    their files. Requests that work on them side by side would need it all at once, and
    they would not be answered sooner, because they share the processor. A lock would not
    be enough: on Linux, a thread keeps much of the memory that it has freed, and requests
    run in up to 40 threads.

    Such a function must not call another one with the same turns. It would wait for itself.
    """

    def __init__(self, name: str) -> None:
        self._thread = ThreadPoolExecutor(max_workers=1, thread_name_prefix=name)

    def __call__[**P, R](self, function: Callable[P, R]) -> Callable[P, R]:
        @functools.wraps(function)
        def wait_for_result(*args: P.args, **kwargs: P.kwargs) -> R:
            request = copy_context()
            return self._thread.submit(lambda: request.run(function, *args, **kwargs)).result()

        return wait_for_result


catalog_turn = Turns("catalog")
"""For native catalogs, and for an analysis, which can read one."""

evidence_turn = Turns("evidence")
"""For a whole lineage, or all of the evidence store."""

report_turn = Turns("gap-report")
"""For stored gap reports."""
