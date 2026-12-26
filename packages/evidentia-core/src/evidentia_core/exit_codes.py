"""Exit codes of the ``evidentia`` commands that scripts and CI jobs branch on.

Through v0.13 exit code 1 meant both "the command could not run" and "the
command ran and the answer is no", so a pipeline could not tell a broken tool
from a compliance regression. Each number now has one meaning. The published
table is ``docs/exit-codes.md``.

Click exits 2 for an unknown option, so 2 stays "usage error". 77 is
``EX_NOPERM`` from BSD ``sysexits.h`` and has meant "role denied" here since
v0.9.6. A script that only tests for non-zero needs no change.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import IntEnum


class ExitCode(IntEnum):
    """What a finished command tells its caller. Numbers are never reused."""

    OK = 0
    """The command finished and the answer is yes: no regression, the evidence
    is complete, the signature is valid."""

    ERROR = 1
    """The command could not do its job: unreadable input, a failed connection,
    an unexpected condition. This says nothing about compliance."""

    USAGE = 2
    """The arguments are invalid. Nothing was attempted."""

    GATE_FAILED = 3
    """The command did its job and the answer is no: a regression, drift, an
    overdue cadence, a signature that does not verify."""

    INCOMPLETE = 4
    """A result was written, but some of the requested evidence is missing or
    was cut short. The run record names what and why."""

    NOT_VERIFIED = 5
    """Verification had nothing to check, or every check was skipped. This is
    never a pass."""

    PERMISSION_DENIED = 77
    """The role policy refused the operation."""


# Highest first. The codes that mean "there is no answer to trust" outrank
# "the answer is no", which outranks "the answer has gaps". A job that broke
# halfway must not look like a finished check, and a failed signature must not
# be hidden by another check that was skipped.
_PRECEDENCE = (
    ExitCode.PERMISSION_DENIED,
    ExitCode.USAGE,
    ExitCode.ERROR,
    ExitCode.GATE_FAILED,
    ExitCode.INCOMPLETE,
    ExitCode.NOT_VERIFIED,
    ExitCode.OK,
)


def most_important(codes: Iterable[ExitCode]) -> ExitCode:
    """Return the one code to exit with when several outcomes apply.

    No outcomes at all is :attr:`ExitCode.OK`.
    """
    return min(codes, key=_PRECEDENCE.index, default=ExitCode.OK)


__all__ = ["ExitCode", "most_important"]
