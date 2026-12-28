"""Read and write findings together with their run record, and report what a run missed.

``evidentia collect ... --output PATH`` leaves two files: the findings in
``PATH`` and the ``CollectionManifest`` of the same run in
``PATH.manifest.json``.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import stat
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, NoReturn

import typer
from evidentia_core.audit import EventAction, EventOutcome, Result, get_logger, note
from evidentia_core.audit.provenance import CollectionManifest
from evidentia_core.exit_codes import ExitCode
from evidentia_core.schema_version import newer_format_refusal
from pydantic import BaseModel, ValidationError

from evidentia.cli._console_text import plain

if TYPE_CHECKING:
    from evidentia_core.models.finding import SecurityFinding

_log = get_logger("evidentia.cli.collection_io")

ALLOW_INCOMPLETE_OPTION = typer.Option(
    False,
    "--allow-incomplete",
    help=(
        "Exit 0 instead of 4 when some of the requested evidence is missing. "
        "The result still says what is missing and why."
    ),
)


class OutputError(Exception):
    """A file could not be written. What was there before still is, unless the message says otherwise."""


class InputError(Exception):
    """A file does not hold what the command needs. The message names the file and its first problem."""


def manifest_path(output: Path) -> Path:
    """Return the path of the run record that belongs to the findings in ``output``."""
    return Path(f"{output}.manifest.json")


def read_records[RecordT: BaseModel](path: Path, model: type[RecordT], written_by: str) -> list[RecordT]:
    """Read a JSON array of records, such as the findings that ``evidentia collect`` wrote.

    Raises :class:`InputError` for any other content. A record of a later
    version of Evidentia keeps its own error, which the root command answers.
    """
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise InputError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(raw, list):
        raise InputError(f"{path} must be a JSON array of {model.__name__} objects, as `{written_by}` writes it")
    records = []
    for number, item in enumerate(raw, 1):
        try:
            records.append(model.model_validate(item))
        except ValidationError as exc:
            if newer_format_refusal(exc):
                raise
            raise InputError(f"{path}: entry {number}: {_first_problem(exc)}") from exc
    return records


def read_run_record(path: Path) -> CollectionManifest:
    """Read the record of a collection run. Raises :class:`InputError` when it is none."""
    try:
        return CollectionManifest.model_validate_json(path.read_bytes())
    except ValidationError as exc:
        raise InputError(f"{path} is not a run record: {_first_problem(exc)}") from exc
    except OSError as exc:
        raise InputError(f"cannot read the run record {path}: {exc.strerror or exc}") from exc


def read_sibling_record(path: Path, findings: Sequence[SecurityFinding]) -> CollectionManifest | None:
    """Read the run record next to the findings in ``path``, if there is one.

    A record of other findings raises :class:`InputError` too. It is no reason
    to go on without a record: the result would then hide that the evidence may
    be incomplete.
    """
    record = manifest_path(path)
    if not record.exists():
        return None
    manifest = read_run_record(record)
    if findings and manifest.run_id not in {finding.collection_context.run_id for finding in findings}:
        raise InputError(
            f"{record} is the record of run {manifest.run_id}, but no finding in {path} comes from that run. "
            "Collect again, or remove the record if it is left over from an earlier collection."
        )
    return manifest


def _first_problem(error: ValidationError) -> str:
    first = error.errors()[0]
    where = ".".join(str(part) for part in first["loc"])
    return f"{f'{where}: ' if where else ''}{first['msg']}"


def write_findings(
    output: Path, findings: str, manifest: CollectionManifest | None, *, keep_record: bool = False
) -> Path | None:
    """Write the findings to ``output`` and the run record of the same run next to it.

    Both files are complete under temporary names before anything changes. Then
    the record of an earlier run goes, the findings are replaced, and the new
    record comes last. While one run at a time writes to ``output``, whoever
    reads in between finds findings without a record, never findings with the
    record of another run.

    ``keep_record`` is for the findings of the same run in another format: the
    record next to ``output`` still describes them.

    Returns the path of the record. It is ``None`` without a ``manifest``, and
    for a pipe or a device, which has no place for a second file next to it.
    """
    record = manifest_path(output)
    with _staging() as stage:
        try:
            info = _existing(output)
            if info is not None and not stat.S_ISREG(info.st_mode):
                output.write_text(findings, encoding="utf-8")  # raises for a directory
                return None
            if info is not None and not os.access(output, os.W_OK):
                raise PermissionError(output)  # os.replace() would not ask
            if manifest is not None and _is_run_record(record) is False:
                raise OutputError(f"could not write findings to {output}: {record} is in the way and is no run record")
            mode = None if info is None else stat.S_IMODE(info.st_mode)
            # os.replace() would put the new file in the place of a symlink.
            target = Path(os.path.realpath(output)) if output.is_symlink() else output
            new_findings = stage(target, findings, mode)
            new_record = stage(record, _to_json(manifest), mode) if manifest is not None else None
            with contextlib.nullcontext() if keep_record else without_earlier_record(output):
                os.replace(new_findings, target)
        except OSError as exc:
            reason = ". ".join([exc.__class__.__name__, *getattr(exc, "__notes__", [])])
            raise OutputError(f"could not write findings to {output}: {reason}") from exc
        if new_record is None:
            return None
        try:
            os.replace(new_record, record)
        except OSError as exc:
            _withdraw(record)
            raise OutputError(
                f"wrote the findings to {output}, but not their run record {record}: {exc.__class__.__name__}. "
                "Nothing on disk says whether they are complete."
            ) from exc
    if _was_replaced(target, findings):
        _withdraw(record)
        raise OutputError(f"another run wrote to {output} at the same time, so the findings of this run are not there")
    if manifest is not None:
        _record_manifest(record, manifest)
    return record


def _record_manifest(record: Path, manifest: CollectionManifest) -> None:
    complete = manifest.is_complete
    (_log.info if complete else _log.warning)(
        action=EventAction.MANIFEST_GENERATED if complete else EventAction.MANIFEST_INCOMPLETE,
        outcome=EventOutcome.SUCCESS if complete else EventOutcome.UNKNOWN,
        message=f"Run record {record.name}: {'complete' if complete else 'incomplete'}",
        evidentia={
            "run_id": manifest.run_id,
            "collector": {"id": manifest.collector_id, "version": manifest.collector_version},
            "total_findings": manifest.total_findings,
            "document": record.name,
        },
    )


@contextlib.contextmanager
def without_earlier_record(output: Path) -> Iterator[None]:
    """Take the run record of an earlier run away while the caller replaces ``output``.

    Afterwards the record is gone, because nothing else says that it does not
    belong to the new file. If the caller fails, it goes back to the findings
    that it does belong to. Raises :class:`OutputError` before the caller
    starts when a record cannot be taken away.
    """
    findings = _version(output)
    records = [manifest_path(output)]
    if output.is_symlink():  # an earlier run may have named the file itself
        records.append(manifest_path(Path(os.path.realpath(output))))
    moved: list[tuple[Path, Path]] = []
    try:
        for record in records:
            try:
                if not _is_run_record(record):
                    continue
                if not os.access(record, os.W_OK):
                    raise PermissionError(record)  # a rename would not ask
                aside = _temporary_name(record)
                os.rename(record, aside)
            except FileNotFoundError:
                continue  # another run took it away first
            except OSError as exc:
                raise OutputError(
                    f"could not write findings to {output}: {record} is in the way and cannot be removed "
                    f"({exc.__class__.__name__})"
                ) from exc
            moved.append((record, aside))
        yield
    except BaseException as exc:
        for record, aside in moved:
            if _version(output) != findings:
                _withdraw(aside)
                continue
            try:
                os.rename(aside, record)
            except OSError:
                exc.add_note(f"The run record of the earlier findings could not be put back, look for it in {aside}")
        raise
    for _, aside in moved:
        _withdraw(aside)


def report_warnings(manifest: CollectionManifest, options: Mapping[str, str]) -> None:
    """Print on stderr what the run record warns about, such as text that was shortened.

    A limit in a warning, such as ``max_users=10``, gets the name that
    ``options`` has for it: the option of the running command.
    """
    for warning in manifest.warnings:
        named = re.sub(r"\b\w+(?==\d)", lambda limit: options.get(limit[0], limit[0]), warning)
        typer.echo(f"Warning: {plain(named)}", err=True)


def report_incomplete(manifest: CollectionManifest, options: Mapping[str, str]) -> None:
    """Say on stderr what an incomplete run missed.

    ``options`` maps a limit, as the collector names it, to the option of the
    running command that raises it.
    """
    say_incomplete(manifest.incomplete_reason or "no reason given")
    say_raisable([options[limit] for limit in manifest.truncated_by if limit in options])


def report_incomplete_source(path: Path, findings: Sequence[SecurityFinding]) -> None:
    """Say on stderr what the run behind the findings in ``path`` missed, if its record is there and says so.

    For a command that changes the format of findings. Its own work is complete,
    but whoever reads the result does not have the record. The rule is the one
    of ``evidentia gap analyze``.
    """
    from evidentia_core.oscal.collection_runs import CollectionManifestError, match_collection_runs

    try:
        record = read_sibling_record(path, findings)
        runs = match_collection_runs(findings, [record]) if record else {}
    except (InputError, CollectionManifestError) as exc:
        unknown = f"Warning: it is not known whether the findings in {path} are complete: {exc}"
        typer.echo(plain(unknown), err=True)
        return
    for run in runs.values():
        if run.shortfall:
            say_incomplete(run.shortfall, f"The collection behind {path}")


def say_incomplete(reason: str, what: str = "This collection") -> None:
    """Print on stderr why a result is incomplete, on one line."""
    typer.echo(plain(f"{what} is incomplete: {reason}"), err=True)


def say_raisable(options: Sequence[str]) -> None:
    """Print on stderr which options of the running command let it read more, if there are any."""
    if options:
        typer.echo(f"Raise {plain(' and '.join(options))} to read more.", err=True)


def exit_incomplete(allowed: bool) -> NoReturn:
    """End a command that wrote its result but missed evidence.

    That is exit code 4, or 0 when the operator passed ``--allow-incomplete``.
    """
    note(result=Result.INCOMPLETE)  # the option changes the exit code, not what is missing
    if allowed:
        raise typer.Exit(ExitCode.OK)
    typer.echo("Exiting 4 because evidence is missing. Use --allow-incomplete to exit 0 instead.", err=True)
    raise typer.Exit(ExitCode.INCOMPLETE)


def _to_json(manifest: CollectionManifest) -> str:
    return json.dumps(manifest.model_dump(mode="json"), indent=2)


def _existing(path: Path) -> os.stat_result | None:
    try:
        return path.stat()
    except FileNotFoundError:
        return None


def _version(path: Path) -> tuple[int, int, int, int] | None:
    """Return a value that changes when the file is replaced or rewritten."""
    try:
        info = path.stat()
    except OSError:
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _is_run_record(path: Path) -> bool | None:
    """Tell a run record from any other file that has its name, such as an input of the command.

    ``None`` means that there is no such file.
    """
    info = _existing(path)
    if info is not None and not stat.S_ISREG(info.st_mode):
        return False
    try:
        content = json.loads(path.read_bytes())
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError):
        return False
    return isinstance(content, dict) and {"run_id", "is_complete"} <= content.keys()


def _temporary_name(target: Path) -> Path:
    # Two runs may write to the same output, so the name is unique.
    return target.with_name(f".evidentia-{secrets.token_hex(8)}.tmp")


@contextlib.contextmanager
def _staging() -> Iterator[Callable[[Path, str, int | None], Path]]:
    """Provide a writer for temporary files next to their target, and remove those left over."""
    names: list[Path] = []

    def stage(target: Path, text: str, mode: int | None) -> Path:
        name = _temporary_name(target)
        with name.open("x", encoding="utf-8") as stream:
            names.append(name)
            if mode is not None:
                name.chmod(mode)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        return name

    try:
        yield stage
    finally:
        for name in names:
            _withdraw(name)


def _withdraw(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def _was_replaced(path: Path, text: str) -> bool:
    try:
        return path.read_text(encoding="utf-8") != text
    except OSError:
        return False
    except ValueError:
        return True
