"""`evidentia oscal` — OSCAL integrity tooling (v0.7.0).

Today this namespace exposes one verb:

- ``evidentia oscal verify <path>`` — check SHA-256 digests of every
  embedded evidence resource in an OSCAL AR document, and verify any
  detached GPG signature (``.asc``), Sigstore bundle (``.sigstore.json``)
  or DSSE envelope (``.dsse.json``) found alongside it.

The evidence-embedding + signing side of the story lives under
``evidentia gap analyze --findings ... --sign-with-gpg <key-id>``
and/or ``--sign-with-sigstore``. Verification is separated so
auditors who didn't produce the AR can still run the check with just
the JSON + signature artifacts.
"""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

import typer
from evidentia_core.exit_codes import ExitCode
from evidentia_core.oscal.verify import DigestCheck, SkippedCheck, VerifyReport, verify_ar_file
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from evidentia.cli._console_text import printable

app = typer.Typer(
    no_args_is_help=True,
    help="OSCAL integrity + signature tooling.",
)
console = Console()

_STATUS_LINES = {
    "verified": "[green]PASS[/green]",
    "failed": "[red]FAIL[/red]",
    "not_verified": "[yellow]NOT VERIFIED[/yellow]",
}
_SIGNATURE_NAMES = {"gpg": "GPG", "sigstore": "Sigstore", "dsse": "DSSE"}

# The text output names this many skipped checks; --json always lists all.
_SKIPPED_SHOWN = 20


@app.command("verify")
def verify(
    # No exists=True: a file that is missing is one that cannot be read, which
    # is exit code 1. Click would answer 2, "wrong arguments".
    path: Path = typer.Argument(
        ...,
        file_okay=True,
        dir_okay=False,
        readable=False,
        help="Path to the OSCAL Assessment Results JSON file to verify.",
    ),
    require_signature: bool = typer.Option(
        False,
        "--require-signature",
        help=(
            "Fail unless at least one signature (GPG, Sigstore or DSSE) was "
            "checked and is valid. By default signatures are checked when "
            "they are present, and an unsigned document whose digests match "
            "passes."
        ),
    ),
    signature: Path | None = typer.Option(
        None,
        "--signature",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=("Custom signature file path. Defaults to <path>.asc next to the AR file."),
    ),
    gnupghome: Path | None = typer.Option(
        None,
        "--gnupghome",
        exists=True,
        file_okay=False,
        dir_okay=True,
        help=(
            "Override GNUPGHOME for signature verification. Useful when "
            "verifying against a specific keyring rather than the "
            "operator's default ~/.gnupg."
        ),
    ),
    check_sigstore: bool = typer.Option(
        True,
        "--check-sigstore/--no-check-sigstore",
        help=(
            "Verify a Sigstore bundle (<path>.sigstore.json) if present. "
            "Default True. Use --no-check-sigstore to skip Sigstore checks "
            "entirely (e.g., for air-gap-only verification)."
        ),
    ),
    sigstore_bundle: Path | None = typer.Option(
        None,
        "--sigstore-bundle",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=("Custom Sigstore bundle path. Defaults to <path>.sigstore.json next to the AR file."),
    ),
    verify_key: Path | None = typer.Option(
        None,
        "--verify-key",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "PEM public key (Ed25519 or RSA) pinning the expected DSSE signer. "
            "Required to verify a <path>.dsse.json envelope; without it a "
            "present envelope fails closed."
        ),
    ),
    dsse_bundle: Path | None = typer.Option(
        None,
        "--dsse-bundle",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="Custom DSSE envelope path. Defaults to <path>.dsse.json.",
    ),
    expected_identity: str | None = typer.Option(
        None,
        "--expected-identity",
        help=(
            "Expected Sigstore signer identity (email or OIDC subject). "
            "When omitted along with --expected-issuer, the verifier "
            "accepts ANY signer (UnsafeNoOp policy) and emits a warning. "
            "Both-or-neither with --expected-issuer (cosign model); "
            "supplying exactly one is a usage error. Production audit "
            "pipelines should always set both."
        ),
    ),
    expected_issuer: str | None = typer.Option(
        None,
        "--expected-issuer",
        help=(
            "Expected Sigstore identity issuer URL "
            "(e.g., 'https://token.actions.githubusercontent.com' for "
            "GitHub Actions OIDC). Both-or-neither with "
            "--expected-identity (cosign model)."
        ),
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help=(
            "Emit the verification report as machine-readable JSON to stdout. "
            "The exit code is the same in both output modes."
        ),
    ),
) -> None:
    """Verify the digests and the GPG, Sigstore or DSSE signatures of an OSCAL document.

    Also says whether the collected evidence is complete, worked out from the
    embedded run records, and fails when the document states something else. An
    authentic document with incomplete evidence passes.

    Useful in CI pipelines that pull a signed AR from storage and need to
    fail the job if the chain of custody is broken. GPG (``.asc``),
    Sigstore (``.sigstore.json``) and DSSE (``.dsse.json``) signatures are
    checked when present. With ``--require-signature``, any one of them
    satisfies the requirement.

    Exits 0 when at least one check ran and all of them passed, 3 when a
    check failed, 5 when there was nothing to check or every check was
    skipped, 1 when the file cannot be read, is not an OSCAL document or a
    check could not run, and 2 when an argument is wrong.
    """
    # Checked before anything else: without a bundle the library has no use for
    # the pin and would drop it without a word.
    if (expected_identity is None) != (expected_issuer is None):
        raise typer.BadParameter(
            "--expected-identity and --expected-issuer must be provided together; "
            "identity pinning requires both (cosign model)."
        )

    report = verify_ar_file(
        path,
        require_signature=require_signature,
        signature_path=signature,
        gnupghome=gnupghome,
        check_sigstore=check_sigstore,
        sigstore_bundle_path=sigstore_bundle,
        expected_sigstore_identity=expected_identity,
        expected_sigstore_issuer=expected_issuer,
        verify_key_path=verify_key,
        dsse_bundle_path=dsse_bundle,
    )

    if json_output:
        _emit_json(report)
    else:
        _render_rich(report)
        _render_completeness(report)

    raise typer.Exit(code=_exit_code(report))


def _exit_code(report: VerifyReport) -> ExitCode:
    # A failed check comes before one that could not run, unlike in
    # most_important: the document stays bad whatever the other check says.
    if report.status == "failed":
        return ExitCode.GATE_FAILED
    if report.status == "verified":
        return ExitCode.OK
    return ExitCode.ERROR if report.errors else ExitCode.NOT_VERIFIED


def _literal(text: str) -> str:
    """Return text from a document or a library as plain characters.

    Markup, a line break or a terminal code in an evidence title could
    otherwise put a made-up result on the screen.
    """
    return escape("".join(char if char.isprintable() else " " for char in text))


def _render_rich(report: VerifyReport) -> None:
    """Human-readable summary of the verification outcome."""
    console.print(f"[bold]{_literal(str(report.ar_path))}[/bold]: {_STATUS_LINES[report.status]}")
    if report.status == "not_verified" and not report.errors:
        console.print("Nothing was checked, so this says nothing about the document.")

    if report.errors:
        console.print("[red]Errors:[/red]")
        for err in report.errors:
            console.print(f"  - {_literal(err)}")

    if report.warnings:
        console.print("[yellow]Warnings:[/yellow]")
        for warn in report.warnings:
            console.print(f"  - {_literal(warn)}")

    if report.skipped_checks:
        _render_skipped(report.skipped_checks)

    if report.digest_checks:
        _render_digest_table(report.digest_checks)
    else:
        console.print("[dim]No digest checked.[/dim]")

    _render_signature(
        report,
        "gpg",
        report.signature_valid,
        {"Signer key id: ": report.signature_signer, "Fingerprint:   ": report.signature_fingerprint},
    )
    _render_signature(
        report,
        "sigstore",
        report.sigstore_signature_valid,
        {
            "Signer identity: ": report.sigstore_signer_identity,
            "Issuer:          ": report.sigstore_signer_issuer,
            "Rekor log index: ": report.sigstore_rekor_log_index,
        },
    )
    _render_signature(
        report,
        "dsse",
        report.dsse_signature_valid,
        {"Signer key id: ": report.dsse_signer_key_id, "Algorithm:     ": report.dsse_algorithm},
    )


def _render_skipped(skipped_checks: list[SkippedCheck]) -> None:
    console.print("[yellow]Skipped checks:[/yellow]")
    for skipped in skipped_checks[:_SKIPPED_SHOWN]:
        if skipped.check == "digest":
            what = f"Digest of {skipped.title or '(untitled)'} ({skipped.resource_uuid[:8]})".removesuffix(" ()")
        else:
            what = f"{_SIGNATURE_NAMES[skipped.check]} signature"
        console.print(f"  - {_literal(what)}: {skipped.reason}")
    hidden = len(skipped_checks) - _SKIPPED_SHOWN
    if hidden > 0:
        console.print(f"  - and {hidden} more, all listed with --json")


def _render_signature(
    report: VerifyReport, check: str, valid: bool | None, details: dict[str, str | int | None]
) -> None:
    name = _SIGNATURE_NAMES[check]
    # The library also stores False for a signature that is missing or that it
    # could not check. Neither is an invalid signature.
    skipped = check in {entry.check for entry in report.skipped_checks}
    if valid is None or skipped or report.required_signature_missing:
        console.print(f"[dim]No {name} signature checked.[/dim]")
        return
    console.print(f"{name} signature: {'[green]valid[/green]' if valid else '[red]INVALID[/red]'}")
    for label, value in details.items():
        if value is not None:
            console.print(f"  {label}[cyan]{_literal(str(value))}[/cyan]")


def _render_completeness(report: VerifyReport) -> None:
    """Say whether the evidence is all there. An authentic document can say that it is not."""
    check = report.collection_completeness
    if check is not None:
        console.print(f"Collection completeness: [bold]{check.value}[/bold]")
        console.print(f"  {printable(check.remarks, console)}", emoji=False)


def _render_digest_table(checks: list[DigestCheck]) -> None:
    """Tabulate per-resource digest outcomes."""
    total = len(checks)
    passed = sum(1 for c in checks if c.valid)
    table = Table(
        title=f"Evidence digests — {passed}/{total} valid",
        show_lines=False,
    )
    table.add_column("Status", style="bold")
    table.add_column("Resource UUID", style="dim")
    table.add_column("Title")
    for c in checks:
        marker = "[green]OK[/green]" if c.valid else "[red]FAIL[/red]"
        table.add_row(marker, _literal(c.resource_uuid[:8]), _literal(c.title or "(untitled)"))
    console.print(table)


def _emit_json(report: VerifyReport) -> None:
    """Serialize the VerifyReport as JSON for scripting / CI consumption."""

    payload = {
        "ar_path": str(report.ar_path),
        "status": report.status,
        "overall_valid": report.overall_valid,
        "has_verification_surface": report.has_verification_surface,
        "digests_valid": report.digests_valid,
        "signature_valid": report.signature_valid,
        "signature_signer": report.signature_signer,
        "signature_fingerprint": report.signature_fingerprint,
        "sigstore_signature_valid": report.sigstore_signature_valid,
        "sigstore_signer_identity": report.sigstore_signer_identity,
        "sigstore_signer_issuer": report.sigstore_signer_issuer,
        "sigstore_rekor_log_index": report.sigstore_rekor_log_index,
        "dsse_signature_valid": report.dsse_signature_valid,
        "dsse_signer_key_id": report.dsse_signer_key_id,
        "dsse_algorithm": report.dsse_algorithm,
        "collection_completeness": asdict(report.collection_completeness) if report.collection_completeness else None,
        "errors": report.errors,
        "warnings": report.warnings,
        "digest_checks": [
            {
                "resource_uuid": c.resource_uuid,
                "title": c.title,
                "expected_digest": c.expected_digest,
                "actual_digest": c.actual_digest,
                "valid": c.valid,
            }
            for c in report.digest_checks
        ],
        "skipped_checks": [asdict(skipped) for skipped in report.skipped_checks],
    }
    # Titles and remarks quote the source system, and a pipe on Windows is rarely UTF-8.
    console.print_json(data=payload, ensure_ascii=True)
