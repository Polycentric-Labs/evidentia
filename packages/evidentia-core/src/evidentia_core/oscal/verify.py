"""Evidence chain-of-custody verifier for OSCAL AR documents (v0.7.0).

Orchestrates up to three integrity checks applied to a signed OSCAL
Assessment Results export:

1. **Digest check.** Every embedded evidence resource in
   ``back-matter.resources[]`` carries a ``hashes[]`` entry
   (OSCAL-standard) computed by :mod:`evidentia_core.oscal.digest`.
   :func:`verify_digests` re-hashes the embedded base64 content and
   compares.

2. **GPG signature check.** If a detached GPG signature (``.asc``)
   exists alongside the AR JSON, :func:`verify_signature` runs
   ``gpg --verify`` via :mod:`evidentia_core.oscal.signing`.

3. **Sigstore signature check (v0.7.0).** If a Sigstore bundle
   (``.sigstore.json``) exists alongside the AR JSON, the bundle is
   verified via :mod:`evidentia_core.oscal.sigstore`. Optional
   ``expected_sigstore_identity`` + ``expected_sigstore_issuer`` enforce
   a strict identity policy; they are both-or-neither (F-V109-1 —
   supplying exactly one fails the report). Without either, the
   verifier falls back to ``UnsafeNoOp`` (accepts any signer) and
   emits a structured warning.

:attr:`VerifyReport.status` is the answer: ``verified`` when at least one
check ran and all of them passed, ``failed`` when one did not pass, and
``not_verified`` when there was nothing to check, the document could not be
read or a check could not run. ``skipped_checks`` lists every check that was
due and did not run.

A "clean" AR passes every check that's applicable. A "tampered" AR
fails the digest check (someone rewrote an embedded finding). A
"forged" AR passes digests but fails the signature check (someone
regenerated the export on a different machine). A "replayed" AR
passes everything but is stale — freshness is the operator's
responsibility, not this module's. An AR that calls its evidence more
complete than the embedded run records show fails, too: see
:mod:`evidentia_core.oscal.completeness`.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from evidentia_core.audit import EventAction, EventOutcome, Result, get_logger, note
from evidentia_core.oscal.completeness import (
    CompletenessCheck,
    check_completeness,
    property_values,
    writable_text,
)
from evidentia_core.oscal.digest import digest_bytes, parse_digest, repeated_name

_audit = get_logger("evidentia.oscal.verify")

CheckKind = Literal["digest", "gpg", "sigstore", "dsse"]
VerifyStatus = Literal["verified", "failed", "not_verified"]

# The root name of every OSCAL model. A JSON document without one is not OSCAL.
_OSCAL_MODELS = (
    "assessment-plan",
    "assessment-results",
    "catalog",
    "component-definition",
    "mapping-collection",
    "plan-of-action-and-milestones",
    "profile",
    "system-security-plan",
)

# The exporters point the digest of an embedded record at the record itself, by
# fragment or by digest. No other evidence is at such an address.
_SELF_REFERENCES = ("#", "sha256:")

# Why a check did not run. The REST API returns these sentences unchanged, so
# none may carry a path or the text of a library error.
_LINKED = "the content is linked, not embedded, and links are not fetched"
_NO_MODEL = "a top-level name that is no OSCAL model, so no digest under it was checked"
_SIGSTORE_OFFLINE = "Sigstore needs the network and offline mode is on"
_SIGSTORE_TURNED_OFF = "the Sigstore check is turned off"
_NO_BUNDLE = "a signer was named but there is no Sigstore bundle"
_NO_ENVELOPE = "a public key was given but there is no DSSE envelope"
_COULD_NOT_RUN = "the check could not run, see the errors"


@dataclass
class DigestCheck:
    """Per-resource outcome of the digest phase."""

    resource_uuid: str
    title: str
    expected_digest: str
    actual_digest: str
    valid: bool


@dataclass
class SkippedCheck:
    """A check that was due and did not run.

    ``resource_uuid`` and ``title`` name the evidence behind a digest check and
    are empty for a signature. What stands beside the OSCAL model in the file has
    its name in ``title`` and no ``resource_uuid``.
    """

    check: CheckKind
    reason: str
    resource_uuid: str = ""
    title: str = ""


@dataclass
class VerifyReport:
    """Full verification outcome for an OSCAL AR document.

    ``status`` is the answer to act on. ``overall_valid`` only says that no
    check failed, so it is also True when nothing was checked. Every other
    field is there so a CLI or audit UI can drill into *why*.

    v0.7.0 added the ``sigstore_*`` fields to surface Sigstore/Rekor
    signature verification alongside the existing GPG fields. Both can
    coexist for defence-in-depth — the ``overall_valid`` property
    requires every present signature to verify.
    """

    ar_path: Path
    digest_checks: list[DigestCheck] = field(default_factory=list)
    # None = no collector evidence, or not checked because a digest does not fit.
    collection_completeness: CompletenessCheck | None = field(default=None, kw_only=True)
    signature_valid: bool | None = None  # None = not checked (GPG)
    signature_signer: str | None = None
    signature_fingerprint: str | None = None
    sigstore_signature_valid: bool | None = None  # None = not checked
    sigstore_signer_identity: str | None = None
    sigstore_signer_issuer: str | None = None
    sigstore_rekor_log_index: int | None = None
    dsse_signature_valid: bool | None = None  # None = not checked
    dsse_signer_key_id: str | None = None
    dsse_algorithm: str | None = None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped_checks: list[SkippedCheck] = field(default_factory=list)
    # Set when a signature was required and none is present or was checked.
    required_signature_missing: bool = False

    @property
    def status(self) -> VerifyStatus:
        """``verified``, ``failed`` or ``not_verified``.

        One failed check is enough for ``failed``, also when another check
        could not run: nothing that check could say would make the document
        good again.
        """
        # A signature check that could not run leaves False in its field, which
        # JSON consumers rely on, but it is not a failed check.
        did_not_run = {skipped.check for skipped in self.skipped_checks}
        outcomes = [check.valid for check in self.digest_checks]
        for check, valid in (
            ("gpg", self.signature_valid),
            ("sigstore", self.sigstore_signature_valid),
            ("dsse", self.dsse_signature_valid),
        ):
            if valid is not None and check not in did_not_run:
                outcomes.append(valid)
        # A false statement on completeness is a failed check. A true one is no
        # check of its own: it rests on digests, and those are counted above.
        completeness = self.collection_completeness
        misstated = completeness is not None and not completeness.valid
        if self.required_signature_missing or misstated or not all(outcomes):
            return "failed"
        if self.errors or not outcomes:
            return "not_verified"
        return "verified"

    @property
    def digests_valid(self) -> bool:
        """True iff every embedded resource digest matches its content.

        Returns False when ``digest_checks`` is empty. Pre-v0.7.5
        ``overall_valid`` consulted this property and conflated "no
        embedded evidence" with "digests failed" — that was the source
        of the FAIL-on-metadata-only-AR bug fixed by v0.7.5 R2.
        Semantics here are retained for JSON-consumer back-compat;
        ``overall_valid`` no longer relies on this property.
        """
        return bool(self.digest_checks) and all(check.valid for check in self.digest_checks)

    @property
    def has_verification_surface(self) -> bool:
        """True if at least one verification check ran (digest, GPG,
        Sigstore or DSSE). False means the document gave nothing to verify;
        ``overall_valid`` is then vacuously True and says nothing about
        trust. ``status`` is ``not_verified`` in that case.
        """
        return (
            bool(self.digest_checks)
            or self.signature_valid is not None
            or self.sigstore_signature_valid is not None
            or self.dsse_signature_valid is not None
        )

    @property
    def overall_valid(self) -> bool:
        """Top-level pass/fail.

        PASS when:
        - No errors raised during verification (the ``--require-signature``
          failure path appends to ``errors`` before this property is
          consulted, so missing-signature-when-required surfaces here)
        - Every embedded digest that was present is valid; an empty
          ``digest_checks`` list is vacuously OK ("nothing to verify,
          nothing failed")
        - Every signature that was checked verified (``None`` means not
          checked, not "missing"; ``False`` means found but invalid)
        - The document says about the completeness of its evidence what the
          evidence shows. ``incomplete`` is a valid answer.

        v0.7.5 R2 fix: pre-v0.7.5 used ``if not self.digests_valid``
        which returned True only when at least one digest existed AND
        all were valid. That conflated "no verification surface" with
        "digests failed", returning FAIL on metadata-only ARs that had
        no signature or evidence to check. The current logic checks
        only for explicit failures; empty surfaces are vacuously valid.
        """
        if self.errors:
            return False
        if any(not check.valid for check in self.digest_checks):
            return False
        if self.collection_completeness is not None and not self.collection_completeness.valid:
            return False
        if self.signature_valid is False:
            return False
        if self.dsse_signature_valid is False:
            return False
        # ``is not False`` covers both valid-True and not-checked-None in
        # one comparison (mirrors the ``signature_valid`` check above
        # but flattened per ruff SIM103). Returns True iff every
        # signature that was checked is valid.
        return self.sigstore_signature_valid is not False


def verify_digests(ar_doc: dict[str, Any]) -> list[DigestCheck]:
    """Re-hash every embedded evidence resource and compare to stored digests.

    Walks ``back-matter.resources[]``, decodes each resource's ``base64``
    content, and computes its SHA-256. Returns one :class:`DigestCheck`
    per resource that embeds its content. Content that is damaged or was
    taken out does not match its digest, so that check is not valid.
    Evidence that is only linked has no entry here:
    :func:`verify_ar_file` lists it in ``skipped_checks``.
    """
    checks: list[DigestCheck] = []
    for resource in _resources(ar_doc):
        uuid_ = writable_text(resource.get("uuid", ""))
        title = writable_text(resource.get("title", ""))
        if not _is_embedded(resource):
            continue

        expected_hex = _extract_expected_digest(_rlinks(resource))
        if expected_hex is None:
            # Resource embeds content but has no hash to verify against.
            # Flag as invalid — silent pass would defeat the whole point.
            checks.append(
                DigestCheck(
                    resource_uuid=uuid_,
                    title=title,
                    expected_digest="",
                    actual_digest="",
                    valid=False,
                )
            )
            continue

        # Content that cannot be read has to fail here. Left out, one intact
        # record would be enough for the whole document to pass.
        try:
            content = base64.b64decode(resource["base64"]["value"], validate=True)
        except (KeyError, TypeError, ValueError):
            checks.append(
                DigestCheck(
                    resource_uuid=uuid_,
                    title=title,
                    expected_digest=expected_hex,
                    actual_digest="<decode-error>",
                    valid=False,
                )
            )
            continue

        actual_hex = digest_bytes(content)
        # Evidentia repeats the digest in a property, which has to fit as well.
        expected_hex = next((d for d in _repeated_digests(resource) if d != actual_hex), expected_hex)
        checks.append(
            DigestCheck(
                resource_uuid=uuid_,
                title=title,
                expected_digest=expected_hex,
                actual_digest=actual_hex,
                valid=(actual_hex == expected_hex),
            )
        )

    return checks


def _resources(ar_doc: Any) -> list[dict[str, Any]]:
    """Return the well-formed back-matter resources of a document.

    Every OSCAL model counts, not only Assessment Results, so that any signed
    OSCAL artifact can be verified. Other top-level keys do not: a stray one
    must not stand in for the evidence.
    """
    # A value of the wrong type has nothing to hash and is passed over rather
    # than raising (CWE-248 hardening, found by the tests/fuzz robustness pass).
    if not isinstance(ar_doc, dict):
        return []
    found: list[dict[str, Any]] = []
    for model in _OSCAL_MODELS:
        body = ar_doc.get(model)
        back_matter = body.get("back-matter") if isinstance(body, dict) else None
        resources = back_matter.get("resources") if isinstance(back_matter, dict) else None
        if isinstance(resources, list):
            found += [resource for resource in resources if isinstance(resource, dict)]
    return found


def _is_embedded(resource: dict[str, Any]) -> bool:
    """Say whether the content belongs in the document, readable or not."""
    return "base64" in resource or any(
        writable_text(rlink.get("href", "")).startswith(_SELF_REFERENCES) for rlink in _hashed_rlinks(resource)
    )


def _rlinks(resource: dict[str, Any]) -> list[Any]:
    rlinks = resource.get("rlinks")
    return rlinks if isinstance(rlinks, list) else []


def _hashed_rlinks(resource: dict[str, Any]) -> list[dict[str, Any]]:
    return [rlink for rlink in _rlinks(resource) if isinstance(rlink, dict) and rlink.get("hashes")]


def _skipped_digests(ar_doc: dict[str, Any]) -> list[SkippedCheck]:
    """List what stands beside the model, then the evidence that has a digest and is only linked."""
    # OSCAL allows nothing there but a schema reference. Another reader may still
    # take it for the model: Go, for one, ignores the case of a name.
    skipped = [
        SkippedCheck(check="digest", reason=_NO_MODEL, title=writable_text(name))
        for name in ar_doc
        if name not in _OSCAL_MODELS and name != "$schema"
    ]
    for resource in _resources(ar_doc):
        if _is_embedded(resource) or not _hashed_rlinks(resource):
            continue
        skipped.append(
            SkippedCheck(
                check="digest",
                reason=_LINKED,
                resource_uuid=writable_text(resource.get("uuid", "")),
                title=writable_text(resource.get("title", "")),
            )
        )
    return skipped


def _read_document(report: VerifyReport) -> dict[str, Any] | None:
    """Load the document, or record why it cannot be verified."""
    if not report.ar_path.is_file():
        report.errors.append(f"AR file not found: {report.ar_path}")
        return None
    top_level: list[tuple[str, Any]] = []
    repeated: str | None = None

    def build(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal top_level, repeated
        top_level = pairs  # The outermost object is complete last, so its pairs are the ones that stay.
        if repeated is None:
            repeated = repeated_name(pairs)
        return dict(pairs)

    try:
        raw = report.ar_path.read_bytes()
        note(document_sha256=hashlib.sha256(raw).hexdigest())
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=build)
    except json.JSONDecodeError as e:
        report.errors.append(f"Malformed JSON: {e}")
        return None
    except (OSError, ValueError, RecursionError) as e:
        report.errors.append(f"Cannot read the document: {e}")
        return None
    if isinstance(document, dict):
        models = [name for name, _ in top_level if name in _OSCAL_MODELS]
        # An OSCAL document has one root. A dict keeps one of two equal names, so
        # with two models the answer would not hold for the whole file.
        if len(models) > 1:
            names = ", ".join(models)
            report.errors.append(f"Not an OSCAL document: more than one OSCAL model at the top level ({names})")
            return None
        if models and isinstance(document[models[0]], dict):
            if repeated is None:
                return document
            report.errors.append(
                f"Repeated name in an object: {repeated!r}; JSON readers keep one of its values, and no check covers "
                "the others"
            )
            return None
    report.errors.append("Not an OSCAL document: no OSCAL model, such as assessment-results, at the top level")
    return None


def _record_digests(report: VerifyReport) -> None:
    """Write one audit event for all digests of the document."""
    wrong = [check.resource_uuid for check in report.digest_checks if not check.valid]
    if not report.digest_checks:
        return
    (_audit.warning if wrong else _audit.info)(
        action=EventAction.VERIFY_DIGEST_FAILED if wrong else EventAction.VERIFY_DIGEST_PASSED,
        outcome=EventOutcome.FAILURE if wrong else EventOutcome.SUCCESS,
        message=f"{len(report.digest_checks) - len(wrong)} of {len(report.digest_checks)} digests fit their evidence",
        evidentia={
            "digests_checked": len(report.digest_checks),
            "digests_failed": len(wrong),
            # The document supplies these names, so neither their length nor their number is certain.
            "failed_resources": [str(uuid)[:36] for uuid in wrong[:20]],
        },
    )


def _note_verdict(report: VerifyReport) -> None:
    """Tell the audit record of the command or the request what came out."""
    results = {"verified": Result.DONE, "failed": Result.GATE_FAILED}
    note(
        result=results.get(report.status, Result.FAILED if report.errors else Result.NOT_VERIFIED),
        digests_checked=len(report.digest_checks),
        digests_failed=sum(not check.valid for check in report.digest_checks),
        gpg_valid=report.signature_valid,
        sigstore_valid=report.sigstore_signature_valid,
        dsse_valid=report.dsse_signature_valid,
        skipped_checks=sorted({skipped.check for skipped in report.skipped_checks}) or None,
        errors=len(report.errors),
    )


def verify_ar_file(
    ar_path: str | Path,
    *,
    require_signature: bool = False,
    signature_path: str | Path | None = None,
    gnupghome: str | Path | None = None,
    check_sigstore: bool = True,
    sigstore_bundle_path: str | Path | None = None,
    expected_sigstore_identity: str | None = None,
    expected_sigstore_issuer: str | None = None,
    verify_key_path: str | Path | None = None,
    dsse_bundle_path: str | Path | None = None,
) -> VerifyReport:
    """Verify an OSCAL AR JSON file end-to-end.

    Parameters
    ----------
    ar_path:
        Path to the ``.oscal-ar.json`` (or any ``.json``) OSCAL AR file.
    require_signature:
        If True, the report fails unless at least one signature (GPG,
        Sigstore or DSSE) was checked and is valid; a Sigstore bundle that
        was skipped does not count. If False (default), an unsigned AR
        passes if digests check out; signature checks are opportunistic.
    signature_path:
        Custom GPG signature-file path. Defaults to ``<ar_path>.asc``.
    gnupghome:
        Optional ``GNUPGHOME`` override for GPG signature verification.
        Useful when verifying against a specific keyring (e.g., a
        CI-scoped key store rather than the operator's default ``~/.gnupg``).
    check_sigstore:
        When True (default), look for a Sigstore bundle alongside the AR
        and verify it if present. Set to False to skip Sigstore checks
        entirely (e.g., for air-gap-only verification). In offline mode
        they are skipped too. A bundle that is present and not checked is
        listed in ``skipped_checks``.
    sigstore_bundle_path:
        Custom Sigstore bundle path. Defaults to ``<ar_path>.sigstore.json``.
    expected_sigstore_identity:
        Required signer identity (email or OIDC subject) for Sigstore
        verification. When omitted along with ``expected_sigstore_issuer``,
        the verifier falls back to ``UnsafeNoOp`` policy (accepts any
        signer) and adds a structured warning to the report. Production
        audit pipelines should always set both this AND
        ``expected_sigstore_issuer``.
    expected_sigstore_issuer:
        Required Sigstore identity issuer (e.g.,
        ``https://token.actions.githubusercontent.com``). Both-or-neither
        with ``expected_sigstore_identity`` (F-V109-1): supplying exactly
        one of the pair fails the report with an error rather than
        silently verifying under the any-signer policy.

    Notes
    -----
    **GPG trust model — no signer pinning.** The GPG path fails closed for
    tampered / expired / revoked signatures (it requires exit 0 AND a
    ``GOODSIG``) and surfaces the signer key-id / fingerprint on the report
    for inspection, but it does NOT pin an *expected* signer: a valid
    signature by ANY key in the caller-controlled keyring passes. Unlike the
    Sigstore path (which can pin ``expected_sigstore_identity`` / ``_issuer``),
    trust on the GPG path is delegated to the keyring contents. Operators who
    need a specific GPG signer asserted should check the returned fingerprint,
    or use the Sigstore path with identity pinning.
    """
    report = VerifyReport(ar_path=Path(ar_path))
    _audit.info(action=EventAction.VERIFY_STARTED, message="Verifying an OSCAL document")
    _check_document(
        report,
        require_signature=require_signature,
        signature_path=signature_path,
        gnupghome=gnupghome,
        check_sigstore=check_sigstore,
        sigstore_bundle_path=sigstore_bundle_path,
        expected_sigstore_identity=expected_sigstore_identity,
        expected_sigstore_issuer=expected_sigstore_issuer,
        verify_key_path=verify_key_path,
        dsse_bundle_path=dsse_bundle_path,
    )
    _note_verdict(report)
    return report


def _check_document(
    report: VerifyReport,
    *,
    require_signature: bool,
    signature_path: str | Path | None,
    gnupghome: str | Path | None,
    check_sigstore: bool,
    sigstore_bundle_path: str | Path | None,
    expected_sigstore_identity: str | None,
    expected_sigstore_issuer: str | None,
    verify_key_path: str | Path | None,
    dsse_bundle_path: str | Path | None,
) -> None:
    ar_path = report.ar_path
    ar_doc = _read_document(report)
    if ar_doc is None:
        return

    report.digest_checks = verify_digests(ar_doc)
    _record_digests(report)
    report.skipped_checks = _skipped_digests(ar_doc)

    # Content that does not fit its digest could show anything.
    if all(check.valid for check in report.digest_checks):
        report.collection_completeness = check_completeness(ar_doc)
    if report.collection_completeness is not None:
        report.errors += [
            f"Collection completeness mismatch: {problem}" for problem in report.collection_completeness.problems
        ]

    # ── GPG signature path ──────────────────────────────────────────────
    sig_path = Path(signature_path) if signature_path else ar_path.with_suffix(ar_path.suffix + ".asc")
    gpg_exists = sig_path.is_file()

    # ── Sigstore bundle path ────────────────────────────────────────────
    sigstore_path = (
        Path(sigstore_bundle_path) if sigstore_bundle_path else ar_path.with_suffix(ar_path.suffix + ".sigstore.json")
    )
    sigstore_exists = sigstore_path.is_file()
    if sigstore_exists and not check_sigstore:
        report.skipped_checks.append(SkippedCheck(check="sigstore", reason=_SIGSTORE_TURNED_OFF))
    elif not sigstore_exists and (expected_sigstore_identity or expected_sigstore_issuer):
        report.skipped_checks.append(SkippedCheck(check="sigstore", reason=_NO_BUNDLE))

    # ── DSSE (cryptography-native) path ─────────────────────────────────
    dsse_path = Path(dsse_bundle_path) if dsse_bundle_path else ar_path.with_suffix(ar_path.suffix + ".dsse.json")
    dsse_exists = dsse_path.is_file()
    if not dsse_exists and verify_key_path is not None:
        report.skipped_checks.append(SkippedCheck(check="dsse", reason=_NO_ENVELOPE))

    # require_signature is satisfied by GPG, Sigstore, or DSSE (v0.11+)
    if require_signature and not gpg_exists and not sigstore_exists and not dsse_exists:
        report.errors.append(f"Signature required but none found: {sig_path}, {sigstore_path}, or {dsse_path}")
        report.required_signature_missing = True
        report.signature_valid = False
        report.sigstore_signature_valid = False
        report.dsse_signature_valid = False
        return

    # Every signature that is present gets its own verdict: trouble with one
    # must not hide what another has to say.
    if gpg_exists:
        _check_gpg(report, sig_path, gnupghome)
    if sigstore_exists and check_sigstore:
        _check_sigstore(report, sigstore_path, expected_sigstore_identity, expected_sigstore_issuer)
    if dsse_exists:
        _check_dsse(report, dsse_path, verify_key_path)

    confirmed = (report.signature_valid, report.sigstore_signature_valid, report.dsse_signature_valid)
    if require_signature and True not in confirmed and not report.errors:
        report.errors.append("Signature required but the only signature found was not checked")
        report.required_signature_missing = True


def _could_not_run(report: VerifyReport, check: CheckKind, error: str) -> None:
    """Record a check that was due and broke before it could give an answer."""
    report.errors.append(error)
    report.skipped_checks.append(SkippedCheck(check=check, reason=_COULD_NOT_RUN))


def _check_gpg(report: VerifyReport, signature_path: Path, gnupghome: str | Path | None) -> None:
    # Deferred import: callers that don't need signature checks get
    # loaded without touching the gpg-availability probe.
    from evidentia_core.oscal.signing import (
        GPGError,
    )
    from evidentia_core.oscal.signing import (
        verify_file as gpg_verify_file,
    )

    try:
        result = gpg_verify_file(report.ar_path, signature_path=signature_path, gnupghome=gnupghome)
    except GPGError as e:
        _could_not_run(report, "gpg", f"GPG signature verification failed: {e}")
        report.signature_valid = False
        return
    report.signature_valid = result.valid
    report.signature_signer = result.signer_key_id
    report.signature_fingerprint = result.signer_fingerprint
    if not result.valid:
        detail = " ".join(result.stderr.split())[:500] or "the signature does not match"
        report.errors.append(f"GPG signature verification failed: {detail}")


def _check_sigstore(
    report: VerifyReport, bundle_path: Path, expected_identity: str | None, expected_issuer: str | None
) -> None:
    # Deferred import: sigstore-python is an optional extra; callers
    # that didn't install [sigstore] still get GPG + digest checks.
    from evidentia_core.oscal.sigstore import (
        SigstoreAirGapError,
        SigstoreError,
        SigstoreNotAvailableError,
    )
    from evidentia_core.oscal.sigstore import (
        verify_file as sigstore_verify_file,
    )

    try:
        result = sigstore_verify_file(
            report.ar_path,
            bundle_path=bundle_path,
            expected_identity=expected_identity,
            expected_issuer=expected_issuer,
        )
    except SigstoreAirGapError:
        report.skipped_checks.append(SkippedCheck(check="sigstore", reason=_SIGSTORE_OFFLINE))
        return
    except SigstoreNotAvailableError as e:
        _could_not_run(report, "sigstore", f"Sigstore verification unavailable: {e}")
        report.sigstore_signature_valid = False
        return
    except SigstoreError as e:
        _could_not_run(report, "sigstore", f"Sigstore verification failed: {e}")
        report.sigstore_signature_valid = False
        return
    except ValueError as e:
        # F-V109-1: exactly one identity-pinning flag. verify_file
        # fails closed (usage error) rather than silently dropping
        # the constraint. Surface as a report error so that callers
        # render a clean message instead of a stack trace.
        _could_not_run(report, "sigstore", f"Sigstore verification rejected: {e}")
        report.sigstore_signature_valid = False
        return

    if expected_identity is None and expected_issuer is None:
        report.warnings.append(
            "Sigstore signature found but no --expected-identity / "
            "--expected-issuer supplied. Using UnsafeNoOp policy "
            "(accepts ANY signer). Production audit pipelines should "
            "always set both flags."
        )
    report.sigstore_signature_valid = result.valid
    report.sigstore_signer_identity = result.signer_identity
    report.sigstore_signer_issuer = result.signer_issuer
    report.sigstore_rekor_log_index = result.rekor_log_index
    if not result.valid:
        report.errors.append(f"Sigstore verification failed: {result.details or 'the bundle does not match'}")


def _check_dsse(report: VerifyReport, envelope_path: Path, verify_key_path: str | Path | None) -> None:
    if verify_key_path is None:
        # Fail closed: a signature that no trusted key confirms is a failed
        # check, not a skipped one.
        report.errors.append(
            f"DSSE envelope found ({envelope_path}) but no --verify-key supplied; "
            "key-based DSSE verification requires a pinned public key (fail-closed)."
        )
        report.dsse_signature_valid = False
        return
    from evidentia_core.oscal.keysign import KeySignError, verify_oscal_file

    try:
        result = verify_oscal_file(report.ar_path, verify_key_path=verify_key_path, dsse_path=envelope_path)
    except KeySignError as e:
        _could_not_run(report, "dsse", f"DSSE verification failed: {e}")
        report.dsse_signature_valid = False
        return
    report.dsse_signature_valid = result.valid
    report.dsse_signer_key_id = result.signer_key_id
    report.dsse_algorithm = result.algorithm
    if not result.valid:
        report.errors.append(f"DSSE verification failed: {result.details or 'the envelope does not match'}")


def _extract_expected_digest(rlinks: list[dict[str, Any]]) -> str | None:
    """Return the SHA-256 hex digest from the first matching ``rlinks[].hashes[]``.

    OSCAL hashes entries look like ``{"algorithm": "SHA-256", "value": "<hex>"}``.
    We accept the canonical ``SHA-256`` and also the compact ``sha256``
    (plus a ``sha256:<hex>`` prop-style value as a fallback for older
    v0.7.0-beta tooling that may have written the non-standard form).
    """
    for rlink in rlinks:
        if not isinstance(rlink, dict):
            continue
        hashes = rlink.get("hashes", [])
        if not isinstance(hashes, list):
            continue
        for hash_entry in hashes:
            if not isinstance(hash_entry, dict):
                continue
            algo = writable_text(hash_entry.get("algorithm", "")).lower().replace("-", "")
            if algo == "sha256":
                raw_value = writable_text(hash_entry.get("value", ""))
                if ":" in raw_value:
                    try:
                        _, hex_digest = parse_digest(raw_value)
                        return hex_digest
                    except ValueError:
                        continue
                return raw_value
    return None


def _repeated_digests(resource: dict[str, Any]) -> list[str]:
    """Return the hex digest of each ``evidence-digest`` property, or what stands in its place."""
    digests = []
    for value in map(writable_text, property_values(resource, "evidence-digest")):
        try:
            digests.append(parse_digest(value)[1])
        except ValueError:
            digests.append(value)
    return digests
