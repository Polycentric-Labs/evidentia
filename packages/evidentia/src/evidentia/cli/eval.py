"""``evidentia eval`` Typer subcommand group (v0.8.0 P0.1 + v0.8.1 P2.1).

Wires the DFAH determinism harness to a CLI surface operators
+ CI pipelines can call directly. The flagship AI-quality
deliverable for v0.8.0 — auditor-defensible numerical proof
that the same prompt + model + temperature produces the same
output run-to-run.

Two verbs ship in v0.8.1:

- ``evidentia eval stub-smoke`` — run the harness against a
  built-in deterministic stub generator. Useful for validating
  the harness mechanics without burning LLM tokens; CI can
  invoke this verb to prove the eval surface stays wired even
  when LLM provider creds aren't available.
- ``evidentia eval risk-determinism`` — run the harness
  against the live :class:`RiskStatementGenerator`. Loads a
  system context YAML + gap report JSON (same shape as
  ``evidentia risk generate``); fires N samples per gap;
  exits 3 if the overall determinism rate falls below the CI
  threshold.

The library API (:class:`DFAHarness` + result models) is the
focal point — operators can wrap any generator function in a
thin callable. The CLI verbs are thin orchestration on top
of that.

Future verbs (v0.8.x+): ``explain-determinism``,
``oscal-emit-determinism``, ``faithfulness``.

Per the secret-handling protocol, the CLI never accepts
LLM credentials in arguments — the LLM provider is read
from LiteLLM env vars by the underlying generator.
"""

from __future__ import annotations

import os
from functools import partial
from pathlib import Path
from typing import NoReturn

import typer
from evidentia_core.audit.provenance import (
    GenerationContext,
    compute_prompt_hash,
)
from evidentia_core.config import llm_settings
from evidentia_core.exit_codes import ExitCode
from evidentia_core.schema_version import without_format_number
from evidentia_eval import DFAHarness, EvalResult, EvalSample

from evidentia.cli._configuration import loaded_config
from evidentia.cli._console_text import plain
from evidentia.cli._rbac import require_role


def _resolve_sign(sign_flag: bool | None, output: Path | None) -> bool:
    """v0.8.2 P3.2 — resolve the tri-state ``--sign / --no-sign``.

    When ``sign_flag`` is None (the default), Sigstore signing
    fires iff ALL of:

    1. ``output`` is set (signing has a target).
    2. GITHUB_ACTIONS env var is "true" (CI release context).
    3. ``sigstore`` Python package is importable (i.e., the
       optional ``[sigstore]`` extra is installed). Without
       this, sign_file would raise SigstoreNotAvailableError
       and we'd rather degrade gracefully than crash the CLI.
    4. v0.10.9 A: an OIDC token is actually obtainable —
       GitHub sets ACTIONS_ID_TOKEN_REQUEST_TOKEN +
       ACTIONS_ID_TOKEN_REQUEST_URL iff the job has
       ``id-token: write``. Without both, the ambient-credential
       sign attempt would crash with SigstoreSigningError in any
       CI job lacking that permission (the v0.10.8 release-gate
       shape, F-V108-CI1) — degrade to unsigned output and warn
       on stderr instead.

    Operators running locally without OIDC get the eval JSON
    written to ``output`` but no ``.sigstore.json`` bundle. Pass
    ``--sign`` explicitly to force signing (raises with a clear
    message if sigstore isn't importable or no OIDC credential
    is detectable); pass ``--no-sign`` to suppress signing even
    in CI (e.g., dry-runs).
    """
    if output is None:
        # No output target → nothing to sign.
        return False
    if sign_flag is not None:
        # Explicit --sign / --no-sign always wins. Explicit --sign
        # keeps attempt-and-raise semantics — when the operator
        # demanded signing, honest failure beats silent degrade.
        return sign_flag
    # Auto-detect: only sign when ALL preconditions hold.
    if os.environ.get("GITHUB_ACTIONS", "").lower() != "true":
        return False
    # Check sigstore importability without actually importing
    # at module-load time — keeps `evidentia eval --help` fast
    # for operators who don't need signing.
    from evidentia_core.oscal.sigstore import sigstore_available

    if not sigstore_available():
        return False
    # v0.10.9 A: require OIDC-token obtainability, not just CI.
    if not (os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN") and os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")):
        typer.echo(
            "CI detected but no OIDC token (id-token: write "
            "missing); writing unsigned output; grant `id-token: "
            "write` to enable signing, or pass --sign to attempt "
            "anyway.",
            err=True,
        )
        return False
    return True


app = typer.Typer(
    name="eval",
    help=(
        "DFAH determinism harness (v0.8.0 P0.1). Validates that "
        "AI-driven artifact generation is auditor-defensibly "
        "reproducible: same prompt + same model + same "
        "temperature produces the same output across N samples."
    ),
    no_args_is_help=True,
)


@app.callback()
def _eval_callback() -> None:
    """Marker callback — forces Typer to treat this as a subcommand
    group rather than collapsing the single-command app into a
    direct invocation."""


def _ratio(value: float | None) -> float | None:
    """Accept a number from 0 to 1. The range check of Click lets ``nan`` through."""
    if value is not None and not 0.0 <= value <= 1.0:
        raise typer.BadParameter(f"{value} is not a number from 0 to 1.")
    return value


def _exit_with_verdict(
    result: EvalResult,
    *,
    threshold: float,
    output_path: Path | None,
    faithfulness_requested: bool = False,
) -> NoReturn:
    """Print the verdict and exit with its code. One failed check fails the gate."""
    rate = result.overall_determinism_rate
    # A single sample has nothing to be compared with, so its rate is always 1.0.
    compared = result.sample_count_per_prompt > 1
    scored = {prompt.prompt_id for prompt in result.faithfulness_results if prompt.claims}
    unscored = [
        sample.prompt_id for sample in result.samples if faithfulness_requested and sample.prompt_id not in scored
    ]
    if unscored:
        typer.echo(
            f"Faithfulness was not checked for {len(unscored)} of {len(result.samples)} prompt(s), "
            f"because no claim could be scored: {plain(', '.join(unscored))}. "
            "Compare these ids with the keys in --source-clauses-file.",
            err=True,
        )

    failures: list[str] = []
    if rate < threshold:
        failures.append(f"determinism rate {rate:.4f} is below the threshold {threshold:.4f}")
    if result.replay_violations:
        failures.append(f"{len(result.replay_violations)} replay violation(s)")
    if result.faithfulness_violations:
        failures.append(f"{len(result.faithfulness_violations)} prompt(s) with faithfulness violations")
    if failures:
        typer.echo("Eval gate FAILED: " + "; ".join(failures), err=True)
        if output_path is not None:
            typer.echo(f"Full per-prompt report: {plain(output_path)}", err=True)
        raise typer.Exit(code=ExitCode.GATE_FAILED)

    if unscored:
        raise typer.Exit(code=ExitCode.INCOMPLETE)
    if not (compared or result.replay_results or scored):
        typer.echo(
            "Nothing was checked: one sample per prompt has nothing to be compared with. "
            "Raise --samples-per-prompt to 2 or more.",
            err=True,
        )
        raise typer.Exit(code=ExitCode.NOT_VERIFIED)

    if compared:
        typer.echo(f"Determinism rate {rate:.4f} >= threshold {threshold:.4f}: PASS.")
    else:
        typer.echo("PASS. Determinism itself was not checked: there was one sample per prompt.")
    raise typer.Exit(code=ExitCode.OK)


@app.command("stub-smoke")
def stub_smoke(
    samples_per_prompt: int = typer.Option(
        5,
        "--samples-per-prompt",
        "-n",
        min=1,
        help=("Number of generation calls per prompt for the determinism check."),
    ),
    fail_on_determinism_rate_below: float = typer.Option(
        0.95,
        "--fail-on-determinism-rate-below",
        callback=_ratio,
        help=(
            "Exit 3 if the overall determinism rate falls below "
            "this threshold. Default 0.95 (per arXiv 2601.15322 "
            "DFAH guidance)."
        ),
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help=(
            "Write the full :class:`EvalResult` JSON to this path. When omitted, only the summary line goes to stdout."
        ),
    ),
    sign: bool | None = typer.Option(
        None,
        "--sign/--no-sign",
        help=(
            "v0.8.2 P3.2: produce a Sigstore bundle alongside the "
            "JSON output (audit-grade evidence). Default: auto-"
            "detect — sign in CI release context "
            "(GITHUB_ACTIONS=true with an OIDC token available), "
            "skip otherwise. Requires --output to be set; "
            "explicit --sign without --output is a no-op."
        ),
    ),
) -> None:
    """Run the harness against a built-in deterministic stub.

    Useful for CI smoke validation — proves the harness surface
    is wired without requiring LLM provider creds. Always
    passes (the stub is fully deterministic) unless the eval
    machinery itself has regressed.
    """

    signing = _resolve_sign(sign, output)
    if signing:
        require_role("write")  # it goes into the public log of Sigstore, under the name of the caller

    def _stub_generator(prompt: str, _ctx: GenerationContext) -> str:
        # Deterministic — same input always produces same output.
        # The stub is intentionally trivial; the goal is to
        # exercise the harness loop, audit emit, and result-
        # serialization paths.
        return f"Stub risk statement for: {prompt}"

    def _make_ctx(prompt_id: str) -> GenerationContext:
        return GenerationContext(
            model="evidentia-stub",
            temperature=0.0,
            prompt_hash=compute_prompt_hash("stub-system", prompt_id),
        )

    samples = [
        EvalSample(
            prompt_id="smoke-AC-2",
            prompt=("Generate a risk statement for control AC-2 (Account Management) at a fintech SaaS."),
        ),
        EvalSample(
            prompt_id="smoke-AC-3",
            prompt=("Generate a risk statement for control AC-3 (Access Enforcement) at a healthcare provider."),
        ),
        EvalSample(
            prompt_id="smoke-CM-2",
            prompt=(
                "Generate a risk statement for control CM-2 (Baseline Configuration) at a financial-services firm."
            ),
        ),
    ]
    harness = DFAHarness(
        generator=_stub_generator,
        sample_count_per_prompt=samples_per_prompt,
    )
    result = harness.run(
        samples=samples,
        context_factory=_make_ctx,
        check_replay=True,
        determinism_threshold=fail_on_determinism_rate_below,
    )

    if output is not None:
        if signing:
            # v0.8.2 P3.2: sign_eval_result writes the JSON +
            # produces the Sigstore bundle.
            from evidentia_eval.signing import sign_eval_result

            _, bundle_path = sign_eval_result(result, output)
            typer.echo(f"Eval output signed → {plain(bundle_path.name)}")
        else:
            output.write_text(
                result.model_dump_json(indent=2),
                encoding="utf-8",
            )

    typer.echo(f"Eval run {plain(result.run_id)} — {len(samples)} prompt(s), {samples_per_prompt} sample(s) per prompt")
    typer.echo(f"  • overall determinism rate: {result.overall_determinism_rate:.4f}")
    typer.echo(f"  • determinism violations: {len(result.determinism_violations)}")
    typer.echo(f"  • replay violations: {len(result.replay_violations)}")
    _exit_with_verdict(result, threshold=fail_on_determinism_rate_below, output_path=output)


@app.command("risk-determinism")
def risk_determinism(
    ctx: typer.Context,
    context: Path = typer.Option(
        ...,
        "--context",
        "-c",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="Path to system context YAML file (per `evidentia risk generate --context`).",
    ),
    gaps: Path = typer.Option(
        ...,
        "--gaps",
        "-g",
        exists=True,
        file_okay=True,
        readable=True,
        help="Path to a gap report JSON (from `evidentia gap analyze`).",
    ),
    gap_id: str | None = typer.Option(
        None,
        "--gap-id",
        help="Run determinism check against a single gap by ID (otherwise all gaps).",
    ),
    limit: int | None = typer.Option(
        None,
        "--limit",
        "-n",
        min=0,
        help="Maximum number of gaps to process (post --gap-id filter).",
    ),
    samples_per_prompt: int = typer.Option(
        5,
        "--samples-per-prompt",
        min=1,
        help=(
            "Number of generation calls per gap. Each call is a "
            "live LLM round-trip; 5×N gaps × per-call latency = "
            "the wall-clock cost. Operators tune for their LLM "
            "provider rate-limits + token budget."
        ),
    ),
    fail_on_determinism_rate_below: float = typer.Option(
        0.95,
        "--fail-on-determinism-rate-below",
        callback=_ratio,
        help=(
            "Exit 3 if the overall determinism rate falls below "
            "this threshold. Default 0.95 per arXiv 2601.15322 "
            "DFAH guidance."
        ),
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help=("Write the EvalResult JSON to this path. When omitted, only the summary line goes to stdout."),
    ),
    model: str | None = typer.Option(
        None,
        "--model",
        "-m",
        help=(
            "LiteLLM model identifier passed through to "
            "RiskStatementGenerator. Defaults to whatever the "
            "EVIDENTIA_LLM_MODEL env var or evidentia.yaml "
            "specifies."
        ),
    ),
    temperature: float | None = typer.Option(
        None,
        "--temperature",
        help=(
            "Sampling temperature. 0.0 maximises determinism; "
            "the harness will report violations if the LLM "
            "provider is non-deterministic at this temperature."
        ),
    ),
    check_replay: bool = typer.Option(
        False,
        "--check-replay",
        help=("Additionally run a single replay-equivalence pass per gap (re-uses the determinism context)."),
    ),
    sign: bool | None = typer.Option(
        None,
        "--sign/--no-sign",
        help=(
            "v0.8.2 P3.2: produce a Sigstore bundle alongside the "
            "JSON output. Default: auto-detect — sign in CI "
            "release context (GITHUB_ACTIONS=true with an OIDC "
            "token available), skip otherwise. "
            "Requires --output. The bundle proves the eval was "
            "produced by a specific OIDC identity at a specific "
            "time — auditor-defensible evidence."
        ),
    ),
    check_faithfulness: bool = typer.Option(
        False,
        "--check-faithfulness",
        help=(
            "v0.8.5 P1: also score each sample's modal output for "
            "faithfulness — the second arXiv 2601.15322 metric. "
            "Decomposes each generation into atomic claims "
            "(via LLM extraction) + scores each claim against the "
            "sample's source clauses. Requires "
            "--source-clauses-file."
        ),
    ),
    faithfulness_threshold: float | None = typer.Option(
        None,
        "--faithfulness-threshold",
        callback=_ratio,
        help=(
            "Minimum claim-score below which a "
            "FAITHFULNESS_VIOLATION fires. When unset (default), "
            "looks up the framework-aware default (NIST 0.60 / "
            "FFIEC 0.35 / ISO27001 0.30) for the per-prompt "
            "framework when --faithfulness-threshold-mode is "
            "'framework-aware' (default), or 0.30 framework-"
            "agnostic when 'fixed'. Explicit values always win "
            "over the mode flag. Per-corpus calibration via "
            "scripts/tune_faithfulness_threshold.py."
        ),
    ),
    faithfulness_method: str = typer.Option(
        "jaccard",
        "--faithfulness-method",
        help=(
            "Scoring method: 'jaccard' (stdlib; default) or "
            "'semantic' (requires `pip install "
            "evidentia-ai[eval-faithfulness]`)."
        ),
    ),
    faithfulness_threshold_mode: str = typer.Option(
        "framework-aware",
        "--faithfulness-threshold-mode",
        help=(
            "v0.8.7 P2: how to resolve the threshold when "
            "--faithfulness-threshold is unset. 'framework-aware' "
            "(default) extracts framework from the prompt_id "
            "(format <framework>:<control_id>) + looks up the "
            "v0.8.5-empirical per-framework default via "
            "evidentia_eval.faithfulness.resolve_threshold(). "
            "'fixed' uses the framework-agnostic 0.30 default. "
            "Explicit --faithfulness-threshold value always wins."
        ),
    ),
    source_clauses_file: Path | None = typer.Option(
        None,
        "--source-clauses-file",
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help=(
            "Path to a YAML file that maps each prompt_id to a list of "
            "source clauses. prompt_id matches the gap's "
            "'<framework>:<control_id>' (or '<framework>:<control_id>#N' "
            "for gap-disambiguation). Required when "
            "--check-faithfulness is set."
        ),
    ),
) -> None:
    """Run the DFAH harness against the live RiskStatementGenerator.

    Loads the system context + gap report (same shape as
    ``evidentia risk generate``), wires
    :meth:`RiskStatementGenerator.generate` into the harness as
    the per-call generator, and exits 3 if the overall
    determinism rate falls below the CI threshold or a requested
    replay or faithfulness check finds a violation. Exits 4 when
    --check-faithfulness could not score every gap, 5 when
    nothing was checked (no gaps, or one sample per gap and no
    other check), 1 when an input cannot be read and 2 for a
    wrong argument.

    Each per-gap output is the canonical-JSON model_dump of the
    LLM-returned ``RiskStatement``. Two outputs hash identically
    iff every field of the model serialized identically (modulo
    the v0.8.0 P0.1 normalization). This is stricter than
    "semantic equivalence" by design — auditors want a
    reproducibility guarantee, not a paraphrase-similarity
    estimate.

    Requires the LLM provider env vars matching the configured
    model (e.g., ``ANTHROPIC_API_KEY`` for ``claude-sonnet-4``,
    ``OPENAI_API_KEY`` for ``gpt-4o``, ``OLLAMA_HOST`` for a
    local Ollama endpoint). The harness never accepts
    credentials in arguments per the secret-handling protocol.

    Faithfulness scoring (the second arXiv-2601.15322 metric)
    is reserved for v0.8.x; this verb covers determinism +
    replay equivalence only.
    """
    # Lazy-import the LLM stack so the rest of `evidentia eval`
    # stays usable when LiteLLM/Instructor have transient init
    # failures (e.g., a malformed env var).
    import json as _json

    from evidentia_ai.risk_statements import (
        RiskStatementGenerator,
        SystemContext,
    )
    from evidentia_core.models.gap import ControlGap, GapAnalysisReport

    # v0.8.5 P1: validate --check-faithfulness pre-condition.
    if check_faithfulness and source_clauses_file is None:
        typer.echo(
            "--check-faithfulness requires --source-clauses-file "
            "(YAML mapping prompt_id → list[str] of source clauses).",
            err=True,
        )
        raise typer.Exit(code=2)
    if faithfulness_method not in {"jaccard", "semantic"}:
        typer.echo(
            f"--faithfulness-method must be 'jaccard' or 'semantic'; got {faithfulness_method!r}.",
            err=True,
        )
        raise typer.Exit(code=2)
    # v0.8.7 P2: validate --faithfulness-threshold-mode.
    if faithfulness_threshold_mode not in {
        "framework-aware",
        "fixed",
    }:
        typer.echo(
            f"--faithfulness-threshold-mode must be 'framework-aware' or 'fixed'; got {faithfulness_threshold_mode!r}.",
            err=True,
        )
        raise typer.Exit(code=2)

    # Load source clauses if requested.
    source_clauses_by_prompt: dict[str, list[str]] = {}
    if source_clauses_file is not None:
        try:
            import yaml as _yaml

            raw = _yaml.safe_load(source_clauses_file.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError(
                    "--source-clauses-file YAML must be a mapping at the top level (prompt_id → list[str])."
                )
            for prompt_id_key, clauses in without_format_number(raw, source_clauses_file.name).items():
                if not isinstance(clauses, list) or not all(isinstance(c, str) for c in clauses):
                    raise ValueError(f"--source-clauses-file entry for {prompt_id_key!r} must be list[str].")
                source_clauses_by_prompt[str(prompt_id_key)] = list(clauses)
        except Exception as exc:
            typer.echo(
                f"Error loading --source-clauses-file at {plain(source_clauses_file)}: {plain(exc)}",
                err=True,
            )
            raise typer.Exit(code=ExitCode.ERROR) from exc

    # Load the gap report.
    try:
        report = GapAnalysisReport.model_validate(_json.loads(gaps.read_text(encoding="utf-8")))
    except Exception as exc:
        typer.echo(f"Error loading gap report at {plain(gaps)}: {plain(exc)}", err=True)
        raise typer.Exit(code=ExitCode.ERROR) from exc

    # Load the system context.
    try:
        sys_ctx = SystemContext.from_yaml(context)
    except Exception as exc:
        typer.echo(
            f"Error loading system context at {plain(context)}: {plain(exc)}",
            err=True,
        )
        raise typer.Exit(code=ExitCode.ERROR) from exc

    # Filter target gaps.
    target_gaps: list[ControlGap] = list(report.gaps)
    if gap_id:
        target_gaps = [g for g in target_gaps if g.id == gap_id]
        if not target_gaps:
            typer.echo(f"No gap found with id={plain(gap_id)}", err=True)
            raise typer.Exit(code=2)
    if limit:
        target_gaps = target_gaps[:limit]
    if not target_gaps:
        typer.echo("Nothing was checked: the report has no gaps to evaluate.", err=True)
        raise typer.Exit(code=ExitCode.NOT_VERIFIED)

    # Build the prompt_id → ControlGap index. Use
    # ``framework:control_id`` as a stable, human-readable
    # identifier (matches the conventional gap-label pattern).
    samples_by_id: dict[str, ControlGap] = {}
    eval_samples: list[EvalSample] = []
    for gap in target_gaps:
        prompt_id = f"{gap.framework}:{gap.control_id}"
        # Disambiguate if multiple gaps share framework+control
        # (rare but possible — e.g., the same control assessed
        # against two different system contexts in one report).
        suffix = 1
        candidate = prompt_id
        while candidate in samples_by_id:
            suffix += 1
            candidate = f"{prompt_id}#{suffix}"
        samples_by_id[candidate] = gap
        # EvalSample.prompt = prompt_id; the harness uses prompt
        # as a hash-comparison key + as the lookup index for
        # this generator wrapper (see _live_generator below).
        # v0.8.5 P1: attach source_clauses if loaded.
        eval_samples.append(
            EvalSample(
                prompt_id=candidate,
                prompt=candidate,
                source_clauses=source_clauses_by_prompt.get(candidate),
            )
        )

    # Build the live generator, with the same settings as
    # `evidentia risk generate`.
    config = loaded_config(ctx)
    model, temperature = llm_settings(config, model, temperature)
    try:
        generator = RiskStatementGenerator(model=model, temperature=temperature)
    except Exception as exc:
        typer.echo(
            f"RiskStatementGenerator construction failed: {type(exc).__name__}: {plain(exc)}",
            err=True,
        )
        raise typer.Exit(code=ExitCode.ERROR) from exc

    def _live_generator(prompt: str, _ctx: GenerationContext) -> str:
        # ``prompt`` is the prompt_id (we set EvalSample.prompt =
        # prompt_id). Look up the structured ControlGap.
        gap = samples_by_id[prompt]
        risk_stmt = generator.generate(gap, sys_ctx)
        # Canonical JSON for hash comparison. The harness's
        # normalize_for_determinism + hash_output handles
        # whitespace + trailing-punct invariance. The server-minted id,
        # timestamps and generation context differ on every call and would
        # make a fully deterministic model score 1/N (v0.13.0 review, M19),
        # so only the model-controlled fields are hashed.
        return risk_stmt.model_dump_json(exclude={"id", "generated_at", "generation_context"})

    def _make_ctx(prompt_id: str) -> GenerationContext:
        return GenerationContext(
            model=model or "evidentia-default",
            temperature=temperature if temperature is not None else 0.0,
            prompt_hash=compute_prompt_hash("risk-statement-system", prompt_id),
        )

    harness = DFAHarness(
        generator=_live_generator,
        sample_count_per_prompt=samples_per_prompt,
    )

    typer.echo(
        f"DFAH risk-determinism: {len(eval_samples)} gap(s), "
        f"{samples_per_prompt} sample(s) per gap → "
        f"{len(eval_samples) * samples_per_prompt} total LLM "
        f"calls"
    )
    if check_replay:
        typer.echo(f"  • plus {len(eval_samples)} replay calls")

    # v0.8.7 P2: resolve the harness threshold per the
    # threshold-mode flag. Precedence:
    #   1. Explicit --faithfulness-threshold value (always wins).
    #   2. --faithfulness-threshold-mode=framework-aware: derive
    #      framework from the prompt_id (canonical format
    #      <framework>:<control_id>) of the FIRST sample. When
    #      samples are heterogeneous (mixed frameworks), the
    #      first-sample framework still drives — operators with
    #      heterogeneous corpora should pass --faithfulness-
    #      threshold explicitly.
    #   3. --faithfulness-threshold-mode=fixed: use the
    #      framework-agnostic DEFAULT_FAITHFULNESS_THRESHOLD
    #      (0.30).
    if faithfulness_threshold is not None:
        resolved_threshold = faithfulness_threshold
        threshold_source = "explicit"
    elif faithfulness_threshold_mode == "framework-aware" and check_faithfulness and eval_samples:
        from evidentia_eval.faithfulness import resolve_threshold

        # Extract framework from first sample's prompt_id
        # (canonical <framework>:<control_id> format).
        first_prompt_id = eval_samples[0].prompt_id
        framework_for_threshold: str | None = None
        if ":" in first_prompt_id:
            framework_for_threshold = first_prompt_id.split(":", 1)[0]
        resolved_threshold = resolve_threshold(framework_for_threshold, method=faithfulness_method)
        threshold_source = f"framework-aware (framework={framework_for_threshold!r})"
    else:
        from evidentia_eval.faithfulness import resolve_threshold

        resolved_threshold = resolve_threshold(None, faithfulness_method)
        threshold_source = f"fixed ({faithfulness_method} default)"

    if check_faithfulness:
        typer.echo(f"  • faithfulness threshold: {resolved_threshold:.2f} ({plain(threshold_source)})")

    # --model names the model under test. The claims are extracted by the
    # configured one, and the harness does not know evidentia.yaml.
    from evidentia_eval.claim_extraction import extract_claims

    claim_model, _ = llm_settings(config)
    result = harness.run(
        samples=eval_samples,
        context_factory=_make_ctx,
        check_replay=check_replay,
        check_faithfulness=check_faithfulness,
        faithfulness_threshold=resolved_threshold,
        faithfulness_method=faithfulness_method,
        claim_extraction_fn=partial(extract_claims, model=claim_model),
        determinism_threshold=fail_on_determinism_rate_below,
    )

    if output is not None:
        if _resolve_sign(sign, output):
            from evidentia_eval.signing import sign_eval_result

            _, bundle_path = sign_eval_result(result, output)
            typer.echo(f"Eval output signed → {plain(bundle_path.name)}")
        else:
            output.write_text(
                result.model_dump_json(indent=2),
                encoding="utf-8",
            )

    typer.echo(f"Eval run {plain(result.run_id)} — {len(eval_samples)} gap(s)")
    typer.echo(f"  • overall determinism rate: {result.overall_determinism_rate:.4f}")
    typer.echo(f"  • determinism violations: {len(result.determinism_violations)}")
    if check_replay:
        typer.echo(f"  • replay violations: {len(result.replay_violations)}")
    if check_faithfulness:
        # v0.8.5 P1: aggregate per-prompt faithfulness results.
        # Each PromptFaithfulnessResult is one prompt; per-prompt
        # passed_count + failed_count are claim-level counts.
        total_claims = sum(len(pfr.claims) for pfr in result.faithfulness_results)
        total_failed = sum(pfr.failed_count for pfr in result.faithfulness_results)
        prompts_with_violations = sum(1 for pfr in result.faithfulness_results if pfr.failed_count > 0)
        typer.echo(f"  • faithfulness method: {plain(faithfulness_method)} (threshold {resolved_threshold:.2f})")
        typer.echo(
            f"  • faithfulness claims scored: {total_claims} across {len(result.faithfulness_results)} prompt(s)"
        )
        typer.echo(
            f"  • faithfulness violations: {total_failed} "
            f"({prompts_with_violations} prompt(s) with at "
            f"least one below-threshold claim)"
        )
    _exit_with_verdict(
        result,
        threshold=fail_on_determinism_rate_below,
        output_path=output,
        faithfulness_requested=check_faithfulness,
    )


@app.command("verify")
def verify(
    output_path: Path = typer.Argument(
        ...,
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        help="Path to the eval output JSON (signed via --sign).",
    ),
    bundle_path: Path | None = typer.Option(
        None,
        "--bundle",
        "-b",
        help=(
            "Path to the Sigstore bundle. Defaults to <output_path>.sigstore.json (the canonical naming from --sign)."
        ),
    ),
    expected_identity: str | None = typer.Option(
        None,
        "--expected-identity",
        help=(
            "Optional. Require the signer's certificate identity "
            "to match (e.g., the GitHub Actions workflow URL "
            "for a tagged release: 'https://github.com/<owner>/"
            "<repo>/.github/workflows/release.yml@refs/tags/<tag>'). "
            "Must be paired with --expected-issuer (cosign model)."
        ),
    ),
    expected_issuer: str | None = typer.Option(
        None,
        "--expected-issuer",
        help=(
            "Optional. Require the OIDC issuer to match "
            "(e.g., 'https://token.actions.githubusercontent.com'). "
            "Must be paired with --expected-identity (cosign model)."
        ),
    ),
) -> None:
    """v0.8.2 P3.2: verify a signed eval output.

    Reads the eval JSON + its sibling Sigstore bundle, runs the
    keyless-OIDC verification against Fulcio + Rekor, and prints
    the verification outcome. Exits 0 when the signature verifies
    and 3 when it does not. Exits 1 when the check could not run
    (missing bundle, unreachable trust root, sigstore not
    installed), 2 for a lone --expected-identity or
    --expected-issuer flag, and 5 in offline mode, where nothing
    is checked.

    Identity pinning is both-or-neither (F-V109-1, cosign model):
    pass --expected-identity AND --expected-issuer together, or
    neither — in which case the signer's identity is NOT checked
    and a warning is printed (F-V109-2).

    Requires network access (Fulcio + Rekor are public services).
    Air-gap deployments cannot use Sigstore-signed eval output.
    Sign the eval JSON with your own tool there, for example
    ``gpg --detach-sign``.
    """
    from evidentia_core.oscal.sigstore import (
        SigstoreAirGapError,
        SigstoreNotAvailableError,
        SigstoreVerifyError,
    )
    from evidentia_eval.signing import verify_eval_result

    # "Could not check" must never look like "does not verify": a job may
    # retry the first, and only the second says something about the file.
    try:
        verify_result = verify_eval_result(
            output_path,
            bundle_path=bundle_path,
            expected_identity=expected_identity,
            expected_issuer=expected_issuer,
        )
    except SigstoreNotAvailableError as exc:
        typer.echo(
            f"Verification unavailable: sigstore-python not "
            f"installed. Install via "
            f"`pip install evidentia-core[sigstore]`. "
            f"Underlying: {plain(exc)}",
            err=True,
        )
        raise typer.Exit(code=ExitCode.ERROR) from exc
    except SigstoreAirGapError as exc:
        typer.echo(
            f"Nothing was checked: Sigstore requires network "
            f"(Fulcio + Rekor). Use GPG signing for air-gapped "
            f"deployments. Underlying: {plain(exc)}",
            err=True,
        )
        raise typer.Exit(code=ExitCode.NOT_VERIFIED) from exc
    except SigstoreVerifyError as exc:
        typer.echo(f"Verification could not run: {plain(exc)}", err=True)
        raise typer.Exit(code=ExitCode.ERROR) from exc
    except ValueError as exc:
        # F-V109-1: exactly one of --expected-identity /
        # --expected-issuer — verify_file fails closed (identity
        # pinning is both-or-neither, the cosign model) rather than
        # silently verifying under the any-signer policy. Surface as
        # a Click usage error (exit 2, the CLI usage-error code).
        raise typer.BadParameter(plain(exc)) from exc
    except (FileNotFoundError, OSError) as exc:
        # File-system errors (output_path missing, bundle_path
        # missing) — the CLI's own filesystem issues, not Sigstore's.
        typer.echo(f"Verification could not run: {plain(exc)}", err=True)
        raise typer.Exit(code=ExitCode.ERROR) from exc

    # F-V109-2: flagless verify checks the signature + transparency-
    # log inclusion only — it asserts nothing about WHO signed.
    # Surface that loudly on stderr; exit code stays 0 for a
    # cryptographically-valid bundle (back-compat preserved).
    if expected_identity is None and expected_issuer is None:
        typer.echo(
            "WARNING: signer identity NOT verified — the signature "
            "and transparency-log inclusion were checked, but ANY "
            "Sigstore identity would pass. Pass --expected-identity "
            "+ --expected-issuer to pin the signer.",
            err=True,
        )

    if verify_result.valid:
        typer.echo(f"VALID — {plain(output_path.name)}")
        if verify_result.signer_identity:
            typer.echo(f"  • signer: {plain(verify_result.signer_identity)}")
        if verify_result.signer_issuer:
            typer.echo(f"  • issuer: {plain(verify_result.signer_issuer)}")
        if verify_result.rekor_log_index is not None:
            typer.echo(f"  • rekor log index: {verify_result.rekor_log_index:d}")
        return
    typer.echo(
        f"INVALID — {plain(output_path.name)}: {plain(verify_result.details or 'verification returned valid=False')}",
        err=True,
    )
    raise typer.Exit(code=ExitCode.GATE_FAILED)
