# Evidentia GRC LLM eval suite — HF Hub publication

> **Status**: ARTIFACTS BUILT (v0.9.8 P1.9). All local artifacts —
> corpus subsets, dataset card, publish script — are complete + tested.
> The single remaining step is the operator-run upload (needs an
> `HF_TOKEN` + is a publishing action). See "Publication status"
> below.
>
> **Canonical location**: `docs/hf-eval-suite-scaffolding.md`.

## v0.9.8 P1.9 — what shipped

The v0.9.7 scaffolding is now realized:

- **Two expansion subsets added** — `corpus_fedramp_high.jsonl`
  (FedRAMP Rev 5 High, 24 entries) + `corpus_cmmc_l2.jsonl`
  (CMMC Level 2, 24 entries). Total corpus is now **195 entries**
  across 7 subsets.
- **Dataset card** — `tests/data/dfah-calibration/hf-dataset-card.md`,
  with HF dataset-card YAML frontmatter (`configs:` mapping each
  subset to its JSONL file — the modern no-loading-script approach,
  so the published repo ships zero executable code).
- **Publish script** — `scripts/publish_hf_eval.py`. Two-phase:
  `--dry-run` validates + assembles with no token / no network;
  the real upload reads `HF_TOKEN` from the env (never a CLI flag)
  + creates/updates the dataset repo.
- **Tests** — `tests/unit/test_publish_hf_eval.py` (33 tests:
  schema validation, combined-corpus rebuild, upload-set assembly,
  CLI dry-run + missing-token guard, mocked-`HfApi` publish path).

## Publication status

The upload is intentionally NOT performed by the build, for two
reasons:

1. **`HF_TOKEN` is a secret** — it is read only from the environment
   by the publish script, never passed as an argument.
2. **Publishing a public dataset repo is a publishing action** —
   the operator runs it deliberately.

**Operator publish steps**:

```bash
# 1. Validate everything (safe; no token, no network):
uv run python scripts/publish_hf_eval.py --dry-run

# 2. Set the HF write token in your shell (NOT as a flag):
export HF_TOKEN=<your-hf-write-token>

# 3. Publish:
uv run python scripts/publish_hf_eval.py
```

The script targets `Polycentric-Labs/evidentia-grc-eval` by default
(override with `--repo-id`).

---

## Context — the first-in-class opportunity

Per the v0.7.8 quarterly resync (and confirmed in the v0.9.5 Q3 2026
resync per `docs/positioning-and-value.md` line 1159), **Hugging Face
Hub returns ZERO results for "OSCAL" / "NIST 800-53" / "SOC 2"
datasets**. Evidentia is positioned to publish the first canonical
GRC LLM evaluation suite to HF Hub.

Existing relevant datasets (precedent):

- **AIReg-Bench** (camlsys/AIReg-Bench, arXiv 2510.01474, Nov 2025) —
  120 expert-annotated EU AI Act samples. Methodologically aligned
  with Evidentia's planned suite; demonstrates the publication path.
- **CompliBench** (arXiv 2604.12312, April 14 2026) — LLM-judge
  benchmark methodology Evidentia could parallel.

Evidentia's DFAH calibration corpus
(`tests/data/dfah-calibration/corpus*.jsonl`) is the seed dataset. Of its
195 entries, 51 belong to no framework, and the other 144 are spread over
six framework subsets.

## Planned dataset structure

### Phase 1 — Single-framework subsets (already exists in-repo)

| Subset | Framework | Entries | Source |
|---|---|---|---|
| `corpus.jsonl` | None (the base set) | 51 | `tests/data/dfah-calibration/` |
| `corpus_nist.jsonl` | NIST 800-53 Rev 5 | 24 | `tests/data/dfah-calibration/` |
| `corpus_ffiec.jsonl` | FFIEC IT Handbook | 24 | `tests/data/dfah-calibration/` |
| `corpus_iso27001.jsonl` | ISO 27001:2022 | 24 | `tests/data/dfah-calibration/` |
| `corpus_federal.jsonl` | FedRAMP ConMon + NIST 800-53 CA-7 | 24 | `tests/data/dfah-calibration/` |
| `corpus_fedramp_high.jsonl` | FedRAMP Rev 5 High | 24 | `tests/data/dfah-calibration/` |
| `corpus_cmmc_l2.jsonl` | CMMC Level 2 | 24 | `tests/data/dfah-calibration/` |

### Phase 2 — Expansion targets (v0.9.8+)

Per the Q3 2026 resync — target 100-200 entries per framework with
expert annotation:

| Subset | Framework | Target size | Source priority |
|---|---|---|---|
| `corpus_fedramp_high.jsonl` | FedRAMP Rev 5 High | 100+ | High — federal-SI walk-through driver |
| `corpus_cmmc_l2.jsonl` | CMMC Level 2 | 100+ | High — L2 self-assessment + 800-171 obligations continue (Phase 2 third-party assessments suspended 2026-07-13 pending DoD's reform review) |
| `corpus_omb_m_24_10.jsonl` | OMB M-24-10 AI gov | 50+ | Medium — federal-AI inventory |
| `corpus_eu_ai_act.jsonl` | EU AI Act Articles 9-15 | 100+ | Medium — overlap with AIReg-Bench |
| `corpus_pcaobas1105.jsonl` | PCAOB AS 1105 + GenAI | 50+ | Low (specialized audit) |

### Phase 3 — Eval methodology (matches DFAH)

Planned, not built yet: each entry of the larger suite holds a complete
task for a model.

- **prompt_id**: stable identifier (e.g., `nist-800-53-rev5/AC-3/risk-statement-001`)
- **framework**: framework slug
- **control_ids**: list of control IDs the entry exercises
- **source_clauses**: ground-truth control text excerpts
- **prompt**: the LLM-facing query
- **reference_output**: the expert-annotated reference answer
- **acceptable_outputs**: alternate phrasings that count as correct
- **adversarial_outputs**: known-bad outputs (for refusal-detection
  scoring)
- **annotator**: expert reviewer identity (or "AI-persona-v0.9.5"
  for the AI-persona-driven baseline)

Such entries fit the DFAH harness in the `evidentia-eval` package: one
`EvalSample` per entry (`prompt_id`, `prompt`, `source_clauses`), and
`evidentia_eval.DFAHarness` with a generator function that calls the
model. The determinism and faithfulness scores can then be compared
across models and papers.

The corpus of today has no prompts. An entry holds `id`, `category`,
`claim`, `source_clauses` and the label `faithful`; the framework subsets
add `framework`. That tests the scorer and not a model:

1. Score each `claim` against its `source_clauses` with
   `evidentia_eval.faithfulness_score`, and compare `passed` with the
   label. The dataset card has the code.
2. Run `scripts/tune_faithfulness_threshold.py` to find the threshold
   that separates the two labels best.

The command `evidentia eval risk-determinism` does not read this corpus.
It takes the gaps of a gap report and asks a model about each of them.

## HF Hub publication path

1. **Dataset card**: `README.md` at the HF dataset root explaining
   scope + methodology + license. Apache 2.0 to match the project.
2. **Loading**: the `configs:` block of the dataset card, so that
   `load_dataset("Polycentric-Labs/evidentia-grc-eval", "all")` works
   without a loading script.
3. **Citation block**: BibTeX entry pointing at the project +
   any companion paper (TBD — Marino & Lane frame suggests
   submission to a computational-compliance venue).
4. **Versioning**: HF Hub supports dataset revisions; each Evidentia
   release that touches the corpus tags a corresponding revision.

## Build status

- ✅ Single-framework subsets exist at
  `tests/data/dfah-calibration/corpus_{nist,ffiec,iso27001}.jsonl`
  (v0.8.5 ship) + `corpus_federal.jsonl` (v0.9.2 ship).
- ✅ Eval methodology documented in `docs/v0.8.6-plan.md` § P3 +
  `docs/security-review-v0.8.6.md`.
- ✅ Dataset card — `tests/data/dfah-calibration/hf-dataset-card.md`
  (v0.9.8 P1.9).
- ✅ Loading config — HF `configs:` frontmatter in the dataset card;
  no loading script needed (modern no-script `datasets` path).
- ✅ Expansion to FedRAMP Rev 5 High + CMMC L2 — `corpus_fedramp_high.jsonl`
  + `corpus_cmmc_l2.jsonl` (v0.9.8 P1.9; 24 entries each).
- ✅ Publish script — `scripts/publish_hf_eval.py` (v0.9.8 P1.9).
- ⏳ HF Hub repository creation + upload — **operator action**;
  see "Publication status" above.
- 🔭 Further expansion toward 100+ entries per framework with
  expert annotation — ongoing curation; not blocking the v0.9.8
  publish.

## Cross-references

- [`positioning-and-value.md`](positioning-and-value.md) §11.2.B —
  the first-in-class framing.
- [`v0.8.6-plan.md`](releases/plans/v0.8.6-plan.md) — the DFAH calibration corpus
  origin.
- [`security-review-v0.8.6.md`](releases/reviews/security-review-v0.8.6.md) — the
  Cohen's Kappa methodology baseline.
- [`v1.0-transition.md`](v1.0-transition.md): the v1.0 acceptance
  gates. Outside use of the published dataset does not meet the
  operator gate, which asks for a run of a release candidate.
