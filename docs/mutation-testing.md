# Mutation testing (v0.8.2 G1)

> Status on 2026-12-28: the weekly run in `.github/workflows/mutmut.yml` tests
> mutants of `evidentia_core.gap_analyzer` and `evidentia_ai.risk_statements`.
> It reports the result. It does not enforce a score.
>
> Until 2026-12-28 it tested nothing. `mutmut` stopped while it loaded its settings,
> and the workflow hid the crash, so all 34 runs were green without a result.
> There is no older score and no baseline from v0.8.2, although earlier versions of
> this page said so.

## What mutation testing measures

Statement coverage shows which lines the tests _execute_. Mutation testing shows
which behavior they _check_: does a test fail when the line does something else?

`mutmut` changes the source code a little, one change at a time:

- `x + 1` becomes `x - 1`
- `if x > 0:` becomes `if x >= 0:`
- a returned value or a text becomes another one

For each change (a mutant) it runs the tests that reach the changed function. When a
test fails, the mutant is **killed**. When all of them pass, it **survived**: no
selected test checks that behavior.

The **score** is `killed / (killed + survived)`.

## What the run covers

| | |
|---|---|
| Mutated code | the functions in all files of `evidentia_core.gap_analyzer` and `evidentia_ai.risk_statements` |
| Tests | `tests/unit/test_gap_analyzer/` and `tests/unit/test_ai/` |
| Settings | `[tool.mutmut]` in `pyproject.toml`, for the mutmut version in `uv.lock` (3.10.0) |

A wrong gap or a wrong risk statement does not stop a program. It ends up in a report
that an auditor reads. That is why these two modules come first.

A test outside the two folders may still catch a mutant that is listed as survived.

## First result (2026-12-28)

Measured in a Linux container on a developer machine, with the steps of the workflow.
The workflow itself has not run on GitHub with these settings yet.

| Module | Created | Killed | Survived | Not reached by a test |
|---|---|---|---|---|
| `evidentia_core.gap_analyzer` | 2348 | 1618 | 730 | 0 |
| `evidentia_ai.risk_statements` | 611 | 352 | 250 | 9 |
| Both | 2959 | 1970 | 980 | 9 |

The score is 66.8 percent. No mutant ran into a time limit or was skipped. `mutmut run`
took 8 minutes 22 seconds with 4 CPUs, the number that GitHub's runner has, and 5
minutes 18 seconds with 6. The time limit of the job is 90 minutes.

## When the job fails

Surviving mutants are a result and no failure. `mutmut run` ends with exit code 0 when
mutants survive, so any other exit code fails the job at once: a crash, failing tests,
or tests that did not load the mutated code. After that, `scripts/check_mutation_run.py`
prints the counts and fails when

- the exported statistics are missing or have another form,
- no mutant was tested,
- some mutants were not checked, because mutmut stopped early, or
- not one mutant was killed.

No run is compared with an earlier one. A falling score does not fail the job, so
somebody has to look at the numbers.

## Cadence

The workflow runs every Sunday at 03:00 UTC and on demand (`workflow_dispatch`). It does
not run on pull requests. There, Codecov checks the statement coverage (at least 80
percent, for OpenSSF Silver), and `tests/unit/test_scripts/test_check_mutation_run.py`
checks that the locked mutmut loads the settings and that the scope still has code.

The job uploads `not-killed.txt`, a list of the mutants that no test killed, together with
the statistics and the mutated files. GitHub keeps them for 30 days.

## How to run it locally

Use Linux, macOS or a Linux container. This was not tried on Windows.

```bash
EVIDENTIA_SKIP_FRONTEND_BUILD=1 uv sync --locked --all-packages

# mutmut takes the module name from the file path and strips only "src/". With the
# paths below packages/, the tests load the original code and no mutant.
mkdir src
ln -s ../packages/evidentia-core/src/evidentia_core src/evidentia_core
ln -s ../packages/evidentia-ai/src/evidentia_ai src/evidentia_ai

uv run mutmut run
uv run mutmut export-cicd-stats
uv run python scripts/check_mutation_run.py mutants/mutmut-cicd-stats.json
```

Look at the result:

```bash
uv run mutmut results        # every mutant that no test killed
uv run mutmut show <name>    # the change that one mutant makes
```

mutmut keeps its results in `mutants/` and tests only what changed since. Delete that
folder for a complete run. Remove the links when you are done, and do not commit them:

```bash
rm src/evidentia_core src/evidentia_ai && rmdir src
```

Do not add `/src/` to `.gitignore`: hatchling applies that file inside each package, and
would then build wheels without code.

## What to do with a survivor

1. **Add a test** that checks the behavior the mutant changed. This is the usual case.
2. **Remove the code** if nothing can reach it.
3. **Leave it** if the behavior does not matter, such as the wording of a log line.

## Open

- No limit is set for the score. The target of 65 percent (M1 in
  [`enterprise-grade.md`](enterprise-grade.md)) is not enforced.
- The scope can grow, for example to the OSCAL exporter. Measure the time first.

## References

- [mutmut documentation](https://mutmut.readthedocs.io/)
- Plan: §25.2 P2.1 / §25.3 step 4 (v0.8.2 cycle)
