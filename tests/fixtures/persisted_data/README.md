# Stores written by released versions

Files that Evidentia 0.11.2, 0.12.1 and 0.13.3 wrote, recorded with the packages
from PyPI. The tests in `tests/unit/test_persisted_data/` load them with the
current code, compare the result with what the old release read, and update a copy.

The files stand for data that users have on disk. If a change makes one of those
tests fail, the change is wrong. Do not edit a recording or record a version
again to get past the test.

The one exception is a removal that the
[deprecation calendar](../../../docs/deprecation-calendar.md) has announced, in the
release that it gives. The 0.11.2 data contains two names that will go: the catalog
id `occ-sr-26-02` and the cadence slug `occ-2026-13a-model-risk`. The change that
drops a name also changes the tests that use it, so that they check what a user then
sees. The recordings stay as they are.

## Layout

- `inventory.json` lists every place where Evidentia keeps something for a later
  run, and every file that a command reads: what it holds, the modules, the format,
  the environment variables, the command options that take such a file, and the
  files. Every store has a fixture for every release, or a reason under
  `without_fixture`. `not_covered` lists what the pack leaves out and why. A test
  fails if a module that writes a file or an option that takes one is missing.
- `<version>/<store>/data/` is the store as the release wrote it.
- `<version>/<store>/expected.json` is what the same release read back from it,
  limited to the fields that the file sets.
- `<version>/defaults.json` has the value that the release gives to a field that a
  hand-written file leaves out.
- `generate/writers.py` writes the data and `generate/readers.py` reads it back,
  by running the commands if only commands read the file. `generate/record.py` runs
  both inside a release. The tests use the same readers.

For each file of a store, `inventory.json` names the field with a version number
and says what the current code does with a field it does not know (`unknown_field`):

- `refused`: loading the record fails. A list leaves the record out and logs a
  warning with the name of the file.
- `skipped`: the file is left out, also with a warning.
- `ignored`: the rest of the file is read.
- `kept`: the reader returns the field with the others.

No store has had a second numbered format yet. For each file `inventory.json`
also says what happens with a later one (`newer_version`): `refused` with an
error, `skipped` with a warning, or `ignored`, which means the rest is read. A
file without a `schema_version` field is tested with `schema_version: 2`. Where a
file has a version field, `missing_version` says whether a file without it is
`refused` or `read as 1`.

## Record the pack again

This needs [uv](https://docs.astral.sh/uv/) and a Bash shell. Run it from the root
of the repository. On Windows the interpreter is `Scripts/python.exe` instead of
`bin/python`.

```bash
scratch=$(mktemp -d)
for version in 0.11.2 0.12.1 0.13.3; do
  environment="$scratch/env-$version"
  uv venv --no-project --python 3.12 "$environment"
  uv pip install --python "$environment/bin/python" \
    --exclude-newer 2026-12-25T11:08:01Z \
    "evidentia[gui,mcp]==$version" "evidentia-core[ocsf]==$version"
  "$environment/bin/python" tests/fixtures/persisted_data/generate/record.py "$scratch/pack"
  diff -r "$scratch/pack/$version" "tests/fixtures/persisted_data/$version"
done
```

`diff` prints nothing when the recording matches. The clock and the ids are fixed,
and the date limit selects the same dependencies as in the committed recording.

## Add a release

1. Add the version to `releases` in `inventory.json`. A store that has no fixture
   for it needs a reason under `without_fixture`.
2. Write a writer and a reader for each new store. Use new fields and enum values
   in the existing writers; the recorder stops and names those that no record uses.
3. Record that version with the commands above and copy its folder here.

## About the data

- All names are invented, such as `Example Corp` and `example.com`. Two formats
  accept only one host: `release_cadence` names GitHub, and one retention profile
  names Google Vault. The recorder stops if a file contains the name of the
  computer or its user, or an absolute path.
- Between them, the records of a release fill in every field and use every enum
  value. `not_recorded` in `inventory.json` names the exceptions with a reason, and
  the recorder stops at any other gap. A store with one file per record also has one
  that fills in as many fields as it can, and the update tests change that one.
- An operator writes some of the files by hand, for example the role policies and
  the inventories for `gap analyze`. There the generator takes the place of the
  operator, and the release only reads the file.
- No language model was asked. `risk_statements_file` uses a stand-in for the
  model; the command that saves the statements is the one from the release.
- The recorder writes LF on every platform, and `.gitattributes` keeps Git from
  changing the bytes. A Windows installation has CRLF in these files, so the tests
  also read a copy with CRLF.
