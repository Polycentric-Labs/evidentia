"""Tests for ``scripts/check_version_limits.py``.

Each test builds a small repository under ``tmp_path`` and passes the date in, so
neither the committed register nor the calendar can change a result. The last class
checks the real repository, without its dates.
"""

from __future__ import annotations

import re
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import check_version_limits as cvl  # noqa: E402

REVIEW = date(2027, 3, 1)
PYPROJECT = '[project]\ndependencies = ["pydantic>=2.9,<3.0", "rich>=13"]\n'
REGISTER = """
entries:
  - id: pydantic-3
    limits:
      pydantic: "<3.0"
    where: [pyproject.toml]
    why: Version 3 changes the validators.
    ends: The tests pass with version 3.
    checked_by: Maintainer
    review_by: 2027-03-01
"""


@pytest.fixture(autouse=True)
def _local_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    write(tmp_path, "pyproject.toml", PYPROJECT)
    write(tmp_path, cvl.REGISTER, REGISTER)
    return tmp_path


def write(root: Path, file: str, text: str) -> None:
    path = root / file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def run(
    root: Path, capsys: pytest.CaptureFixture[str], today: date = date(2027, 1, 1), enforce_dates: bool = False
) -> tuple[int, str]:
    code = cvl.check(root, today, enforce_dates)
    return code, capsys.readouterr().out


def test_a_registered_limit_passes_without_a_warning(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(repo, capsys)
    assert (code, out) == (0, "check_version_limits: PASS. 1 limits, 1 entries.\n")


class TestLimitsAndEntriesMatch:
    def test_a_limit_without_an_entry_fails(self, repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
        write(repo, "pyproject.toml", PYPROJECT.replace("rich>=13", "rich>=13,<15"))
        code, out = run(repo, capsys)
        assert code == 1
        assert 'FAIL: pyproject.toml: no entry covers rich: "<15"\n' in out

    def test_a_limit_in_another_file_needs_that_file_in_the_entry(
        self, repo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        write(repo, "packages/one/pyproject.toml", PYPROJECT)
        code, out = run(repo, capsys)
        assert code == 1
        assert 'FAIL: packages/one/pyproject.toml: no entry covers pydantic: "<3.0"\n' in out

    def test_a_changed_version_fails_on_both_sides(self, repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
        write(repo, "pyproject.toml", PYPROJECT.replace("<3.0", "<4.0"))
        code, out = run(repo, capsys)
        assert code == 1
        assert 'FAIL: pyproject.toml: no entry covers pydantic: "<4.0"\n' in out
        assert 'FAIL: pydantic-3: no file in `where` holds pydantic: "<3.0"\n' in out

    def test_an_entry_whose_limit_is_gone_fails(self, repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
        write(repo, "pyproject.toml", PYPROJECT.replace(",<3.0", ""))
        code, out = run(repo, capsys)
        assert code == 1
        assert 'FAIL: pydantic-3: no file in `where` holds pydantic: "<3.0"\n' in out

    def test_an_entry_that_names_a_file_without_the_limit_fails(
        self, repo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        write(repo, cvl.REGISTER, REGISTER.replace("[pyproject.toml]", "[pyproject.toml, packages/*/pyproject.toml]"))
        code, out = run(repo, capsys)
        assert code == 1
        assert "FAIL: pydantic-3: packages/*/pyproject.toml holds none of its limits\n" in out

    def test_a_step_that_loses_its_version_fails(self, repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """The other step still matches the entry, so only the newest uv in its place can show the gap."""
        step = "\n      - uses: astral-sh/setup-uv@abc\n        with: {version: 0.12.12}"
        write(repo, ".github/workflows/a.yml", f"jobs:\n  build:\n    steps:{step}{step}")
        entry = REGISTER.replace("entries:\n", "").replace("id: pydantic-3", "id: uv")
        entry = entry.replace('pydantic: "<3.0"', 'uv: "0.12.12"').replace("pyproject.toml", ".github/workflows/a.yml")
        write(repo, cvl.REGISTER, REGISTER + entry)
        assert run(repo, capsys)[0] == 0
        write(repo, ".github/workflows/a.yml", f"jobs:\n  build:\n    steps:{step}{step.split('with')[0]}")
        code, out = run(repo, capsys)
        assert code == 1
        assert 'FAIL: .github/workflows/a.yml: no entry covers uv: "latest"\n' in out

    def test_two_entries_for_one_limit_fail(self, repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
        second = REGISTER.replace("entries:\n", "").replace("id: pydantic-3", "id: again")
        write(repo, cvl.REGISTER, REGISTER + second)
        code, out = run(repo, capsys)
        assert code == 1
        assert "FAIL: pyproject.toml: pydantic <3.0 has more than one entry: pydantic-3, again\n" in out

    def test_a_star_covers_a_version_that_another_check_owns(
        self, repo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        write(repo, cvl.REGISTER, REGISTER.replace('"<3.0"', '"*"'))
        assert run(repo, capsys)[0] == 0


class TestDates:
    @pytest.mark.parametrize("enforce_dates", [False, True])
    def test_nothing_is_printed_15_days_before(
        self, repo: Path, capsys: pytest.CaptureFixture[str], enforce_dates: bool
    ) -> None:
        code, out = run(repo, capsys, REVIEW - timedelta(days=15), enforce_dates)
        assert (code, out) == (0, "check_version_limits: PASS. 1 limits, 1 entries.\n")

    @pytest.mark.parametrize("enforce_dates", [False, True])
    @pytest.mark.parametrize("days_before", [14, 0])
    def test_the_last_14_days_warn_and_pass(
        self, repo: Path, capsys: pytest.CaptureFixture[str], days_before: int, enforce_dates: bool
    ) -> None:
        code, out = run(repo, capsys, REVIEW - timedelta(days=days_before), enforce_dates)
        assert code == 0
        assert out.startswith("WARN: pydantic-3: review by 2027-03-01 (Maintainer).")
        assert "The tests pass with version 3." in out

    def test_a_passed_date_only_warns_by_default(self, repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
        code, out = run(repo, capsys, REVIEW + timedelta(days=1))
        assert code == 0
        assert out.startswith("WARN: pydantic-3: review by 2027-03-01 (Maintainer).")

    def test_a_passed_date_fails_when_dates_are_enforced(self, repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
        code, out = run(repo, capsys, REVIEW + timedelta(days=1), enforce_dates=True)
        assert code == 1
        assert "FAIL: the date has passed. pydantic-3: review by 2027-03-01 (Maintainer)." in out
        assert "WARN" not in out

    def test_a_warning_is_an_annotation_in_github_actions(
        self, repo: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        assert run(repo, capsys, REVIEW)[1].startswith("::warning title=Version limit::pydantic-3: review by")

    @pytest.mark.parametrize(("argv", "enforced"), [([], False), (["--enforce-dates"], True)])
    def test_only_the_flag_enforces_them(
        self, monkeypatch: pytest.MonkeyPatch, argv: list[str], enforced: bool
    ) -> None:
        calls: list[tuple[Path, date, bool]] = []
        monkeypatch.setattr(cvl, "check", lambda *args: calls.append(args) or 7)
        assert cvl.main(argv) == 7
        assert [(root, enforce_dates) for root, _, enforce_dates in calls] == [(REPO_ROOT, enforced)]


@pytest.mark.parametrize(
    ("old", "new", "problem"),
    [
        ("    checked_by: Maintainer\n", "", "an entry has exactly these fields"),
        ("    ends:", "    owner: nobody\n    ends:", "an entry has exactly these fields"),
        ("Version 3 changes the validators.", '" "', "no field may be empty"),
        ("[pyproject.toml]", "[]", "no field may be empty"),
        ('"<3.0"', "3.0", "every version is a quoted string"),
        ("[pyproject.toml]", "pyproject.toml", "`where` is a list of files"),
        ("2027-03-01", '"2027-03-01"', "`review_by` is a date"),
        ("2027-03-01", "2027-03-01 10:00:00", "`review_by` is a date"),
        ("2027-03-01", "soon", "`review_by` is a date"),
    ],
)
def test_a_malformed_entry_fails(
    repo: Path, capsys: pytest.CaptureFixture[str], old: str, new: str, problem: str
) -> None:
    assert old in REGISTER
    write(repo, cvl.REGISTER, REGISTER.replace(old, new))
    code, out = run(repo, capsys)
    assert code == 1
    assert "FAIL: pydantic-3: " in out
    assert problem in out


def test_a_repeated_id_fails(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write(repo, cvl.REGISTER, REGISTER + REGISTER.replace("entries:\n", ""))
    code, out = run(repo, capsys)
    assert code == 1
    assert "FAIL: pydantic-3: two entries have this id\n" in out


STEP = "jobs:\n  build:\n    steps:\n      - "
RUN = f"{STEP}run: |\n          "
UV = "uses: astral-sh/setup-uv@abc\n        with: "
CODECOV = UV.replace("astral-sh/setup-uv", "codecov/codecov-action")
BUILDX = UV.replace("astral-sh/setup-uv", "docker/setup-buildx-action")
DIGEST = "sha256:" + "0" * 64


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('[project]\nrequires-python = ">=3.12,<3.16"', {("python", "<3.16")}),
        ('[project]\ndependencies = ["One_Name>=1", "two[x]==2.0", "three"]', {("two", "==2.0")}),
        ('[project]\ndependencies = ["one~=1.4", "two!=2.1,>1"]', {("one", "~=1.4"), ("two", "!=2.1")}),
        ('[project]\ndependencies = ["one @ https://x.test/1.whl"]', {("one", "source https://x.test/1.whl")}),
        ("[project]\ndependencies = [\"one ; python_version >= '3.13'\"]", set()),
        ('[project.optional-dependencies]\nx = ["One_Name>=1,<2"]', {("one-name", "<2")}),
        (
            "[project.optional-dependencies]\nx = [\"one<2 ; python_version < '3.15' and sys_platform == 'linux'\"]",
            {("one", "<2"), ("one", "python <3.15")},
        ),
        ('[dependency-groups]\ndev = ["one<2", {include-group = "docs"}]', {("one", "<2")}),
        ('[build-system]\nrequires = ["hatchling>=1.31,<2"]', {("hatchling", "<2")}),
        ('[tool.uv]\nconstraint-dependencies = ["one>=1.7"]', {("one", "constraint >=1.7")}),
        ('[tool.uv]\nbuild-constraint-dependencies = ["one<2"]', {("one", "build-constraint <2")}),
        (
            "[tool.uv]\noverride-dependencies = [\"one>=1 ; python_version < '3.15'\"]",
            {("one", 'override >=1 ; python_version < "3.15"')},
        ),
        (
            '[tool.uv.sources]\nown = { workspace = true }\none = { url = "https://x.test/1.tar.gz" }',
            {("one", "source https://x.test/1.tar.gz")},
        ),
        (
            '[tool.uv.sources]\none = { git = "https://x.test/one", rev = "abc" }',
            {("one", "source https://x.test/one abc")},
        ),
        (
            '[tool.uv]\nrequired-version = ">=0.12,<0.14"\nexclude-newer = "2026-12-01"',
            {("uv", "required-version >=0.12,<0.14"), ("uv", "exclude-newer 2026-12-01")},
        ),
    ],
)
def test_limits_in_a_project_file(tmp_path: Path, text: str, expected: set[tuple[str, str]]) -> None:
    write(tmp_path, "pyproject.toml", text)
    assert cvl.find_limits(tmp_path) == {cvl.Limit("pyproject.toml", *limit) for limit in expected}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f'{STEP}{UV}{{version: "0.12.12", python-version: "3.12"}}', {("uv", "0.12.12")}),
        (
            f"{STEP}{UV}{{version: \"${{{{ matrix.python == '3.15' && '0.13.17' || '0.12.12' }}}}\"}}",
            {("uv", "0.12.12"), ("uv", "0.13.17")},
        ),
        (f"{STEP}{UV}{{version: latest}}", {("uv", "latest")}),
        # setup-uv takes the newest uv when a step names none
        (f"{STEP}{UV}{{version: ''}}", {("uv", "latest")}),
        (f"{STEP}{UV}{{python-version: '3.12', enable-cache: true}}", {("uv", "latest")}),
        (f"{STEP}uses: astral-sh/setup-uv@abc", {("uv", "latest")}),
        (f"{STEP}{UV}{{version: \"${{{{ matrix.new && '0.13' }}}}\"}}", {("uv", "0.13"), ("uv", "latest")}),
        # so does the Codecov action, and Buildx takes a tag that moves with every BuildKit release
        (f"{STEP}{CODECOV}{{files: a.xml}}", {("codecov", "latest")}),
        (f"{STEP}{CODECOV}{{files: a.xml, version: v11.4.0}}", {("codecov", "v11.4.0")}),
        (f"{STEP}uses: docker/setup-buildx-action@abc", {("moby/buildkit", "buildx-stable-1")}),
        (f"{STEP}{BUILDX}{{driver-opts: network=host}}", {("moby/buildkit", "buildx-stable-1")}),
        (f"{STEP}{BUILDX}{{driver-opts: 'image=moby/buildkit:v0.35.2@{DIGEST}'}}", {("moby/buildkit", "v0.35.2")}),
        # another action decides for itself
        (f"{STEP}uses: sigstore/cosign-installer@abc\n        with: {{cosign-release: ''}}", set()),
        (
            f"{STEP}{UV}{{version: \"${{{{ matrix.new == 'yes' && 'latest' || '0.12' }}}}\"}}",
            {("uv", "latest"), ("uv", "0.12")},
        ),
        (f"env: {{V: 0.12.12}}\n{STEP}{UV}{{version: '${{{{ env.V }}}}'}}", {("uv", "0.12.12")}),
        (f"{STEP}uses: x/release-downloader@abc\n        with: {{tag: v1.2}}", {("release-downloader", "v1.2")}),
        (
            f"{STEP}uses: sigstore/cosign-installer@abc\n        with: {{cosign-release: v2.6.5}}",
            {("cosign", "v2.6.5")},
        ),
        (f"{STEP}uses: actions/checkout@abc  # v7.0.1", set()),
        (f"{RUN}curl https://github.com/x/one/releases/download/v2.4.0/one", {("one", "v2.4.0")}),
        (f"{RUN}V=8.30.1\n          curl https://github.com/x/one/releases/download/v${{V}}/one", {("one", "v8.30.1")}),
        (
            "env: {V: 1.0.0}\njobs:\n  build:\n    env: {V: 2.0.0}\n    steps:\n"
            "      - run: curl https://github.com/x/one/releases/download/$V/one",
            {("one", "2.0.0")},
        ),
        (
            f"{RUN}# pip install old==1.0\n          pip install pip-tools==7.6.1 'two[x]==2.0'\n"
            '          test "$ok" == 1 && pip install "evidentia==${VERSION}"',
            {("pip-tools", "==7.6.1"), ("two", "==2.0")},
        ),
        (f"{RUN}# python:3.12@{DIGEST}\n          docker run python:3.13-slim@{DIGEST}", {("python", "3.13-slim")}),
        (f"{RUN}docker run x/one@sha256:{'1' * 64}", {("x/one", "sha256:" + "1" * 64)}),
    ],
)
def test_limits_in_a_workflow(tmp_path: Path, text: str, expected: set[tuple[str, str]]) -> None:
    write(tmp_path, ".github/workflows/a.yml", text)
    assert cvl.find_limits(tmp_path) == {cvl.Limit(".github/workflows/a.yml", *limit) for limit in expected}


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("matrix.new == 'yes' && env.ONE || '0.12'", {"1.0", "0.12"}),
        ("matrix.new != 'yes' && '0.12' || env.ONE", {"1.0", "0.12"}),
        ("(matrix.a == 'x' || !matrix.b) && '0.13' || '0.12'", {"0.13", "0.12"}),
        ("matrix.a == 'x' && (matrix.b == 'y' && '0.13' || env.ONE) || '0.12'", {"0.13", "1.0", "0.12"}),
        ("startsWith(matrix.python-version, '3.15') && '0.13' || '0.12'", {"0.13", "0.12"}),
        ("env.TWO", {"2.0", "3.0"}),
        ("matrix.new == 'yes' && env.TWO || '0.12'", {"2.0", "3.0", "0.12"}),
        ("env.EMPTY || '0.12'", {"0.12"}),
    ],
)
def test_an_expression_counts_with_every_value_it_can_have(tmp_path: Path, expression: str, expected: set[str]) -> None:
    env = {"ONE": "1.0", "TWO": "${{ matrix.new == 'yes' && '2.0' || '3.0' }}", "EMPTY": None}
    steps = [
        {"uses": "x/setup-one@abc", "with": {"version": f"${{{{ {expression} }}}}"}},
        {"run": f"uvx two@${{{{ {expression} }}}} check"},
        {"run": f'V="${{{{ {expression} }}}}"\npip install "three==$V"'},
    ]
    write(tmp_path, ".github/workflows/a.yml", yaml.safe_dump({"env": env, "jobs": {"build": {"steps": steps}}}))
    found = {(limit.name, limit.bound) for limit in cvl.find_limits(tmp_path)}
    assert found == {limit for v in expected for limit in (("one", v), ("two", v), ("three", f"=={v}"))}


URL = "https://github.com/x/one/releases/download"


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        # a release whose tag comes from a variable
        (f'V="1.2.3"\ncurl "{URL}/v${{V}}/one"', {("one", "v1.2.3")}),
        (f"V='1.2.3'; curl {URL}/$V/one", {("one", "1.2.3")}),
        (f"export V=1.2.3\ncurl {URL}/v$V/one", {("one", "v1.2.3")}),
        (f"V=1.2.3 && T=v$V && curl {URL}/$T/one", {("one", "v1.2.3")}),
        (f"curl {URL}/v${{{{ env.STEP }}}}/one", {("one", "v3.0.0")}),
        ("gh release download v1.2.3 --repo x/one --pattern '*.gz'", {("one", "v1.2.3")}),
        ("gh release download --clobber --pattern=a -R x/one v1.2.3", {("one", "v1.2.3")}),
        # and one that names no tag, which gets the newest release
        ("curl https://github.com/x/one/releases/latest/download/one", {("one", "latest")}),
        ("gh release download --repo x/one --pattern a", {("one", "latest")}),
        # an install command
        (
            "pip install one==7 'two<1' \"three>=1, <2,!=1.5\" four>=4",
            {("one", "==7"), ("two", "<1"), ("three", "!=1.5,<2"), ("four", "latest")},
        ),
        ("python -m pip install --upgrade 'one[x]~=1.4'", {("one", "~=1.4")}),
        ("pip install \\\n  'one<2' \\\n  'two==3.*'", {("one", "<2"), ("two", "==3.*")}),
        ("bash -c \"pip install -q 'one<2' && pip-compile\"", {("one", "<2")}),
        ("S='one<2'\npip install \"${S}\"", {("one", "<2")}),
        ("pip install git+https://x.test/one@v1.2", {("x.test/one", "v1.2")}),
        ("pip install $(cat a) 'one<2'", {("one", "<2")}),
        ("if out=$(uvx --from one==0.0.29 one verify); then echo 'two<2'; fi", {("one", "==0.0.29")}),
        ("uvx one@0.16.5 check", {("one", "0.16.5")}),
        ("uvx --from 'one<2' two --with 'three==3'", {("one", "<2"), ("three", "==3")}),
        (
            "uv tool install one==3\nuv tool run two@3\nuv add 'three<3'",
            {("one", "==3"), ("two", "3"), ("three", "<3")},
        ),
        ("uv run --with one==3 pytest\npipx run two==3", {("one", "==3"), ("two", "==3")}),
        ("npx --yes one@8.1.0 .\nnpm install -g @x/two@^3", {("one", "8.1.0"), ("@x/two", "^3")}),
        ("go install x.test/one/cmd/one@v1.7.7", {("x.test/one/cmd/one", "v1.7.7")}),
        # and one that names no version, or only a floor, which gets the newest release
        ("uvx one check dist/*", {("one", "latest")}),
        (
            "uvx --python 3.12 --from one two check\nuv tool run three@latest a",
            {("one", "latest"), ("three", "latest")},
        ),
        ("uv -q tool install one 'two[x]>=4'", {("one", "latest"), ("two", "latest")}),
        ("pipx run one two\npipx install three", {("one", "latest"), ("three", "latest")}),
        ("npx --yes one@latest .\nnpm install --prefix a @x/two", {("one", "latest"), ("@x/two", "latest")}),
        ("npm exec one two\nnpm x three four", {("one", "latest"), ("three", "latest")}),
        (
            "uvx --with one==3 -p 3.12 two\nuv run --with three a",
            {("one", "==3"), ("two", "latest"), ("three", "latest")},
        ),
        ("uvx --from=one==3 two\nuvx --from=three four", {("one", "==3"), ("three", "latest")}),
        ("python -m pip install --upgrade pip", {("pip", "latest")}),
        ('"$VENV/bin/pip" install --quiet one', {("one", "latest")}),
        ("pip install one -r two.txt > 1.log 2>&1", {("one", "latest")}),
        (
            'pip install "$ALL" -r two-$X.txt -c three$X.txt a/four-$X.whl https://$HOST/five one > $LOG',
            {("one", "latest")},
        ),
        ("pip install ${{ inputs.pre && '--pre' || '-q' }} one 'two<2'", {("one", "latest"), ("two", "<2")}),
        # every option that names a package counts
        ("uv run --with one==1.0 --with two pytest", {("one", "==1.0"), ("two", "latest")}),
        ("uv run --with one --with=two pytest", {("one", "latest"), ("two", "latest")}),
        ("uv run -q -w one -w 'two<3' -w=three pytest", {("one", "latest"), ("two", "<3"), ("three", "latest")}),
        ("uvx --with one,two[x,y] three==7.0.0", {("one", "latest"), ("two", "latest"), ("three", "==7.0.0")}),
        ("uvx --with 'one>=1, <2,two>=2' three@3", {("one", "<2"), ("two", "latest"), ("three", "3")}),
        (
            "uvx --from one --with two three\npipx run --with four --spec five six",
            {("one", "latest"), ("two", "latest"), ("four", "latest"), ("five", "latest")},
        ),
        ("npx -p one two\nnpx --package=three four", {("one", "latest"), ("three", "latest")}),
        ("npm exec --package @x/one --package two -- three", {("@x/one", "latest"), ("two", "latest")}),
        ("npx -y -- one two", {("one", "latest")}),
        # npx downloads nothing with this option, so it runs the version of the lock file
        ("npx --no-install one two\nnpm exec --no -- three", set()),
        ("npx one --no-install\nnpx --no-installer two", {("one", "latest"), ("two", "latest")}),
        ("npx --no-install one && npx two", {("two", "latest")}),
        (
            "uv tool install --with one two\npipx install --preinstall three four",
            {("one", "latest"), ("two", "latest"), ("three", "latest"), ("four", "latest")},
        ),
        # but the command of `uv run` is no package, and neither is the environment of `pipx inject`
        ("uv run --with one python -m pip install two", {("one", "latest"), ("two", "latest")}),
        ("pipx inject one two 'three[x]>=4'", {("two", "latest"), ("three", "latest")}),
        # nor is the value of another option
        ("uvx --default-index https://x.test/simple one", {("one", "latest")}),
        ("uvx --constraints limits.txt one", {("one", "latest")}),
        ("pip install --root out one==7.0.0", {("one", "==7.0.0")}),
        ("uv add --group dev one\nnpm install --workspace ui two", {("one", "latest"), ("two", "latest")}),
        ("pip install -qUr a.txt one\nuvx -qw two three", {("one", "latest"), ("two", "latest"), ("three", "latest")}),
        # and a letter can mean one thing to pip or uv and another to pipx or npm
        (
            "pip install -f out one\npipx install -f two\nnpm install -f three",
            {("one", "latest"), ("two", "latest"), ("three", "latest")},
        ),
        ("pip wheel -w out one\nnpm install -w ui two", {("one", "latest"), ("two", "latest")}),
        ("uvx --no-binary one\npip install --no-binary two three", {("one", "latest"), ("three", "latest")}),
        # other ways to write such a tool
        ("pip install 'one >= 1' \"two; python_version < '3.12'\"", {("one", "latest"), ("two", "latest")}),
        ("pip install \"one<2; python_version < '3.12'\" 'two<3'", {("one", "<2"), ("two", "<3")}),
        ("npx one@next\nnpm install two@beta", {("one", "latest"), ("two", "latest")}),
        ('pip install --find-links="a b" $(cat c) one', {("one", "latest")}),
        ("F='-q -p 3.12'\nT=one\nuvx $F \"$T\" a", {("one", "latest")}),
        ("A='one two<2'\npip install $A", {("one", "latest"), ("two", "<2")}),
        ("uvx ${{ inputs.pre && 'one' || 'two' }} check", {("one", "latest"), ("two", "latest")}),
        # options before the subcommand
        ("python -m pip --quiet install 'one<2'", {("one", "<2")}),
        ("pip -q install 'wheel<1' && uv -q tool install 'run<2'", {("wheel", "<1"), ("run", "<2")}),
        ("pip3 --cache-dir /tmp/a -q install one==3", {("one", "==3")}),
        ("uv --quiet tool install one@3\nuv --directory a tool -q run two@4", {("one", "3"), ("two", "4")}),
        ("uv -q add 'one<2'\npipx --global install two==3", {("one", "<2"), ("two", "==3")}),
        ("npm --prefix ui install one@8.1.0\ngo -C a install x.test/b@v1", {("one", "8.1.0"), ("x.test/b", "v1")}),
        ("gh release -R x/one download v1.2.3", {("one", "v1.2.3")}),
        # other names of the same commands
        ("pip3.12 install 'one<2'\npipx inject a 'two<3'", {("one", "<2"), ("two", "<3")}),
        ("npm add one@8.1.0\nnpm x two@9\ngo get x.test/b@v1", {("one", "8.1.0"), ("two", "9"), ("x.test/b", "v1")}),
        # an expression does not end the command, whatever stands in it
        ("pip install ${{ inputs.pre && '--pre' || '-q' }} 'one<2'", {("one", "<2")}),
        ("pip install ${{ format('-{0}', inputs.flag) }} 'one<2'", {("one", "<2")}),
        # the lines that pip-compile reads for the container
        (
            "printf 'evidentia[gui]==%s\\none>=2.7\\ntwo>=4\\n' \"${V}\" > docker/requirements.in",
            {("one", ">=2.7"), ("two", ">=4")},
        ),
        ("echo 'one>=2.7' >> docker/requirements.in", {("one", ">=2.7")}),
        # our own release, whose version only the run knows
        ("pip install \"evidentia[gui,mcp]==${V}\" 'evidentia-core==${{ inputs.v }}'", set()),
        ('gh release download "${TAG}" --pattern a', set()),
        ('gh release download "${TAG}" --repo "$GITHUB_REPOSITORY"', set()),
        ("curl https://github.com/${{ github.repository }}/releases/download/${TAG}/a", set()),
        ("curl https://github.com/${{ github.repository }}/releases/latest/download/a", set()),
        ("gh release download --pattern a", set()),
        ("uvx evidentia version\npip install --upgrade evidentia 'evidentia-core[x]>=0.14'", set()),
        # no limit at all
        ("pip install --require-hashes -r one.txt\npip install -e . -e a/two\nnpm ci\nnpm install", set()),
        ('T="${X}/${name}${more:+-more}"\npip install --python "$T" "${ALL[@]}"', set()),
        ("pip index versions one\nuvx $ONE two", set()),
        # a message that quotes a command: the words after it are no packages
        ("echo \"'pip install evidentia' gives one and not two\"\ncat <<X\n`pip install evidentia` is one\nX", set()),
        ("if [ $n -lt 3 ]; then awk 'x<3 && y==4' a; fi", set()),
    ],
)
def test_limits_in_a_script(tmp_path: Path, script: str, expected: set[tuple[str, str]]) -> None:
    step = {"env": {"STEP": "3.0.0"}, "run": script}
    write(tmp_path, ".github/workflows/a.yml", yaml.safe_dump({"jobs": {"build": {"steps": [step]}}}))
    assert cvl.find_limits(tmp_path) == {cvl.Limit(".github/workflows/a.yml", *limit) for limit in expected}


@pytest.mark.parametrize(
    ("step", "tool", "line"),
    [
        ({"run": f"set -e\ncurl -O {URL}/$TAG/one"}, "one", f"curl -O {URL}/$TAG/one"),
        ({"run": f"T=$(git describe)\ncurl {URL}/$T/one"}, "one", f"curl {URL}/$T/one"),
        ({"run": f'T="$(jq -r .tag a/b)"\ncurl {URL}/$T/one'}, "one", f"curl {URL}/$T/one"),
        ({"run": f'T="v$(jq -r ".tag" a/b)"\ncurl {URL}/$T/one'}, "one", f"curl {URL}/$T/one"),
        ({"run": f"T=`git describe`\ncurl {URL}/$T/one"}, "one", f"curl {URL}/$T/one"),
        ({"run": f"curl {URL}/v$(cat a/b)/one"}, "one", f"curl {URL}/v$(cat a/b)/one"),
        ({"run": "gh release download $(cat a/b) -R x/one"}, "one", "gh release download $(cat a/b) -R x/one"),
        ({"run": "pip install one==$(cat a/b)"}, "one", "pip install one==$(cat a/b)"),
        ({"run": f"curl {URL}/v${{{{ matrix.one }}}}/one"}, "one", f"curl {URL}/v${{{{ matrix.one }}}}/one"),
        (
            {"run": "curl https://github.com/$R/releases/download/v1/one"},
            "$R",
            "curl https://github.com/$R/releases/download/v1/one",
        ),
        ({"run": f"if x; then T=v1\nelse T=v2\nfi\ncurl {URL}/$T/one"}, "one", f"curl {URL}/$T/one"),
        ({"run": 'gh release download "$TAG" --repo x/one'}, "one", 'gh release download "$TAG" --repo x/one'),
        ({"run": 'pip install "one==${V}"'}, "one", 'pip install "one==${V}"'),
        ({"run": "npx one@${V}"}, "one", "npx one@${V}"),
        (
            {"uses": "astral-sh/setup-uv@abc", "with": {"version": "${{ matrix.uv }}"}},
            "uv",
            "version: ${{ matrix.uv }}",
        ),
        (
            {"uses": "astral-sh/setup-uv@abc", "with": {"version-file": "uv.toml"}},
            "uv",
            "version-file: uv.toml",
        ),
        # a value beside an open one does not answer for it
        *(
            ({"uses": "x/setup-one@abc", "with": {"version": version}}, "one", f"version: {version}")
            for version in (
                "${{ matrix.one || '0.12' }}",
                "${{ matrix.new == 'yes' && inputs.one || '0.12' }}",
                "${{ matrix.new == 'yes' && '0.12' || vars.ONE }}",
                "${{ fromJSON(needs.a.outputs.b).one || '0.12' }}",
                "${{ join(matrix.one.*, '.') || '0.12' }}",
                "0.${{ matrix.new == 'yes' && '13' || matrix.one }}",
            )
        ),
        (
            {"uses": "x/setup-one@abc", "env": {"V": "${{ env.V || '1' }}"}, "with": {"version": "${{ env.V }}"}},
            "one",
            "version: ${{ env.V }}",
        ),
        # a variable that holds the clauses, or a part of them
        *(
            ({"run": line}, tool, line)
            for tool, line in (
                ("one", 'pip install "one${{ matrix.one }}"'),
                ("one", 'pip install -q "one[x]$BOUND" two'),
                ("one", 'pip install "one>=1,${CAP}"'),
                ("one", 'pip install "one>=1${CAP}"'),
                ("one", 'pip install "one>=${FLOOR}"'),
                ("one", 'pip install "one${FLOOR},<3"'),
                ("one", "pip install one$(cat a/b)"),
                ("one", "uvx --from=one${BOUND} two"),
                ("one", 'echo "one$V" >> docker/requirements.in'),
                ("$one", 'pip install "$ONE<2"'),
            )
        ),
    ],
)
def test_a_version_that_only_the_run_knows_fails_and_shows_the_line(
    repo: Path, capsys: pytest.CaptureFixture[str], step: dict[str, object], tool: str, line: str
) -> None:
    write(repo, ".github/workflows/a.yml", yaml.safe_dump({"jobs": {"build": {"steps": [step]}}}, width=1000))
    code, out = run(repo, capsys)
    assert code == 1
    assert f"FAIL: .github/workflows/a.yml: cannot read the version of {tool} in: {line}\n" in out


def test_no_entry_covers_a_version_that_cannot_be_read(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write(repo, ".github/workflows/a.yml", f"{RUN}npx one@$V")
    anything = REGISTER.replace("entries:\n", "").replace("id: pydantic-3", "id: any")
    anything = anything.replace('pydantic: "<3.0"', 'one: "*"').replace("[pyproject.toml]", "[.github/workflows/a.yml]")
    write(repo, cvl.REGISTER, REGISTER + anything)
    code, out = run(repo, capsys)
    assert code == 1
    assert "FAIL: .github/workflows/a.yml: cannot read the version of one in: npx one@$V\n" in out


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("FROM one:1.2 AS build\nFROM build\n", {("one", "1.2")}),
        (f"FROM --platform=linux/amd64 one:1.2@{DIGEST}\n", {("one", "1.2")}),
        (f"FROM x/one@sha256:{'1' * 64}\n", {("x/one", "sha256:" + "1" * 64)}),
        ("ARG V=1.2\nFROM one:${V}-slim\n", {("one", "1.2-slim")}),
        (f"ARG BASE=x/one@{DIGEST}\nFROM ${{BASE}}\n", set()),  # the zeros in docker/Dockerfile.demo name no image
        ("FROM scratch\nCOPY --from=x/one:1.2 /one /\nCOPY --from=0 /two /\n", {("x/one", "1.2")}),
        ("RUN pip install --no-cache-dir \\\n    one==0.9.0 'two<2'\n", {("one", "==0.9.0"), ("two", "<2")}),
        (f"ARG V=1.2.3\nRUN curl {URL}/v${{V}}/one\n", {("one", "v1.2.3")}),
        (f"ENV V=1.2.3 W=1\nADD {URL}/v${{V}}/one /one\n", {("one", "v1.2.3")}),
        ("# RUN pip install one==0.9.0\nRUN pip install --require-hashes -r /tmp/a.txt\n", set()),
        ("RUN pip install --no-cache-dir one\n", {("one", "latest")}),
    ],
)
@pytest.mark.parametrize("file", ["Dockerfile", "docker/Dockerfile.demo", ".clusterfuzzlite/Dockerfile"])
def test_limits_in_a_dockerfile(tmp_path: Path, file: str, text: str, expected: set[tuple[str, str]]) -> None:
    write(tmp_path, file, text)
    assert cvl.find_limits(tmp_path) == {cvl.Limit(file, *limit) for limit in expected}


def test_a_base_image_without_a_readable_name_fails(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write(repo, "Dockerfile", "ARG BASE\nFROM ${BASE}\n")
    code, out = run(repo, capsys)
    assert code == 1
    assert "FAIL: Dockerfile: cannot read the version of ${BASE} in: FROM ${BASE}\n" in out


@pytest.mark.parametrize(
    ("file", "text", "expected"),
    [
        ("packages/one/pyproject.toml", '[project]\ndependencies = ["one<2"]', {("one", "<2")}),
        ("docker/requirements.in", "# why\none[x]==1.2\ntwo>=2  # a floor\n", {("one", "==1.2"), ("two", ">=2")}),
        (
            "docker/demo/requirements.txt",
            "one==1.2 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n",
            {("one", "==1.2")},
        ),
        (".github/workflows/requirements/a.txt", "one==1.2 \\\n    --hash=sha256:aa\n", {("one", "==1.2")}),
        (
            "packages/evidentia-ui/package.json",
            '{"dependencies": {"react": "^19"}, "overrides": {"one": "^4.3.2", "two": {"three": "1.0.0"}}}',
            {("one", "^4.3.2"), ("two > three", "1.0.0")},
        ),
        (
            "packages/evidentia-ui/package.json",
            '{"dependencies": {"one": "4.3.2"}, "devDependencies": {"two": "~4.3.2", "three": "^4.3.2"}}',
            {("one", "4.3.2"), ("two", "~4.3.2")},
        ),
        (".github/actions/a/action.yml", f"runs:\n  steps:\n      - {UV}{{version: 0.12.12}}", {("uv", "0.12.12")}),
        (
            ".github/actions/a/action.yml",
            "inputs: {spec: {default: '>=0.7,<0.8'}, any: {default: ''}, own: {required: true}}\n"
            'runs:\n  steps:\n      - run: pip install "evidentia-core[x]${{ inputs.spec }}" one${{ inputs.any }}',
            {("evidentia-core", "<0.8"), ("one", "latest")},
        ),
        (
            ".github/actions/a/action.yml",
            "inputs: {one: {default: 0.14.0}}\nruns:\n  steps:\n      - uses: x/setup-one@abc\n"
            "        with: {version: \"${{ inputs.one || '0.12.12' }}\"}",
            {("one", "0.14.0"), ("one", "0.12.12")},
        ),
        ("scripts/a.py", 'run(\n    "pip install -q "\n    "one==7.6.1 && x"\n)\n', {("one", "==7.6.1")}),
        ("scripts/a.py", "A = \"pip install 'one<2; os_name' two==1.2\"\n", {("one", "<2"), ("two", "==1.2")}),
        (
            "scripts/a/b.py",
            '"""pip install one==1"""\nA = f"pip install one=={V}", "pip install one==$V", "one==1.2", "npx", "one@1"\n'
            'B = "Install it with `pip install one`."',
            set(),
        ),
        ("scripts/a/b.sh", "# uvx one@1.2\nuvx two@1.2\ntest three==1.2\n", {("two", "1.2"), ("three", "==1.2")}),
        (".githooks/pre-push", "uvx one@1.2\nuvx two\n", {("one", "1.2"), ("two", "latest")}),
        (".clusterfuzzlite/build.sh", "pip3 install 'one<2'\n", {("one", "<2")}),
        ("Dockerfile", f"FROM dhi.io/python:3.13@{DIGEST} AS final\n", {("dhi.io/python", "3.13")}),
        ("docker/Dockerfile.demo", f"FROM python:3.13-slim@{DIGEST}\n", {("python", "3.13-slim")}),
    ],
)
def test_limits_in_the_other_files(tmp_path: Path, file: str, text: str, expected: set[tuple[str, str]]) -> None:
    write(tmp_path, file, text)
    assert cvl.find_limits(tmp_path) == {cvl.Limit(file, *limit) for limit in expected}


EXTRAS = """
[project]
name = "x"

[project.optional-dependencies]
one = ["pydantic>=2.9,<3.0 ; python_version < '3.15'", "rich"]
all = ["pydantic>=2.9,<3.0 ; python_version < '3.15'", "rich"]
"""
PYTHON_ENTRY = (
    REGISTER.replace("entries:\n", "").replace("pydantic-3", "pydantic-python").replace('"<3.0"', '"python <3.15"')
)


class TestEveryRequirementCarriesItsBounds:
    """An extra and ``all`` repeat a requirement, so a bound can go missing in one of the two."""

    @pytest.fixture
    def extras(self, repo: Path) -> Path:
        write(repo, "pyproject.toml", EXTRAS)
        write(repo, cvl.REGISTER, REGISTER + PYTHON_ENTRY)
        return repo

    def test_two_complete_extras_pass(self, extras: Path, capsys: pytest.CaptureFixture[str]) -> None:
        assert run(extras, capsys) == (0, "check_version_limits: PASS. 2 limits, 2 entries.\n")

    @pytest.mark.parametrize("extra", ["one", "all"])
    @pytest.mark.parametrize(
        ("old", "new", "bound", "entry"),
        [
            (",<3.0", "", "<3.0", "pydantic-3"),
            ("<3.0", "<4.0", "<3.0", "pydantic-3"),
            (" ; python_version < '3.15'", "", "python <3.15", "pydantic-python"),
        ],
    )
    def test_a_bound_missing_in_one_extra_fails(
        self, extras: Path, capsys: pytest.CaptureFixture[str], extra: str, old: str, new: str, bound: str, entry: str
    ) -> None:
        lines = EXTRAS.splitlines(keepends=True)
        changed = "".join(line.replace(old, new) if line.startswith(f"{extra} =") else line for line in lines)
        assert changed != EXTRAS
        write(extras, "pyproject.toml", changed)
        code, out = run(extras, capsys)
        assert code == 1
        assert f'FAIL: pyproject.toml: pydantic in [{extra}] lacks "{bound}" of entry {entry}\n' in out

    def test_a_bound_missing_in_one_of_two_files_fails(self, repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """The other limit of the entry keeps the file in it, so only the requirement itself shows the gap."""
        both = '[project]\ndependencies = ["pydantic<3.0", "click<9"]\n'
        write(repo, "pyproject.toml", both)
        write(repo, "packages/one/pyproject.toml", both.replace("<3.0", ">=2"))
        entry = REGISTER.replace('pydantic: "<3.0"', 'pydantic: "<3.0"\n      click: "<9"')
        write(repo, cvl.REGISTER, entry.replace("[pyproject.toml]", "[pyproject.toml, packages/*/pyproject.toml]"))
        code, out = run(repo, capsys)
        assert code == 1
        assert 'FAIL: packages/one/pyproject.toml: pydantic in dependencies lacks "<3.0" of entry pydantic-3\n' in out

    def test_a_group_and_requires_python_count_too(self, repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
        capped = "[project]\nrequires-python = '>=2.7,<3.0'\n[dependency-groups]\ndev = ['python<3.0']\n"
        write(repo, "pyproject.toml", capped)
        write(repo, cvl.REGISTER, REGISTER.replace("pydantic:", "python:"))
        assert run(repo, capsys)[0] == 0
        write(repo, "pyproject.toml", capped.replace(",<3.0", ""))
        assert 'FAIL: pyproject.toml: python in requires-python lacks "<3.0"' in run(repo, capsys)[1]
        write(repo, "pyproject.toml", capped.replace("python<3.0", "python"))
        assert 'FAIL: pyproject.toml: python in group dev lacks "<3.0"' in run(repo, capsys)[1]

    def test_a_star_asks_for_some_bound(self, repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
        write(repo, cvl.REGISTER, REGISTER.replace('"<3.0"', '"*"'))
        two = "[project]\ndependencies = ['pydantic<9']\n[project.optional-dependencies]\nx = ['pydantic<8']\n"
        write(repo, "pyproject.toml", two)
        assert run(repo, capsys)[0] == 0
        write(repo, "pyproject.toml", two.replace("<8", ">=8"))
        code, out = run(repo, capsys)
        assert code == 1
        assert 'FAIL: pyproject.toml: pydantic in [x] lacks "*" of entry pydantic-3\n' in out

    def test_a_requirement_does_not_repeat_what_tool_uv_holds(
        self, repo: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        uv = "[tool.uv]\noverride-dependencies = ['pydantic>=2.9']\n"
        write(repo, "pyproject.toml", "[project]\ndependencies = ['pydantic']\n" + uv)
        write(repo, cvl.REGISTER, REGISTER.replace('"<3.0"', '"override >=2.9"'))
        assert run(repo, capsys)[0] == 0


def test_a_python_marker_in_an_unreadable_form_is_an_error(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", "[project]\ndependencies = [\"one ; '3.15' > python_version\"]")
    with pytest.raises(ValueError, match="write the marker as python_version"):
        cvl.find_limits(tmp_path)


class TestRepository:
    def test_the_register_matches_the_repository(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, out = run(REPO_ROOT, capsys, date.min)
        assert code == 0, out

    def test_only_the_weekly_run_and_the_release_gate_enforce_the_dates(self) -> None:
        """A date that passes overnight must not stop an unrelated pull request."""
        triggers = {}
        for path in (REPO_ROOT / ".github" / "workflows").glob("*.y*ml"):
            text = path.read_text(encoding="utf-8")
            if re.search(r"^[^#\n]*(--enforce-dates|--scope full)", text, re.MULTILINE):
                triggers[path.name] = yaml.safe_load(text)[True]  # YAML 1.1 reads the key `on` as a boolean
        assert {name: sorted(on) for name, on in triggers.items()} == {
            "release.yml": ["push", "workflow_dispatch"],
            "version-limits-watch.yml": ["schedule", "workflow_dispatch"],
        }
        assert list(triggers["release.yml"]["push"]) == ["tags"]
