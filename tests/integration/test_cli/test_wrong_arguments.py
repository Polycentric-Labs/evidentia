"""A value that a command refuses before it does any work is a wrong argument.

``docs/exit-codes.md`` says what that means: exit 2, and nothing was attempted.
The IDs in these commands belong to no record and no token is set, so a command
that looks for the record or connects first answers with 1 and fails its row.
"""

from __future__ import annotations

import re
import shlex
import socket
from datetime import date
from pathlib import Path
from typing import NoReturn

import pytest
from evidentia.cli.main import app
from evidentia_core.exit_codes import ExitCode
from evidentia_core.models.gap import ControlGap, Milestone
from evidentia_core.poam_store import save_poam
from terminal import words
from typer.testing import CliRunner

UNKNOWN = "00000000-0000-4000-8000-000000000000"

# A command line, and what the message names: one option or argument, or all that would do.
type Row = tuple[str, str | tuple[str, ...]]

_WITH_SCHEME = [
    ("collect bitsight", "--base-url"),
    ("collect drata", "--base-url"),
    ("collect github --repo owner/name", "--base-url"),
    ("collect google-workspace", "--base-url"),
    ("collect okta", "--org-url"),
    ("collect securityscorecard", "--base-url"),
    ("collect vanta", "--base-url"),
    ("integrations tableau publish --gaps FILE", "--server-url"),
]
ADDRESSES: list[Row] = [
    *[
        (f"{command} {name} {address}", name)
        for command, name in _WITH_SCHEME
        for address in ("example.com", "ftp://example.com")
    ],
    *[
        (f"{command} {name} {address}", name)
        for command, name in [*_WITH_SCHEME, ("collect databricks", "--workspace-url"), ("collect ocsf", "--input")]
        for address in ("https://", "https://user:secret@", "https://host:secret", "https://[secret")
    ],
    ("integrations tableau publish --gaps FILE --server-url http://example.com", "--server-url"),
]

COLLECT: list[Row] = [
    ("collect github --repo foo", "--repo"),
    ("collect github --repo /name", "--repo"),
    ("collect github --repo owner/", "--repo"),
    ("collect github --repo https://example.com/owner/name", "--repo"),
    ("collect okta --org-url http://example.com", "--org-url"),
    ("collect google-workspace --customer ' '", "--customer"),
    ("collect sql --adapter bogus --connection-uri db.sqlite", "--adapter"),
    *[
        (f"collect sql --adapter {adapter} --connection-uri {uri}", "--connection-uri")
        for adapter in ("postgres", "mysql", "mssql", "oracle")
        for uri in ("''", f"{adapter}://user:secret@host/db")
    ],
    ("collect sql --adapter sqlite --connection-uri ''", "--connection-uri"),
    ("collect sql --adapter sqlite --connection-uri ../outside.db", "--connection-uri"),
    ("collect databricks --workspace-url ''", "--workspace-url"),
    ("collect securityscorecard --portfolio-id ../x", "--portfolio-id"),
    ("collect ocsf --input http://example.com/findings.json", "--input"),
    ("collect nessus --file FILE --cadence-slug bogus", "--cadence-slug"),
    ("collect greenbone --file FILE --cadence-slug bogus", "--cadence-slug"),
]

_REGISTER = "ai-gov register --descriptor DESCRIPTOR --owner o --provider"
_HIGH_IMPACT = f"ai-gov set-high-impact {UNKNOWN} --determination"
_PRACTICE = f"ai-gov set-practice {UNKNOWN} --practice impact_assessment --status"
_WAIVER = "--waiver-issued-by CAIO --waiver-justification reason --waiver-issued-on"
_PHASE = f"ai-gov acquisition set-phase {UNKNOWN} --phase"
AI_GOV: list[Row] = [
    (f"{_REGISTER} p --deployment-status bogus", "--deployment-status"),
    (f"{_REGISTER} ' '", "--provider"),
    ("ai-gov list --tier bogus", "--tier"),
    ("ai-gov show not-an-id", "SYSTEM_ID"),
    ("ai-gov retire not-an-id", "SYSTEM_ID"),
    ("ai-gov update not-an-id --owner o", "SYSTEM_ID"),
    (f"ai-gov update {UNKNOWN}", ("--owner", "--provider", "--deployment-status", "--ssp-reference")),
    (f"ai-gov update {UNKNOWN} --deployment-status bogus", "--deployment-status"),
    (f"ai-gov categorize-fips {UNKNOWN} -c bogus -i low -a low", "--confidentiality"),
    (f"ai-gov categorize-fips {UNKNOWN} -c low -i bogus -a low", "--integrity"),
    (f"ai-gov categorize-fips {UNKNOWN} -c low -i low -a bogus", "--availability"),
    (f"ai-gov set-omb-impact {UNKNOWN} --category bogus", "--category"),
    (f"{_HIGH_IMPACT} bogus", "--determination"),
    (f"{_HIGH_IMPACT} high_impact --basis bogus", "--basis"),
    (f"ai-gov set-practice {UNKNOWN} --practice bogus --status implemented", "--practice"),
    (f"{_PRACTICE} bogus", "--status"),
    (f"{_PRACTICE} implemented --last-reviewed nonsense", "--last-reviewed"),
    (f"{_PRACTICE} waived", "--status"),
    (f"{_PRACTICE} implemented {_WAIVER} 2026-01-01", "--status"),
    (
        f"{_PRACTICE} waived --waiver-issued-by CAIO",
        ("--waiver-issued-on", "--waiver-issued-by", "--waiver-justification"),
    ),
    (f"{_PRACTICE} waived {_WAIVER} nonsense", "--waiver-issued-on"),
    (f"{_PRACTICE} waived {_WAIVER} 2026-01-01 --waiver-certified-on nonsense", "--waiver-certified-on"),
    (f"{_PRACTICE} waived {_WAIVER} 2026-01-01 --waiver-reported-on nonsense", "--waiver-reported-on"),
    ("ai-gov acquisition register name --likely-high-impact bogus", "--likely-high-impact"),
    ("ai-gov acquisition register ' '", "NAME"),
    ("ai-gov acquisition show not-an-id", "ACQUISITION_ID"),
    ("ai-gov acquisition set-phase not-an-id --phase contract_closeout --status complete", "ACQUISITION_ID"),
    (f"{_PHASE} bogus --status complete", "--phase"),
    (f"{_PHASE} contract_closeout --status bogus", "--status"),
    (f"{_PHASE} contract_closeout --status complete --last-reviewed nonsense", "--last-reviewed"),
]

_CHALLENGE = (
    "governance challenge add --subject-model-id m --challenger-email ann@example.com"
    " --challenger-role r --challenge-topic t --challenge-substance s --challenge-date"
)
_METRIC = "governance metrics add --name n --description d --unit u"
_OBSERVE = f"governance metrics observe {UNKNOWN} --observed-at"
GOVERNANCE: list[Row] = [
    (f"{_CHALLENGE} nonsense", "--challenge-date"),
    (f"{_CHALLENGE} 2026-01-01 --resolved-at nonsense", "--resolved-at"),
    (f"{_CHALLENGE} 2026-01-01 --outcome bogus", "--outcome"),
    ("governance challenge list --outcome bogus", "--outcome"),
    ("governance challenge show not-an-id", "CHALLENGE_ID"),
    (f"{_METRIC} --kind bogus --direction higher_is_worse", "--kind"),
    (f"{_METRIC} --kind kri --direction bogus", "--direction"),
    (f"{_OBSERVE} nonsense --value 1", "--observed-at"),
    (f"{_OBSERVE} 2026-01-01 --value nan", "--value"),
    ("governance metrics observe not-an-id --observed-at 2026-01-01 --value 1", "METRIC_ID"),
    ("governance metrics list --kind bogus", "--kind"),
    ("governance metrics show not-an-id", "METRIC_ID"),
    ("governance metrics delete not-an-id --yes", "METRIC_ID"),
    (f"governance workflow advance {UNKNOWN} --step 0 --actor a --new-status bogus", "--new-status"),
    ("governance workflow advance not-an-id --step 0 --actor a --new-status approved", "WORKFLOW_ID"),
    ("governance workflow status not-an-id", "WORKFLOW_ID"),
    ("governance workflow log not-an-id", "WORKFLOW_ID"),
    ("governance workflow delete not-an-id --yes", "WORKFLOW_ID"),
]

_VENDOR = "tprm vendor add --name n --owner o --contract-start-date 2026-01-01"
_QUESTIONNAIRE = f"tprm dd-questionnaire generate --vendor-id {UNKNOWN}"
_INGEST = "tprm dd-questionnaire ingest --questionnaire FILE"
TPRM: list[Row] = [
    ("tprm vendor add --name n --type saas", ("--criticality-tier", "--owner", "--contract-start-date")),
    (f"{_VENDOR} --criticality-tier low --type bogus", "--type"),
    (f"{_VENDOR} --type saas --criticality-tier bogus", "--criticality-tier"),
    (f"{_VENDOR} --type saas --criticality-tier low --region {'x' * 129}", "--region"),
    ("tprm vendor add --from-yaml DESCRIPTOR --type bogus", "--type"),
    ("tprm vendor add --from-yaml DESCRIPTOR --criticality-tier bogus", "--criticality-tier"),
    *[
        (f"{command} {name} bogus", name)
        for command in ("tprm vendor add --from-yaml DESCRIPTOR", f"tprm vendor edit {UNKNOWN}")
        for name in (
            "--contract-end-date",
            "--last-due-diligence-review",
            "--next-review-due",
            "--regulatory-classification",
        )
    ],
    ("tprm vendor add --contract-start-date bogus", "--contract-start-date"),
    ("tprm vendor list --criticality-tier bogus", "--criticality-tier"),
    ("tprm vendor list --type bogus", "--type"),
    ("tprm vendor show not-an-id", "VENDOR_ID"),
    ("tprm vendor edit not-an-id --name n", "VENDOR_ID"),
    ("tprm vendor delete not-an-id --yes", "VENDOR_ID"),
    (f"tprm vendor edit {UNKNOWN}", ("--from-yaml", "--editor")),
    (f"tprm vendor edit {UNKNOWN} --name n --editor", ("--from-yaml", "--editor")),
    (f"tprm vendor edit {UNKNOWN} --from-yaml DESCRIPTOR --editor", ("--from-yaml", "--editor")),
    (f"tprm vendor edit {UNKNOWN} --type bogus", "--type"),
    (f"tprm vendor edit {UNKNOWN} --criticality-tier bogus", "--criticality-tier"),
    ("tprm concentration-report --format bogus", "--format"),
    ("tprm concentration-report --by region,bogus", "--by"),
    ("tprm concentration-report --by ,", "--by"),
    (f"{_QUESTIONNAIRE} --output-format bogus", "--output-format"),
    (f"{_QUESTIONNAIRE} --output-format xlsx", "--output"),
    (f"{_QUESTIONNAIRE} --format bogus", "--format"),
    (f"{_QUESTIONNAIRE} --format sig", "--format"),
    (f"{_QUESTIONNAIRE} --format sig --from-template FILE", "--output"),
    (f"{_QUESTIONNAIRE} --format caiq-lite --from-template FILE --output q.xlsx", "--from-template"),
    ("tprm dd-questionnaire generate --vendor-id not-an-id", "--vendor-id"),
    (f"{_INGEST} --output-format bogus", "--output-format"),
    (f"{_INGEST} --vendor-id not-an-id", "--vendor-id"),
]

_MODEL = "model-risk model add --name n --purpose p --owner o"
MODEL_RISK: list[Row] = [
    ("model-risk model list --tier bogus", "--tier"),
    ("model-risk model list --methodology bogus", "--methodology"),
    ("model-risk model add --name n --tier tier_1", ("--purpose", "--methodology", "--vendor-or-internal", "--owner")),
    (f"{_MODEL} --vendor-or-internal internal --tier tier_1 --methodology bogus", "--methodology"),
    (f"{_MODEL} --methodology llm --tier tier_1 --vendor-or-internal bogus", "--vendor-or-internal"),
    (f"{_MODEL} --methodology llm --vendor-or-internal internal --tier bogus", "--tier"),
    (f"{_MODEL} --methodology llm --vendor-or-internal vendor --tier tier_1", "--vendor-id"),
    (f"{_MODEL} --methodology llm --vendor-or-internal internal --tier tier_1 --vendor-id v", "--vendor-id"),
    ("model-risk model add --from-yaml DESCRIPTOR --vendor-or-internal bogus", "--vendor-or-internal"),
    *[
        (f"{command} {name} bogus", name)
        for command in ("model-risk model add --from-yaml DESCRIPTOR", f"model-risk model edit {UNKNOWN}")
        for name in ("--methodology", "--tier", "--last-validation-date", "--next-validation-due")
    ],
    ("model-risk model show not-an-id", "MODEL_ID"),
    ("model-risk model edit not-an-id --name n", "MODEL_ID"),
    ("model-risk model delete not-an-id --yes", "MODEL_ID"),
    (f"model-risk model edit {UNKNOWN}", ("--from-yaml", "--editor")),
    (f"model-risk model edit {UNKNOWN} --name n --editor", ("--from-yaml", "--editor")),
    ("model-risk doc generate not-an-id", "MODEL_ID"),
    ("model-risk validation-report generate not-an-id", "MODEL_ID"),
]

RETENTION: list[Row] = [
    ("retention set --classification bogus", "--classification"),
    ("retention set --classification generic --retention-period-days -1", "--retention-period-days"),
    ("retention set --classification generic --retention-period-days 99999999", "--retention-period-days"),
    ("retention list --classification bogus", "--classification"),
    ("retention list --lifecycle bogus", "--lifecycle"),
    ("retention show not-an-id", "RETENTION_ID"),
    (f"retention extend {UNKNOWN} --new-lock-until bogus", "--new-lock-until"),
    ("retention extend not-an-id --new-lock-until 2030-01-01", "RETENTION_ID"),
    (f"retention transition {UNKNOWN} --new-stage bogus", "--new-stage"),
    ("retention transition not-an-id --new-stage expired", "RETENTION_ID"),
    ("retention delete not-an-id --yes", "RETENTION_ID"),
]

# The framework of the second row does not exist, so no run of this table can reach a model.
OTHERS: list[Row] = [
    ("explain control AC-2", "--framework"),
    ("explain control AC-2 --framework bogus --format bogus", "--format"),
    ("init --directory NEW --preset bogus", "--preset"),
    ("gap analyze --inventory FILE --output NEW", "--frameworks"),
    ("gap analyze --inventory FILE --output NEW --frameworks ,", "--frameworks"),
    ("gap analyze --inventory FILE --output NEW --format bogus", "--format"),
    ("gap analyze --inventory FILE --output NEW --format sarif --sign-with-sigstore", "--sign-with-sigstore"),
    ("risk generate --context FILE", ("--gaps", "--gap-id")),
    ("risk quantify --scenarios FILE --method bogus", "--method"),
    ("risk quantify --scenarios FILE --method fair-mc --iterations 0", "--iterations"),
    ("catalog import FILE --tier bogus", "--tier"),
    ("integrations jira push --gaps FILE --severity bogus", "--severity"),
    ("integrations jira push --gaps FILE --severity critical,bogus", "--severity"),
    ("integrations jira push --gaps FILE --severity ,", "--severity"),
    ("integrations jira status-map --format bogus", "--format"),
]

ROWS = ADDRESSES + COLLECT + AI_GOV + GOVERNANCE + TPRM + MODEL_RISK + RETENTION + OTHERS

TOKENS = [
    "BITSIGHT_API_TOKEN",
    "DRATA_API_TOKEN",
    "GOOGLE_WORKSPACE_ACCESS_TOKEN",
    "OKTA_API_TOKEN",
    "SECURITYSCORECARD_API_TOKEN",
    "VANTA_API_TOKEN",
]


@pytest.fixture(autouse=True)
def empty_place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Work in a folder without records, where no command finds a token."""
    monkeypatch.chdir(tmp_path)
    for store in (
        "AI_ACQUISITION",
        "AI_REGISTRY",
        "CHALLENGE_STORE",
        "EVIDENCE_STORE",
        "GAP_STORE",
        "METRIC_STORE",
        "MODEL_STORE",
        "POAM_STORE",
        "RETENTION_STORE",
        "VENDOR_STORE",
        "WORKFLOW_STORE",
    ):
        monkeypatch.setenv(f"EVIDENTIA_{store}_DIR", str(tmp_path / store))
    monkeypatch.setenv("EVIDENTIA_CATALOG_DIR", str(tmp_path / "CATALOG"))
    for name in TOKENS:
        monkeypatch.delenv(name, raising=False)
    for adapter in ("POSTGRES", "MYSQL", "MSSQL", "ORACLE"):
        monkeypatch.delenv(f"EVIDENTIA_{adapter}_PASSWORD", raising=False)
    (tmp_path / "FILE").write_text("not what any command expects", encoding="utf-8")
    (tmp_path / "DESCRIPTOR").write_text("{name: chatbot, purpose: Answers questions}", encoding="utf-8")
    return tmp_path


def _files(folder: Path) -> list[Path]:
    return sorted(folder.rglob("*"))


@pytest.mark.parametrize(("command", "named"), [pytest.param(*row, id=row[0]) for row in ROWS])
def test_a_wrong_argument_is_named_and_nothing_is_attempted(
    command: str, named: str | tuple[str, ...], empty_place: Path
) -> None:
    before = _files(empty_place)

    result = CliRunner().invoke(app, shlex.split(command))

    named = named if isinstance(named, str) else " / ".join(map(repr, named))
    assert (result.exit_code, result.stdout) == (ExitCode.USAGE, ""), (result.exception, result.output)
    assert f"Invalid value for {named}: " in words(result.stderr)
    assert "secret" not in result.output
    assert _files(empty_place) == before


@pytest.mark.parametrize(
    ("command", "host"),
    [
        *[
            (f"{command} {name} http://example.com", "example.com")
            for command, name in _WITH_SCHEME
            if name == "--base-url"
        ],
        ("collect databricks --workspace-url example.com", "example.com"),
        ("collect github --repo owner/name --base-url ''", "api.github.com"),
    ],
)
def test_an_address_that_can_work_is_looked_up(command: str, host: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Databricks takes a name without a scheme, the others take plain HTTP, and an empty value means the default."""
    looked_up = set()

    def lookup(name: str, *_args: object, **_options: object) -> NoReturn:
        looked_up.add(name)
        raise socket.gaierror

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    for name in TOKENS:
        monkeypatch.setenv(name, "x")

    CliRunner().invoke(app, shlex.split(command))

    assert looked_up == {host}


# These two groups print their message themselves. POAM and MILESTONE stand for the IDs of stored records.
_ADD_MILESTONE = "poam milestone add POAM --description d"
OWN_MESSAGE = [
    "poam list --severity",
    "poam calendar --today",
    "poam update POAM --status",
    f"{_ADD_MILESTONE} --target-date",
    f"{_ADD_MILESTONE} --target-date 2026-01-01 --status",
    "poam milestone update POAM MILESTONE --status",
    "conmon check --state-file STATE --today",
    "conmon health --state-file STATE --today",
    "conmon next nist-800-53-rev5-ca7 --last-completed",
    "conmon series nist-800-53-rev5-ca7 --since",
    "conmon series nist-800-53-rev5-ca7 --until",
    "conmon mark-completed nist-800-53-rev5-ca7 --state-file STATE --when",
    "conmon ksi --status-file KSI --out NEW --last-updated",
]
MADE_UP = re.compile("(bogus|nonsense)$")
WITHOUT_VALUE = [*OWN_MESSAGE, *(MADE_UP.sub("", command) for command, _ in ROWS if MADE_UP.search(command))]


@pytest.mark.parametrize(
    ("command", "option"),
    [
        (f"poam update {UNKNOWN} --status bogus", "--status"),
        (f"poam milestone update {UNKNOWN} {UNKNOWN} --status bogus", "--status"),
        (f"poam milestone update {UNKNOWN} {UNKNOWN} --target-date bogus", "--target-date"),
    ],
)
def test_a_poam_value_is_judged_before_the_record_is_looked_for(command: str, option: str, empty_place: Path) -> None:
    before = _files(empty_place)

    result = CliRunner().invoke(app, shlex.split(command))

    assert result.exit_code == ExitCode.USAGE, (result.exception, result.output)
    shown = words(result.output)
    assert option in shown
    assert "No POA&M" not in shown
    assert _files(empty_place) == before


KSI_STATUS = """\
certification_package_overview_uri: https://provider.example/cpo.json
document_version: 1.0.0
source: tests
indicators: {KSI-CED-RAT: {implementation: [Training every quarter.]}}
"""


@pytest.fixture
def stored(empty_place: Path) -> dict[str, str]:
    poam = ControlGap(
        framework="nist-800-53-rev5",
        control_id="AC-2",
        control_title="Account Management",
        control_description="Manage system accounts.",
        gap_severity="high",
        implementation_status="missing",
        gap_description="No process.",
        remediation_guidance="Write one.",
        implementation_effort="medium",
        poam_milestones=[Milestone(target_date=date(2026, 1, 1), description="One")],
    )
    save_poam(poam)
    (empty_place / "STATE").write_text("nist-800-53-rev5-ca7: 2026-01-01\n", encoding="utf-8")
    (empty_place / "KSI").write_text(KSI_STATUS, encoding="utf-8")
    return {"POAM": poam.id, "MILESTONE": poam.poam_milestones[0].id}


@pytest.mark.parametrize("value", ["[/]", "[red]x[/red]"])
@pytest.mark.parametrize("command", WITHOUT_VALUE)
def test_the_message_shows_the_value_as_it_was_typed(command: str, value: str, stored: dict[str, str]) -> None:
    """Rich reads both values as markup: the first stops the command, the second becomes an x."""
    result = CliRunner().invoke(app, [*(stored.get(word, word) for word in shlex.split(command)), value])
    assert result.exit_code == ExitCode.USAGE, (result.exception, result.output)
    shown = words(result.output).lower()  # "catalog import" shows a tier in capitals
    assert value in shown
    assert "'x'" not in shown
