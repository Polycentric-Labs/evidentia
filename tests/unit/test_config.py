"""Tests for the v0.2.1 ``evidentia.yaml`` config loader."""

from __future__ import annotations

import logging
import warnings
from pathlib import Path
from typing import Any

import pytest
import yaml
from evidentia.config import (
    EvidentiaConfig,
    _expand_env_vars,
    find_config_file,
    get_default,
    load_config,
)
from evidentia_core.config import llm_settings
from pydantic import ValidationError


def _write_yaml(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    # Clear the per-path LRU cache so successive tests see fresh contents
    from evidentia.config import _load_config_cached

    _load_config_cached.cache_clear()
    return path


# -----------------------------------------------------------------------------
# find_config_file — discovery walk
# -----------------------------------------------------------------------------


def test_find_config_finds_file_in_cwd(tmp_path: Path) -> None:
    cfg = tmp_path / "evidentia.yaml"
    cfg.write_text("organization: Test")
    assert find_config_file(start=tmp_path) == cfg


def test_find_config_walks_to_parent(tmp_path: Path) -> None:
    """CWD has no config, but parent does — should find it."""
    child = tmp_path / "child"
    child.mkdir()
    (tmp_path / "evidentia.yaml").write_text("organization: Parent")
    found = find_config_file(start=child)
    assert found == (tmp_path / "evidentia.yaml")


def test_find_config_returns_none_when_missing(tmp_path: Path) -> None:
    """No config in tree = None, not an exception."""
    deep = tmp_path / "a" / "b" / "c"
    deep.mkdir(parents=True)
    # stop_at bounds the walk to tmp_path, so a stray ancestor config
    # (e.g. ~/evidentia.yaml — pytest tmp dirs live under $HOME) can't
    # leak in and make this non-deterministic.
    result = find_config_file(start=deep, stop_at=tmp_path)
    assert result is None


# -----------------------------------------------------------------------------
# load_config — schema validation and precedence
# -----------------------------------------------------------------------------


def test_load_config_none_when_no_file() -> None:
    """load_config() with an explicit non-existent path returns defaults."""
    cfg = load_config()  # may or may not find one, depending on CWD
    assert isinstance(cfg, EvidentiaConfig)


def test_load_config_happy_path(tmp_path: Path) -> None:
    path = _write_yaml(
        tmp_path / "evidentia.yaml",
        "organization: Acme\nsystem_name: Portal\nframeworks:\n  - nist-800-53-rev5-moderate\n",
    )
    cfg = load_config(path)
    assert cfg.organization == "Acme"
    assert cfg.system_name == "Portal"
    assert cfg.frameworks == ["nist-800-53-rev5-moderate"]
    assert cfg.source_path == path


def test_load_config_empty_yaml_yields_defaults(tmp_path: Path) -> None:
    """Empty YAML should not crash — all fields default to None/empty."""
    path = _write_yaml(tmp_path / "evidentia.yaml", "")
    cfg = load_config(path)
    assert cfg.organization is None
    assert cfg.frameworks == []


def test_load_config_legacy_nested_frameworks_default(tmp_path: Path) -> None:
    """Legacy v0.2.0 `frameworks.default: [...]` shape emits deprecation warning but works."""
    path = _write_yaml(
        tmp_path / "evidentia.yaml",
        "frameworks:\n  default:\n    - soc2-tsc\n    - nist-800-53-mod\n",
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        cfg = load_config(path)
    deprecation = [w for w in caught if issubclass(w.category, DeprecationWarning)]
    assert deprecation, "Expected DeprecationWarning for legacy frameworks.default shape"
    assert cfg.frameworks == ["soc2-tsc", "nist-800-53-mod"]


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        ("soc2-tsc", ["soc2-tsc"]),
        ("soc2-tsc, nist-800-53-mod", ["soc2-tsc", "nist-800-53-mod"]),
        ("{default: soc2-tsc}", ["soc2-tsc"]),
        ("{default: }", []),
        ("", []),
    ],
)
@pytest.mark.filterwarnings("ignore:Legacy:DeprecationWarning")
def test_load_config_takes_frameworks_as_text(tmp_path: Path, written: str, expected: list[str]) -> None:
    """One name, or several with commas as in ``--frameworks``. It is not a list of letters."""
    path = _write_yaml(tmp_path / "evidentia.yaml", f"frameworks: {written}\n")
    assert load_config(path).frameworks == expected


@pytest.mark.parametrize("written", ["800", "[800]", "{default: 800}"])
@pytest.mark.filterwarnings("ignore:Legacy:DeprecationWarning")
def test_load_config_refuses_a_number_as_framework(tmp_path: Path, written: str) -> None:
    path = _write_yaml(tmp_path / "evidentia.yaml", f"frameworks: {written}\n")
    with pytest.raises(ValidationError, match="frameworks"):
        load_config(path)


def test_load_config_warns_on_large_framework_set(tmp_path: Path) -> None:
    """> 5 frameworks emits UserWarning at load time."""
    many = "\n".join(f"  - fw{i}" for i in range(7))
    path = _write_yaml(tmp_path / "evidentia.yaml", f"frameworks:\n{many}\n")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        load_config(path)
    user_warns = [w for w in caught if issubclass(w.category, UserWarning)]
    assert user_warns, "Expected UserWarning for 7-framework config"


def test_load_config_extra_keys_are_allowed(tmp_path: Path) -> None:
    """Legacy v0.2.0 keys (storage, logging) don't cause validation errors."""
    path = _write_yaml(
        tmp_path / "evidentia.yaml",
        "organization: Acme\nstorage:\n  type: file\nlogging:\n  level: INFO\n",
    )
    cfg = load_config(path)  # must not raise
    assert cfg.organization == "Acme"


def test_load_config_malformed_yaml_raises(tmp_path: Path) -> None:
    """Non-dict YAML at top level is a clear error."""
    path = _write_yaml(tmp_path / "evidentia.yaml", "- just a list\n- of items\n")
    with pytest.raises(ValueError, match="YAML mapping"):
        load_config(path)


# -----------------------------------------------------------------------------
# _expand_env_vars — string interpolation
# -----------------------------------------------------------------------------


def test_expand_env_vars_simple(monkeypatch) -> None:
    monkeypatch.setenv("MY_VAR", "hello")
    assert _expand_env_vars("Value is ${MY_VAR}") == "Value is hello"


def test_expand_env_vars_missing_left_intact(monkeypatch) -> None:
    """If env var doesn't exist, leave the ${VAR} placeholder in place."""
    monkeypatch.delenv("MISSING_VAR", raising=False)
    assert _expand_env_vars("${MISSING_VAR}/path") == "${MISSING_VAR}/path"


def test_expand_env_vars_recursive(monkeypatch) -> None:
    """Interpolation walks nested dicts and lists."""
    monkeypatch.setenv("ORG", "Acme")
    data = {
        "a": "${ORG} Corp",
        "b": ["first", "${ORG}"],
        "c": {"nested": "${ORG}/portal"},
    }
    result = _expand_env_vars(data)
    assert result == {
        "a": "Acme Corp",
        "b": ["first", "Acme"],
        "c": {"nested": "Acme/portal"},
    }


def test_expand_env_vars_in_config(tmp_path: Path, monkeypatch) -> None:
    """Full load_config pipeline expands ${} in any string value."""
    monkeypatch.setenv("SPECIAL_ORG", "Specialized Industries")
    path = _write_yaml(tmp_path / "evidentia.yaml", "organization: ${SPECIAL_ORG}\n")
    cfg = load_config(path)
    assert cfg.organization == "Specialized Industries"


# -----------------------------------------------------------------------------
# get_default — precedence chain
# -----------------------------------------------------------------------------


def test_get_default_cli_wins_over_env_and_yaml(monkeypatch) -> None:
    cfg = EvidentiaConfig(organization="YamlOrg")
    monkeypatch.setenv("CB_TEST_ORG", "EnvOrg")
    assert get_default(cfg, "CliOrg", "organization", env_var="CB_TEST_ORG") == "CliOrg"


def test_get_default_env_wins_over_yaml(monkeypatch) -> None:
    cfg = EvidentiaConfig(organization="YamlOrg")
    monkeypatch.setenv("CB_TEST_ORG", "EnvOrg")
    assert get_default(cfg, None, "organization", env_var="CB_TEST_ORG") == "EnvOrg"


def test_get_default_yaml_used_when_cli_and_env_empty(monkeypatch) -> None:
    cfg = EvidentiaConfig(organization="YamlOrg")
    monkeypatch.delenv("CB_TEST_ORG", raising=False)
    assert get_default(cfg, None, "organization", env_var="CB_TEST_ORG") == "YamlOrg"


def test_get_default_falls_through_to_builtin_default(monkeypatch) -> None:
    cfg = EvidentiaConfig()  # no org set
    monkeypatch.delenv("CB_TEST_ORG", raising=False)
    assert get_default(cfg, None, "organization", env_var="CB_TEST_ORG", builtin_default="Default") == "Default"


def test_get_default_empty_string_treated_as_empty() -> None:
    """Empty CLI value (explicit '') should fall through to yaml."""
    cfg = EvidentiaConfig(organization="YamlOrg")
    assert get_default(cfg, "", "organization") == "YamlOrg"


def test_get_default_dotted_yaml_path() -> None:
    """Nested attribute paths like 'llm.model' work."""
    cfg = EvidentiaConfig()
    cfg.llm.model = "claude-opus-4"  # type: ignore[attr-defined]
    assert get_default(cfg, None, "llm.model") == "claude-opus-4"


def test_get_default_nonexistent_path_returns_builtin() -> None:
    cfg = EvidentiaConfig()
    assert get_default(cfg, None, "nonexistent.key", builtin_default="fallback") == "fallback"


# -----------------------------------------------------------------------------
# llm_settings: the model and the temperature of a call
# -----------------------------------------------------------------------------

FILE = {"model": "ollama/file", "temperature": 0.3}
VARIABLES = {"EVIDENTIA_LLM_MODEL": "ollama/variable", "EVIDENTIA_LLM_TEMPERATURE": "0.4"}


@pytest.mark.parametrize(
    ("chosen", "variables", "in_the_file", "expected"),
    [
        pytest.param({}, {}, {}, (None, None), id="nothing"),
        pytest.param({}, {}, FILE, ("ollama/file", 0.3), id="file"),
        pytest.param({}, VARIABLES, FILE, ("ollama/variable", 0.4), id="variables"),
        pytest.param({"model": "ollama/chosen", "temperature": 0.5}, VARIABLES, FILE, ("ollama/chosen", 0.5), id="all"),
        pytest.param({"model": "ollama/chosen"}, {}, FILE, ("ollama/chosen", 0.3), id="each-on-its-own"),
        pytest.param({"temperature": 0.0}, VARIABLES, FILE, ("ollama/variable", 0.0), id="zero-chosen"),
        pytest.param({}, {}, {"temperature": 0.0}, (None, 0.0), id="zero-in-the-file"),
        pytest.param({}, dict.fromkeys(VARIABLES, ""), FILE, ("ollama/file", 0.3), id="empty-variables"),
        pytest.param({}, {"EVIDENTIA_LLM_TEMPERATURE": "warm"}, FILE, ("ollama/file", 0.3), id="no-number"),
    ],
)
def test_llm_settings_take_the_nearest_source(
    monkeypatch, chosen: dict, variables: dict, in_the_file: dict, expected: tuple[str | None, float | None]
) -> None:
    for name in VARIABLES:
        monkeypatch.delenv(name, raising=False)
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    assert llm_settings(EvidentiaConfig(llm=in_the_file), **chosen) == expected


# -----------------------------------------------------------------------------
# Audit events
# -----------------------------------------------------------------------------


def _config_events(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    records = [record.ecs_record for record in caplog.records if hasattr(record, "ecs_record")]
    return [record for record in records if record["event"]["action"].startswith("evidentia.config.")]


def test_reading_the_file_is_recorded_once_for_each_process(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger="evidentia.config")
    path = _write_yaml(tmp_path / "evidentia.yaml", "organization: Acme\n")
    load_config(path)
    load_config(path)
    (event,) = _config_events(caplog)
    assert event["event"]["action"] == "evidentia.config.loaded"
    assert event["evidentia"] == {"config_file": str(path)}


@pytest.mark.parametrize(
    ("content", "error"),
    [
        ("organization: ['${SOME_VALUE}']\n", ValidationError),
        ("- ${SOME_VALUE}\n", ValueError),
        ("organization: {${SOME_VALUE}\n", yaml.YAMLError),
    ],
)
def test_an_invalid_file_is_recorded_without_its_content(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    content: str,
    error: type[Exception],
) -> None:
    monkeypatch.setenv("SOME_VALUE", "not-for-the-log")
    path = _write_yaml(tmp_path / "evidentia.yaml", content)
    with pytest.raises(error) as raised:
        load_config(path)
    (event,) = _config_events(caplog)
    assert event["event"]["action"] == "evidentia.config.invalid"
    assert event["event"]["outcome"] == "failure"
    assert event["evidentia"] == {"config_file": str(path)}
    assert event["error"] == {"type": raised.type.__name__}
    assert "not-for-the-log" not in str(event)
    assert "SOME_VALUE" not in str(event)


@pytest.mark.parametrize(
    ("option", "variable", "source"),
    [("option-model", None, "command_line"), (None, "variable-model", "environment")],
)
def test_an_override_is_recorded_without_its_value(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    option: str | None,
    variable: str | None,
    source: str,
) -> None:
    caplog.set_level(logging.DEBUG, logger="evidentia.config")
    monkeypatch.delenv("EVIDENTIA_LLM_MODEL", raising=False)
    if variable:
        monkeypatch.setenv("EVIDENTIA_LLM_MODEL", variable)
    config = EvidentiaConfig.model_validate({"llm": {"model": "file-model"}})
    assert get_default(config, option, "llm.model", env_var="EVIDENTIA_LLM_MODEL") == (option or variable)
    (event,) = _config_events(caplog)
    assert event["event"]["action"] == "evidentia.config.override_applied"
    assert event["evidentia"] == {"setting": "llm.model", "source": source}
    assert "-model" not in str(event)


def test_a_value_that_overrides_nothing_is_not_recorded(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger="evidentia.config")
    same = EvidentiaConfig.model_validate({"organization": "Acme"})
    assert get_default(same, "Acme", "organization") == "Acme"
    assert get_default(EvidentiaConfig(), "Acme", "organization") == "Acme"
    assert get_default(same, None, "organization") == "Acme"
    assert _config_events(caplog) == []


@pytest.mark.parametrize(
    ("option", "variable", "in_the_file", "source"),
    [
        pytest.param(0.5, "0.4", 0.3, "command_line", id="option"),
        pytest.param(None, "0.4", 0.0, "environment", id="variable"),
        pytest.param(0.3, None, 0.3, None, id="same"),
        pytest.param(0.5, None, None, None, id="nothing-in-the-file"),
        pytest.param(None, "warm", 0.3, None, id="no-number"),
    ],
)
def test_an_override_of_the_temperature_is_recorded(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    option: float | None,
    variable: str | None,
    in_the_file: float | None,
    source: str | None,
) -> None:
    caplog.set_level(logging.DEBUG, logger="evidentia.config")
    for name in VARIABLES:
        monkeypatch.delenv(name, raising=False)
    if variable is not None:
        monkeypatch.setenv("EVIDENTIA_LLM_TEMPERATURE", variable)
    llm_settings(EvidentiaConfig.model_validate({"llm": {"temperature": in_the_file}}), temperature=option)
    recorded = [event["evidentia"] for event in _config_events(caplog)]
    assert recorded == ([{"setting": "llm.temperature", "source": source}] if source else [])
