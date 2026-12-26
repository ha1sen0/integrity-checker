import json
from pathlib import Path

import pytest

from integrity_checker.configuration import (
    ENV_CONFIG_PATH,
    load_config,
    resolve_config_path,
)

DEFAULT_CONFIG = {
    "monitored_directory": "monitored",
    "hash_algorithm": "sha256",
    "scan_interval": 60,
    "database": "database/baseline.db",
    "log_file": "logs/security.log",
    "report_directory": "reports",
}


def write_config(directory, **overrides):
    config = dict(DEFAULT_CONFIG)
    config.update(overrides)
    path = directory / "config" / "config.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    monkeypatch.delenv(ENV_CONFIG_PATH, raising=False)


def test_default_config_is_resolved_from_cwd(tmp_path, monkeypatch):
    config_path = write_config(tmp_path)
    monkeypatch.chdir(tmp_path)

    assert resolve_config_path() == config_path.resolve()


def test_env_var_overrides_default_config(monkeypatch, tmp_path):
    custom = tmp_path / "elsewhere" / "custom.json"
    monkeypatch.setenv(ENV_CONFIG_PATH, str(custom))
    monkeypatch.chdir(tmp_path)

    assert resolve_config_path() == custom.resolve()


def test_explicit_path_wins_over_env_var(monkeypatch, tmp_path):
    monkeypatch.setenv(ENV_CONFIG_PATH, str(tmp_path / "env.json"))
    explicit = tmp_path / "explicit.json"

    assert resolve_config_path(explicit) == explicit.resolve()


def test_relative_paths_are_resolved_from_cwd(tmp_path, monkeypatch):
    config_path = write_config(tmp_path)
    workdir = tmp_path / "runtime"
    workdir.mkdir()
    monkeypatch.chdir(workdir)

    config = load_config(config_path)

    for setting in ("monitored_directory", "database", "log_file", "report_directory"):
        assert config[setting].is_absolute()
        assert config[setting].is_relative_to(workdir)

    assert config["scan_interval"] == 60
    assert config["hash_algorithm"] == "sha256"


def test_absolute_paths_are_kept(tmp_path, sample_config):
    config_path = tmp_path / "config" / "config.json"
    config_path.parent.mkdir()
    config_path.write_text(json.dumps(sample_config), encoding="utf-8")

    config = load_config(config_path)

    assert config["database"] == Path(sample_config["database"])
    assert config["monitored_directory"] == Path(sample_config["monitored_directory"])


def test_hash_algorithm_is_case_insensitive(tmp_path):
    config_path = write_config(tmp_path, hash_algorithm="SHA256")

    assert load_config(config_path)["hash_algorithm"] == "sha256"


def test_missing_config_file(tmp_path):
    with pytest.raises(FileNotFoundError, match="Configuration file not found"):
        load_config(tmp_path / "missing.json")


def test_invalid_json(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{not valid json", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid JSON configuration"):
        load_config(path)


def test_non_object_json(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("[1, 2, 3]", encoding="utf-8")

    with pytest.raises(ValueError, match="must be a JSON object"):
        load_config(path)


def test_missing_settings_are_reported(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"scan_interval": 60}), encoding="utf-8")

    with pytest.raises(ValueError, match="Missing configuration settings"):
        load_config(path)


@pytest.mark.parametrize("bad_interval", [0, -5, "60", 60.5, None, True])
def test_scan_interval_must_be_a_positive_integer(tmp_path, bad_interval):
    config_path = write_config(tmp_path, scan_interval=bad_interval)

    with pytest.raises(ValueError, match="scan_interval must be a positive integer"):
        load_config(config_path)


def test_unsupported_hash_algorithm(tmp_path):
    config_path = write_config(tmp_path, hash_algorithm="md5")

    with pytest.raises(ValueError, match="Only SHA-256 is currently supported"):
        load_config(config_path)


@pytest.mark.parametrize(
    ("setting", "bad_value"),
    [
        ("database", ""),
        ("log_file", "   "),
        ("monitored_directory", 123),
        ("report_directory", None),
    ],
)
def test_string_settings_must_be_non_empty_strings(tmp_path, setting, bad_value):
    config_path = write_config(tmp_path, **{setting: bad_value})

    with pytest.raises(ValueError, match=f"{setting} must be a non-empty string"):
        load_config(config_path)
