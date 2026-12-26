import json
import os
from pathlib import Path

ENV_CONFIG_PATH = "INTEGRITY_CHECKER_CONFIG"
DEFAULT_CONFIG_RELATIVE_PATH = Path("config") / "config.json"

REQUIRED_SETTINGS = (
    "monitored_directory",
    "hash_algorithm",
    "scan_interval",
    "database",
    "log_file",
    "report_directory",
)

STRING_SETTINGS = (
    "monitored_directory",
    "hash_algorithm",
    "database",
    "log_file",
    "report_directory",
)

PATH_SETTINGS = (
    "monitored_directory",
    "database",
    "log_file",
    "report_directory",
)


def resolve_config_path(config_path=None):
    """Return the absolute path of the configuration file to load."""
    if config_path is not None:
        return Path(config_path).expanduser().resolve()

    env_path = os.environ.get(ENV_CONFIG_PATH)
    if env_path:
        return Path(env_path).expanduser().resolve()

    return (Path.cwd() / DEFAULT_CONFIG_RELATIVE_PATH).resolve()


def load_config(config_path=None):
    """Load, validate, and normalize the configuration.

    Relative paths in the configuration are resolved against the current
    working directory so the tool behaves the same from cron, a service
    manager, or an interactive shell.
    """
    path = resolve_config_path(config_path)

    if not path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    try:
        with path.open("r", encoding="utf-8") as file:
            config = json.load(file)
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid JSON configuration: {error}") from error

    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object.")

    missing_settings = [setting for setting in REQUIRED_SETTINGS if setting not in config]
    if missing_settings:
        raise ValueError(f"Missing configuration settings: {missing_settings}")

    interval = config["scan_interval"]
    if isinstance(interval, bool) or not isinstance(interval, int) or interval <= 0:
        raise ValueError("scan_interval must be a positive integer.")

    for setting in STRING_SETTINGS:
        value = config[setting]
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{setting} must be a non-empty string.")

    if config["hash_algorithm"].lower() != "sha256":
        raise ValueError("Only SHA-256 is currently supported.")
    config["hash_algorithm"] = "sha256"

    base_directory = Path.cwd()
    for setting in PATH_SETTINGS:
        value = Path(config[setting]).expanduser()
        if not value.is_absolute():
            value = base_directory / value
        config[setting] = value.resolve()

    return config
