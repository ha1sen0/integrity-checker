import json
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_FILE = PROJECT_ROOT / "config" / "config.json"


def load_config():
    if not CONFIG_FILE.is_file():
        raise FileNotFoundError(
            f"Configuration file not found: {CONFIG_FILE}"
        )

    try:
        with CONFIG_FILE.open("r", encoding="utf-8") as file:
            config = json.load(file)
    except json.JSONDecodeError as error:
        raise ValueError(
            f"Invalid JSON configuration: {error}"
        ) from error

    required_settings = [
        "monitored_directory",
        "hash_algorithm",
        "scan_interval",
        "database",
        "log_file",
        "report_directory"
    ]

    missing_settings = [
        setting for setting in required_settings
        if setting not in config
    ]

    if missing_settings:
        raise ValueError(
            f"Missing configuration settings: {missing_settings}"
        )

    if not isinstance(config["scan_interval"], int) or config["scan_interval"] <= 0:
        raise ValueError("scan_interval must be a positive integer.")

    if config["hash_algorithm"].lower() != "sha256":
        raise ValueError("Only SHA-256 is currently supported.")

    path_settings = [
        "monitored_directory",
        "database",
        "log_file",
        "report_directory"
    ]

    for setting in path_settings:
        path = Path(config[setting])

        if not path.is_absolute():
            path = PROJECT_ROOT / path

        config[setting] = path

    return config