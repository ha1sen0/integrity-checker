import hashlib
import json

import pytest


@pytest.fixture
def monitored_dir(tmp_path):
    directory = tmp_path / "monitored"
    directory.mkdir()
    (directory / "config.txt").write_bytes(b"original configuration\n")
    subfolder = directory / "subfolder"
    subfolder.mkdir()
    (subfolder / "nested.txt").write_bytes(b"nested file\n")
    return directory


@pytest.fixture
def sample_config(tmp_path, monitored_dir):
    return {
        "monitored_directory": str(monitored_dir),
        "hash_algorithm": "sha256",
        "scan_interval": 60,
        "database": str(tmp_path / "database" / "baseline.db"),
        "log_file": str(tmp_path / "logs" / "security.log"),
        "report_directory": str(tmp_path / "reports"),
    }


@pytest.fixture
def config_file(tmp_path, sample_config):
    path = tmp_path / "config" / "config.json"
    path.parent.mkdir()
    path.write_text(json.dumps(sample_config), encoding="utf-8")
    return path


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
