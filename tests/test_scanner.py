import hashlib

import pytest

from integrity_checker import scanner
from integrity_checker.scanner import scan_directory


def test_scan_finds_nested_files_with_posix_keys(monitored_dir):
    results = scan_directory(monitored_dir)

    assert set(results) == {"config.txt", "subfolder/nested.txt"}
    assert results["config.txt"]["hash"] == hashlib.sha256(
        b"original configuration\n"
    ).hexdigest()
    assert results["config.txt"]["size"] == len(b"original configuration\n")
    assert results["subfolder/nested.txt"]["size"] == len(b"nested file\n")


def test_scan_ignores_directories(tmp_path):
    directory = tmp_path / "monitored"
    (directory / "empty").mkdir(parents=True)

    assert scan_directory(directory) == {}


def test_scan_accepts_string_path(monitored_dir):
    results = scan_directory(str(monitored_dir))

    assert "config.txt" in results


def test_scan_skips_files_that_cannot_be_hashed(monitored_dir, monkeypatch):
    (monitored_dir / "unreadable.txt").write_text("secret", encoding="utf-8")

    def fake_calculate_hash(file_path, algorithm="sha256"):
        if file_path.name == "unreadable.txt":
            return None
        return "known-hash"

    monkeypatch.setattr(scanner, "calculate_hash", fake_calculate_hash)

    results = scan_directory(monitored_dir)

    assert "unreadable.txt" not in results
    assert results["config.txt"]["hash"] == "known-hash"


@pytest.mark.parametrize("kind", ["missing", "file"])
def test_scan_rejects_invalid_directories(tmp_path, kind):
    target = tmp_path / "not-a-directory"
    if kind == "file":
        target.write_text("data", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid directory"):
        scan_directory(target)
