import sqlite3

import pytest

from integrity_checker.baseline import (
    baseline_exists,
    create_baseline,
    get_baseline,
    initialize_database,
)

SAMPLE_SCAN = {
    "config.txt": {"hash": "hash-a", "size": 10},
    "subfolder/nested.txt": {"hash": "hash-b", "size": 20},
}


@pytest.fixture
def database_path(tmp_path):
    return tmp_path / "state" / "baseline.db"


def test_initialize_database_creates_file_and_table(database_path):
    initialize_database(database_path)

    assert database_path.is_file()
    with sqlite3.connect(database_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    assert "files" in tables


def test_baseline_does_not_exist_before_creation(database_path):
    assert baseline_exists(database_path) is False


def test_create_and_read_baseline(database_path):
    total = create_baseline(database_path, SAMPLE_SCAN)

    assert total == 2
    assert baseline_exists(database_path) is True

    baseline = get_baseline(database_path)
    assert set(baseline) == {"config.txt", "subfolder/nested.txt"}
    assert baseline["config.txt"]["hash"] == "hash-a"
    assert baseline["config.txt"]["size"] == 10
    assert baseline["config.txt"]["recorded_at"].endswith("+00:00")
    assert baseline["subfolder/nested.txt"]["hash"] == "hash-b"


def test_get_baseline_on_new_database_is_empty(database_path):
    assert get_baseline(database_path) == {}


def test_create_baseline_refuses_empty_scan(database_path):
    with pytest.raises(ValueError, match="Cannot create an empty baseline"):
        create_baseline(database_path, {})


def test_create_baseline_refuses_to_overwrite(database_path):
    create_baseline(database_path, SAMPLE_SCAN)

    with pytest.raises(RuntimeError, match="already exists"):
        create_baseline(database_path, {"other.txt": {"hash": "hash-c", "size": 1}})

    assert set(get_baseline(database_path)) == {"config.txt", "subfolder/nested.txt"}
