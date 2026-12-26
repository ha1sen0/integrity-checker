from integrity_checker.detector import detect_changes

BASELINE = {
    "config.txt": {"hash": "hash-config", "size": 10},
    "deleted.txt": {"hash": "hash-deleted", "size": 5},
    "nested/same.txt": {"hash": "hash-same", "size": 7},
}


def test_no_changes():
    current = {
        "config.txt": {"hash": "hash-config", "size": 10},
        "deleted.txt": {"hash": "hash-deleted", "size": 5},
        "nested/same.txt": {"hash": "hash-same", "size": 7},
    }

    assert detect_changes(BASELINE, current) == []


def test_modified_file_reports_high_severity_and_new_hash():
    current = {
        "config.txt": {"hash": "hash-tampered", "size": 12},
        "deleted.txt": {"hash": "hash-deleted", "size": 5},
        "nested/same.txt": {"hash": "hash-same", "size": 7},
    }

    events = detect_changes(BASELINE, current)

    assert events == [
        {
            "file": "config.txt",
            "event": "MODIFIED",
            "severity": "HIGH",
            "hash": "hash-tampered",
        }
    ]


def test_deleted_file_reports_high_severity():
    current = {
        "config.txt": {"hash": "hash-config", "size": 10},
        "nested/same.txt": {"hash": "hash-same", "size": 7},
    }

    events = detect_changes(BASELINE, current)

    assert events == [
        {
            "file": "deleted.txt",
            "event": "DELETED",
            "severity": "HIGH",
            "hash": None,
        }
    ]


def test_new_file_reports_medium_severity():
    current = {
        "config.txt": {"hash": "hash-config", "size": 10},
        "deleted.txt": {"hash": "hash-deleted", "size": 5},
        "nested/same.txt": {"hash": "hash-same", "size": 7},
        "nested/new.txt": {"hash": "hash-new", "size": 3},
    }

    events = detect_changes(BASELINE, current)

    assert events == [
        {
            "file": "nested/new.txt",
            "event": "NEW",
            "severity": "MEDIUM",
            "hash": "hash-new",
        }
    ]


def test_size_only_change_is_not_an_event():
    current = {
        "config.txt": {"hash": "hash-config", "size": 999},
        "deleted.txt": {"hash": "hash-deleted", "size": 5},
        "nested/same.txt": {"hash": "hash-same", "size": 7},
    }

    assert detect_changes(BASELINE, current) == []


def test_multiple_changes_are_reported_in_deterministic_order():
    current = {
        "config.txt": {"hash": "hash-tampered", "size": 12},
        "nested/same.txt": {"hash": "hash-same", "size": 7},
        "added.txt": {"hash": "hash-added", "size": 1},
    }

    events = detect_changes(BASELINE, current)

    assert [(event["event"], event["file"]) for event in events] == [
        ("DELETED", "deleted.txt"),
        ("NEW", "added.txt"),
        ("MODIFIED", "config.txt"),
    ]
