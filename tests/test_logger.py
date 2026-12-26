from integrity_checker.logger import log_events

EVENTS = [
    {"file": "config.txt", "event": "MODIFIED", "severity": "HIGH", "hash": "h1"},
    {"file": "deleted.txt", "event": "DELETED", "severity": "HIGH", "hash": None},
    {"file": "new.txt", "event": "NEW", "severity": "MEDIUM", "hash": "h2"},
]


def test_log_events_writes_to_configured_file(tmp_path):
    log_file = tmp_path / "nested" / "logs" / "security.log"

    log_events(EVENTS, log_file)

    assert log_file.is_file()
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert "WARNING" in lines[0]
    assert "MODIFIED | File: config.txt | Severity: HIGH" in lines[0]
    assert "WARNING" in lines[1]
    assert "DELETED | File: deleted.txt | Severity: HIGH" in lines[1]
    assert "INFO" in lines[2]
    assert "NEW | File: new.txt | Severity: MEDIUM" in lines[2]


def test_calling_log_events_twice_appends_without_duplicating(tmp_path):
    log_file = tmp_path / "logs" / "security.log"

    log_events(EVENTS[:1], log_file)
    log_events(EVENTS[1:], log_file)

    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert sum("MODIFIED" in line for line in lines) == 1


def test_log_events_with_no_events_creates_empty_log(tmp_path):
    log_file = tmp_path / "logs" / "security.log"

    log_events([], log_file)

    assert log_file.is_file()
    assert log_file.read_text(encoding="utf-8") == ""
