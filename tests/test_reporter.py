import json

from integrity_checker.reporter import generate_report

EVENTS = [
    {"file": "config.txt", "event": "MODIFIED", "severity": "HIGH", "hash": "h1"},
    {"file": "deleted.txt", "event": "DELETED", "severity": "HIGH", "hash": None},
    {"file": "new.txt", "event": "NEW", "severity": "MEDIUM", "hash": "h2"},
]


def test_report_with_events(tmp_path):
    report_directory = tmp_path / "nested" / "reports"

    report_path = generate_report(10, EVENTS, report_directory)

    assert report_path.is_file()
    assert report_path.parent == report_directory
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["tool"] == "integrity-checker"
    assert report["status"] == "ALERT"
    assert report["total_files_scanned"] == 10
    assert report["total_events"] == 3
    assert report["event_summary"] == {"MODIFIED": 1, "DELETED": 1, "NEW": 1}
    assert report["severity_summary"] == {"HIGH": 2, "MEDIUM": 1, "LOW": 0}
    assert report["events"] == EVENTS
    assert report["generated_at"].endswith("+00:00")


def test_report_without_events_is_clean(tmp_path):
    report_path = generate_report(4, [], tmp_path / "reports")

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["status"] == "CLEAN"
    assert report["total_events"] == 0
    assert report["events"] == []
    assert report["event_summary"] == {"MODIFIED": 0, "DELETED": 0, "NEW": 0}


def test_consecutive_reports_never_overwrite_each_other(tmp_path):
    report_directory = tmp_path / "reports"

    first = generate_report(1, [], report_directory)
    second = generate_report(1, [], report_directory)

    assert first != second
    assert first.is_file()
    assert second.is_file()
