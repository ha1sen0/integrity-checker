import json

import pytest

from integrity_checker import alerter
from integrity_checker.alerter import (
    load_alert_history,
    process_alerts,
    save_alert_history,
    send_security_alert,
)


def make_event(event="MODIFIED", file="config.txt", file_hash="hash-a", severity="HIGH"):
    return {"event": event, "file": file, "severity": severity, "hash": file_hash}


class FakeNotifier:
    def __init__(self, succeed=True):
        self.succeed = succeed
        self.calls = []

    def __call__(self, title, message):
        self.calls.append((title, message))
        return self.succeed


@pytest.fixture
def state_file(tmp_path):
    return tmp_path / "database" / "alert_state.json"


def test_send_security_alert_formats_message(state_file):
    notifier = FakeNotifier()

    result = send_security_alert(make_event(), notifier=notifier)

    assert result is True
    assert len(notifier.calls) == 1
    title, message = notifier.calls[0]
    assert title == "HIGH - MODIFIED"
    assert "File: config.txt" in message
    assert "Time:" in message
    assert "UTC" in message


def test_send_security_alert_handles_notifier_exception():
    def broken_notifier(title, message):
        raise RuntimeError("no notification service")

    assert send_security_alert(make_event(), notifier=broken_notifier) is False


def test_send_security_alert_defaults_to_desktop_notifier(monkeypatch):
    notifier = FakeNotifier()
    monkeypatch.setattr(alerter, "send_desktop_alert", notifier)

    assert send_security_alert(make_event()) is True
    assert len(notifier.calls) == 1


def test_new_events_are_notified_once(state_file):
    notifier = FakeNotifier()
    events = [make_event(), make_event(event="NEW", file="new.txt", file_hash="hash-n",
                                        severity="MEDIUM")]

    first = process_alerts(events, state_file, notifier=notifier)
    second = process_alerts(events, state_file, notifier=notifier)

    assert len(first) == 2
    assert second == []
    assert len(notifier.calls) == 2
    assert state_file.is_file()
    saved = json.loads(state_file.read_text(encoding="utf-8"))
    assert len(saved) == 2


def test_second_modification_with_new_hash_is_alerted_again(state_file):
    notifier = FakeNotifier()

    first = process_alerts([make_event(file_hash="hash-v1")], state_file, notifier=notifier)
    second = process_alerts([make_event(file_hash="hash-v2")], state_file, notifier=notifier)

    assert len(first) == 1
    assert len(second) == 1
    assert len(notifier.calls) == 2


def test_clean_scan_resets_history(state_file):
    notifier = FakeNotifier()
    event = make_event()

    process_alerts([event], state_file, notifier=notifier)
    process_alerts([], state_file, notifier=notifier)
    assert load_alert_history(state_file) == set()
    process_alerts([event], state_file, notifier=notifier)

    assert len(notifier.calls) == 2


def test_failed_notification_is_retried_next_scan(state_file):
    failing = FakeNotifier(succeed=False)
    working = FakeNotifier()

    first = process_alerts([make_event()], state_file, notifier=failing)
    second = process_alerts([make_event()], state_file, notifier=working)
    third = process_alerts([make_event()], state_file, notifier=working)

    assert first == []
    assert len(second) == 1
    assert third == []
    assert len(failing.calls) == 1
    assert len(working.calls) == 1


def test_corrupt_state_file_is_ignored(state_file):
    state_file.parent.mkdir(parents=True)
    state_file.write_text("{this is not valid json", encoding="utf-8")
    notifier = FakeNotifier()

    notified = process_alerts([make_event()], state_file, notifier=notifier)

    assert len(notified) == 1
    assert len(json.loads(state_file.read_text(encoding="utf-8"))) == 1


def test_history_keys_include_hash(state_file):
    save_alert_history(state_file, [make_event(file_hash="hash-a")])

    assert load_alert_history(state_file) == {("MODIFIED", "config.txt", "hash-a", "HIGH")}


def test_state_file_is_written_atomically(state_file):
    process_alerts([make_event()], state_file, notifier=FakeNotifier())

    assert list(state_file.parent.glob("*.tmp")) == []
    assert state_file.is_file()
