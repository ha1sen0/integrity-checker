import json
from datetime import datetime, timezone
from pathlib import Path

from plyer import notification

APP_NAME = "Integrity Checker"


def send_desktop_alert(title, message):
    try:
        notification.notify(
            title=f"{APP_NAME}: {title}",
            message=message,
            app_name=APP_NAME,
            timeout=10,
        )
        return True

    except Exception as error:
        print(f"Notification failed: {error}")
        return False


def send_security_alert(event, notifier=None):
    notifier = notifier or send_desktop_alert
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    title = f"{event['severity']} - {event['event']}"
    message = f"File: {event['file']}\nTime: {timestamp}"

    print(f"[{event['severity']}] Alert: {event['event']} - {event['file']}")

    try:
        return bool(notifier(title, message))
    except Exception as error:
        print(f"Notification failed: {error}")
        return False


def _event_key(event):
    # The hash is part of the key: a second modification of the same file
    # must produce a new alert instead of being treated as a duplicate.
    return (event["event"], event["file"], event.get("hash"), event["severity"])


def _sort_key(key):
    event, file_path, file_hash, severity = key
    return (event, file_path, severity, file_hash or "")


def load_alert_history(state_file):
    state_file = Path(state_file)

    if not state_file.exists():
        return set()

    try:
        with state_file.open("r", encoding="utf-8") as file:
            saved_events = json.load(file)

        return {_event_key(event) for event in saved_events}

    except (OSError, json.JSONDecodeError, KeyError, TypeError, AttributeError):
        print("Could not read alert history. Starting a new history.")
        return set()


def save_alert_history(state_file, events):
    state_file = Path(state_file)
    state_file.parent.mkdir(parents=True, exist_ok=True)

    saved_events = [
        {
            "event": event["event"],
            "file": event["file"],
            "hash": event.get("hash"),
            "severity": event["severity"],
        }
        for event in sorted(events, key=_event_key)
    ]

    # Write atomically so a crash or full disk cannot leave a half-written
    # state file that silently suppresses or repeats alerts.
    temporary_file = state_file.with_name(state_file.name + ".tmp")
    with temporary_file.open("w", encoding="utf-8") as file:
        json.dump(saved_events, file, indent=4)

    temporary_file.replace(state_file)


def process_alerts(events, state_file, notifier=None):
    """Notify about events that have not been alerted yet.

    Returns the events for which a notification was successfully sent.
    Events whose notification failed are not recorded in the history so
    they are retried on the next scan.
    """
    previous_events = load_alert_history(state_file)

    current_events = {}
    for event in events:
        current_events[_event_key(event)] = event

    notified = []
    handled = set()

    for key in sorted(current_events, key=_sort_key):
        if key in previous_events:
            handled.add(key)
            continue

        event = current_events[key]
        if send_security_alert(event, notifier=notifier):
            notified.append(event)
            handled.add(key)

    save_alert_history(state_file, [current_events[key] for key in handled])

    return notified
