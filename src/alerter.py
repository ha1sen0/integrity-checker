import json
from datetime import datetime, timezone
from pathlib import Path

from plyer import notification


APP_NAME = "Integrity Checker"
STATE_FILE = Path(__file__).resolve().parents[1] / "database" / "alert_state.json"


def send_desktop_alert(title, message):
    try:
        notification.notify(
            title=f"{APP_NAME}: {title}",
            message=message,
            app_name=APP_NAME,
            timeout=10
        )
        return True

    except Exception as error:
        print(f"Notification failed: {error}")
        return False


def send_security_alert(event):
    timestamp = datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    title = f"{event['severity']} - {event['event']}"

    message = (
        f"File: {event['file']}\n"
        f"Time: {timestamp}"
    )

    print(f"[{event['severity']}] Alert: {event['event']} - {event['file']}")

    return send_desktop_alert(title, message)


def load_alert_history():
    if not STATE_FILE.exists():
        return set()

    try:
        with STATE_FILE.open("r", encoding="utf-8") as file:
            saved_events = json.load(file)

        return {
            (event["event"], event["file"], event["severity"])
            for event in saved_events
        }

    except (OSError, json.JSONDecodeError, KeyError, TypeError):
        print("Could not read alert history. Starting a new history.")
        return set()


def save_alert_history(events):
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)

    saved_events = [
        {
            "event": event,
            "file": file_path,
            "severity": severity
        }
        for event, file_path, severity in sorted(events)
    ]

    with STATE_FILE.open("w", encoding="utf-8") as file:
        json.dump(saved_events, file, indent=4)


def process_alerts(events):
    previous_events = load_alert_history()

    current_events = {
        (event["event"], event["file"], event["severity"])
        for event in events
    }

    new_events = current_events - previous_events

    for event_type, file_path, severity in sorted(new_events):
        event = {
            "event": event_type,
            "file": file_path,
            "severity": severity
        }
        send_security_alert(event)

    save_alert_history(current_events)