import json
from datetime import datetime, timezone
from pathlib import Path


def generate_report(total_files, events, report_directory):
    report_directory = Path(report_directory)
    report_directory.mkdir(parents=True, exist_ok=True)

    event_summary = {
        "MODIFIED": 0,
        "DELETED": 0,
        "NEW": 0,
    }

    severity_summary = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }

    for event in events:
        event_summary[event["event"]] += 1
        severity_summary[event["severity"]] += 1

    generated_at = datetime.now(timezone.utc)

    report = {
        "tool": "integrity-checker",
        "generated_at": generated_at.isoformat(),
        "status": "ALERT" if events else "CLEAN",
        "total_files_scanned": total_files,
        "total_events": len(events),
        "event_summary": event_summary,
        "severity_summary": severity_summary,
        "events": events,
    }

    timestamp = generated_at.strftime("%Y%m%d_%H%M%S_%f")
    base_name = f"report_{timestamp}"
    report_path = report_directory / f"{base_name}.json"

    # Never overwrite an existing report, even if two scans finish within
    # the same clock tick.
    counter = 1
    while report_path.exists():
        report_path = report_directory / f"{base_name}_{counter}.json"
        counter += 1

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return report_path
