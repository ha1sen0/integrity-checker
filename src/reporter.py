import json
from datetime import datetime, timezone
from configuration import load_config


def generate_report(total_files, events):
    report_directory = load_config()["report_directory"]
    report_directory.mkdir(parents=True, exist_ok=True)

    event_summary = {
        "MODIFIED": 0,
        "DELETED": 0,
        "NEW": 0
    }

    severity_summary = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0
    }

    for event in events:
        event_summary[event["event"]] += 1
        severity_summary[event["severity"]] += 1

    report = {
        "tool": "SentinelFIM",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": "ALERT" if events else "CLEAN",
        "total_files_scanned": total_files,
        "total_events": len(events),
        "event_summary": event_summary,
        "severity_summary": severity_summary,
        "events": events
    }

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = report_directory / f"report_{timestamp}.json"

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    return report_path