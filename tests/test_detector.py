
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from scanner import scan_directory
from baseline import get_baseline
from detector import detect_changes
from logger import log_events
from reporter import generate_report


directory = Path(__file__).resolve().parents[1] / "monitored"

baseline = get_baseline()
current_scan = scan_directory(directory)

events = detect_changes(baseline, current_scan)

print("\n SECURITY SCAN \n")

for event in events:
    print(
        f"{event['event']} | "
        f"{event['file']} | "
        f"{event['severity']}"
    )

if events:
    log_events(events)

report_path = generate_report(len(current_scan), events)

print("\ntotal files scanned:", len(current_scan))
print("total events:", len(events))
print("Report:", report_path)
