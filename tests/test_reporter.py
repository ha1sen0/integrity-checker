
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reporter import generate_report


test_events = [
    {
        "file": "config.txt",
        "event": "MODIFIED",
        "severity": "HIGH"
    },
    {
        "file": "important.txt",
        "event": "DELETED",
        "severity": "HIGH"
    },
    {
        "file": "new_file.txt",
        "event": "NEW",
        "severity": "MEDIUM"
    }
]

report_path = generate_report(4, test_events)

print("REPORTER ")
print("report generated with success")
print("Location:", report_path)
