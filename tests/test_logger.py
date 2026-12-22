
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from logger import log_events, LOG_FILE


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

log_events(test_events)

print("Security events recorded successfully.")
print("Log location:", LOG_FILE)
