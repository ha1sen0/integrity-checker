import sys
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src")
)

from alerter import send_security_alert


test_event = {
    "file": "config.txt",
    "event": "MODIFIED",
    "severity": "HIGH"
}

result = send_security_alert(test_event)

print("\nNotification result:", result)