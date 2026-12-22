
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from scanner import scan_directory
from baseline import create_baseline, get_baseline, baseline_exists


directory = Path(__file__).resolve().parents[1] / "monitored"

print(" baseline test")

if baseline_exists():
    print("baseline already exists.")
else:
    scan_results = scan_directory(directory)
    total = create_baseline(scan_results)
    print("Baseline created successfully.")
    print("Files recorded:", total)

baseline = get_baseline()

print("\n stored baseline")

for file_path, information in baseline.items():
    print("file:", file_path)
    print("SHA-256:", information["hash"])
    print("size:", information["size"], "bytes")
    print("recorded:", information["recorded_at"])
    print("-" * 50)

print(" baseline records:", len(baseline))
