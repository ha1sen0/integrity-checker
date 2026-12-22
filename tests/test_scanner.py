
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from scanner import scan_directory


directory = Path("monitored")

results = scan_directory(directory)

print("\n results  \n")

for file_path, information in results.items():
    print("file:", file_path)
    print("SHA-256:", information["hash"])
    print("size:", information["size"], "bytes")
    print("-" * 50)

print(" files scanned:", len(results))
