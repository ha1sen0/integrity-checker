
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hasher import calculate_hash


file_path = Path("monitored/config.txt")

result = calculate_hash(file_path)

print("file:", file_path)
print("SHA-256:", result)
print("hash len:", len(result) if result else 0)
 	