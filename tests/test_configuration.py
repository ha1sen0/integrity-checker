import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from configuration import load_config


config = load_config()

print(" CONFIGURATION \n")

print("Monitored directory:", config["monitored_directory"])
print("Hash algorithm:", config["hash_algorithm"])
print("Scan interval:", config["scan_interval"], "seconds")
print("Database:", config["database"])
print("Log file:", config["log_file"])
print("Report directory:", config["report_directory"])

print("\nConfiguration validated successfully.")