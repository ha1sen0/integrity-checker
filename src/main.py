import argparse
import sys
from configuration import load_config
from scanner import scan_directory
from baseline import create_baseline, get_baseline, baseline_exists
from detector import detect_changes
from logger import log_events
from reporter import generate_report


def initialize():
    config = load_config()

    if baseline_exists():
        print("[!] A baseline already exists.")
        print("[!] Initialization cancelled.")
        return

    print("[*] Scanning monitored directory...")

    scan_results = scan_directory(
        config["monitored_directory"],
        config["hash_algorithm"]
    )

    if not scan_results:
        print("[!] No files found. Baseline not created.")
        return

    total = create_baseline(scan_results)

    print("[+] SentinelFIM initialized successfully.")
    print(f"[+] Files recorded: {total}")


def scan():
    config = load_config()

    if not baseline_exists():
        print("[!] No baseline found. Run init first.")
        return

    print("[*] Scanning monitored directory...")

    current_scan = scan_directory(
        config["monitored_directory"],
        config["hash_algorithm"]
    )

    baseline = get_baseline()
    events = detect_changes(baseline, current_scan)

    print("\n SECURITY SCAN \n")

    if not events:
        print("[+] No changes detected.")
    else:
        for event in events:
            print(
                f"[!] {event['event']} | "
                f"{event['file']} | "
                f"{event['severity']}"
            )

        log_events(events)

    report_path = generate_report(len(current_scan), events)

    print("\n===== SCAN SUMMARY =====")
    print("Files scanned:", len(current_scan))
    print("Events detected:", len(events))
    print("Report:", report_path)


def status():
    if not baseline_exists():
        print("[!] No baseline has been initialized.")
        return

    baseline = get_baseline()

    print("\n===== SENTINELFIM STATUS =====")
    print("Baseline: ACTIVE")
    print("Protected files:", len(baseline))

    print("\n===== BASELINE FILES =====")

    for file_path, information in baseline.items():
        print(
            f"{file_path} | "
            f"{information['size']} bytes"
        )


def main():
    parser = argparse.ArgumentParser(
        description="SentinelFIM - File Integrity Monitoring Tool"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    subparsers.add_parser(
        "init",
        help="Initialize the trusted baseline"
    )

    subparsers.add_parser(
        "scan",
        help="Scan files and detect changes"
    )

    subparsers.add_parser(
        "status",
        help="Display baseline status"
    )

    args = parser.parse_args()

    try:
        if args.command == "init":
            initialize()
        elif args.command == "scan":
            scan()
        elif args.command == "status":
            status()

    except (OSError, ValueError, RuntimeError) as error:
        print(f"[ERROR] {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()