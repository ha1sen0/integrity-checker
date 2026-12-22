
import argparse
import sys
from configuration import load_config
from scanner import scan_directory
from baseline import create_baseline, get_baseline, baseline_exists
from detector import detect_changes
from logger import log_events
from reporter import generate_report
from alerter import process_alerts


def initialize():
    config = load_config()

    if baseline_exists():
        print(" baseline already exists. Initialization skipped.")
        return

    print("Scanning monitored directory...")

    scan_results = scan_directory(
        config["monitored_directory"],
        config["hash_algorithm"]
    )

    if not scan_results:
        print("No files found. Baseline was not created.")
        return

    total = create_baseline(scan_results)

    print("Baseline created successfully.")
    print(f"Files recorded: {total}")


def scan():
    config = load_config()

    if not baseline_exists():
        print("No baseline found. Run init first.")
        return

    print("Scanning monitored files...")

    current_scan = scan_directory(
        config["monitored_directory"],
        config["hash_algorithm"]
    )

    baseline = get_baseline()
    events = detect_changes(baseline, current_scan)

    if not events:
        print("No changes detected.")
    else:
        for event in events:
            print(
                f"[{event['severity']}] "
                f"{event['event']}: {event['file']}"
            )

        log_events(events)

    process_alerts(events)

    report_path = generate_report(len(current_scan), events)

    print("\nScan complete.")
    print(f"Files scanned: {len(current_scan)}")
    print(f"Events detected: {len(events)}")
    print(f"Report saved: {report_path}")


def status():
    if not baseline_exists():
        print("No baseline has been initialized.")
        return

    baseline = get_baseline()

    print("Baseline: active")
    print(f"Protected files: {len(baseline)}")

    for file_path, information in baseline.items():
        print(f"{file_path} ({information['size']} bytes)")


def main():
    parser = argparse.ArgumentParser(
        description="Integrity Checker - File Integrity Monitoring Tool"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    subparsers.add_parser("init", help="Create the trusted baseline")
    subparsers.add_parser("scan", help="Scan for file changes")
    subparsers.add_parser("status", help="Display baseline information")

    args = parser.parse_args()

    try:
        if args.command == "init":
            initialize()
        elif args.command == "scan":
            scan()
        elif args.command == "status":
            status()

    except (OSError, ValueError, RuntimeError) as error:
        print(f"Error: {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()
