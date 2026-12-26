import argparse
import sqlite3
import sys
from pathlib import Path

from . import __version__
from .alerter import process_alerts
from .baseline import baseline_exists, create_baseline, get_baseline
from .configuration import load_config
from .detector import detect_changes
from .logger import log_events
from .reporter import generate_report
from .scanner import scan_directory

EXIT_OK = 0
EXIT_CHANGES = 1
EXIT_ERROR = 2


def initialize(config):
    database_path = config["database"]

    if baseline_exists(database_path):
        print("Baseline already exists. Initialization skipped.")
        return EXIT_OK

    print("Scanning monitored directory...")
    scan_results = scan_directory(config["monitored_directory"], config["hash_algorithm"])

    if not scan_results:
        print("No files found. Baseline was not created.", file=sys.stderr)
        return EXIT_ERROR

    total = create_baseline(database_path, scan_results)

    print("Baseline created successfully.")
    print(f"Files recorded: {total}")
    return EXIT_OK


def scan(config):
    database_path = config["database"]

    if not baseline_exists(database_path):
        print("No baseline found. Run 'init' first.", file=sys.stderr)
        return EXIT_ERROR

    print("Scanning monitored files...")
    current_scan = scan_directory(config["monitored_directory"], config["hash_algorithm"])
    baseline = get_baseline(database_path)
    events = detect_changes(baseline, current_scan)

    if not events:
        print("No changes detected.")
    else:
        for event in events:
            print(f"[{event['severity']}] {event['event']}: {event['file']}")
        log_events(events, config["log_file"])

    state_file = Path(database_path).parent / "alert_state.json"
    process_alerts(events, state_file)

    report_path = generate_report(len(current_scan), events, config["report_directory"])

    print("\nScan complete.")
    print(f"Files scanned: {len(current_scan)}")
    print(f"Events detected: {len(events)}")
    print(f"Report saved: {report_path}")

    return EXIT_CHANGES if events else EXIT_OK


def status(config):
    database_path = config["database"]

    if not baseline_exists(database_path):
        print("No baseline has been initialized.")
        return EXIT_OK

    baseline = get_baseline(database_path)

    print("Baseline: active")
    print(f"Protected files: {len(baseline)}")

    for file_path, information in sorted(baseline.items()):
        print(f"{file_path} ({information['size']} bytes)")

    return EXIT_OK


def build_parser():
    parser = argparse.ArgumentParser(
        prog="integrity-checker",
        description="Integrity Checker - File Integrity Monitoring Tool",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help=(
            "Path to config.json "
            "(default: ./config/config.json or $INTEGRITY_CHECKER_CONFIG)"
        ),
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("init", help="Create the trusted baseline")
    subparsers.add_parser("scan", help="Scan for file changes (exit 1 when changes are found)")
    subparsers.add_parser("status", help="Display baseline information")

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)

        if args.command == "init":
            return initialize(config)
        if args.command == "scan":
            return scan(config)
        if args.command == "status":
            return status(config)

    except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
        print(f"Error: {error}", file=sys.stderr)
        return EXIT_ERROR

    return EXIT_OK
