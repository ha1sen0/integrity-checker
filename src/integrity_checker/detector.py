def detect_changes(baseline, current_scan):
    events = []

    baseline_files = set(baseline.keys())
    current_files = set(current_scan.keys())

    for file_path in sorted(baseline_files - current_files):
        events.append(
            {
                "file": file_path,
                "event": "DELETED",
                "severity": "HIGH",
                "hash": None,
            }
        )

    for file_path in sorted(current_files - baseline_files):
        events.append(
            {
                "file": file_path,
                "event": "NEW",
                "severity": "MEDIUM",
                "hash": current_scan[file_path]["hash"],
            }
        )

    for file_path in sorted(baseline_files & current_files):
        original_hash = baseline[file_path]["hash"]
        current_hash = current_scan[file_path]["hash"]

        if original_hash != current_hash:
            events.append(
                {
                    "file": file_path,
                    "event": "MODIFIED",
                    "severity": "HIGH",
                    "hash": current_hash,
                }
            )

    return events
