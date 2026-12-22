
def detect_changes(baseline, current_scan):
    events = []

    baseline_files = set(baseline.keys())
    current_files = set(current_scan.keys())

    deleted_files = baseline_files - current_files
    new_files = current_files - baseline_files

    for file_path in sorted(deleted_files):
        events.append({
            "file": file_path,
            "event": "DELETED",
            "severity": "HIGH"
        })

    for file_path in sorted(new_files):
        events.append({
            "file": file_path,
            "event": "NEW",
            "severity": "MEDIUM"
        })

    common_files = baseline_files & current_files

    for file_path in sorted(common_files):
        original_hash = baseline[file_path]["hash"]
        current_hash = current_scan[file_path]["hash"]

        if original_hash != current_hash:
            events.append({
                "file": file_path,
                "event": "MODIFIED",
                "severity": "HIGH"
            })

    return events
