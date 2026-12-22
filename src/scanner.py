from pathlib import Path
from hasher import calculate_hash


def scan_directory(directory, algorithm="sha256"):
    directory = Path(directory)
    results = {}

    if not directory.exists() or not directory.is_dir():
        raise ValueError(f"Invalid directory: {directory}")

    for file_path in directory.rglob("*"):
        if not file_path.is_file():
            continue

        file_hash = calculate_hash(file_path, algorithm)

        if file_hash is None:
            continue

        relative_path = str(file_path.relative_to(directory))

        results[relative_path] = {
            "hash": file_hash,
            "size": file_path.stat().st_size
        }

    return results