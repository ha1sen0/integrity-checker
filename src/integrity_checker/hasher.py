import hashlib
from pathlib import Path

CHUNK_SIZE = 64 * 1024


def calculate_hash(file_path, algorithm="sha256"):
    try:
        hasher = hashlib.new(algorithm)
        file_path = Path(file_path)

        with file_path.open("rb") as file:
            while chunk := file.read(CHUNK_SIZE):
                hasher.update(chunk)

        return hasher.hexdigest()

    except (OSError, ValueError) as error:
        print(f"Error hashing {file_path}: {error}")
        return None
